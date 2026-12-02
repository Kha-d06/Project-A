/**
 * Encrypted backups for any interface over qalaa-ipc (until now only the
 * Electron window). Engine unchanged (engine/backup.ts): AES-256-GCM with a key
 * stretched from the backup password, every record authenticated, written
 * under a temporary name and renamed when complete; restoring only into a new
 * or empty folder, so nothing existing is overwritten.
 *
 * What this service adds for clients that can't open a system file dialog:
 * - folders and the destination arrive as typed paths, checked here (absolute,
 *   existing folders; the destination never inside a backed-up folder);
 * - checking or restoring takes the name of a backup listed in the
 *   destination, never a free-form path to some other file;
 * - the password is kept in the system keychain (core/keychain.ts), or for
 *   this session only where there is none, and the status says which.
 */
import { lstat, readdir, stat } from "node:fs/promises";
import { basename, isAbsolute, join, resolve, sep } from "node:path";

import { BackupError, type BackupProgress, type BackupSummary, MIN_PASSWORD_LENGTH, type RestoreSummary } from "../engine/backup";
import type { DesktopSettings } from "../engine/settings";
import type { Keychain } from "./keychain";
import { IpcError } from "./protocol";

const KEY_NAME = "backup-password";
const MAX_FOLDERS = 20;
const BACKUP_NAME = /^Qalaa-backup-\d{8}-\d{6}\.sbk$/;

export interface BackupFile {
  name: string;
  bytes: number;
  modified: string;
}

export interface BackupStatus {
  folders: string[];
  destination: string | null;
  hasPassword: boolean;
  /** The password is in the system keychain (false: this session only). */
  keychain: boolean;
  running: boolean;
  progress: BackupProgress | null;
  lastBackup: DesktopSettings["lastBackup"];
  lastError: string | null;
  keep: number;
  /** Backups found in the destination, newest first. */
  backups: BackupFile[];
}

export interface BackupDeps {
  platform: NodeJS.Platform;
  settings: () => DesktopSettings;
  save: (changes: Partial<DesktopSettings>) => Promise<void>;
  keychain: Keychain;
  create: (folders: string[], destination: string, password: string, onProgress: (p: BackupProgress) => void) => Promise<BackupSummary>;
  prune: (destination: string, keep: number) => Promise<string[]>;
  read: (file: string, password: string, target: string | null, onProgress: (p: BackupProgress) => void) => Promise<RestoreSummary>;
  emit: (event: "backup.progress", payload: unknown) => void;
}

function isAbsolutePath(path: string, platform: NodeJS.Platform): boolean {
  return platform === "win32" ? /^[a-z]:[\\/]|^\\\\/i.test(path) : isAbsolute(path);
}

function pathParam(params: unknown, platform: NodeJS.Platform, key = "path"): string {
  const value = (params as Record<string, unknown> | undefined)?.[key];
  if (typeof value !== "string" || !value.trim() || value.length > 4096 || value.includes("\0")) throw new IpcError("bad_params", "Expected a folder path.");
  const path = value.trim();
  if (!isAbsolutePath(path, platform)) throw new IpcError("bad_params", "Use the full path of the folder.");
  return resolve(path);
}

function inside(child: string, parent: string): boolean {
  return child === parent || child.startsWith(parent.endsWith(sep) ? parent : parent + sep);
}

export class BackupService {
  private sessionPassword: string | null = null;
  private inKeychain = false;
  private running: Promise<BackupSummary> | null = null;
  private progress: BackupProgress | null = null;

  constructor(private readonly deps: BackupDeps) {}

  async load(): Promise<void> {
    this.inKeychain = (await this.deps.keychain.get(KEY_NAME).catch(() => null)) !== null;
  }

  private async password(): Promise<string | null> {
    if (this.sessionPassword) return this.sessionPassword;
    return this.deps.keychain.get(KEY_NAME).catch(() => null);
  }

  async status(): Promise<BackupStatus> {
    const s = this.deps.settings();
    return {
      folders: s.backupFolders,
      destination: s.backupDestination,
      hasPassword: (await this.password()) !== null,
      keychain: this.inKeychain,
      running: this.running !== null,
      progress: this.progress,
      lastBackup: s.lastBackup,
      lastError: s.lastBackupError,
      keep: s.backupKeep,
      backups: await this.list(),
    };
  }

  /** Backups in the destination folder, newest first (only Qalaa's own file names). */
  async list(): Promise<BackupFile[]> {
    const destination = this.deps.settings().backupDestination;
    if (!destination) return [];
    const names = await readdir(destination).catch(() => [] as string[]);
    const files: BackupFile[] = [];
    for (const name of names.filter((n) => BACKUP_NAME.test(n))) {
      const info = await stat(join(destination, name)).catch(() => null);
      if (info?.isFile()) files.push({ name, bytes: info.size, modified: info.mtime.toISOString() });
    }
    return files.sort((a, b) => b.name.localeCompare(a.name)).slice(0, 200);
  }

  async addFolder(params: unknown): Promise<BackupStatus> {
    const path = pathParam(params, this.deps.platform);
    const info = await lstat(path).catch(() => null);
    if (!info?.isDirectory()) throw new IpcError("not_found", "That folder doesn't exist.");
    const s = this.deps.settings();
    if (s.backupDestination && inside(resolve(s.backupDestination), path)) throw new IpcError("not_allowed", "That folder contains the backup destination, so it can't be backed up into it.");
    if (!s.backupFolders.includes(path) && s.backupFolders.length >= MAX_FOLDERS) throw new IpcError("too_many", `Back up at most ${MAX_FOLDERS} folders.`);
    await this.deps.save({ backupFolders: [...new Set([...s.backupFolders, path])] });
    return this.status();
  }

  async removeFolder(params: unknown): Promise<BackupStatus> {
    const path = pathParam(params, this.deps.platform);
    await this.deps.save({ backupFolders: this.deps.settings().backupFolders.filter((f) => f !== path) });
    return this.status();
  }

  async setDestination(params: unknown): Promise<BackupStatus> {
    const path = pathParam(params, this.deps.platform);
    const info = await lstat(path).catch(() => null);
    if (info && !info.isDirectory()) throw new IpcError("bad_params", "That path is a file, not a folder.");
    const within = this.deps.settings().backupFolders.find((folder) => inside(path, resolve(folder)));
    if (within) throw new IpcError("not_allowed", "The backup can't be saved inside a folder it backs up.");
    await this.deps.save({ backupDestination: path });
    return this.status();
  }

  async setPassword(params: unknown): Promise<BackupStatus> {
    const password = (params as { password?: unknown } | undefined)?.password;
    if (password === null) {
      this.sessionPassword = null;
      this.inKeychain = false;
      await this.deps.keychain.remove(KEY_NAME).catch(() => undefined);
      return this.status();
    }
    if (typeof password !== "string") throw new IpcError("bad_params", "Expected a password.");
    if (password.length < MIN_PASSWORD_LENGTH) throw new IpcError("bad_params", `Use a password of at least ${MIN_PASSWORD_LENGTH} characters.`);
    if (password.length > 1024 || /[\r\n\0]/.test(password)) throw new IpcError("bad_params", "That password can't be used.");
    await this.store(password);
    return this.status();
  }

  private async store(password: string): Promise<void> {
    this.sessionPassword = null;
    this.inKeychain = false;
    if (await this.deps.keychain.available().catch(() => false)) {
      try {
        await this.deps.keychain.set(KEY_NAME, password);
        this.inKeychain = true;
        return;
      } catch {
        // no keyring running: this session only
      }
    }
    this.sessionPassword = password;
  }

  /** A password an earlier version kept elsewhere (the classic app's encrypted file), moved in once. */
  async adoptPassword(password: string): Promise<boolean> {
    if (password.length < MIN_PASSWORD_LENGTH || password.length > 1024 || /[\r\n\0]/.test(password)) return false;
    if ((await this.password()) !== null) return false;
    await this.store(password);
    return true;
  }

  isRunning(): boolean {
    return this.running !== null;
  }

  /** Backs up now (one at a time); the scheduler calls this too. */
  run(): Promise<BackupSummary> {
    if (this.running) return Promise.reject(new IpcError("busy", "A backup is already running."));
    this.running = this.runOnce().finally(() => {
      this.running = null;
      this.progress = null;
      this.deps.emit("backup.progress", null);
    });
    return this.running;
  }

  private async runOnce(): Promise<BackupSummary> {
    const s = this.deps.settings();
    if (!s.backupDestination) throw new IpcError("not_set_up", "Choose where to save backups first.");
    if (!s.backupFolders.length) throw new IpcError("not_set_up", "Choose at least one folder to back up.");
    const password = await this.password();
    if (!password) throw new IpcError("no_password", "Set a backup password first.");
    try {
      const summary = await this.deps.create(s.backupFolders, s.backupDestination, password, (p) => {
        this.progress = p;
        this.deps.emit("backup.progress", p);
      });
      await this.deps.prune(s.backupDestination, s.backupKeep);
      await this.deps.save({ lastBackup: { at: summary.created, file: summary.file, files: summary.files, bytes: summary.bytes }, lastBackupError: null });
      return summary;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      await this.deps.save({ lastBackupError: message.slice(0, 300) });
      throw error instanceof BackupError ? new IpcError("failed", message) : error;
    }
  }

  /** A listed backup by name: no other file can be opened this way. */
  private async listed(params: unknown): Promise<string> {
    const name = (params as { file?: unknown } | undefined)?.file;
    const destination = this.deps.settings().backupDestination;
    if (typeof name !== "string" || basename(name) !== name || !BACKUP_NAME.test(name) || !destination) throw new IpcError("bad_params", "Choose one of the listed backups.");
    if (!(await this.list()).some((b) => b.name === name)) throw new IpcError("not_found", "That backup is no longer in the destination folder.");
    return join(destination, name);
  }

  private static secret(params: unknown): string {
    const password = (params as { password?: unknown } | undefined)?.password;
    if (typeof password !== "string" || !password) throw new IpcError("bad_params", "Enter the backup's password.");
    return password;
  }

  /** Reads every record and checks it, writing nothing. A wrong password or damage is an error. */
  async verify(params: unknown): Promise<RestoreSummary & { file: string }> {
    const file = await this.listed(params);
    return { ...(await this.open(file, BackupService.secret(params), null)), file: basename(file) };
  }

  /** Restores into a new or empty folder only. */
  async restore(params: unknown): Promise<RestoreSummary & { file: string; restoredTo: string }> {
    const file = await this.listed(params);
    const target = pathParam(params, this.deps.platform, "target");
    const result = await this.open(file, BackupService.secret(params), target);
    return { ...result, file: basename(file), restoredTo: target };
  }

  /**
   * For a host that let the person pick the file in a system dialog (the classic
   * app): any .sbk file, by absolute path. Not reachable over IPC, where only
   * listed backups can be opened.
   */
  async verifyFile(file: string, password: string): Promise<RestoreSummary & { file: string }> {
    const path = BackupService.dialogFile(file, this.deps.platform);
    return { ...(await this.open(path, BackupService.secret({ password }), null)), file: basename(path) };
  }

  async restoreFile(file: string, password: string, target: string): Promise<RestoreSummary & { file: string; restoredTo: string }> {
    const path = BackupService.dialogFile(file, this.deps.platform);
    const into = pathParam({ target }, this.deps.platform, "target");
    return { ...(await this.open(path, BackupService.secret({ password }), into)), file: basename(path), restoredTo: into };
  }

  private static dialogFile(file: string, platform: NodeJS.Platform): string {
    if (!file.toLowerCase().endsWith(".sbk")) throw new IpcError("bad_params", "Choose a Qalaa backup (.sbk) file.");
    return pathParam({ path: file }, platform);
  }

  private async open(file: string, password: string, target: string | null): Promise<RestoreSummary> {
    try {
      return await this.deps.read(file, password, target, (p) => this.deps.emit("backup.progress", p));
    } catch (error) {
      if (error instanceof BackupError) throw new IpcError("failed", error.message);
      throw error;
    } finally {
      this.deps.emit("backup.progress", null);
    }
  }
}
