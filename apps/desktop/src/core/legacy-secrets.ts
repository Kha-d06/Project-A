/**
 * The one-time move of passwords that earlier (Electron) versions saved with
 * safeStorage (mail-key.bin, backup-key.bin in the data folder) into the
 * system keychain, run by the background service at start, before the mail
 * and backup services read the keychain.
 *
 * - Never overwrites: if the keychain already has an entry, it stays.
 * - Verified: a move counts only when the keychain gives back exactly the
 *   password; otherwise what was written is removed again.
 * - The old file is deleted only after that check (the classic app did the
 *   same); until then it stays, so nothing is lost.
 * - Idempotent and recoverable: progress is kept in legacy-migration.json
 *   (states and plain-word reasons, never a password); a start that was
 *   interrupted after writing the keychain finds the same password there and
 *   finishes the clean-up. An entry that can't be read is retried at the next
 *   two starts (a locked keyring unlocks later), then left alone.
 * - Passwords pass only through memory and the keychain tools' standard input;
 *   they are never logged, put in arguments or written to other files.
 */
import { execFile } from "node:child_process";
import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";

import { LEGACY_APP_NAMES, type OsCryptSources, decryptLegacy } from "../engine/os-crypt";
import { atomicWrite } from "./atomic-write";
import type { Keychain } from "./keychain";

export type MigrationState =
  /** No old file: nothing to move. */
  | "none"
  /** Moved and verified; the old file is gone. */
  | "migrated"
  /** The keychain already had a password for this; it was kept and the old file left alone. */
  | "kept_existing"
  /** The old file couldn't be read or decrypted here (reason says why). */
  | "unreadable"
  /** The keychain isn't available; tried again at the next start. */
  | "keychain_unavailable"
  /** Written, but the keychain didn't give the same password back; nothing kept. */
  | "failed";

export interface MigrationEntry {
  state: MigrationState;
  at: string;
  attempts: number;
  reason: string | null;
}

export type MigrationReport = Record<string, MigrationEntry>;

/** The old files and the keychain names they move to. */
export const LEGACY_SECRETS = [
  { file: "mail-key.bin", name: "mail-password" },
  { file: "backup-key.bin", name: "backup-password" },
] as const;

export const MAX_ATTEMPTS = 3;

export interface LegacyDeps {
  dataDir: string;
  keychain: Keychain;
  sources: OsCryptSources;
  /** Optional: what a service accepts as a password (length, characters). */
  accept?: (name: string, secret: string) => boolean;
  now?: () => Date;
  log?: (message: string) => void;
}

const FINAL: MigrationState[] = ["none", "migrated", "kept_existing", "failed"];

export async function migrateLegacySecrets(deps: LegacyDeps): Promise<MigrationReport> {
  const markerFile = join(deps.dataDir, "legacy-migration.json");
  const report: MigrationReport = await readFile(markerFile, "utf8").then(
    (t) => JSON.parse(t) as MigrationReport,
    () => ({}),
  );
  const now = () => (deps.now ?? (() => new Date()))().toISOString();
  let changed = false;
  for (const { file, name } of LEGACY_SECRETS) {
    const previous = report[name];
    const path = join(deps.dataDir, file);
    const blob = await readFile(path).catch((error: NodeJS.ErrnoException) => (error.code === "ENOENT" ? null : error));
    if (blob === null) {
      // Nothing (left) to move. A finished entry keeps its state.
      if (!previous) {
        report[name] = { state: "none", at: now(), attempts: 0, reason: null };
        changed = true;
      }
      continue;
    }
    if (previous && FINAL.includes(previous.state) && previous.state !== "none") continue;
    if (previous && previous.attempts >= MAX_ATTEMPTS) continue;
    const attempts = (previous?.attempts ?? 0) + 1;
    const record = (state: MigrationState, reason: string | null) => {
      report[name] = { state, at: now(), attempts, reason };
      changed = true;
      deps.log?.(`Legacy ${name}: ${state}${reason ? ` (${reason})` : ""}`);
    };
    if (blob instanceof Error) {
      record("unreadable", blob.code === "EACCES" || blob.code === "EPERM" ? "The old file can't be opened (permission denied)." : "The old file can't be read.");
      continue;
    }
    if (!(await deps.keychain.available().catch(() => false))) {
      // Not counted: the keyring may simply not be running yet.
      report[name] = { state: "keychain_unavailable", at: now(), attempts: previous?.attempts ?? 0, reason: "The system keychain isn't available." };
      changed = true;
      continue;
    }
    const { secret, reason } = await decryptLegacy(blob, deps.sources).catch(() => ({ secret: null, reason: "The old data couldn't be decrypted." }));
    if (secret === null) {
      record("unreadable", reason);
      continue;
    }
    if (deps.accept && !deps.accept(name, secret)) {
      record("failed", "The old password isn't one Qalaa can use; it wasn't moved.");
      continue;
    }
    const existing = await deps.keychain.get(name).catch(() => null);
    if (existing !== null) {
      if (existing === secret) {
        // An earlier start wrote it and stopped before tidying up: finish now.
        await rm(path, { force: true });
        record("migrated", null);
      } else {
        record("kept_existing", "The keychain already has a newer password for this; it was kept.");
      }
      continue;
    }
    try {
      await deps.keychain.set(name, secret);
    } catch {
      record("failed", "The keychain didn't accept the password.");
      continue;
    }
    const readBack = await deps.keychain.get(name).catch(() => null);
    if (readBack !== secret) {
      await deps.keychain.remove(name).catch(() => undefined);
      record("failed", "The keychain didn't give the same password back; nothing was kept there.");
      continue;
    }
    await rm(path, { force: true });
    record("migrated", null);
  }
  if (changed) await atomicWrite(markerFile, `${JSON.stringify(report, null, 2)}\n`);
  return report;
}

// ---- the real system sources ------------------------------------------------------------

type StdinRun = (command: string, args: string[], input: string) => Promise<string>;

const runWithStdin: StdinRun = (command, args, input) =>
  new Promise((resolve, reject) => {
    const child = execFile(command, args, { timeout: 30_000, windowsHide: true, maxBuffer: 1024 * 1024 }, (error, stdout) =>
      error ? reject(error) : resolve(String(stdout)),
    );
    // A tool that exits without reading its input (a lookup that found nothing) must not
    // take the service down with an unhandled EPIPE.
    child.stdin?.on("error", () => undefined);
    child.stdin?.end(input);
  });

/** Reads what OSCrypt needs from this computer: the Secret Service, the Keychain, DPAPI. */
export function systemSources(platform: NodeJS.Platform, dataDir: string, run: StdinRun = runWithStdin): OsCryptSources {
  const firstFound = async (tries: [string, string[]][]): Promise<string | null> => {
    for (const [command, args] of tries) {
      const out = await run(command, args, "").catch(() => "");
      const value = out.replace(/\r?\n$/, "");
      if (value) return value;
    }
    return null;
  };
  return {
    platform,
    // Chromium's libsecret schema keys the password by the application name.
    secretServicePassword: () => firstFound(LEGACY_APP_NAMES.flatMap((n) => [["secret-tool", ["lookup", "application", n]], ["secret-tool", ["lookup", "application", n.toLowerCase()]]] as [string, string[]][])),
    // macOS asks the person before letting another program read the item.
    keychainPassword: () => firstFound(LEGACY_APP_NAMES.map((n) => ["security", ["find-generic-password", "-w", "-s", `${n} Safe Storage`]] as [string, string[]])),
    localState: () => readFile(join(dataDir, "Local State"), "utf8").catch(() => null),
    unprotect: async (data) => {
      // The protected bytes go in on standard input; the result comes back on standard output.
      const script =
        "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; $in=[Console]::In.ReadToEnd().Trim(); " +
        "[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($in), $null, 'CurrentUser'))";
      const out = await run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], data.toString("base64")).catch(() => "");
      return out.trim() ? Buffer.from(out.trim(), "base64") : null;
    },
  };
}
