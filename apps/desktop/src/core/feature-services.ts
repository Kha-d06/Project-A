/**
 * One construction of the Security posture, Privacy, Email and Browsing check
 * services, used by both hosts: the headless background service (daemon.ts)
 * and the classic Electron window (main.ts). Whichever of them is running, the
 * native window and the classic renderer reach the same logic, state files and
 * keychain entry. What differs between the hosts (where settings live, which
 * language to answer in, how a privileged command runs, where the clipboard
 * guard is) comes in through `FeatureEnv`.
 */
import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { checkHistory } from "../engine/history";
import { diskEncryption } from "../engine/encryption";
import { loadAccount } from "../engine/account";
import * as mail from "../engine/mail";
import { posture } from "../engine/posture";
import * as privacyBlock from "../engine/privacy-block";
import { cameraAndMicrophoneUse, firewallStatus, listeningPorts, newUses, startupItems } from "../engine/security";
import type { DesktopSettings } from "../engine/settings";
import { pendingUpdates } from "../engine/system";
import { browserExtensions, canSwitchOff, switchOffStartup, switchOnStartup, type DisabledStartup } from "../engine/tools";
import type { IntegrityMonitor } from "../engine/integrity";
import { BrowsingService } from "./browsing-service";
import type { ClipboardStatus } from "./clipboard-service";
import { type Keychain, systemKeychain } from "./keychain";
import { MailService } from "./mail-service";
import { PostureService } from "./posture-service";
import { type PrivacyDeps, PrivacyService } from "./privacy-service";
import { type AccountDeps, AccountService } from "./account-service";
import { BackupService } from "./backup-service";
import { ScheduleService } from "./schedule-service";
import { SettingsService } from "./settings-service";
import { type Updater, UpdateService } from "./update-service";
import { createBackup, pruneBackups, readBackup } from "../engine/backup";
import { register, saveAccount, unlinkSelf } from "../engine/account";

/** A command run with administrator rights (pkexec on Linux). */
export type Elevate = (command: { command: string; args: string[] }) => Promise<void>;

export interface FeatureEnv {
  platform: NodeJS.Platform;
  dataDir: string;
  settings: () => DesktopSettings;
  saveSettings: (changes: Partial<DesktopSettings>) => Promise<void>;
  emit: (event: "alert", payload: unknown) => void;
  elevate: Elevate;
  integrity: IntegrityMonitor;
  newKeyboards: () => number;
  clipboard: () => ClipboardStatus | null;
  /** The language results are written in (the email check's findings). */
  language: () => "en" | "ar";
  /** Defaults to the system keychain (core/keychain.ts). */
  keychain?: Keychain;
  /** This app's version (Settings, account linking, update checks). */
  version?: string;
}

/**
 * Reading and setting the camera and microphone locks: Windows' per-user
 * privacy consent through reg.exe, Linux device permissions through a pkexec
 * helper. Unsupported elsewhere (supported() is false, and the views say so).
 */
export function privacyLocks(platform: NodeJS.Platform, elevate: Elevate): PrivacyDeps["locks"] {
  const nodes = (device: privacyBlock.Device) => (device === "camera" ? privacyBlock.cameraNodes() : privacyBlock.micNodes());
  return {
    supported: () => privacyBlock.privacyBlockSupported(platform),
    async state(device) {
      if (platform === "win32") {
        return new Promise((resolve) =>
          execFile("reg.exe", privacyBlock.windowsRegQueryArgs(device), { windowsHide: true, timeout: 10_000 }, (_e, out) => resolve(privacyBlock.parseWindowsConsent(String(out)))),
        );
      }
      return privacyBlock.linuxState(await nodes(device));
    },
    async set(device, block) {
      if (platform === "win32") {
        await new Promise<void>((resolve, reject) =>
          execFile("reg.exe", privacyBlock.windowsRegSetArgs(device, !block), { windowsHide: true, timeout: 10_000 }, (e) => (e ? reject(e) : resolve())),
        );
        return;
      }
      const found = await nodes(device);
      if (!found.length) throw new Error(`No ${device} was found on this computer.`);
      await elevate({ command: "pkexec", args: ["sh", "-c", privacyBlock.linuxBlockScript(found, block)] });
    },
  };
}

export async function createPostureService(env: FeatureEnv): Promise<PostureService> {
  const disabledFile = join(env.dataDir, "startup-disabled.json");
  const service = new PostureService({
    platform: env.platform,
    posture: (facts) => posture(facts),
    firewall: () => firewallStatus(),
    encryption: () => diskEncryption(),
    pendingUpdates: async () => (await pendingUpdates())?.updates.length ?? null,
    ports: () => listeningPorts(),
    startup: () => startupItems(),
    canSwitchOff: (item) => canSwitchOff(item),
    switchOff: (item) => switchOffStartup(item),
    switchOn: (entry) => switchOnStartup(entry),
    knownStartup: () => env.settings().knownStartup,
    saveKnownStartup: (ids) => env.saveSettings({ knownStartup: ids }),
    loadDisabled: async () => JSON.parse(await readFile(disabledFile, "utf8")) as DisabledStartup[],
    saveDisabled: (entries) => writeFile(disabledFile, JSON.stringify(entries)),
    integrity: env.integrity,
    newKeyboards: () => env.newKeyboards(),
  });
  await service.load();
  return service;
}

export function createPrivacyService(env: FeatureEnv): PrivacyService {
  return new PrivacyService({
    platform: env.platform,
    locks: privacyLocks(env.platform, env.elevate),
    deviceUse: () => cameraAndMicrophoneUse(),
    newUses: (before, now) => newUses(before, now),
    watchOn: () => env.settings().privacyWatch,
    saveWatch: (on) => env.saveSettings({ privacyWatch: on }),
    clipboard: () => env.clipboard(),
    serverUrl: () => env.settings().serverUrl,
    emit: env.emit,
  });
}

/** The keychain entry the email password is kept under (see MailService). */
export function mailKeychain(env: Pick<FeatureEnv, "platform" | "dataDir" | "keychain">): Keychain {
  return env.keychain ?? systemKeychain(env.platform, env.dataDir);
}

export async function createMailService(env: FeatureEnv): Promise<MailService> {
  const service = new MailService({
    file: join(env.dataDir, "mail.json"),
    keychain: mailKeychain(env),
    emptyState: mail.EMPTY_STATE,
    sanitizeAccount: (input) => mail.sanitizeAccount(input),
    scanInbox: (account, password, state) => mail.scanInbox(account, password, state, env.settings().serverUrl, { lang: env.language() }),
    worrying: (results) => mail.worrying(results),
    emit: env.emit,
  });
  await service.load();
  return service;
}

export function createBrowsingService(env: FeatureEnv): BrowsingService {
  return new BrowsingService({
    account: () => loadAccount(join(env.dataDir, "account.json")),
    async blocklist(account) {
      const response = await fetch(`${account.server.replace(/\/$/, "")}/api/v1/devices/blocklist`, {
        headers: { Accept: "application/json", Authorization: `Bearer ${account.token}` },
        signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok) throw new Error(`the server answered ${response.status}`);
      return (await response.json()) as { hosts: string[]; urls: string[] };
    },
    checkHistory: (list, days) => checkHistory(list, days),
    extensions: () => browserExtensions(),
    emit: env.emit,
  });
}

// --- Settings, account, updates, backups, schedules (Batch 3, view 10) ---------------

export function createSettingsService(env: FeatureEnv, changed?: (changes: Partial<DesktopSettings>) => void): SettingsService {
  return new SettingsService({ version: env.version ?? "0.0.0", platform: env.platform, settings: env.settings, save: env.saveSettings, changed });
}

const platformName = (platform: NodeJS.Platform): "windows" | "macos" | "linux" => (platform === "win32" ? "windows" : platform === "darwin" ? "macos" : "linux");

export async function createAccountService(env: FeatureEnv, hooks: Pick<AccountDeps, "linked" | "unlinked" | "agent"> = {}): Promise<AccountService> {
  const file = join(env.dataDir, "account.json");
  const service = new AccountService({
    load: () => loadAccount(file),
    save: (account) => saveAccount(file, account),
    register: (code) => register(env.settings().serverUrl, code, env.settings().deviceName, platformName(env.platform), env.version ?? "0.0.0"),
    unlinkRemote: (account) => unlinkSelf(account),
    allowRemote: () => env.settings().allowRemote,
    disallowRemote: () => env.saveSettings({ allowRemote: false }),
    ...hooks,
  });
  await service.load();
  return service;
}

export function createUpdateService(env: FeatureEnv, updater: Updater): UpdateService {
  return new UpdateService({ version: env.version ?? "0.0.0", updater, autoUpdate: () => env.settings().autoUpdate });
}

export async function createBackupService(env: FeatureEnv, emit: (event: "backup.progress", payload: unknown) => void): Promise<BackupService> {
  const service = new BackupService({
    platform: env.platform,
    settings: env.settings,
    save: env.saveSettings,
    keychain: mailKeychain(env),
    create: (folders, destination, password, onProgress) => createBackup(folders, destination, password, onProgress),
    prune: (destination, keep) => pruneBackups(destination, keep),
    read: (file, password, target, onProgress) => readBackup(file, password, target, onProgress),
    emit,
  });
  await service.load();
  return service;
}

export function createScheduleService(
  env: FeatureEnv,
  host: {
    silent: () => boolean;
    scanning: () => boolean;
    scan: (kind: DesktopSettings["scheduledScanKind"]) => Promise<{ scanned: number; malicious: number; suspicious: number }>;
    backups: BackupService;
    emit: ConstructorParameters<typeof ScheduleService>[0]["emit"];
  },
): ScheduleService {
  return new ScheduleService({
    settings: env.settings,
    save: env.saveSettings,
    silent: host.silent,
    scanning: host.scanning,
    scan: host.scan,
    backupRunning: () => host.backups.isRunning(),
    backup: () => host.backups.run(),
    emit: host.emit,
  });
}
