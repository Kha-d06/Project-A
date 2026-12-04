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
import { existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import { homedir, hostname } from "node:os";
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
import * as monitorEngine from "../engine/monitor";
import * as explorerEngine from "../engine/explorer";
import { Telemetry } from "../engine/telemetry";
import { MonitorService } from "./monitor-service";
import { ToolsService } from "./tools-service";
import * as toolsEngine from "../engine/tools";
import * as utilitiesEngine from "../engine/utilities";
import * as processEngine from "../engine/processes";
import { walk } from "../engine/walk";
import type { ScanResult } from "../engine/types";
import { UtilitiesService } from "./utilities-service";
import { ReportsService } from "./reports-service";
import { buildReport } from "../engine/report-data";
import type { ReportKind } from "../engine/reports";
import type { Posture } from "../engine/posture";
import type { IntegrityStore } from "../engine/integrity";
import * as nettools from "../engine/nettools";
import { storage as storageReport } from "../engine/storage";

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

/**
 * The system monitor and process explorer over the existing engines, with the
 * local history in telemetry.db. One reading a minute is recorded from the
 * start; live readings only while a client holds a lease.
 */
export async function createMonitorService(
  env: Pick<FeatureEnv, "platform" | "dataDir">,
  emit: (event: "monitor.sample" | "monitor.event", payload: unknown) => void,
): Promise<MonitorService> {
  const p = env.platform;
  const telemetry = await Telemetry.open(join(env.dataDir, "telemetry.db")).catch(() => null);
  const live = new monitorEngine.Sampler(p);
  const service = new MonitorService({
    platform: p,
    telemetry,
    selfPids: [process.pid, process.ppid],
    emit,
    engine: {
      sample: (withGpu) => live.sample(withGpu),
      connections: () => monitorEngine.connections(p),
      services: () => monitorEngine.services(p),
      serviceDetails: (name) => monitorEngine.serviceDetails(name, p),
      controlService: (name, action) => monitorEngine.controlService(name, action, p),
      setServiceStartup: (name, enabled) => monitorEngine.setServiceStartup(name, enabled, p),
      recentEvents: (minutes) => monitorEngine.recentEvents(minutes, p),
      securityEvents: (minutes) => monitorEngine.securityEvents(minutes, p),
      followJournal: (onEvent) => (p === "linux" ? monitorEngine.followJournal(onEvent) : () => undefined),
      processes: () => explorerEngine.processDetails(p),
      sha256: (path) => explorerEngine.sha256File(path),
      signature: (path) => explorerEngine.signature(path, p),
      controlProcess: (pid, action) => explorerEngine.controlProcess(pid, action, p),
    },
  });
  // Its own sampler: the minute recorder's deltas must not be shortened by the live one.
  const recorder = new monitorEngine.Sampler(p);
  service.startRecording((withGpu) => recorder.sample(withGpu));
  return service;
}

/** Junk clean-up, the shredder and program blocking over engine/tools.ts. */
export function createToolsService(
  env: Pick<FeatureEnv, "platform" | "dataDir">,
  home: string,
  log: (kind: string, level: "info" | "warning" | "alert", message: string) => void,
): ToolsService {
  const p = env.platform;
  return new ToolsService({
    platform: p,
    log,
    engine: {
      junkCategories: () => toolsEngine.junkCategories(p, home),
      measureJunk: (categories) => toolsEngine.measureJunk(categories),
      cleanJunk: (categories, ids) => toolsEngine.cleanJunk(categories, ids),
      // Never Qalaa's own data, never system folders or the home folder itself.
      shredGuard: () => toolsEngine.shredGuard(p, home, [env.dataDir]),
      shredRefusal: (path, guard) => toolsEngine.shredRefusal(path, guard, p),
      shred: (path, passes) => toolsEngine.shred(path, passes),
      firewallSupported: () => toolsEngine.firewallBlockSupported(p),
      checkProgramPath: (path) => toolsEngine.checkProgramPath(path),
      blockedPrograms: () => toolsEngine.blockedPrograms(p),
      blockProgram: (path) => toolsEngine.blockProgram(path, p),
      unblockProgram: (path) => toolsEngine.unblockProgram(path, p),
    },
  });
}

/** Installed programs from the system's own package list. Read-only. */
export async function installedApps(platform: NodeJS.Platform): Promise<utilitiesEngine.InstalledApp[]> {
  const run = (file: string, args: string[], timeout: number) =>
    new Promise<string>((resolve) => execFile(file, args, { timeout, windowsHide: true, maxBuffer: 8 * 1024 * 1024 }, (_e, stdout) => resolve(String(stdout ?? ""))));
  try {
    if (platform === "linux") return utilitiesEngine.parseDpkg(await run("dpkg-query", ["-W", "-f=${Package}\\t${Version}\\n"], 20_000));
    if (platform === "win32") {
      return utilitiesEngine.parseWindowsPackages(await run("powershell.exe", ["-NoProfile", "-Command", "Get-Package | Select-Object Name,Version | ConvertTo-Json -Compress"], 30_000));
    }
    return utilitiesEngine.parseMacApps(await run("ls", ["/Applications"], 10_000));
  } catch {
    return [];
  }
}

/** Disk space, duplicates, installed programs and the running-programs check (core/utilities-service.ts). */
export function createUtilitiesService(
  env: Pick<FeatureEnv, "platform">,
  hooks: { isExcluded: (path: string) => boolean; scanFile: (path: string) => Promise<ScanResult> },
): UtilitiesService {
  return new UtilitiesService({
    platform: env.platform,
    engine: {
      walk: (root, limit, skip) => walk(root, limit, skip),
      isExcluded: hooks.isExcluded,
      largestFiles: (files, limit) => utilitiesEngine.largestFiles(files, limit),
      folderBreakdown: (files, root) => utilitiesEngine.folderBreakdown(files, root),
      findDuplicates: (files, hash) => utilitiesEngine.findDuplicates(files, hash),
      installedApps: () => installedApps(env.platform),
      listProcesses: () => processEngine.listProcesses(env.platform),
      groupByExecutable: (processes) => processEngine.groupByExecutable(processes),
      concernsFor: (process) => processEngine.concernsFor(process),
      scanFile: hooks.scanFile,
      storage: () => storageReport(env.platform),
      lookup: (query) => nettools.lookup(query),
      interfaces: () => nettools.interfaces(env.platform),
    },
  });
}

/** Where exports are saved: Documents/Qalaa when there is a Documents folder, else "Qalaa exports" in the home folder. */
export function exportFolder(home = homedir(), env: NodeJS.ProcessEnv = process.env): string {
  if (env.QALAA_EXPORT_DIR) return env.QALAA_EXPORT_DIR;
  const documents = join(home, "Documents");
  return existsSync(documents) ? join(documents, "Qalaa") : join(home, "Qalaa exports");
}

/** What a report reads from this computer, gathered by the interface that hosts the service. */
export interface ReportInputs {
  posture: Posture;
  integrity: IntegrityStore;
  security: Parameters<typeof buildReport>[1]["security"];
  history: Parameters<typeof buildReport>[1]["history"];
  events: Parameters<typeof buildReport>[1]["events"];
}

/** History & reports (core/reports-service.ts). */
export function createReportsService(
  env: Pick<FeatureEnv, "platform" | "dataDir">,
  hooks: {
    inputs: (kind: ReportKind) => Promise<ReportInputs>;
    scanHistory: () => readonly ScanResult[];
    monitor: MonitorService;
  },
): ReportsService {
  return new ReportsService({
    exportDir: () => exportFolder(),
    scanHistory: hooks.scanHistory,
    buildReport: async (kind) => buildReport(kind, { ...(await hooks.inputs(kind)), sampler: new monitorEngine.Sampler(env.platform) }),
    activityLog: (limit) => {
      const log = hooks.monitor.securityLog({ limit });
      return log.available ? log.events : null;
    },
    systemEvents: async (minutes) => {
      const listing = await hooks.monitor.events({ minutes });
      return listing.available ? listing.items : null;
    },
    // Qalaa's own credentials never go into a file: the linked device's token and the IPC token.
    secrets: async () => {
      const values: string[] = [];
      const account = await loadAccount(join(env.dataDir, "account.json")).catch(() => null);
      if (account?.token) values.push(account.token);
      const ipc = await readFile(join(env.dataDir, "ipc-token"), "utf8").catch(() => "");
      if (ipc.trim()) values.push(ipc.trim());
      return values;
    },
    computer: () => hostname(),
    log: (kind, level, message) => hooks.monitor.log(kind, level, message),
  });
}
