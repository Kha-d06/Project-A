/**
 * Qalaa's headless background service: the scanning engine with no Electron and
 * no browser engine, serving the native interface over qalaa-ipc.
 *
 * During the move to the native app, the Electron shell serves the same methods
 * itself (src/core/handlers.ts); the daemon refuses to start while it runs, so
 * only one process ever writes the data folder.
 *
 *   node dist/daemon.js            # or the packaged single executable
 *   QALAA_DATA_DIR=… QALAA_IPC_ENDPOINT=… node dist/daemon.js   # tests
 */
import { readFile, readdir, rm, stat, unlink, writeFile } from "node:fs/promises";
import { homedir, hostname } from "node:os";
import { basename, dirname, join, sep } from "node:path";

import { type CoreHost, type Emit, createHandlers } from "./core/handlers";
import { AliasService } from "./core/alias-service";
import { BrokerService } from "./core/broker-service";
import { ClipboardService, POLL_MS } from "./core/clipboard-service";
import { loadAccount } from "./engine/account";
import { CredentialGuardService, pollMs as credentialPollMs } from "./core/credential-guard-service";
import { KeyboardService } from "./core/keyboard-service";
import { ListenerService } from "./core/listener-service";
import { ScanEngineService } from "./core/scan-engine-service";
import { NetworkService } from "./core/network-service";
import type { BrowsingService } from "./core/browsing-service";
import type { MailService } from "./core/mail-service";
import type { PostureService } from "./core/posture-service";
import type { PrivacyService } from "./core/privacy-service";
import type { AccountService } from "./core/account-service";
import type { BackupService } from "./core/backup-service";
import type { ScheduleService } from "./core/schedule-service";
import type { SettingsService } from "./core/settings-service";
import { type UpdateService, manifestUpdater } from "./core/update-service";
import { type FeatureEnv, createAccountService, createBackupService, createScheduleService, createSettingsService, createUpdateService, createBrowsingService, createMailService, createPostureService, createPrivacyService, createMonitorService, createToolsService, createUtilitiesService, createReportsService } from "./core/feature-services";
import type { ToolsService } from "./core/tools-service";
import type { UtilitiesService } from "./core/utilities-service";
import type { ReportsService } from "./core/reports-service";
import { RemoteService, offeredFolders, personalFolders, sha256File } from "./core/remote-service";
import { IpcError } from "./core/protocol";
import type { MonitorService } from "./core/monitor-service";
import { VpnService } from "./core/vpn-service";
import { ProtectionService, type SystemWatchDeps, onAccessIdentity } from "./core/protection-service";
import { HISTORY_LIMIT, ScanService } from "./core/scan-service";
import { SandboxService } from "./core/sandbox-service";
import { findDnsFilter } from "./engine/dns-filter";
import { BehaviourService } from "./core/behaviour-service";
import { ConnectorServer, installHelperCommand, uninstallHelperCommand } from "./engine/proc-connector";
import { runElevated } from "./core/listener-service";
import { findNativeScanner } from "./engine/native-scan";
import { SafeDnsService } from "./core/safe-dns-service";
import { SafePayService } from "./core/safepay-service";
import type { HomeInput } from "./core/home";
import { dataDirFor, findIpcGate, ipcPaths, isPackagedRuntime } from "./core/paths";
import { startIpcServer } from "./core/server";
import { findClam } from "./engine/clamav";
import { systemClipboard } from "./engine/clipboard";
import { findSevenZip } from "./engine/formats";
import { listKeyboards, pollMs } from "./engine/hid";
import { Quarantine } from "./engine/quarantine";
import { RansomwareBurst } from "./engine/behaviour";
import * as cfa from "./engine/cfa";
import * as fanotify from "./engine/fanotify";
import { DropWatcher, RemovableWatcher, executableDropFolders, isExcluded, looksRunnable, persistenceFolders, plantDecoys, removableMounts, tamperedDecoys, type DecoyRecord } from "./engine/protection";
import { RansomwareMonitor } from "./engine/ransomware";
import { scanFile } from "./engine/scanner";
import { disableTerminal, enableTerminal, terminalStatus } from "./engine/shell-init";
import { pendingUpdates, wifiStatus } from "./engine/system";
import { checkHttp, checkLineService } from "./engine/network/credentials";
import { loadInventory, saveInventory } from "./engine/network/inventory";
import { scanNetwork } from "./engine/network/scan";
import { IntegrityMonitor } from "./engine/integrity";
import * as vpn from "./engine/vpn";
import * as vpnGuard from "./engine/vpn-guard";
import { FolderWatcher } from "./engine/watcher";
import { deepCheck } from "./engine/tools";
import { fetchSignatures, lookupHash } from "./engine/server";
import { type DesktopSettings, defaultSettings, loadSettings, saveSettings } from "./engine/settings";
import { listeningPorts, parseDesktopEntry, parseLaunchPlist, startupWarnings } from "./engine/security";
import { SignatureStore } from "./engine/signatures";
import { isDirectory, walk } from "./engine/walk";

declare const __QALAA_VERSION__: string;
const VERSION = typeof __QALAA_VERSION__ === "string" ? __QALAA_VERSION__ : "dev";
async function mtime(file: string): Promise<string | null> {
  try {
    return (await stat(file)).mtime.toISOString();
  } catch {
    return null;
  }
}

export async function createDaemonHost(dataDir: string, emit: Emit = () => {}): Promise<CoreHost & { settings: () => DesktopSettings; listeners: ListenerService; keyboards: KeyboardService; safeDns: SafeDnsService; clipboard: ClipboardService; credentials: CredentialGuardService; safePay: SafePayService; aliases: AliasService; brokers: BrokerService; scanEngine: ScanEngineService; behaviour: BehaviourService; protection: ProtectionService; network: NetworkService; vpn: VpnService; posture: PostureService; integrity: IntegrityMonitor; privacy: PrivacyService; mail: MailService; browsing: BrowsingService; preferences: SettingsService; account: AccountService; updates: UpdateService; backups: BackupService; schedules: ScheduleService; monitor: MonitorService; tools: ToolsService; utilities: UtilitiesService; reports: ReportsService; remote: RemoteService }> {
  const settingsFile = join(dataDir, "settings.json");
  const historyFile = join(dataDir, "history.json");
  let settings = await loadSettings(settingsFile, defaultSettings(join(homedir(), "Downloads"), [], hostname().slice(0, 80) || "This computer"));
  const signatures = new SignatureStore(join(dataDir, "signatures.json"));
  await signatures.open();
  const quarantine = new Quarantine(join(dataDir, "quarantine"));
  let signatureError: string | null = null;
  const listeners = new ListenerService(join(dataDir, "listeners.json"), process.platform, () => listeningPorts(), emit);
  await listeners.load();
  const keyboards = new KeyboardService(join(dataDir, "keyboards.json"), () => listKeyboards(), emit);
  await keyboards.load();
  const safeDns = new SafeDnsService(join(dataDir, "safe-dns.json"), () => settings.serverUrl, { platform: process.platform, filterBinary: await findDnsFilter(), listsDir: join(dataDir, "dns-lists") });
  await safeDns.load();
  const clipboard = new ClipboardService(systemClipboard(), emit);
  clipboard.configure({ enabled: settings.clipboardGuard, ttlSeconds: settings.clipboardTtl });
  const credentials = new CredentialGuardService({ file: join(dataDir, "credential-guard.json"), home: homedir(), platform: process.platform, emit });
  await credentials.load();
  credentials.configure({ enabled: settings.credentialGuard });
  const safePay = new SafePayService({ platform: process.platform, emit, safeDnsOn: () => safeDns.isOn() });
  await safePay.cleanup();
  // Uses the account the classic app linked (account.json in the same data folder).
  const brokers = new BrokerService(join(dataDir, "brokers.json"), undefined, undefined, (text) => clipboard.copyPlain(text));
  await brokers.load();
  const aliases = new AliasService(() => loadAccount(join(dataDir, "account.json")), (text) => clipboard.copyPlain(text));
  const scanEngine = new ScanEngineService({ root: join(dataDir, "scan-bundle"), binary: await findNativeScanner(), baseUrl: () => `${settings.serverUrl.replace(/\/+$/, "")}/api/v1/updates/scan-bundle/` });
  await scanEngine.load();
  const procSocket = join(dataDir, "proc.sock");
  const behaviour = new BehaviourService({
    platform: process.platform,
    emit,
    helper: (install) => runElevated(install ? installHelperCommand(join(__dirname, "procwatchd.py").replace(`app.asar${sep}`, `app.asar.unpacked${sep}`), procSocket) : uninstallHelperCommand()),
  });
  if (process.platform === "linux") {
    // Every program start from the root helper, when it's installed; /proc polling otherwise.
    await new ConnectorServer(procSocket, (event) => void behaviour.check(event), (connected) => behaviour.setConnector(connected)).start().catch(() => undefined);
  }
  const clamBinary = await findClam();
  const sevenZip = await findSevenZip();
  const scanContext = () => ({
    signatures,
    clamBinary: settings.useClamav ? clamBinary : null,
    nativeScanner: scanEngine.scanner(),
    sevenZip,
    cloudLookup: settings.cloudLookup ? (sha: string) => lookupHash(settings.serverUrl, sha) : undefined,
  });
  const scans = new ScanService({
    historyFile,
    quarantine,
    scanFile,
    walk,
    isDirectory,
    context: () => scanContext(),
    watchFolders: () => settings.watchFolders,
    exclusions: () => settings.exclusions,
    async saveExclusions(exclusions) {
      settings = { ...settings, exclusions };
      await saveSettings(settingsFile, settings);
    },
    // Findings also go into Qalaa's own log, as in the classic app.
    deepCheck: async () => {
      const result = await deepCheck(process.platform, homedir());
      for (const f of result.findings) monitor.log("deep-check", f.severity === "high" ? "alert" : "warning", `${f.area}: ${f.item}`);
      return result;
    },
    autoQuarantine: () => settings.autoQuarantine,
    emit,
  });
  await scans.load();
  const unpacked = (file: string) => join(__dirname, file).replace(`app.asar${sep}`, `app.asar.unpacked${sep}`);
  const decoyFile = join(dataDir, "decoys.json");
  const onAccessSocket = join(dataDir, "onaccess.sock");
  const burst = new RansomwareBurst();
  let protection: ProtectionService;
  const folderWatcher = new FolderWatcher((path) => protection.onNewFile(path));
  const ransomwareMonitor = new RansomwareMonitor((alert) => protection.ransomwareAlert(alert));
  /** Drives and system changes, as in the classic app (engine/protection.ts watchers). */
  function systemWatch(): SystemWatchDeps {
    // Test hook, as in the classic app: "drives" are the folders inside this one.
    const testDrives = process.env.QALAA_TEST_REMOVABLE_ROOT;
    let drives: RemovableWatcher | null = null;
    let drops: DropWatcher | null = null;
    let persistence: DropWatcher | null = null;
    return {
      drives: {
        start(onDrive) {
          drives ??= new RemovableWatcher(
            onDrive,
            testDrives ? async () => (await readdir(testDrives).catch(() => [] as string[])).map((name) => join(testDrives, name)) : () => removableMounts(),
          );
          drives.start(testDrives ? 1000 : 5000);
        },
        stop: () => drives?.stop(),
      },
      dropFolders: executableDropFolders(),
      persistenceFolders: persistenceFolders(),
      drops: { start: (onFile) => void (drops ??= new DropWatcher(onFile)), set: (folders) => drops?.set(folders) },
      persistence: { start: (onFile) => void (persistence ??= new DropWatcher(onFile, 1200)), set: (folders) => persistence?.set(folders) },
      looksRunnable,
      readText: (path) => readFile(path, "utf8"),
      parseStartup(path, text) {
        const location = basename(dirname(path));
        if (path.endsWith(".desktop")) return parseDesktopEntry(text, path, location);
        if (path.endsWith(".plist")) return parseLaunchPlist(text, path, location);
        const command = /\.(service|timer)$/.test(path) ? /^ExecStart=(.*)$/m.exec(text)?.[1] : undefined;
        return command ? { name: basename(path), command } : null;
      },
      startupWarnings,
      scanDrive: (mount) => scans.custom({ paths: [mount] }),
      record: (path, result) => scans.scanAutomatic(path, result),
      log: (kind, level, message) => monitor.log(kind, level, message),
    };
  }

  protection = new ProtectionService({
    platform: process.platform,
    settings: () => settings,
    async saveSettings(changes) {
      settings = { ...settings, ...changes };
      await saveSettings(settingsFile, settings);
    },
    scanAutomatic: (path, known) => scans.scanAutomatic(path, known),
    scanFile: (path) => scanFile(path, scanContext()),
    isExcluded: (path) => isExcluded(path, settings.exclusions),
    isDirectory,
    emit,
    folderWatcher,
    ransomwareMonitor,
    decoys: {
      load: async () => JSON.parse(await readFile(decoyFile, "utf8")) as DecoyRecord,
      save: (record) => writeFile(decoyFile, JSON.stringify(record)),
      plant: (folders) => plantDecoys(folders),
      tampered: (record) => tamperedDecoys(record),
      remove: (path) => unlink(path),
    },
    onAccess: {
      supported: fanotify.onAccessSupported(),
      status: () => fanotify.onAccessStatus(),
      enable: () => fanotify.enableOnAccess({ bundledHelper: unpacked("onaccessd.py"), socketPath: onAccessSocket, markRoots: [onAccessIdentity().home], user: onAccessIdentity().user }),
      disable: () => fanotify.disableOnAccess(),
      async startResponder(hooks) {
        const server = new fanotify.OnAccessServer({
          socketPath: onAccessSocket,
          scan: hooks.scan,
          isExcluded: hooks.isExcluded,
          onBlocked: hooks.onBlocked,
          onOpen: hooks.onOpen,
          behaviour: { feed: hooks.feed },
          onHalt: hooks.onHalt,
        });
        await server.start();
        return server;
      },
      burst,
      // The helper froze it as root, so changing its state needs root too (a pkexec prompt).
      signal: (pid, action) => runElevated({ command: "pkexec", args: ["kill", action === "kill" ? "-KILL" : "-CONT", String(pid)] }),
    },
    observeOpen: (pid, path) => void credentials.observe(pid, path).catch(() => undefined),
    cfa: { status: () => cfa.cfaStatus(), apply: (action, path) => cfa.cfaApply(action, path) },
    acceptChanged: async (files) => {
      for (const file of files) if (integrity.state.paths.includes(file)) await integrity.accept(file).catch(() => undefined);
    },
    terminal: {
      status: () => terminalStatus(),
      // The qalaa command runs on this service's own Node runtime; cli.js is built beside daemon.js.
      enable: () => enableTerminal(process.execPath, unpacked("cli.js"), undefined, undefined, dataDir),
      disable: () => disableTerminal(),
    },
    wifi: () => wifiStatus(),
    updates: () => pendingUpdates(),
    system: systemWatch(),
  });
  const inventoryFile = join(dataDir, "network-devices.json");
  // Test hook, as in the classic app: scan an explicit host list instead of the live network.
  const forceHosts = process.env.QALAA_TEST_NETWORK_HOST?.split(",").map((h) => h.trim()).filter(Boolean);
  const network = new NetworkService({
    scanFile: join(dataDir, "network-scan.json"),
    loadInventory: () => loadInventory(inventoryFile),
    saveInventory: (inventory) => saveInventory(inventoryFile, inventory),
    scanNetwork: (onProgress) => scanNetwork({ forceHosts: forceHosts?.length ? forceHosts : undefined, onProgress }),
    checkHttp: (ip, port) => checkHttp(ip, port),
    checkLineService: (ip, port, service) => checkLineService(ip, port, service),
    watchOn: () => settings.networkWatch,
    emit,
  });
  await network.load();
  // File integrity (hosts, authorized_keys, shell profiles…): watched by the service itself now.
  const integrity = new IntegrityMonitor(join(dataDir, "integrity.json"), (changes) => {
    emit("alert", { kind: "integrity", files: changes.map((c) => c.path).slice(0, 5), count: changes.length });
  });
  await integrity.load();
  // Posture, Privacy, Email and Browsing check: built the same way the classic app builds them.
  const features: FeatureEnv = {
    platform: process.platform,
    dataDir,
    settings: () => settings,
    async saveSettings(changes) {
      settings = { ...settings, ...changes };
      await saveSettings(settingsFile, settings);
    },
    emit,
    elevate: (command) => runElevated(command),
    integrity,
    newKeyboards: () => keyboards.newCount(),
    clipboard: () => clipboard.status(),
    language: () => (settings.language === "ar" ? "ar" : "en"),
    version: VERSION,
  };
  const postureService = await createPostureService(features);
  const privacy = createPrivacyService(features);
  const mailService = await createMailService(features);
  const browsing = createBrowsingService(features);
  // Settings, account, updates, backups and schedules (Settings view).
  const preferences = createSettingsService(features, () => {
    clipboard.configure({ enabled: settings.clipboardGuard });
  });
  const tunnelFile = join(dataDir, `${vpn.CONNECTION_NAME}.conf`);
  // Scans started from the account (core/remote-service.ts), created below once scanning is ready.
  let remote: RemoteService | null = null;
  const account = await createAccountService(features, {
    linked: () => remote?.start(),
    agent: () => remote?.linkState() ?? null,
    // The VPN tunnel belongs to the account: forget it on this computer too.
    unlinked: async () => {
      remote?.stop();
      await vpn.forgetTunnel().catch(() => undefined);
      await rm(tunnelFile, { force: true });
    },
  });
  const updates = createUpdateService(
    features,
    manifestUpdater({ platform: process.platform, version: VERSION, serverUrl: () => settings.serverUrl, development: VERSION === "dev" }),
  );
  const backups = await createBackupService(features, (event, payload) => emit(event, payload));
  const schedules = createScheduleService(features, {
    silent: () => Boolean(settings.silentUntil && Date.parse(settings.silentUntil) > Date.now()),
    scanning: () => scans.isScanning(),
    scan: (kind) => (kind === "full" ? scans.custom({ paths: [homedir()] }) : scans.quick()),
    backups,
    emit: (event, payload) => emit(event, payload),
  });
  const vpnService = new VpnService({
    platform: process.platform,
    tunnelFile: join(dataDir, `${vpn.CONNECTION_NAME}.conf`),
    // The account the classic app (or a future native sign-in) linked, in the same data folder.
    account: () => loadAccount(join(dataDir, "account.json")),
    settings: () => settings,
    async saveSettings(changes) {
      settings = { ...settings, ...changes };
      await saveSettings(settingsFile, settings);
    },
    tunnel: {
      state: () => vpn.tunnelState(),
      keyPair: () => vpn.generateKeyPair(),
      requestPeer: (account, publicKey) => vpn.requestPeer(account, publicKey),
      build: (config, privateKey) => vpn.buildConfig(config, privateKey),
      save: (text) => vpn.saveTunnel(dataDir, text),
      importFile: (file) => vpn.importTunnel(file),
      connect: () => vpn.connectTunnel(),
      disconnect: () => vpn.disconnectTunnel(),
    },
    guard: {
      capable: () => vpnGuard.killSwitchCapable(),
      applySplit: (config, mode, cidrs) => vpnGuard.applySplitTunnel(config, mode, cidrs),
      killSwitchScript: (host, allowLan) => vpnGuard.killSwitchScript(vpnGuard.killSwitchRules(vpn.CONNECTION_NAME, host, allowLan)),
      removeKillSwitchScript: () => vpnGuard.removeKillSwitchScript(),
      shouldAutoConnect: (wifi, policy) => vpnGuard.shouldAutoConnect(wifi, policy),
    },
    elevate: (script) => runElevated({ command: "pkexec", args: ["sh", "-c", script] }),
    wifi: () => wifiStatus(),
    emit,
  });
  // Monitor and process explorer: the minute history records from here on.
  const monitor = await createMonitorService(features, (event, payload) => emit(event, payload));
  const tools = createToolsService(features, homedir(), (kind, level, message) => monitor.log(kind, level, message));
  const utilities = createUtilitiesService(features, { isExcluded: (path) => isExcluded(path, settings.exclusions), scanFile: (path) => scanFile(path, scanContext()) });
  const history = () => scans.results();
  async function updateSignatures(): Promise<void> {
    try {
      await signatures.save(await fetchSignatures(settings.serverUrl));
      signatureError = null;
    } catch (error) {
      signatureError = error instanceof Error ? error.message : String(error);
    }
    // The native scanner's signed rules and model update with the signatures.
    await scanEngine.update();
  }
  remote = new RemoteService({
    account: () => account.current(),
    allowRemote: () => settings.allowRemote,
    folders: () => offeredFolders(settings.watchFolders, personalFolders(homedir())),
    homeFolder: () => process.env.SENTINEL_DESKTOP_HOME ?? homedir(),
    status: () => ({
      protection: settings.watchEnabled ? "watching" : "paused",
      signatures: signatures.size,
      signatures_updated: signatures.meta?.updatedAt ?? null,
      ransomware_watch: settings.ransomwareWatch,
      clamav: Boolean(clamBinary),
      os: process.platform,
      firewall: postureService.status().firewall?.state ?? null,
      exposed_risky_ports: null,
      last_backup: settings.lastBackup?.at ?? null,
    }),
    version: () => VERSION,
    scan: (targets, onProgress) => scans.remote(targets, onProgress),
    quarantineByHash: (hashes) => scans.quarantineByHash(hashes, sha256File),
    updateSignatures,
    unlinked: () => void account.forgetLocal(),
    emit: (event, payload) => emit(event, payload),
    log: (message) => monitor.log("remote", "info", message),
  });
  remote.start();
  const reports = createReportsService(features, {
    monitor,
    scanHistory: history,
    async inputs(kind) {
      // Only the security audit needs a fresh posture check; the others read hardware and history.
      const status = kind !== "security" || postureService.status().posture ? postureService.status() : await postureService.check();
      if (kind === "security" && !status.posture) throw new IpcError("unavailable", "The security checks couldn't be run.");
      return {
        posture: status.posture ?? { score: null, checks: [], checkedAt: new Date().toISOString() },
        integrity: integrity.state,
        security: {
          firewall: status.firewall ?? { state: "unknown", detail: null },
          encryption: status.encryption ?? { state: "unknown", detail: null },
          ports: await listeningPorts().catch(() => null),
          startup: status.startup,
        },
        history: monitor.history({ hours: 24 }).points,
        events: monitor.securityLog({ limit: 100 }).events,
      };
    },
  });

  return {
    version: VERSION,
    settings: () => settings,
    listeners,
    scanEngine,
    behaviour,
    sandbox: new SandboxService({ server: () => settings.serverUrl }),
    keyboards,
    safeDns,
    clipboard,
    credentials,
    safePay,
    aliases,
    brokers,
    scans,
    protection,
    network,
    vpn: vpnService,
    posture: postureService,
    integrity,
    privacy,
    mail: mailService,
    browsing,
    preferences,
    account,
    updates,
    backups,
    schedules,
    monitor,
    tools,
    utilities,
    reports,
    remote,
    async homeInput(): Promise<HomeInput> {
      const weekAgo = Date.now() - 7 * 24 * 60 * 60 * 1000;
      return {
        now: new Date(),
        platform: process.platform,
        watchEnabled: settings.watchEnabled,
        onAccessScan: settings.onAccessScan,
        ransomwareWatch: settings.ransomwareWatch,
        networkWatch: settings.networkWatch,
        cloudLookup: settings.cloudLookup,
        signatures: { count: signatures.size, updatedAt: signatures.meta?.updatedAt ?? null, error: signatureError },
        lastScanAt: history()[0]?.scannedAt ?? null,
        lastNetworkScanAt: network.lastScanAt() ?? (await mtime(join(dataDir, "network-devices.json"))),
        lastBackupAt: settings.lastBackup?.at ?? null,
        lastBackupError: settings.lastBackupError,
        backupConfigured: settings.backupFolders.length > 0 && Boolean(settings.backupDestination),
        quarantineCount: (await quarantine.list()).length,
        recentThreats: history().filter((r) => (r.verdict === "malicious" || r.verdict === "suspicious") && Date.parse(r.scannedAt) > weekAgo).length,
        ransomwareAlertAt: null,
        updateAvailable: (() => {
          const u = updates.status().update;
          return u.state === "available" || u.state === "ready" || (u.state === "manual" && u.reason === "download") ? u.version : null;
        })(),
        silentUntil: settings.silentUntil,
        newListeners: listeners.newCount(),
        newKeyboards: keyboards.newCount(),
        safeDns: { on: safeDns.isOn(), available: safeDns.isSupported() },
        dnsAdBlocking: { on: safeDns.status().adBlocking.on, available: safeDns.isOn() && safeDns.status().adBlocking.available },
        clipboardGuard: { on: settings.clipboardGuard, available: clipboard.status().supported },
        credentialGuard: { on: settings.credentialGuard, available: credentials.isSupported(), pending: credentials.pendingCount() },
        behaviourPending: behaviour.pendingCount(),
        brokersRecheckDue: brokers.recheckDueCount(),
      };
    },
    async updateToggles(changes) {
      // On-access installs or removes a root helper, so it isn't just a saved setting.
      const { onAccessScan, ...rest } = changes;
      if (onAccessScan !== undefined && onAccessScan !== settings.onAccessScan) await protection.setOnAccess({ on: onAccessScan });
      settings = { ...settings, ...rest };
      await saveSettings(settingsFile, settings);
      clipboard.configure({ enabled: settings.clipboardGuard });
      credentials.configure({ enabled: settings.credentialGuard });
      // Real-time and ransomware watching follow their toggles at once.
      await protection.apply();
    },
    quickScan() {
      return scans.quick();
    },
    updateSignatures,
  };
}

export async function runDaemon(env: NodeJS.ProcessEnv = process.env) {
  const dataDir = dataDirFor(process.platform, env);
  let server: Awaited<ReturnType<typeof startIpcServer>> | null = null;
  const emit: Emit = (event, payload) => server?.broadcast(event, payload);
  const host = await createDaemonHost(dataDir, emit);
  const handlers = createHandlers(host, emit);
  // Packaged installs ship qalaa-ipc-gate and must use it; a development run without it
  // listens with Node, where requests that lower protection are refused.
  const gate = await findIpcGate(env);
  server = await startIpcServer(ipcPaths(process.platform, env, dataDir), handlers, { version: host.version }, {
    gate,
    requireGate: env.QALAA_REQUIRE_IPC_GATE === "1" || isPackagedRuntime(),
    onSecurityEvent: (e) => console.warn(`ipc: ${e.kind} ${JSON.stringify(e.detail)}`),
  });
  if (server.mode === "node") console.warn("ipc: qalaa-ipc-gate not found; callers are unverified and protection can't be lowered over IPC.");
  // New listening ports: checked every minute; the first check only records what's there.
  const checkListeners = () => void host.listeners.check().then((fresh) => (fresh.length ? handlers["home.get"]?.(undefined).then((m) => emit("home.changed", m)) : undefined)).catch(() => undefined);
  checkListeners();
  setInterval(checkListeners, 60_000).unref();
  // Real-time protection: new-file watching, ransomware watch and decoys, on-access.
  await host.protection.start().catch((error: unknown) => console.error(`Protection did not start: ${String(error)}`));
  // Watch my network: the scheduled rescan, checked hourly, runs when the last scan is 6 hours old.
  setInterval(() => void host.network.tick().catch(() => undefined), 60 * 60_000).unref();
  // VPN auto-connect on untrusted Wi-Fi, when it's on.
  host.vpn.applyAutoConnect();
  // File integrity: watch the protected files (and a 10-minute sweep).
  host.integrity.start();
  // Who's using the camera or microphone (Linux and Windows), when it's on.
  host.privacy.applyWatch();
  // New mail every 15 minutes, when the person turned it on.
  host.mail.applyWatch();
  // Scheduled scans and backups (once a minute; silent mode postpones them).
  host.schedules.start();
  // Behaviour rules: new programs every second or two (the first look only records what runs).
  const behaviourCap = host.behaviour.capability();
  if (host.behaviour.isSupported()) {
    const checkBehaviour = () => void host.behaviour.poll().then((found) => (found.length ? handlers["home.get"]?.(undefined).then((m) => emit("home.changed", m)) : undefined)).catch(() => undefined);
    checkBehaviour();
    setInterval(checkBehaviour, behaviourCap.intervalMs || 1_000).unref();
  }
  // qalaa-scan's signed rule bundle: a few minutes after start, then daily.
  const updateScanEngine = () => void host.scanEngine.update().catch(() => undefined);
  setTimeout(updateScanEngine, 3 * 60_000).unref();
  setInterval(updateScanEngine, 24 * 60 * 60_000).unref();
  // New keyboards (BadUSB): checked every few seconds; the first look records what's there.
  const checkKeyboards = () => void host.keyboards.check().then((fresh) => (fresh.length ? handlers["home.get"]?.(undefined).then((m) => emit("home.changed", m)) : undefined)).catch(() => undefined);
  checkKeyboards();
  setInterval(checkKeyboards, pollMs(process.platform)).unref();
  // Safe DNS: if it was left on, the system already points at the proxy.
  void host.safeDns.resume();
  // Clipboard auto-clear: a cheap look every couple of seconds while it's on.
  setInterval(() => void host.clipboard.poll().catch(() => undefined), POLL_MS).unref();
  // Credential guardrails: who has SSH keys, .env files and browser secrets open.
  const checkCredentials = () => void host.credentials.poll().then((found) => (found.length ? handlers["home.get"]?.(undefined).then((m) => emit("home.changed", m)) : undefined)).catch(() => undefined);
  if (host.credentials.isSupported()) setInterval(checkCredentials, credentialPollMs(process.platform)).unref();
  setInterval(() => void host.safeDns.refreshDomains().catch(() => undefined), 60 * 60 * 1000).unref();
  const stop = () => {
    host.remote.stop();
    void server?.close().then(() => process.exit(0));
  };
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  console.log("Qalaa background service ready.");
  return server;
}

if (require.main === module) {
  runDaemon().catch((error: unknown) => {
    console.error(error instanceof Error ? error.message : String(error));
    process.exit(1);
  });
}
