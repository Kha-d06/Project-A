/**
 * The methods the background service answers, shared by the headless daemon
 * and (until the native app reaches parity) the Electron shell. Each host
 * supplies the state; the logic lives here once.
 */
import { type HomeInput, type HomeModel, type HomeToggle, buildHome } from "./home";
import type { AliasService } from "./alias-service";
import type { BehaviourService } from "./behaviour-service";
import type { BrokerService } from "./broker-service";
import type { ClipboardService } from "./clipboard-service";
import type { CredentialGuardService } from "./credential-guard-service";
import type { KeyboardService } from "./keyboard-service";
import type { ListenerService } from "./listener-service";
import type { SafeDnsService } from "./safe-dns-service";
import type { SafePayService } from "./safepay-service";
import type { StartupService } from "./startup-service";
import type { NotificationService } from "./notification-service";
import type { MigrationReport } from "./legacy-secrets";
import type { SandboxService } from "./sandbox-service";
import type { ScanEngineService } from "./scan-engine-service";
import type { NetworkService } from "./network-service";
import type { PostureService } from "./posture-service";
import type { PrivacyService } from "./privacy-service";
import type { MailService } from "./mail-service";
import type { BrowsingService } from "./browsing-service";
import type { VpnService } from "./vpn-service";
import type { ProtectionService } from "./protection-service";
import type { ScanService } from "./scan-service";
import type { SettingsService } from "./settings-service";
import type { AccountService } from "./account-service";
import type { UpdateService } from "./update-service";
import type { MonitorService } from "./monitor-service";
import type { ToolsService } from "./tools-service";
import type { UtilitiesService } from "./utilities-service";
import type { ReportsService } from "./reports-service";
import type { RemoteService } from "./remote-service";
import type { BackupService } from "./backup-service";
import { IpcError } from "./protocol";

export interface CoreHost {
  version: string;
  homeInput(): Promise<HomeInput>;
  /** Applies already-validated toggle changes and persists them. */
  updateToggles(changes: Partial<Record<HomeToggle["key"], boolean>>): Promise<void>;
  quickScan(): Promise<{ scanned: number; malicious: number; suspicious: number }>;
  updateSignatures(): Promise<void>;
  /** New listening-port alerts, where the host runs them. */
  listeners?: ListenerService;
  /** New-keyboard (BadUSB) warnings, where the host runs them. */
  keyboards?: KeyboardService;
  /** Safe DNS, where the host runs it. */
  safeDns?: SafeDnsService;
  /** Clipboard auto-clear, where the host runs it. */
  clipboard?: ClipboardService;
  /** Credential guardrails, where the host runs them. */
  credentials?: CredentialGuardService;
  /** SafePay clean browser sessions, where the host runs them. */
  safePay?: SafePayService;
  /** Disposable email aliases through the linked account. */
  aliases?: AliasService;
  /** The data-broker opt-out checklist. */
  brokers?: BrokerService;
  /** Sigma-derived behaviour rules over newly started programs. */
  behaviour?: BehaviourService;
  /** Sending a chosen file to the server's gVisor sandbox. */
  sandbox?: SandboxService;
  /** qalaa-scan, the native scanner, and its signed rule bundle. */
  scanEngine?: ScanEngineService;
  /** Scans, results, the file inspector, exclusions and quarantine. */
  scans?: ScanService;
  /** Real-time protection: watching, ransomware, on-access, CFA, terminal, Wi-Fi and updates. */
  protection?: ProtectionService;
  /** The home network scanner, its inventory, changes and default-password check. */
  network?: NetworkService;
  /** The self-hosted WireGuard VPN, kill switch, split tunnelling and auto-connect. */
  vpn?: VpnService;
  /** Posture score, startup programs, file integrity and USB keyboards. */
  posture?: PostureService;
  /** Camera and microphone locks and use, clipboard status, web dashboard links. */
  privacy?: PrivacyService;
  /** The local IMAP inbox check. */
  mail?: MailService;
  /** Browser history against the dangerous-sites list, and browser extensions. */
  browsing?: BrowsingService;
  /** Preferences and schedules (Settings). */
  preferences?: SettingsService;
  /** Linking this computer to a Qalaa account. */
  account?: AccountService;
  /** Application updates (how they install depends on the host). */
  updates?: UpdateService;
  /** Encrypted backups. */
  backups?: BackupService;
  /** System monitor, process explorer, services, system and security logs. */
  monitor?: MonitorService;
  /** Junk clean-up, the file shredder and program blocking in the system firewall. */
  tools?: ToolsService;
  utilities?: UtilitiesService;
  reports?: ReportsService;
  remote?: RemoteService;
  startup?: StartupService;
  notifications?: NotificationService;
  /** The one-time move of old saved passwords: states and reasons only. */
  legacyMigration?: () => MigrationReport;
}

export type Handler = (params: unknown) => Promise<unknown>;

const TOGGLE_KEYS: HomeToggle["key"][] = ["watchEnabled", "onAccessScan", "ransomwareWatch", "networkWatch", "cloudLookup", "safeDns", "dnsAdBlocking", "clipboardGuard", "credentialGuard"];

/** Only the Home toggles can be changed over IPC, and only with booleans. */
export function toggleChanges(params: unknown): Partial<Record<HomeToggle["key"], boolean>> {
  if (!params || typeof params !== "object" || Array.isArray(params)) throw new IpcError("bad_params", "Expected an object of settings.");
  const changes: Partial<Record<HomeToggle["key"], boolean>> = {};
  for (const [key, value] of Object.entries(params)) {
    if (!TOGGLE_KEYS.includes(key as HomeToggle["key"])) throw new IpcError("not_allowed", `The setting "${key}" can't be changed here.`);
    if (typeof value !== "boolean") throw new IpcError("bad_params", `"${key}" must be true or false.`);
    changes[key as HomeToggle["key"]] = value;
  }
  if (!Object.keys(changes).length) throw new IpcError("bad_params", "No settings to change.");
  return changes;
}

/** Events pushed to every client (the native window and the Guardian pet). */
export type Emit = (
  event: "home.changed" | "scan.started" | "scan.progress" | "scan.finished" | "network.progress" | "network.scanned" | "threat.blocked" | "alert" | "clipboard.armed" | "clipboard.cleared" | "safepay.started" | "safepay.ended" | "backup.progress" | "schedule.ran" | "settings.changed" | "monitor.sample" | "monitor.event" | "remote.activity" | "notify" | "update.available" | "update.installed" | "service.problem",
  payload: unknown,
) => void;

export function createHandlers(host: CoreHost, emit: Emit): Record<string, Handler> {
  const home = async () => buildHome(await host.homeInput());
  const changed = async () => {
    const model = await home();
    emit("home.changed", model);
    return model;
  };
  return {
    "home.get": () => home(),
    // Silent mode, then the Home model that shows it.
    "home.silent": async (params) => {
      await need(host.preferences, "Settings").silence(params);
      await changed();
      return home();
    },
    "settings.set": async (params) => {
      const toggles = await home();
      const changes = toggleChanges(params);
      for (const key of Object.keys(changes) as HomeToggle["key"][]) {
        if (changes[key] && !toggles.toggles.find((t) => t.key === key)?.available) throw new IpcError("unavailable", `"${key}" isn't available on this system.`);
      }
      // Safe DNS changes the system resolver (consent prompt), so it has its own path.
      const { safeDns, dnsAdBlocking, ...rest } = changes;
      if (safeDns !== undefined) {
        if (!host.safeDns) throw new IpcError("unavailable", "Safe DNS isn't running here.");
        await host.safeDns.setEnabled(safeDns);
      }
      // Ad and tracker lists live in Safe DNS's own state, not the app settings.
      if (dnsAdBlocking !== undefined) {
        if (!host.safeDns) throw new IpcError("unavailable", "Safe DNS isn't running here.");
        await host.safeDns.setAdBlocking(dnsAdBlocking);
      }
      if (Object.keys(rest).length) await host.updateToggles(rest);
      return changed();
    },
    "scan.quick": async () => {
      // The scan service announces its own start, progress and end.
      if (!host.scans) emit("scan.started", {});
      const totals = await host.quickScan();
      if (!host.scans) emit("scan.finished", totals);
      await changed();
      return totals;
    },
    "browsing.get": async () => requireBrowsing(host).status(),
    "browsing.history": async (params) => requireBrowsing(host).checkHistory(params),
    "browsing.extensions": async () => requireBrowsing(host).checkExtensions(),
    "browsing.clear": async () => requireBrowsing(host).clearHistory(),
    "settings.get": async () => need(host.preferences, "Settings").get(),
    "settings.update": async (params) => {
      const next = await need(host.preferences, "Settings").update(params);
      emit("settings.changed", next);
      await changed();
      return next;
    },
    "account.get": async () => need(host.account, "Linking an account").status(),
    "account.link": async (params) => need(host.account, "Linking an account").link(params),
    "account.unlink": async () => need(host.account, "Linking an account").unlink(),
    "updates.get": async () => need(host.updates, "Updates").status(),
    "updates.check": async () => need(host.updates, "Updates").check(),
    "updates.install": async () => need(host.updates, "Updates").install(),
    "backup.get": async () => need(host.backups, "Backups").status(),
    "backup.add_folder": async (params) => need(host.backups, "Backups").addFolder(params),
    "backup.remove_folder": async (params) => need(host.backups, "Backups").removeFolder(params),
    "backup.set_destination": async (params) => need(host.backups, "Backups").setDestination(params),
    "backup.set_password": async (params) => need(host.backups, "Backups").setPassword(params),
    "backup.run": async () => {
      const summary = await need(host.backups, "Backups").run();
      await changed();
      return summary;
    },
    "tools.junk": async () => need(host.tools, "The clean-up tools").junk(),
    "tools.junk_clean": async (params) => need(host.tools, "The clean-up tools").junkClean(params),
    "tools.shred_check": async (params) => need(host.tools, "The file shredder").shredCheck(params),
    "tools.shred": async (params) => need(host.tools, "The file shredder").shred(params),
    "tools.firewall": async () => need(host.tools, "Program blocking").firewall(),
    "tools.firewall_block": async (params) => need(host.tools, "Program blocking").firewallBlock(params),
    "tools.firewall_unblock": async (params) => need(host.tools, "Program blocking").firewallUnblock(params),
    "tools.space": async (params) => need(host.utilities, "The disk space check").space(params),
    "tools.duplicates": async (params) => need(host.utilities, "The duplicate finder").duplicates(params),
    "tools.storage": async () => need(host.utilities, "Storage").storage(),
    "tools.dns_lookup": async (params) => need(host.utilities, "DNS lookup").dnsLookup(params),
    "tools.interfaces": async () => need(host.utilities, "Network interfaces").interfaces(),
    "tools.apps": async () => need(host.utilities, "The installed programs list").apps(),
    "tools.process_check": async () => need(host.utilities, "The running programs check").processCheck(),
    "remote.get": async () => need(host.remote, "Scans from your Qalaa account").status(),
    "migration.get": async () => need(host.legacyMigration, "Moving old saved passwords")(),
    "notifications.get": async () => need(host.notifications, "Desktop notifications").status(),
    "notifications.set": async (params) => need(host.notifications, "Desktop notifications").set(params),
    "notifications.take": async () => need(host.notifications, "Desktop notifications").take(),
    "notifications.report": async (params) => need(host.notifications, "Desktop notifications").report(params),
    "startup.get": async () => need(host.startup, "Starting at login").status(),
    "startup.set": async (params) => {
      const enabled = (params as { enabled?: unknown } | null | undefined)?.enabled;
      if (typeof enabled !== "boolean") throw new IpcError("bad_params", "Say whether to start at login (enabled: true or false).");
      const startup = need(host.startup, "Starting at login");
      return enabled ? startup.enable() : startup.disable();
    },
    "reports.history": async (params) => need(host.reports, "History and reports").history(params),
    "reports.export": async (params) => need(host.reports, "History and reports").export(params),
    "monitor.get": async () => need(host.monitor, "The system monitor").status(),
    "monitor.start": async () => need(host.monitor, "The system monitor").start(),
    "monitor.stop": async () => need(host.monitor, "The system monitor").stop(),
    "monitor.history": async (params) => need(host.monitor, "The system monitor").history(params),
    "monitor.security_log": async (params) => need(host.monitor, "The system monitor").securityLog(params),
    "monitor.connections": async () => need(host.monitor, "The system monitor").connections(),
    "monitor.services": async () => need(host.monitor, "The system monitor").services(),
    "monitor.service_details": async (params) => need(host.monitor, "The system monitor").serviceDetails(params),
    "monitor.service_control": async (params) => need(host.monitor, "The system monitor").serviceControl(params),
    "monitor.service_startup": async (params) => need(host.monitor, "The system monitor").serviceStartup(params),
    "monitor.events": async (params) => need(host.monitor, "The system monitor").events(params),
    "monitor.security_events": async (params) => need(host.monitor, "The system monitor").securityEvents(params),
    "monitor.processes": async () => need(host.monitor, "The process explorer").processes(),
    "monitor.inspect": async (params) => need(host.monitor, "The process explorer").inspect(params),
    "monitor.process_control": async (params) => need(host.monitor, "The process explorer").processControl(params),
    "backup.verify": async (params) => need(host.backups, "Backups").verify(params),
    "backup.restore": async (params) => need(host.backups, "Backups").restore(params),
    "mail.get": async () => requireMail(host).status(),
    "mail.connect": async (params) => requireMail(host).connect(params),
    "mail.disconnect": async () => requireMail(host).disconnect(),
    "mail.check": async () => requireMail(host).check(),
    "mail.watch": async (params) => requireMail(host).setWatch(params),
    "privacy.get": async () => requirePrivacy(host).status(),
    "privacy.lock": async (params) => requirePrivacy(host).setLock(params),
    "privacy.watch": async (params) => requirePrivacy(host).setWatch(params),
    "posture.get": async () => requirePosture(host).status(),
    "posture.check": async () => requirePosture(host).check(),
    "posture.startup_ack": async () => requirePosture(host).acknowledgeStartup(),
    "posture.startup_off": async (params) => requirePosture(host).startupOff(params),
    "posture.startup_on": async (params) => requirePosture(host).startupOn(params),
    "posture.integrity_check": async () => requirePosture(host).integrityCheck(),
    "posture.integrity_accept": async (params) => requirePosture(host).integrityAccept(params),
    "posture.integrity_add": async (params) => requirePosture(host).integrityAdd(params),
    "posture.integrity_remove": async (params) => requirePosture(host).integrityRemove(params),
    "posture.integrity_reset": async () => requirePosture(host).integrityReset(),
    "vpn.get": async () => requireVpn(host).status(),
    "vpn.setup": async () => requireVpn(host).setup(),
    "vpn.connect": async () => requireVpn(host).connect(),
    "vpn.disconnect": async () => requireVpn(host).disconnect(),
    "vpn.killswitch": async (params) => requireVpn(host).setKillSwitch(params),
    "vpn.guard": async (params) => requireVpn(host).setGuard(params),
    "network.get": async () => requireNetwork(host).status(),
    "network.scan": async () => {
      const status = await requireNetwork(host).scan();
      await changed();
      return status;
    },
    "network.trust": async (params) => requireNetwork(host).trust(params),
    "network.credentials": async (params) => requireNetwork(host).checkCredentials(params),
    "protection.get": async () => requireProtection(host).status(),
    "protection.system": async () => requireProtection(host).system(),
    "protection.realtime": async (params) => {
      const status = await requireProtection(host).setRealtime(params);
      await changed();
      return status;
    },
    "protection.ransomware": async (params) => {
      const status = await requireProtection(host).setRansomware(params);
      await changed();
      return status;
    },
    "protection.decoys": async (params) => requireProtection(host).setDecoys(params),
    "protection.folder_add": async (params) => requireProtection(host).addFolder(params),
    "protection.folder_remove": async (params) => requireProtection(host).removeFolder(params),
    "protection.watch_add": async (params) => requireProtection(host).addWatchFolder(params),
    "protection.removable": async (params) => requireProtection(host).setRemovable(params),
    "protection.system_watch": async (params) => requireProtection(host).setSystemWatch(params),
    "protection.auto_quarantine": async (params) => requireProtection(host).setAutoQuarantine(params),
    "protection.watch_remove": async (params) => requireProtection(host).removeWatchFolder(params),
    "protection.onaccess": async (params) => {
      const status = await requireProtection(host).setOnAccess(params);
      await changed();
      return status;
    },
    "protection.halted": async (params) => requireProtection(host).resolveHalted(params),
    "protection.cfa": async (params) => requireProtection(host).cfaApply(params),
    "protection.terminal": async (params) => requireProtection(host).setTerminal(params),
    "scan.get": async () => requireScans(host).status(),
    "scan.custom": async (params) => {
      const totals = await requireScans(host).custom(params);
      await changed();
      return totals;
    },
    "scan.details": async (params) => requireScans(host).details(params),
    "scan.deep": async () => requireScans(host).deep(),
    "scan.exclude": async (params) => requireScans(host).addExclusion(params),
    "scan.include": async (params) => requireScans(host).removeExclusion(params),
    "quarantine.list": async () => ({ items: await requireScans(host).quarantineList() }),
    "quarantine.add": async (params) => {
      const item = await requireScans(host).quarantineAdd(params);
      await changed();
      return item;
    },
    "quarantine.restore": async (params) => {
      const restored = await requireScans(host).quarantineRestore(params);
      await changed();
      return restored;
    },
    "quarantine.delete": async (params) => {
      const deleted = await requireScans(host).quarantineDelete(params);
      await changed();
      return deleted;
    },
    "signatures.update": async () => {
      await host.updateSignatures();
      return changed();
    },
    "clipboard.get": async () => requireClipboard(host).status(),
    "clipboard.copy_secret": async (params) => requireClipboard(host).copySecret((params as { text?: unknown } | undefined)?.text),
    "clipboard.clear_now": async () => requireClipboard(host).clearNow(),
    "brokers.get": async () => requireBrokers(host).status(),
    "brokers.mark": async (params) => {
      const status = await requireBrokers(host).mark(params);
      await changed();
      return status;
    },
    "brokers.template": async (params) => requireBrokers(host).template(params),
    "aliases.list": async () => requireAliases(host).list(),
    "aliases.create": async (params) => requireAliases(host).create(params),
    "safepay.get": async () => requireSafePay(host).status(),
    "safepay.launch": async (params) => requireSafePay(host).launch(params),
    "behaviour.get": async () => requireBehaviour(host).status(),
    "behaviour.dismiss": async (params) => {
      const status = requireBehaviour(host).dismiss((params as { id?: unknown } | undefined)?.id);
      await changed();
      return status;
    },
    "behaviour.stop": async (params) => {
      const status = await requireBehaviour(host).stop((params as { id?: unknown } | undefined)?.id);
      await changed();
      return status;
    },
    "behaviour.helper": async (params) => {
      const install = (params as { install?: unknown } | undefined)?.install;
      if (typeof install !== "boolean") throw new IpcError("bad_params", "Expected install: true or false.");
      return requireBehaviour(host).helper(install);
    },
    "sandbox.submit": async (params) => requireSandbox(host).submit((params as { path?: unknown } | undefined)?.path),
    "sandbox.list": async () => ({ runs: await requireSandbox(host).list() }),
    "scanengine.get": async () => requireScanEngine(host).status(),
    "scanengine.update": async () => {
      const result = await requireScanEngine(host).update();
      return { ...requireScanEngine(host).status(), result };
    },
    "credentials.get": async () => requireCredentials(host).status(),
    ...Object.fromEntries(
      (["suspend", "resume", "terminate", "allow", "dismiss"] as const).map((action) => [
        `credentials.${action}`,
        async (params: unknown) => {
          const status = await requireCredentials(host)[action]((params as { id?: unknown } | undefined)?.id);
          await changed();
          return status;
        },
      ]),
    ),
    "credentials.untrust": async (params) => requireCredentials(host).untrust((params as { exe?: unknown } | undefined)?.exe),
    "safedns.get": async () => {
      if (!host.safeDns) throw new IpcError("unavailable", "Safe DNS isn't running here.");
      return host.safeDns.status();
    },
    "safedns.adblock": async (params) => {
      if (!host.safeDns) throw new IpcError("unavailable", "Safe DNS isn't running here.");
      const on = (params as { on?: unknown } | undefined)?.on;
      if (typeof on !== "boolean") throw new IpcError("bad_params", "Expected on: true or false.");
      return host.safeDns.setAdBlocking(on);
    },
    "keyboards.get": async () => requireKeyboards(host).status(),
    "keyboards.trust_all": async () => {
      const status = await requireKeyboards(host).trustAll();
      await changed();
      return status;
    },
    "listeners.get": async () => requireListeners(host).status(),
    "listeners.check": async () => {
      await requireListeners(host).check();
      await changed();
      return requireListeners(host).status();
    },
    "listeners.trust": async (params) => {
      const status = await requireListeners(host).trust((params as { key?: unknown } | undefined)?.key);
      await changed();
      return status;
    },
    "listeners.block": async (params) => {
      const { port, block } = (params ?? {}) as { port?: unknown; block?: unknown };
      const status = await requireListeners(host).block(port, block);
      await changed();
      return status;
    },
  };
}

/** A service the host may not run, with a plain reason when it doesn't. */
function need<T>(service: T | undefined, what: string): T {
  if (!service) throw new IpcError("unavailable", `${what} isn't available from this background service.`);
  return service;
}

function requireBrowsing(host: CoreHost): BrowsingService {
  if (!host.browsing) throw new IpcError("unavailable", "The browsing check needs the background service.");
  return host.browsing;
}

function requireMail(host: CoreHost): MailService {
  if (!host.mail) throw new IpcError("unavailable", "The email check needs the background service.");
  return host.mail;
}

function requirePrivacy(host: CoreHost): PrivacyService {
  if (!host.privacy) throw new IpcError("unavailable", "The Privacy hub needs the background service.");
  return host.privacy;
}

function requirePosture(host: CoreHost): PostureService {
  if (!host.posture) throw new IpcError("unavailable", "Security posture needs the background service.");
  return host.posture;
}

function requireVpn(host: CoreHost): VpnService {
  if (!host.vpn) throw new IpcError("unavailable", "The VPN needs the background service.");
  return host.vpn;
}

function requireNetwork(host: CoreHost): NetworkService {
  if (!host.network) throw new IpcError("unavailable", "The home network scanner needs the background service.");
  return host.network;
}

function requireProtection(host: CoreHost): ProtectionService {
  if (!host.protection) throw new IpcError("unavailable", "Real-time protection settings need the background service.");
  return host.protection;
}

function requireScans(host: CoreHost): ScanService {
  if (!host.scans) throw new IpcError("unavailable", "Scanning from this window needs the background service.");
  return host.scans;
}

function requireBehaviour(host: CoreHost): BehaviourService {
  if (!host.behaviour) throw new IpcError("unavailable", "Behaviour rules aren't part of this app.");
  return host.behaviour;
}

function requireSandbox(host: CoreHost): SandboxService {
  if (!host.sandbox) throw new IpcError("unavailable", "Sending files to the sandbox isn't part of this app.");
  return host.sandbox;
}

function requireScanEngine(host: CoreHost): ScanEngineService {
  if (!host.scanEngine) throw new IpcError("unavailable", "The native scanner isn't part of this app.");
  return host.scanEngine;
}

function requireListeners(host: CoreHost): ListenerService {
  if (!host.listeners) throw new IpcError("unavailable", "Port alerts aren't running here.");
  return host.listeners;
}

function requireKeyboards(host: CoreHost): KeyboardService {
  if (!host.keyboards) throw new IpcError("unavailable", "Keyboard warnings aren't running here.");
  return host.keyboards;
}

function requireClipboard(host: CoreHost): ClipboardService {
  if (!host.clipboard) throw new IpcError("unavailable", "Clipboard auto-clear isn't running here.");
  return host.clipboard;
}

function requireCredentials(host: CoreHost): CredentialGuardService {
  if (!host.credentials) throw new IpcError("unavailable", "Credential guardrails aren't running here.");
  return host.credentials;
}

function requireSafePay(host: CoreHost): SafePayService {
  if (!host.safePay) throw new IpcError("unavailable", "SafePay isn't running here.");
  return host.safePay;
}

function requireAliases(host: CoreHost): AliasService {
  if (!host.aliases) throw new IpcError("unavailable", "Email aliases aren't available here.");
  return host.aliases;
}

function requireBrokers(host: CoreHost): BrokerService {
  if (!host.brokers) throw new IpcError("unavailable", "The data-broker checklist isn't available here.");
  return host.brokers;
}
