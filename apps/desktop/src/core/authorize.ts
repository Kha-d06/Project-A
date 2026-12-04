/**
 * Which requests need a caller whose identity the operating system confirmed.
 *
 * Every client must already know the token (server.ts). Requests that weaken
 * protection additionally need the connection to have come through the native
 * gate (qalaa-ipc-gate), which checked the peer's user with the kernel (Unix)
 * or the pipe's owner-only DACL and the client's token SID (Windows). Without
 * the gate, the caller is "unverified" and these requests are refused.
 *
 * The rule fails closed: a toggle is sensitive unless every boolean in its
 * parameters turns something on, so a missing, misspelt or odd parameter is
 * treated as switching protection off.
 */

export interface Caller {
  /** True only when qalaa-ipc-gate checked the peer's user against this service's. */
  verified: boolean;
  uid?: number;
  pid?: number;
  exe?: string;
}

export const UNVERIFIED: Caller = Object.freeze({ verified: false });

/** Always sensitive, whatever the parameters. */
const ALWAYS = new Set([
  // Ending or freezing a process, and changing a system service.
  "monitor.process_control",
  "monitor.service_control",
  "monitor.service_startup",
  // Destroying files, and changing what the system firewall lets out.
  "tools.shred",
  "tools.firewall_block",
  "tools.firewall_unblock",
  "quarantine.restore",
  "scan.exclude",
  "listeners.trust",
  "network.trust",
  "protection.halted",
  "protection.folder_remove",
  // Watched folders are also offered to the linked account for remote scans.
  "protection.watch_add",
  "protection.watch_remove",
  "protection.cfa",
  "posture.startup_off",
  // Split tunnelling, "allow LAN" and trusted networks all loosen the VPN.
  "vpn.guard",
  // Linking to an account lets that account start scans; unlinking drops the protection it gave.
  "account.link",
  "account.unlink",
  // Where backups go, and writing restored files: a stranger could send them elsewhere.
  "backup.set_destination",
  "backup.restore",
  "backup.set_password",
]);

/** Switches: sensitive when they turn something off. */
const TOGGLES = new Set([
  "settings.set",
  "protection.realtime",
  "protection.ransomware",
  "protection.onaccess",
  "protection.decoys",
  "protection.terminal",
  "protection.removable",
  "protection.system_watch",
  "protection.auto_quarantine",
  "vpn.killswitch",
  "privacy.lock",
  "privacy.watch",
  "safedns.adblock",
  // Not starting at login means no protection until the app is opened by hand.
  "startup.set",
]);

function booleansIn(value: unknown, depth = 0): boolean[] {
  if (typeof value === "boolean") return [value];
  if (depth > 3 || value === null || typeof value !== "object") return [];
  return Object.values(value as Record<string, unknown>).flatMap((v) => booleansIn(v, depth + 1));
}

/** settings.update keys that only change look-and-feel or timing (see settings-service.ts). */
const COSMETIC_SETTINGS = new Set(["language", "theme", "deviceName", "scanSchedule", "scheduledScanKind", "backupSchedule", "backupKeep"]);

/** Whether `method` with these parameters weakens protection and so needs a verified caller. */
export function needsVerifiedCaller(method: string, params: unknown): boolean {
  if (ALWAYS.has(method)) return true;
  // Silent mode postpones scheduled scans; ending it (hours: 0) is always allowed.
  // Fewer notifications (important only, or none) hide alerts; more never needs a verified caller.
  if (method === "notifications.set") return (params as { level?: unknown } | null | undefined)?.level !== "all";
  if (method === "home.silent") return (params as { hours?: unknown } | null | undefined)?.hours !== 0;
  // The server address, remote scans, automatic updates and the scan engines: verified callers only.
  if (method === "settings.update") return !params || typeof params !== "object" || Object.keys(params).some((k) => !COSMETIC_SETTINGS.has(k));
  if (!TOGGLES.has(method)) return false;
  const flags = booleansIn(params);
  return flags.length === 0 || flags.some((on) => !on);
}

export const SENSITIVE_METHODS: readonly string[] = [...ALWAYS, ...TOGGLES];
