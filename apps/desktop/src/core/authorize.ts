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
  "quarantine.restore",
  "scan.exclude",
  "listeners.trust",
  "network.trust",
  "protection.halted",
  "protection.folder_remove",
  "protection.cfa",
  "posture.startup_off",
  // Split tunnelling, "allow LAN" and trusted networks all loosen the VPN.
  "vpn.guard",
]);

/** Switches: sensitive when they turn something off. */
const TOGGLES = new Set([
  "settings.set",
  "protection.realtime",
  "protection.ransomware",
  "protection.onaccess",
  "protection.decoys",
  "protection.terminal",
  "vpn.killswitch",
  "privacy.lock",
  "privacy.watch",
  "safedns.adblock",
]);

function booleansIn(value: unknown, depth = 0): boolean[] {
  if (typeof value === "boolean") return [value];
  if (depth > 3 || value === null || typeof value !== "object") return [];
  return Object.values(value as Record<string, unknown>).flatMap((v) => booleansIn(v, depth + 1));
}

/** Whether `method` with these parameters weakens protection and so needs a verified caller. */
export function needsVerifiedCaller(method: string, params: unknown): boolean {
  if (ALWAYS.has(method)) return true;
  if (!TOGGLES.has(method)) return false;
  const flags = booleansIn(params);
  return flags.length === 0 || flags.some((on) => !on);
}

export const SENSITIVE_METHODS: readonly string[] = [...ALWAYS, ...TOGGLES];
