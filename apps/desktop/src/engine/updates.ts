/**
 * Update states and version comparison. Updates come from the person's own
 * Qalaa server (<server>/downloads/desktop/), never from a third party, and
 * are verified against the signed release manifest (engine/release-verify.ts,
 * core/native-updater.ts).
 */
export type UpdateState =
  | { state: "idle" }
  | { state: "checking" }
  | { state: "none"; checkedAt: string }
  | { state: "available"; version: string }
  | { state: "downloading"; percent: number }
  | { state: "ready"; version: string }
  | { state: "manual"; version: string; reason: string }
  | { state: "error"; message: string };

export function feedUrl(serverUrl: string): string {
  return `${serverUrl.replace(/\/$/, "")}/downloads/desktop`;
}

/** Compare dotted versions numerically: 0.10.0 is newer than 0.9.3. */
export function isNewer(candidate: string, current: string): boolean {
  const parse = (v: string) => v.replace(/^v/, "").split("-")[0]!.split(".").map((n) => Number.parseInt(n, 10) || 0);
  const a = parse(candidate);
  const b = parse(current);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) > (b[i] ?? 0);
  }
  return false;
}

/** Version from the server's latest-linux.yml / latest.yml (first "version:" line). */
