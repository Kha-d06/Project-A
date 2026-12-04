/**
 * Which events become desktop notifications, decided in the background
 * service so every app shows the same ones (the native tray delivers them
 * through the operating system).
 *
 * - Each notice is a kind, a severity and a few short, whitelisted values:
 *   counts, a threat's title, a port number. Never a path, a file's content,
 *   an address book entry or a password; the app writes the words (EN/AR).
 * - The person chooses all, important only (the default) or none.
 * - Silent mode holds everything but critical notices.
 * - The same thing within 10 minutes is shown once; more than 5 notices in a
 *   minute are folded into one "more alerts" notice.
 * - Notices wait (at most 20) until a deliverer takes them, and the
 *   deliverer reports what the system said: delivered, denied, unsupported
 *   or failed. Nothing is reported as shown until then.
 */
import { readFile } from "node:fs/promises";

import { atomicWrite } from "./atomic-write";
import { IpcError } from "./protocol";

export type Severity = "critical" | "warning" | "info";
export type Level = "all" | "important" | "off";
export type Outcome = "delivered" | "denied" | "unsupported" | "failed";

export interface Notice {
  id: string;
  kind: string;
  severity: Severity;
  /** Short values the app puts in its own words. */
  values: Record<string, string | number>;
  at: string;
}

export interface NotificationStatus {
  level: Level;
  pending: number;
  /** What the operating system said about the last notice, if anything was delivered yet. */
  lastDelivery: { at: string; outcome: Outcome; detail: string | null } | null;
  /** Notices dropped as repeats, or folded into a "more alerts" notice, since start. */
  suppressed: number;
}

export const DEDUPE_MS = 10 * 60_000;
export const BURST = 5;
export const BURST_WINDOW_MS = 60_000;
export const MAX_PENDING = 20;

export interface NotificationDeps {
  file: string;
  silent: () => boolean;
  emit: (event: "notify", payload: Notice) => void;
  now?: () => number;
}

const text = (value: unknown, max = 80): string | null => (typeof value === "string" && value.trim() ? value.trim().replace(/[\r\n\t]+/g, " ").slice(0, max) : null);
const count = (value: unknown): number | null => (typeof value === "number" && Number.isFinite(value) && value >= 0 ? Math.floor(value) : null);

/**
 * The notice for one service event, or null when it isn't one. Only the
 * values listed here leave the service; everything else in the event stays.
 */
export function noticeFor(event: string, payload: unknown): Omit<Notice, "id" | "at"> & { key: string } | null {
  const p = (payload ?? {}) as Record<string, unknown>;
  const kind = typeof p.kind === "string" ? p.kind : "";
  if (event === "threat.blocked") {
    return { kind: "threat_quarantined", severity: "critical", values: { verdict: text(p.verdict, 20) ?? "malicious" }, key: `threat:${text(p.name) ?? ""}` };
  }
  if (event === "scan.finished") {
    const threats = (count(p.malicious) ?? 0) + (count(p.suspicious) ?? 0);
    const scanned = count(p.scanned) ?? 0;
    return threats
      ? { kind: "scan_threats", severity: "warning", values: { threats, scanned }, key: `scan:${String(p.finishedAt)}` }
      : { kind: "scan_clean", severity: "info", values: { scanned }, key: `scan:${String(p.finishedAt)}` };
  }
  if (event === "schedule.ran") {
    if (p.ok === false) return { kind: p.kind === "backup" ? "backup_failed" : "scan_failed", severity: "warning", values: {}, key: `schedule-failed:${String(p.kind)}` };
    return null; // a successful scheduled scan also raises scan.finished
  }
  if (event === "update.available") {
    return { kind: "update_available", severity: "info", values: { version: text(p.version, 30) ?? "" }, key: `update:${String(p.version)}` };
  }
  if (event === "update.installed") {
    return p.ok === false
      ? { kind: "update_failed", severity: "warning", values: { version: text(p.version, 30) ?? "" }, key: `update-failed:${String(p.version)}` }
      : { kind: "update_installed", severity: "info", values: { version: text(p.version, 30) ?? "" }, key: `update-installed:${String(p.version)}` };
  }
  if (event === "service.problem") {
    return { kind: "service_problem", severity: "warning", values: { area: text(p.area, 40) ?? "" }, key: `problem:${String(p.area)}` };
  }
  if (event !== "alert") return null;
  switch (kind) {
    case "ransomware":
      return { kind: p.halted ? "ransomware_halted" : "ransomware", severity: "critical", values: {}, key: `ransomware:${String(p.halted ?? "")}` };
    case "scan":
      return { kind: "threat_found", severity: "warning", values: { verdict: text(p.verdict, 20) ?? "suspicious" }, key: `found:${text(p.name) ?? ""}` };
    case "behaviour":
      return { kind: "behaviour", severity: p.level === "high" || p.level === "critical" ? "critical" : "warning", values: { rule: text(p.rule, 60) ?? "" }, key: `behaviour:${String(p.id)}` };
    case "keyboard":
      return { kind: "keyboard", severity: "warning", values: {}, key: `keyboard:${String(p.key)}` };
    case "listener":
      return { kind: "listener", severity: p.risk === "high" ? "warning" : "info", values: { port: count(p.port) ?? 0 }, key: `listener:${String(p.key)}` };
    case "removable":
      return { kind: "removable", severity: count(p.threats) ? "warning" : "info", values: { threats: count(p.threats) ?? 0 }, key: `removable:${String(p.drive ?? p.label ?? "")}` };
    case "startup":
      return { kind: "startup_item", severity: "warning", values: {}, key: `startup:${String(p.name ?? p.path ?? "")}` };
    case "integrity":
      return { kind: "integrity", severity: "warning", values: {}, key: `integrity:${String(p.path ?? "")}` };
    case "history":
      return { kind: "history", severity: "warning", values: { matches: count(p.matches) ?? 0 }, key: "history" };
    case "mail":
      return { kind: "mail", severity: "warning", values: {}, key: `mail:${String(p.uid ?? p.id ?? "")}` };
    case "network":
      return { kind: "network", severity: "warning", values: {}, key: `network:${String(p.key ?? p.ip ?? "")}` };
    case "device_use":
      return { kind: "device_use", severity: "info", values: { device: text(p.device, 20) ?? "" }, key: `device:${String(p.device)}:${String(p.process ?? "")}` };
    case "vpn":
      return { kind: "vpn", severity: "warning", values: {}, key: `vpn:${String(p.reason ?? "")}` };
    default:
      return null;
  }
}

export class NotificationService {
  private level: Level = "important";
  private pending: Notice[] = [];
  private seen = new Map<string, number>();
  private recent: number[] = [];
  private folded = 0;
  private suppressed = 0;
  private lastDelivery: NotificationStatus["lastDelivery"] = null;
  private counter = 0;

  constructor(private readonly deps: NotificationDeps) {}

  private now(): number {
    return (this.deps.now ?? Date.now)();
  }

  async load(): Promise<void> {
    const saved = await readFile(this.deps.file, "utf8").then((t) => JSON.parse(t) as { level?: unknown }, () => null);
    if (saved && (saved.level === "all" || saved.level === "important" || saved.level === "off")) this.level = saved.level;
  }

  status(): NotificationStatus {
    return { level: this.level, pending: this.pending.length, lastDelivery: this.lastDelivery, suppressed: this.suppressed };
  }

  async set(params: unknown): Promise<NotificationStatus> {
    const level = (params as { level?: unknown } | null | undefined)?.level;
    if (level !== "all" && level !== "important" && level !== "off") throw new IpcError("bad_params", "Choose all, important or off.");
    this.level = level;
    await atomicWrite(this.deps.file, `${JSON.stringify({ level })}\n`);
    if (level === "off") this.pending = [];
    return this.status();
  }

  /** Every service event passes through here; most aren't notices. */
  observe(event: string, payload: unknown): Notice | null {
    const found = noticeFor(event, payload);
    if (!found || this.level === "off") return null;
    const { key, ...notice } = found;
    if (this.level === "important" && notice.severity === "info") return null;
    if (this.deps.silent() && notice.severity !== "critical") return null;
    const now = this.now();
    for (const [k, at] of this.seen) if (now - at > DEDUPE_MS) this.seen.delete(k);
    const dedupeKey = `${notice.kind}|${key}`;
    if (this.seen.has(dedupeKey)) {
      this.suppressed += 1;
      return null;
    }
    this.seen.set(dedupeKey, now);
    this.recent = this.recent.filter((t) => now - t < BURST_WINDOW_MS);
    if (this.recent.length >= BURST && notice.severity !== "critical") {
      // Too many at once: one summary at the end of the burst instead of a stream.
      this.folded += 1;
      this.suppressed += 1;
      if (this.folded === 1) setTimeout(() => this.flushFolded(), BURST_WINDOW_MS).unref?.();
      return null;
    }
    this.recent.push(now);
    return this.queue({ ...notice, id: this.nextId(), at: new Date(now).toISOString() });
  }

  /** The "and N more alerts" notice after a burst. Public for tests. */
  flushFolded(): Notice | null {
    const n = this.folded;
    this.folded = 0;
    if (!n || this.level === "off") return null;
    return this.queue({ kind: "more_alerts", severity: "warning", values: { count: n }, id: this.nextId(), at: new Date(this.now()).toISOString() });
  }

  private nextId(): string {
    return `n${this.now().toString(36)}${(this.counter++).toString(36)}`;
  }

  private queue(notice: Notice): Notice {
    this.pending.push(notice);
    if (this.pending.length > MAX_PENDING) this.pending.splice(0, this.pending.length - MAX_PENDING);
    this.deps.emit("notify", notice);
    return notice;
  }

  /** For a deliverer that just connected: what's waiting (it stays until reported). */
  take(): Notice[] {
    return [...this.pending];
  }

  /** What the operating system said about one notice; it leaves the queue either way. */
  report(params: unknown): NotificationStatus {
    const { id, outcome, detail } = (params ?? {}) as { id?: unknown; outcome?: unknown; detail?: unknown };
    if (typeof id !== "string" || !["delivered", "denied", "unsupported", "failed"].includes(outcome as string)) {
      throw new IpcError("bad_params", "Expected a notice id and delivered, denied, unsupported or failed.");
    }
    const before = this.pending.length;
    this.pending = this.pending.filter((n) => n.id !== id);
    if (this.pending.length === before) throw new IpcError("not_found", "No such notice is waiting.");
    this.lastDelivery = { at: new Date(this.now()).toISOString(), outcome: outcome as Outcome, detail: text(detail, 200) };
    return this.status();
  }
}
