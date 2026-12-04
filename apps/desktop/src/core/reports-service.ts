/**
 * The History & reports view for any interface over qalaa-ipc: the scan
 * history, the three reports (hardware inventory, security audit, performance
 * snapshot) and exports of Qalaa's own activity log and the system's event log.
 * Engines unchanged (engine/report-data.ts builds a report, engine/reports.ts
 * renders it); this adds what every export needs, wherever it is saved:
 *
 * - Secrets out: passwords, tokens and keys that appear in the text (URL
 *   credentials, "token=…" pairs, bearer headers, well-known key formats,
 *   private-key blocks) and the exact values of Qalaa's own device and IPC
 *   tokens are replaced with "[removed]" before anything is written.
 * - Honest labelling: every export says it is an ordinary file, not signed
 *   and not verified evidence. The SHA-256 returned after saving only lets the
 *   person notice later changes; it doesn't prove where the file came from.
 * - The daemon writes exports into one folder of its own choosing (Documents/
 *   Qalaa, or "Qalaa exports" in the home folder), never to a path a client
 *   names, without overwriting anything, readable only by this user. The
 *   classic window renders through the same code and saves with its own dialog
 *   (and prints to PDF there).
 */
import { createHash } from "node:crypto";
import { mkdir, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";

import type { LogEvent } from "../engine/monitor";
import { type ExportKind, type Report, type ReportKind, render } from "../engine/reports";
import type { SecurityEvent } from "../engine/telemetry";
import type { ScanResult } from "../engine/types";
import { IpcError } from "./protocol";

export const REPORT_KINDS: readonly ReportKind[] = ["inventory", "security", "performance"];
export const EXPORT_KINDS: readonly ExportKind[] = [...REPORT_KINDS, "scan_history", "activity_log", "system_events"];
export type TextFormat = "json" | "csv" | "html";
const HISTORY_MAX = 1000;
const REMOVED = "[removed]";

export const EXPORT_NOTICE =
  "Ordinary export, not signed. It shows what Qalaa read on this computer at the time above and can be changed after saving, so it isn't verified evidence. Passwords, tokens and keys found in the text were replaced with [removed].";

export interface ReportsDeps {
  now?: () => number;
  /** The folder exports are saved into (created, readable only by this user). */
  exportDir: () => string;
  scanHistory: () => readonly ScanResult[];
  /** Gathers this computer's readings and builds one report (engine/report-data.ts). */
  buildReport: (kind: ReportKind) => Promise<Report>;
  /** Qalaa's own activity log, newest first; null when it isn't available. */
  activityLog: (limit: number) => SecurityEvent[] | null;
  /** The system's event log for the last few minutes; null when it can't be read. */
  systemEvents: (minutes: number) => Promise<LogEvent[] | null>;
  /** Exact values never written into an export (the device token, the IPC token). */
  secrets: () => Promise<string[]>;
  computer: () => string;
  log: (kind: string, level: "info" | "warning" | "alert", message: string) => void;
}

export interface HistoryEntry {
  path: string;
  name: string;
  size: number;
  verdict: ScanResult["verdict"];
  title: string;
  sha256: string | null;
  scannedAt: string;
}

export interface SavedExport {
  path: string;
  folder: string;
  name: string;
  format: TextFormat;
  bytes: number;
  sha256: string;
  /** Always false: exports are ordinary files. */
  signed: false;
}

const SEVERITY = { critical: 0, high: 1, medium: 2, low: 3, info: 4 } as Record<string, number>;

function entry(result: ScanResult): HistoryEntry {
  const top = [...result.findings].sort((a, b) => (SEVERITY[a.severity] ?? 9) - (SEVERITY[b.severity] ?? 9))[0];
  return { path: result.path, name: result.name, size: result.size, verdict: result.verdict, title: top?.title ?? result.error ?? "", sha256: result.sha256, scannedAt: result.scannedAt };
}

// --- Secrets --------------------------------------------------------------------------------

const SECRET_PATTERNS: [RegExp, string][] = [
  // Private-key blocks.
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, REMOVED],
  // user:password@ in URLs.
  [/\b([a-z][a-z0-9+.-]*:\/\/)[^\s/@:]+:[^\s/@]+@/gi, `$1${REMOVED}@`],
  // Authorization headers and bearer tokens.
  [/\b(authorization|proxy-authorization)\s*[:=]\s*(?:"[^"]*"|'[^']*'|[^\r\n,;]+)/gi, `$1: ${REMOVED}`],
  [/\bbearer\s+[a-z0-9._~+/-]+=*/gi, `Bearer ${REMOVED}`],
  // key=value / key: value pairs whose name says secret.
  [/\b([a-z0-9_.-]*(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|session[_-]?id|cookie|signature|client[_-]?secret)[a-z0-9_.-]*)(["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s&,;"']+)/gi, `$1$2${REMOVED}`],
  // JSON Web Tokens.
  [/\beyJ[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}\.[a-z0-9_-]{8,}/gi, REMOVED],
  // Well-known key formats (GitHub, Slack, AWS, Google, OpenAI-style, Stripe).
  [/\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|sk-[A-Za-z0-9_-]{20,}|[rs]k_(?:live|test)_[A-Za-z0-9]{16,})\b/g, REMOVED],
];

/** Text with passwords, tokens and keys replaced. `known` are exact secret values. */
export function stripSecrets(text: string, known: readonly string[] = []): string {
  let out = text;
  for (const value of known) if (value.length >= 8) out = out.split(value).join(REMOVED);
  for (const [pattern, replacement] of SECRET_PATTERNS) out = out.replace(pattern, replacement);
  return out;
}

function stripReport(report: Report, known: readonly string[]): Report {
  const clean = (v: string) => stripSecrets(v, known);
  const cell = (v: string | number | null) => (typeof v === "string" ? clean(v) : v);
  return {
    ...report,
    title: clean(report.title),
    computer: clean(report.computer),
    sections: report.sections.map((s) => ({
      title: clean(s.title),
      ...(s.facts ? { facts: s.facts.map(([k, v]) => [clean(k), clean(v)] as [string, string]) } : {}),
      ...(s.table ? { table: { columns: s.table.columns.map(clean), rows: s.table.rows.map((r) => r.map(cell)) } } : {}),
    })),
  };
}

/** The notice every export starts with. */
function labelled(report: Report): Report {
  return { ...report, notice: EXPORT_NOTICE };
}

function format(params: unknown, allowed: readonly TextFormat[]): TextFormat {
  const value = (params as { format?: unknown } | undefined)?.format;
  if (typeof value !== "string" || !allowed.includes(value as TextFormat)) throw new IpcError("bad_params", `Expected "format": ${allowed.join(", ")}.`);
  return value as TextFormat;
}

function kind(params: unknown): ExportKind {
  const value = (params as { kind?: unknown } | undefined)?.kind;
  if (typeof value !== "string" || !EXPORT_KINDS.includes(value as ExportKind)) throw new IpcError("bad_params", `Expected "kind": ${EXPORT_KINDS.join(", ")}.`);
  return value as ExportKind;
}

export class ReportsService {
  private readonly now: () => number;

  constructor(private readonly deps: ReportsDeps) {
    this.now = deps.now ?? Date.now;
  }

  /** The scan history, newest first; `threats` keeps only malicious and suspicious results. */
  history(params?: unknown): { entries: HistoryEntry[]; total: number; threats: number } {
    const p = (params ?? {}) as { limit?: unknown; threats?: unknown };
    const limit = Number.isInteger(p.limit) ? Math.min(HISTORY_MAX, Math.max(1, p.limit as number)) : 200;
    const all = this.deps.scanHistory();
    const isThreat = (r: ScanResult) => r.verdict === "malicious" || r.verdict === "suspicious";
    const chosen = p.threats === true ? all.filter(isThreat) : all;
    return { entries: chosen.slice(0, limit).map(entry), total: all.length, threats: all.filter(isThreat).length };
  }

  private base(kind: ExportKind, title: string): Report {
    return { kind, title, generatedAt: new Date(this.now()).toISOString(), computer: this.deps.computer(), sections: [] };
  }

  /** Any export as a Report, before secrets are removed. */
  private async collect(what: ExportKind): Promise<Report> {
    if ((REPORT_KINDS as readonly string[]).includes(what)) return this.deps.buildReport(what as ReportKind);
    if (what === "scan_history") {
      const report = this.base(what, "Scan history");
      const rows = this.deps.scanHistory().slice(0, HISTORY_MAX).map(entry);
      report.sections.push({
        title: "Files scanned",
        table: { columns: ["Scanned", "Verdict", "File", "Finding", "Size (bytes)", "SHA-256"], rows: rows.map((r) => [r.scannedAt, r.verdict, r.path, r.title || null, r.size, r.sha256]) },
      });
      return report;
    }
    if (what === "activity_log") {
      const events = this.deps.activityLog(1000);
      if (!events) throw new IpcError("unavailable", "Qalaa's activity log isn't available.");
      const report = this.base(what, "Qalaa activity log");
      report.sections.push({ title: "Events", table: { columns: ["Time", "Level", "Kind", "Event"], rows: events.map((e) => [e.at, e.level, e.kind, e.message]) } });
      return report;
    }
    const events = await this.deps.systemEvents(24 * 60);
    if (!events) throw new IpcError("unavailable", "The system's event log couldn't be read.");
    return this.eventsReport(events);
  }

  private eventsReport(events: LogEvent[]): Report {
    const report = this.base("system_events", "System events");
    report.sections.push({
      title: "Warnings and errors",
      table: { columns: ["Time", "Level", "Source", "Security", "Message"], rows: events.slice(0, 10_000).map((e) => [e.at, e.level, e.source, e.security ? "yes" : "no", e.message]) },
    });
    return report;
  }

  private async finish(report: Report, as: TextFormat): Promise<{ name: string; format: TextFormat; content: string }> {
    const clean = labelled(stripReport(report, await this.deps.secrets()));
    const date = new Date(this.now()).toISOString().slice(0, 10);
    return { name: `qalaa-${report.kind.replace(/_/g, "-")}-${date}`, format: as, content: render(clean, as) };
  }

  /** An export's text, secrets removed and labelled, for an interface that saves it itself. */
  async render(params: unknown): Promise<{ name: string; format: TextFormat; content: string }> {
    const what = kind(params);
    const as = format(params, ["json", "csv", "html"]);
    return this.finish(await this.collect(what), as);
  }

  /** The classic Monitor screen exports the event lines it shows (already filtered there). */
  async renderEvents(events: LogEvent[], as: "json" | "csv"): Promise<{ name: string; format: TextFormat; content: string }> {
    return this.finish(this.eventsReport(events), as);
  }

  /** Saves an export into Qalaa's export folder and says where, with its size and SHA-256. */
  async export(params: unknown): Promise<SavedExport> {
    const file = await this.render(params);
    const folder = this.deps.exportDir();
    await mkdir(folder, { recursive: true, mode: 0o700 });
    if (!(await stat(folder)).isDirectory()) throw new IpcError("failed", "The export folder couldn't be created.");
    const data = Buffer.from(file.content, "utf8");
    for (let n = 1; n <= 100; n++) {
      const name = `${file.name}${n > 1 ? `-${n}` : ""}.${file.format}`;
      const path = join(folder, name);
      try {
        // "wx": never overwrite an existing file.
        await writeFile(path, data, { flag: "wx", mode: 0o600 });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") continue;
        throw new IpcError("failed", `The file couldn't be saved: ${(error as Error).message}`);
      }
      this.deps.log("report", "info", `Saved ${name}`);
      return { path, folder, name, format: file.format, bytes: data.length, sha256: createHash("sha256").update(data).digest("hex"), signed: false };
    }
    throw new IpcError("failed", "Too many exports with the same name today.");
  }
}
