/**
 * The Tools view for any interface over qalaa-ipc: junk clean-up, the file
 * shredder and blocking a program in the system firewall. Engines unchanged
 * (engine/tools.ts); the startup manager and the deep check already run on
 * the posture and scan services.
 *
 * - Junk: measured per category, then only the chosen categories are cleaned.
 * - Shredder: a client first asks for a preview of the exact paths
 *   (`tools.shred_check`), which returns what would be destroyed and a
 *   one-time ticket for that list; `tools.shred` destroys only a previewed
 *   list, once, within five minutes. System folders, the home folder itself
 *   and Qalaa's data are refused at both steps. Overwriting is not a
 *   guarantee of erasure (SSDs, copy-on-write file systems, synced folders);
 *   every interface shows that limitation next to the shredder.
 * - Firewall: the operating system's own firewall (Windows Firewall rules
 *   through netsh, the macOS application firewall); no drivers of our own.
 *   A program is blocked only by a full path that exists, and a block is
 *   reported as active only once the system's rule list shows it.
 *
 * authorize.ts requires a verified caller for shredding and for changing
 * the firewall.
 */
import { randomBytes } from "node:crypto";
import { lstat, readdir } from "node:fs/promises";
import { join } from "node:path";

import type { JunkCategory, JunkSummary, ShredGuard } from "../engine/tools";
import { IpcError } from "./protocol";

export const TICKET_MS = 5 * 60_000;
const MAX_SHRED_PATHS = 100;
const PREVIEW_ENTRIES = 100_000;

export interface ToolsEngine {
  junkCategories: () => JunkCategory[];
  measureJunk: (categories: JunkCategory[]) => Promise<JunkSummary[]>;
  cleanJunk: (categories: JunkCategory[], ids: string[]) => Promise<{ files: number; bytes: number; skipped: number }>;
  shredGuard: () => ShredGuard;
  shredRefusal: (path: string, guard: ShredGuard) => string | null;
  shred: (path: string, passes: number) => Promise<{ files: number; bytes: number }>;
  firewallSupported: () => boolean;
  checkProgramPath: (path: string) => string;
  blockedPrograms: () => Promise<string[]>;
  blockProgram: (path: string) => Promise<void>;
  unblockProgram: (path: string) => Promise<void>;
}

export interface ToolsDeps {
  platform: NodeJS.Platform;
  engine: ToolsEngine;
  /** Qalaa's security log (the monitor service's). */
  log: (kind: string, level: "info" | "warning" | "alert", message: string) => void;
  now?: () => number;
}

export interface ShredItem {
  path: string;
  /** Why it can't be shredded, or null. */
  refusal: string | null;
  /** The same as a code for translated text: full_path, drive, home, system, missing or other. */
  reason: "full_path" | "drive" | "home" | "system" | "missing" | "other" | null;
  kind: "file" | "folder" | "link" | "missing" | "other";
  files: number;
  bytes: number;
  /** The folder holds more than the preview counted. */
  partial: boolean;
}

export interface ShredPreview {
  items: ShredItem[];
  /** Null when nothing in the list can be shredded. */
  ticket: string | null;
  expiresAt: string | null;
  files: number;
  bytes: number;
}

export interface FirewallStatus {
  supported: boolean;
  /** Programs Qalaa blocked, as the system's firewall lists them now. */
  blocked: string[];
  /** False when the rule list couldn't be read. */
  listed: boolean;
}

function textList(params: unknown, key: string, max: number): string[] {
  const value = (params as Record<string, unknown> | undefined)?.[key];
  if (!Array.isArray(value) || value.length === 0 || value.length > max || value.some((v) => typeof v !== "string" || !v || v.length > 4096 || v.includes("\0"))) {
    throw new IpcError("bad_params", `Expected "${key}": a list of 1 to ${max} paths.`);
  }
  return [...new Set(value as string[])];
}

function absolute(path: string, platform: NodeJS.Platform): boolean {
  return platform === "win32" ? /^[a-z]:\\/i.test(path.replace(/\//g, "\\")) : path.startsWith("/");
}

async function measure(path: string, budget: { left: number }): Promise<{ files: number; bytes: number; partial: boolean }> {
  const info = await lstat(path);
  if (info.isSymbolicLink()) return { files: 0, bytes: 0, partial: false };
  if (info.isFile()) {
    budget.left--;
    return { files: 1, bytes: info.size, partial: false };
  }
  if (!info.isDirectory()) return { files: 0, bytes: 0, partial: false };
  const totals = { files: 0, bytes: 0, partial: false };
  for (const name of await readdir(path).catch(() => [])) {
    if (budget.left <= 0) return { ...totals, partial: true };
    const inner = await measure(join(path, name), budget).catch(() => ({ files: 0, bytes: 0, partial: true }));
    totals.files += inner.files;
    totals.bytes += inner.bytes;
    totals.partial ||= inner.partial;
  }
  return totals;
}

export class ToolsService {
  private tickets = new Map<string, { paths: string[]; expires: number }>();
  private readonly now: () => number;

  constructor(private readonly deps: ToolsDeps) {
    this.now = deps.now ?? Date.now;
  }

  // --- Junk ---------------------------------------------------------------------------------

  async junk(): Promise<{ categories: JunkSummary[]; checkedAt: string }> {
    return { categories: await this.deps.engine.measureJunk(this.deps.engine.junkCategories()), checkedAt: new Date(this.now()).toISOString() };
  }

  async junkClean(params: unknown): Promise<{ files: number; bytes: number; skipped: number; categories: JunkSummary[] }> {
    const categories = this.deps.engine.junkCategories();
    const known = new Set(categories.map((c) => c.id));
    const ids = textList(params, "ids", 10);
    if (ids.some((id) => !known.has(id as JunkCategory["id"]))) throw new IpcError("bad_params", "Unknown clean-up category.");
    const result = await this.deps.engine.cleanJunk(categories, ids);
    this.deps.log("cleanup", "info", `Removed ${result.files} junk files (${Math.round(result.bytes / 1e6)} MB)`);
    return { ...result, categories: await this.deps.engine.measureJunk(categories) };
  }

  // --- Shredder -----------------------------------------------------------------------------

  private refusal(path: string, guard: ShredGuard): string | null {
    if (!absolute(path, this.deps.platform)) return "Use the full path.";
    return this.deps.engine.shredRefusal(path, guard);
  }

  /** What shredding these paths would destroy, and a one-time ticket for exactly that list. */
  async shredCheck(params: unknown): Promise<ShredPreview> {
    const paths = textList(params, "paths", MAX_SHRED_PATHS);
    const guard = this.deps.engine.shredGuard();
    const budget = { left: PREVIEW_ENTRIES };
    const items: ShredItem[] = [];
    for (const path of paths) {
      const refusal = this.refusal(path, guard);
      const info = await lstat(path).catch(() => null);
      const kind: ShredItem["kind"] = !info ? "missing" : info.isSymbolicLink() ? "link" : info.isDirectory() ? "folder" : info.isFile() ? "file" : "other";
      const counted = refusal || !info ? { files: 0, bytes: 0, partial: false } : await measure(path, budget).catch(() => ({ files: 0, bytes: 0, partial: true }));
      const text = refusal ?? (kind === "missing" ? "Not found." : kind === "other" ? "Not a file or folder." : null);
      const reason: ShredItem["reason"] =
        text === null
          ? null
          : text === "Use the full path."
            ? "full_path"
            : /whole drive/.test(text)
              ? "drive"
              : /home folder/.test(text)
                ? "home"
                : refusal
                  ? "system"
                  : kind === "missing"
                    ? "missing"
                    : "other";
      items.push({ path, refusal: text, reason, kind, ...counted });
    }
    for (const [ticket, entry] of this.tickets) if (entry.expires < this.now()) this.tickets.delete(ticket);
    const usable = items.filter((i) => i.refusal === null).map((i) => i.path);
    let ticket: string | null = null;
    let expiresAt: string | null = null;
    if (usable.length) {
      ticket = randomBytes(16).toString("hex");
      const expires = this.now() + TICKET_MS;
      this.tickets.set(ticket, { paths: usable, expires });
      expiresAt = new Date(expires).toISOString();
    }
    const files = items.reduce((n, i) => n + i.files, 0);
    const bytes = items.reduce((n, i) => n + i.bytes, 0);
    return { items, ticket, expiresAt, files, bytes };
  }

  /** Shreds a previewed list once. Each path is checked again just before. */
  async shred(params: unknown): Promise<{ files: number; bytes: number; refused: string[] }> {
    const ticket = (params as { ticket?: unknown } | undefined)?.ticket;
    if (typeof ticket !== "string") throw new IpcError("bad_params", 'Expected "ticket" from tools.shred_check.');
    const entry = this.tickets.get(ticket);
    this.tickets.delete(ticket);
    if (!entry || entry.expires < this.now()) throw new IpcError("expired", "Check the files again before shredding.");
    const passesParam = Number((params as { passes?: unknown }).passes ?? 1);
    const passes = Number.isInteger(passesParam) ? Math.min(7, Math.max(1, passesParam)) : 1;
    const guard = this.deps.engine.shredGuard();
    const totals = { files: 0, bytes: 0, refused: [] as string[] };
    for (const path of entry.paths) {
      if (this.refusal(path, guard)) {
        totals.refused.push(path);
        continue;
      }
      try {
        const done = await this.deps.engine.shred(path, passes);
        totals.files += done.files;
        totals.bytes += done.bytes;
      } catch {
        totals.refused.push(path);
      }
    }
    this.deps.log("shredder", "info", `Shredded ${totals.files} file(s)${totals.refused.length ? `, ${totals.refused.length} refused` : ""}`);
    return totals;
  }

  // --- Firewall -----------------------------------------------------------------------------

  async firewall(): Promise<FirewallStatus> {
    if (!this.deps.engine.firewallSupported()) return { supported: false, blocked: [], listed: false };
    const blocked = await this.deps.engine.blockedPrograms().catch(() => null);
    return { supported: true, blocked: blocked ?? [], listed: blocked !== null };
  }

  private async program(params: unknown): Promise<string> {
    if (!this.deps.engine.firewallSupported()) {
      throw new IpcError("unsupported", "Blocking a single program isn't available on this system; use the system firewall's own rules (ufw or firewalld on Linux).");
    }
    const path = (params as { path?: unknown } | undefined)?.path;
    if (typeof path !== "string") throw new IpcError("bad_params", 'Expected "path".');
    try {
      this.deps.engine.checkProgramPath(path);
    } catch (error) {
      throw new IpcError("bad_params", error instanceof Error ? error.message : String(error));
    }
    return path;
  }

  async firewallBlock(params: unknown): Promise<FirewallStatus> {
    const path = await this.program(params);
    const info = await lstat(path).catch(() => null);
    const isApp = this.deps.platform === "darwin" && info?.isDirectory() && path.endsWith(".app");
    if (!info || (!info.isFile() && !isApp)) throw new IpcError("not_found", "That program file doesn't exist.");
    await this.deps.engine.blockProgram(path).catch((error: unknown) => {
      throw new IpcError("failed", error instanceof Error ? error.message : String(error));
    });
    const status = await this.firewall();
    // Reported as blocked only once the system's own rule list shows it.
    if (!status.blocked.includes(path)) throw new IpcError("not_confirmed", "The system firewall didn't confirm the rule. The program may not be blocked.");
    this.deps.log("firewall", "info", `Blocked network access: ${path}`);
    return status;
  }

  async firewallUnblock(params: unknown): Promise<FirewallStatus> {
    const path = await this.program(params);
    await this.deps.engine.unblockProgram(path).catch((error: unknown) => {
      throw new IpcError("failed", error instanceof Error ? error.message : String(error));
    });
    const status = await this.firewall();
    if (status.blocked.includes(path)) throw new IpcError("not_confirmed", "The system firewall still lists the rule.");
    this.deps.log("firewall", "info", `Unblocked network access: ${path}`);
    return status;
  }
}
