/**
 * The system monitor and process explorer for any interface over qalaa-ipc
 * (until now only the Electron window). Engines unchanged: engine/monitor.ts
 * (live readings, connections, services, system log), engine/explorer.ts
 * (processes, file hashes and signatures) and engine/telemetry.ts (the local
 * SQLite history and Qalaa's own security log).
 *
 * What this service adds:
 * - Live sampling runs only while a client holds a lease (`monitor.start`,
 *   renewed while the Monitor page is open); a client that goes away without
 *   saying so stops costing anything once its lease runs out.
 * - One reading a minute goes into the local history whichever host runs, as
 *   the classic app did; two hosts writing the same minute replace each other.
 * - A value the system won't give is `null` (unavailable), never 0. A whole
 *   list the system can't produce is `available: false`, not an empty list.
 * - Ending, suspending or resuming a process is refused unless the process is
 *   in the list the client was shown, still has the same name and program, is
 *   not part of the operating system or Qalaa itself. Changing a service goes
 *   through the system's own administrator prompt. authorize.ts additionally
 *   requires a verified caller for all three.
 */
import type * as explorerEngine from "../engine/explorer";
import type * as monitorEngine from "../engine/monitor";
import type { HistoryPoint, SecurityEvent, Telemetry } from "../engine/telemetry";
import { IpcError } from "./protocol";

export const SAMPLE_MS = 2000;
export const LEASE_MS = 60_000;
export const LIVE_HISTORY = 90;

/** Processes that belong to the operating system: ending or freezing them can crash or lock the computer. */
const PROTECTED = new Set(
  [
    "systemd", "init", "kthreadd", "dbus-daemon", "dbus-broker", "systemd-journald", "systemd-logind", "polkitd", "xorg", "gnome-shell", "kwin_wayland", "kwin_x11",
    "launchd", "kernel_task", "windowserver", "loginwindow",
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe", "fontdrvhost.exe", "memory compression",
  ].map((n) => n.toLowerCase()),
);

export type ProcessAction = explorerEngine.ProcessAction;

export interface MonitorEngine {
  sample: (withGpu: boolean) => Promise<monitorEngine.Snapshot>;
  connections: () => Promise<monitorEngine.Connection[] | null>;
  services: () => Promise<monitorEngine.Service[] | null>;
  serviceDetails: (name: string) => Promise<monitorEngine.ServiceDetails | null>;
  controlService: (name: string, action: "start" | "stop" | "restart") => Promise<void>;
  setServiceStartup: (name: string, enabled: boolean) => Promise<void>;
  recentEvents: (minutes: number) => Promise<monitorEngine.LogEvent[] | null>;
  securityEvents: (minutes: number) => Promise<{ events: monitorEngine.LogEvent[] | null; note: string | null }>;
  followJournal: (onEvent: (event: monitorEngine.LogEvent) => void) => () => void;
  processes: () => Promise<explorerEngine.ProcessInfo[] | null>;
  sha256: (path: string) => Promise<string>;
  signature: (path: string) => Promise<explorerEngine.SignatureInfo>;
  controlProcess: (pid: number, action: ProcessAction) => Promise<void>;
}

export interface MonitorDeps {
  platform: NodeJS.Platform;
  engine: MonitorEngine;
  telemetry: Telemetry | null;
  /** This service's process and its parent: never offered for ending. */
  selfPids: number[];
  emit: (event: "monitor.sample" | "monitor.event", payload: unknown) => void;
  now?: () => number;
}

export interface MonitorStatus {
  platform: NodeJS.Platform;
  sampling: boolean;
  /** Live readings, oldest first, at most the last three minutes. */
  live: monitorEngine.Snapshot[];
  /** Whether the local history database could be opened. */
  historyAvailable: boolean;
  supports: {
    suspend: boolean;
    serviceControl: boolean;
    serviceStartup: boolean;
    liveLog: boolean;
  };
}

export interface Listing<T> {
  /** False when the system couldn't produce this list (unsupported or refused), as opposed to an empty one. */
  available: boolean;
  items: T[];
  checkedAt: string;
  note?: string | null;
}

export interface ProcessRow extends explorerEngine.ProcessInfo {
  /** Part of the operating system or Qalaa: no end/suspend buttons. */
  protected: boolean;
}

const SERVICE_ACTIONS = new Set(["start", "stop", "restart"]);
const PROCESS_ACTIONS = new Set(["end", "suspend", "resume"]);

function int(params: unknown, key: string): number {
  const value = (params as Record<string, unknown> | undefined)?.[key];
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) throw new IpcError("bad_params", `Expected a whole number for "${key}".`);
  return value;
}

function text(params: unknown, key: string, max = 200): string {
  const value = (params as Record<string, unknown> | undefined)?.[key];
  if (typeof value !== "string" || !value || value.length > max || value.includes("\0")) throw new IpcError("bad_params", `Expected "${key}".`);
  return value;
}

function clamp(params: unknown, key: string, min: number, max: number, fallback: number): number {
  const value = Number((params as Record<string, unknown> | undefined)?.[key]);
  return Number.isFinite(value) ? Math.min(max, Math.max(min, Math.round(value))) : fallback;
}

export class MonitorService {
  private live: monitorEngine.Snapshot[] = [];
  private timer: NodeJS.Timeout | null = null;
  private leaseUntil = 0;
  private ticks = 0;
  private stopJournal: (() => void) | null = null;
  private recorder: NodeJS.Timeout | null = null;
  private pruner: NodeJS.Timeout | null = null;
  /** The last list shown, by PID: actions are only taken on these. */
  private shown = new Map<number, { name: string; path: string | null }>();
  private readonly now: () => number;

  constructor(private readonly deps: MonitorDeps) {
    this.now = deps.now ?? Date.now;
  }

  status(): MonitorStatus {
    const p = this.deps.platform;
    return {
      platform: p,
      sampling: this.timer !== null,
      live: this.live,
      historyAvailable: this.deps.telemetry !== null,
      supports: {
        suspend: p !== "win32",
        serviceControl: p === "linux" || p === "win32",
        serviceStartup: p === "linux" || p === "win32",
        liveLog: p === "linux",
      },
    };
  }

  /** Starts live readings, or extends the lease of a client already watching. */
  start(): MonitorStatus {
    this.leaseUntil = this.now() + LEASE_MS;
    if (!this.timer) {
      void this.tick();
      this.timer = setInterval(() => void this.tick(), SAMPLE_MS);
      this.timer.unref?.();
      this.stopJournal = this.deps.engine.followJournal((event) => this.deps.emit("monitor.event", event));
    }
    return this.status();
  }

  stop(): MonitorStatus {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    this.leaseUntil = 0;
    this.stopJournal?.();
    this.stopJournal = null;
    return this.status();
  }

  /** One live reading (exposed for tests). */
  async tick(): Promise<monitorEngine.Snapshot | null> {
    if (this.timer && this.now() > this.leaseUntil) {
      this.stop();
      return null;
    }
    // GPU tools are slower to ask; every other reading is enough, and the last one is carried over.
    const snapshot = await this.deps.engine.sample(this.ticks++ % 2 === 0).catch(() => null);
    if (!snapshot) return null;
    if (!snapshot.gpus.length && this.live.length) snapshot.gpus = this.live[this.live.length - 1]!.gpus;
    this.live = [...this.live.slice(-(LIVE_HISTORY - 1)), snapshot];
    this.deps.emit("monitor.sample", snapshot);
    return snapshot;
  }

  /** One reading a minute into the local history, independent of the Monitor page. */
  startRecording(sampler: (withGpu: boolean) => Promise<monitorEngine.Snapshot>): void {
    if (this.recorder || !this.deps.telemetry) return;
    const record = async () => {
      const s = await sampler(false).catch(() => null);
      if (!s) return;
      try {
        this.deps.telemetry?.record({
          cpu: s.cpu.total,
          memory: s.memory.total ? (s.memory.used / s.memory.total) * 100 : 0,
          rx: s.network?.rxPerSec ?? 0,
          tx: s.network?.txPerSec ?? 0,
          read: s.disk?.readPerSec ?? 0,
          write: s.disk?.writePerSec ?? 0,
        });
      } catch {
        // disk full or database busy: skip this minute
      }
    };
    void record();
    this.recorder = setInterval(() => void record(), 60_000);
    this.recorder.unref?.();
    this.pruner = setInterval(() => this.deps.telemetry?.prune(), 6 * 3600_000);
    this.pruner.unref?.();
  }

  stopRecording(): void {
    if (this.recorder) clearInterval(this.recorder);
    if (this.pruner) clearInterval(this.pruner);
    this.recorder = null;
    this.pruner = null;
  }

  /** Qalaa's own security log; never breaks the action it records. */
  log(kind: string, level: SecurityEvent["level"], message: string): void {
    try {
      this.deps.telemetry?.log(kind, level, message);
    } catch {
      // the log must never break the action it records
    }
  }

  history(params?: unknown): { available: boolean; hours: number; points: HistoryPoint[] } {
    const hours = clamp(params, "hours", 1, 168, 24);
    if (!this.deps.telemetry) return { available: false, hours, points: [] };
    return { available: true, hours, points: this.deps.telemetry.history(hours, 144, this.now()) };
  }

  securityLog(params?: unknown): { available: boolean; events: SecurityEvent[] } {
    const limit = clamp(params, "limit", 1, 1000, 300);
    if (!this.deps.telemetry) return { available: false, events: [] };
    return { available: true, events: this.deps.telemetry.events(limit) };
  }

  private listing<T>(items: T[] | null, note: string | null = null): Listing<T> {
    return { available: items !== null, items: items ?? [], checkedAt: new Date(this.now()).toISOString(), note };
  }

  async connections(): Promise<Listing<monitorEngine.Connection>> {
    return this.listing(await this.deps.engine.connections().catch(() => null));
  }

  async services(): Promise<Listing<monitorEngine.Service>> {
    return this.listing(await this.deps.engine.services().catch(() => null));
  }

  async serviceDetails(params: unknown): Promise<monitorEngine.ServiceDetails> {
    const details = await this.deps.engine.serviceDetails(text(params, "name")).catch(() => null);
    if (!details) throw new IpcError("not_found", "Details for that service aren't available.");
    return details;
  }

  async serviceControl(params: unknown): Promise<Listing<monitorEngine.Service>> {
    const name = text(params, "name");
    const action = (params as { action?: unknown }).action;
    if (typeof action !== "string" || !SERVICE_ACTIONS.has(action)) throw new IpcError("bad_params", "Unknown action.");
    if (!this.status().supports.serviceControl) throw new IpcError("unsupported", "Managing services from Qalaa isn't supported on this system.");
    await this.deps.engine.controlService(name, action as "start" | "stop" | "restart").catch((error: unknown) => {
      throw new IpcError("failed", error instanceof Error ? error.message : String(error));
    });
    this.log("service", "warning", `Service ${name}: ${action}`);
    return this.services();
  }

  async serviceStartup(params: unknown): Promise<Listing<monitorEngine.Service>> {
    const name = text(params, "name");
    const enabled = (params as { enabled?: unknown }).enabled;
    if (typeof enabled !== "boolean") throw new IpcError("bad_params", 'Expected "enabled": true or false.');
    if (!this.status().supports.serviceStartup) throw new IpcError("unsupported", "Changing services from Qalaa isn't supported on this system.");
    await this.deps.engine.setServiceStartup(name, enabled).catch((error: unknown) => {
      throw new IpcError("failed", error instanceof Error ? error.message : String(error));
    });
    this.log("service", "warning", `${enabled ? "Enabled" : "Disabled"} service ${name}`);
    return this.services();
  }

  async events(params?: unknown): Promise<Listing<monitorEngine.LogEvent>> {
    return this.listing(await this.deps.engine.recentEvents(clamp(params, "minutes", 5, 24 * 60, 60)).catch(() => null));
  }

  async securityEvents(params?: unknown): Promise<Listing<monitorEngine.LogEvent>> {
    const result = await this.deps.engine.securityEvents(clamp(params, "minutes", 5, 7 * 24 * 60, 24 * 60)).catch(() => ({ events: null, note: null }));
    return this.listing(result.events, result.note);
  }

  private isProtected(p: explorerEngine.ProcessInfo): boolean {
    if (p.pid <= 4 || this.deps.selfPids.includes(p.pid)) return true;
    if (PROTECTED.has(p.name.toLowerCase())) return true;
    // Linux kernel threads: children of kthreadd, with no program file.
    return this.deps.platform === "linux" && p.ppid === 2 && p.path === null;
  }

  async processes(): Promise<Listing<ProcessRow>> {
    const list = await this.deps.engine.processes().catch(() => null);
    if (list) this.shown = new Map(list.map((p) => [p.pid, { name: p.name, path: p.path }]));
    return this.listing(list?.map((p) => ({ ...p, protected: this.isProtected(p) })) ?? null);
  }

  /** A listed process's program: its SHA-256 and signature. Only paths from the list, never a free-form one. */
  async inspect(params: unknown): Promise<{ pid: number; path: string; sha256: string | null; signature: explorerEngine.SignatureInfo }> {
    const pid = int(params, "pid");
    const path = this.shown.get(pid)?.path;
    if (!path) throw new IpcError("not_found", "That process isn't in the list, or its program file isn't known.");
    const [sha256, signature] = await Promise.all([this.deps.engine.sha256(path).catch(() => null), this.deps.engine.signature(path)]);
    return { pid, path, sha256, signature };
  }

  async processControl(params: unknown): Promise<Listing<ProcessRow>> {
    const pid = int(params, "pid");
    const name = text(params, "name", 300);
    const action = (params as { action?: unknown }).action;
    if (typeof action !== "string" || !PROCESS_ACTIONS.has(action)) throw new IpcError("bad_params", "Unknown action.");
    if (action !== "end" && !this.status().supports.suspend) throw new IpcError("unsupported", "Suspending processes isn't supported on this system.");
    const shown = this.shown.get(pid);
    if (!shown || shown.name !== name) throw new IpcError("not_found", "Refresh the process list first: that process isn't in it.");
    // The PID may have been reused since the list was shown: look again.
    const current = (await this.deps.engine.processes().catch(() => null))?.find((p) => p.pid === pid);
    if (!current || current.name !== shown.name || current.path !== shown.path) {
      this.shown.delete(pid);
      throw new IpcError("changed", "That process has ended or been replaced. Refresh the list.");
    }
    if (this.isProtected(current)) throw new IpcError("not_allowed", "That process is part of the operating system or Qalaa, so it can't be changed here.");
    await this.deps.engine.controlProcess(pid, action as ProcessAction).catch((error: unknown) => {
      const code = (error as { code?: string }).code;
      throw new IpcError(code === "EPERM" ? "not_allowed" : code === "ESRCH" ? "changed" : "failed", code === "EPERM" ? "That process belongs to another user or to the system." : error instanceof Error ? error.message : String(error));
    });
    const verb = action === "end" ? "Ended" : action === "suspend" ? "Suspended" : "Resumed";
    this.log("process", "warning", `${verb} ${name.slice(0, 80)} (PID ${pid})`);
    return this.processes();
  }
}
