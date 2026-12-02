/**
 * Scheduled scans and backups, run by whichever host is running (the classic
 * app's minute timer until now). Rules unchanged:
 * - the schedule starts counting the first time Qalaa runs, rather than
 *   scanning right after installation;
 * - silent mode postpones scheduled work, which then runs once it ends;
 * - a scan is recorded as run before it starts, so a crash or quit mid-scan
 *   doesn't repeat it in a loop;
 * - a backup is due only once folders and a destination are set.
 */
import { isDue, nextSlot } from "../engine/schedule";
import type { DesktopSettings } from "../engine/settings";

export interface ScheduleOutcome {
  kind: "scan" | "backup";
  ok: boolean;
  /** Scan totals, or the backup's file count. */
  scanned?: number;
  threats?: number;
  files?: number;
  error?: string;
}

export interface ScheduleDeps {
  settings: () => DesktopSettings;
  save: (changes: Partial<DesktopSettings>) => Promise<void>;
  silent: () => boolean;
  scanning: () => boolean;
  scan: (kind: DesktopSettings["scheduledScanKind"]) => Promise<{ scanned: number; malicious: number; suspicious: number }>;
  backupRunning: () => boolean;
  backup: () => Promise<{ files: number }>;
  emit: (event: "schedule.ran", payload: ScheduleOutcome) => void;
  now?: () => Date;
}

export class ScheduleService {
  private timer: NodeJS.Timeout | null = null;
  private readonly now: () => Date;

  constructor(private readonly deps: ScheduleDeps) {
    this.now = deps.now ?? (() => new Date());
  }

  next(): { scan: string | null; backup: string | null } {
    const s = this.deps.settings();
    const now = this.now();
    return {
      scan: nextSlot(s.scanSchedule, now)?.toISOString() ?? null,
      backup: s.backupFolders.length && s.backupDestination ? (nextSlot(s.backupSchedule, now)?.toISOString() ?? null) : null,
    };
  }

  /** One look at the clock; returns what it started (for tests). */
  async tick(): Promise<Promise<ScheduleOutcome>[]> {
    const now = this.now();
    let s = this.deps.settings();
    if (s.lastScheduledScan === null) {
      await this.deps.save({ lastScheduledScan: now.toISOString() });
      s = this.deps.settings();
    }
    if (this.deps.silent()) return [];
    const started: Promise<ScheduleOutcome>[] = [];
    if (!this.deps.scanning() && isDue(s.scanSchedule, s.lastScheduledScan, now)) {
      await this.deps.save({ lastScheduledScan: now.toISOString() });
      started.push(
        this.deps.scan(s.scheduledScanKind).then(
          (t): ScheduleOutcome => ({ kind: "scan", ok: true, scanned: t.scanned, threats: t.malicious + t.suspicious }),
          (error: unknown): ScheduleOutcome => ({ kind: "scan", ok: false, error: error instanceof Error ? error.message : String(error) }),
        ),
      );
    }
    if (!this.deps.backupRunning() && s.backupDestination && s.backupFolders.length && isDue(s.backupSchedule, s.lastBackup?.at ?? null, now)) {
      started.push(
        this.deps.backup().then(
          (b): ScheduleOutcome => ({ kind: "backup", ok: true, files: b.files }),
          (error: unknown): ScheduleOutcome => ({ kind: "backup", ok: false, error: error instanceof Error ? error.message : String(error) }),
        ),
      );
    }
    for (const run of started) void run.then((outcome) => this.deps.emit("schedule.ran", outcome));
    return started;
  }

  start(everyMs = 60_000): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.tick().catch(() => undefined), everyMs);
    this.timer.unref();
    setTimeout(() => void this.tick().catch(() => undefined), 15_000).unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }
}
