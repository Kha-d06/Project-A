/**
 * Preferences and schedules for any interface over qalaa-ipc (until now only
 * the Electron window could change them). Validation is engine/settings.ts's
 * sanitizeChanges, with one difference that matters over IPC: a key this
 * method doesn't take, or a value that fails validation, is refused with
 * `bad_params` rather than silently dropped, so a client never believes a
 * change was saved when it wasn't.
 *
 * Which changes need a caller the operating system has verified is decided in
 * authorize.ts: anything beyond look-and-feel (the server address, remote
 * scans, automatic updates, the scan engines) does.
 */
import { type DesktopSettings, sanitizeChanges } from "../engine/settings";
import { nextSlot } from "../engine/schedule";
import { IpcError } from "./protocol";
import { silentUntilFrom } from "../engine/protection";

/** What `settings.update` accepts. Everything else has its own method. */
export const PREFERENCE_KEYS = [
  "serverUrl",
  "cloudLookup",
  "useClamav",
  "language",
  "theme",
  "deviceName",
  "allowRemote",
  "autoUpdate",
  "scanSchedule",
  "scheduledScanKind",
  "backupSchedule",
  "backupKeep",
] as const;
export type PreferenceKey = (typeof PREFERENCE_KEYS)[number];

/** Look-and-feel and timing only: no effect on what is protected or where data goes. */
export const COSMETIC_KEYS: readonly PreferenceKey[] = ["language", "theme", "deviceName", "scanSchedule", "scheduledScanKind", "backupSchedule", "backupKeep"];

export interface SettingsView {
  version: string;
  platform: NodeJS.Platform;
  serverUrl: string;
  cloudLookup: boolean;
  useClamav: boolean;
  language: DesktopSettings["language"];
  theme: DesktopSettings["theme"];
  deviceName: string;
  allowRemote: boolean;
  autoUpdate: boolean;
  scanSchedule: DesktopSettings["scanSchedule"];
  scheduledScanKind: DesktopSettings["scheduledScanKind"];
  backupSchedule: DesktopSettings["backupSchedule"];
  backupKeep: number;
  /** When the next scheduled scan and backup are due (ISO), or null when off or not set up. */
  nextScan: string | null;
  nextBackup: string | null;
  lastScheduledScan: string | null;
  /** Links into the web dashboard for web-only features, or null when the server isn't https. */
  web: { vault: string; groups: string; breaches: string; download: string } | null;
}

export interface SettingsDeps {
  version: string;
  platform: NodeJS.Platform;
  settings: () => DesktopSettings;
  save: (changes: Partial<DesktopSettings>) => Promise<void>;
  /** Told after a change was saved (the host re-applies watching, theme and so on). */
  changed?: (changes: Partial<DesktopSettings>) => void;
  now?: () => Date;
}

/**
 * Pages of the web dashboard, as routed in apps/web/src/app/dashboard: the
 * vault (passwords/), family and business groups with screen-time rules and
 * compliance (groups/, components/dashboard/group-rules.tsx), and the breach
 * check (breach/), and the public download page ((site)/download/), where a
 * newer version is installed from when this host doesn't install it itself.
 * Only offered over https, so a sign-in never goes over plain
 * http. test/settings-service.test.ts checks each route exists.
 */
export const WEB_PAGES = { vault: "/dashboard/passwords", groups: "/dashboard/groups", breaches: "/dashboard/breach", download: "/download" } as const;

export function webLinks(serverUrl: string): SettingsView["web"] {
  try {
    const base = new URL(serverUrl);
    if (base.protocol !== "https:") return null;
    const at = (path: string) => new URL(path, base).toString();
    return { vault: at(WEB_PAGES.vault), groups: at(WEB_PAGES.groups), breaches: at(WEB_PAGES.breaches), download: at(WEB_PAGES.download) };
  } catch {
    return null;
  }
}

export class SettingsService {
  private readonly now: () => Date;

  constructor(private readonly deps: SettingsDeps) {
    this.now = deps.now ?? (() => new Date());
  }

  get(): SettingsView {
    const s = this.deps.settings();
    const now = this.now();
    const backupReady = s.backupFolders.length > 0 && Boolean(s.backupDestination);
    return {
      version: this.deps.version,
      platform: this.deps.platform,
      serverUrl: s.serverUrl,
      cloudLookup: s.cloudLookup,
      useClamav: s.useClamav,
      language: s.language,
      theme: s.theme,
      deviceName: s.deviceName,
      allowRemote: s.allowRemote,
      autoUpdate: s.autoUpdate,
      scanSchedule: s.scanSchedule,
      scheduledScanKind: s.scheduledScanKind,
      backupSchedule: s.backupSchedule,
      backupKeep: s.backupKeep,
      nextScan: nextSlot(s.scanSchedule, now)?.toISOString() ?? null,
      nextBackup: backupReady ? (nextSlot(s.backupSchedule, now)?.toISOString() ?? null) : null,
      lastScheduledScan: s.lastScheduledScan,
      web: webLinks(s.serverUrl),
    };
  }

  /**
   * Silent mode: postpones scheduled scans and backups, at most 24 hours.
   * `{ hours: 0 }` ends it. Starting it needs a verified caller (authorize.ts).
   */
  async silence(params: unknown): Promise<{ silentUntil: string | null }> {
    const hours = (params as { hours?: unknown } | undefined)?.hours;
    if (typeof hours !== "number" || !Number.isFinite(hours) || hours < 0 || hours > 24) throw new IpcError("bad_params", "Expected hours from 0 to 24.");
    const silentUntil = silentUntilFrom(hours, this.now().getTime());
    await this.deps.save({ silentUntil });
    this.deps.changed?.({ silentUntil });
    return { silentUntil };
  }

  async update(params: unknown): Promise<SettingsView> {
    if (!params || typeof params !== "object" || Array.isArray(params)) throw new IpcError("bad_params", "Expected an object of settings.");
    const input = params as Record<string, unknown>;
    const keys = Object.keys(input);
    if (!keys.length) throw new IpcError("bad_params", "No settings to change.");
    const unknown = keys.filter((k) => !(PREFERENCE_KEYS as readonly string[]).includes(k));
    if (unknown.length) throw new IpcError("not_allowed", `The setting "${unknown[0]!.slice(0, 40)}" can't be changed here.`);
    let changes: Partial<DesktopSettings>;
    try {
      changes = sanitizeChanges(input);
    } catch (error) {
      throw new IpcError("bad_params", error instanceof Error ? error.message : String(error));
    }
    // sanitizeChanges drops what it can't accept; over IPC that's an error, not a silent no-op.
    const dropped = keys.filter((k) => !(k in changes));
    if (dropped.length) throw new IpcError("bad_params", `"${dropped[0]}" has a value that can't be used.`);
    await this.deps.save(changes);
    this.deps.changed?.(changes);
    return this.get();
  }
}
