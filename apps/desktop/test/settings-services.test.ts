/**
 * The Settings view's services (core/settings-service.ts, account-service.ts,
 * backup-service.ts, schedule-service.ts, update-service.ts), shared by the
 * background service and the classic window. Backups use the real engine on
 * temporary folders, so encryption, listing, checking and restoring are
 * exercised end to end; the account and update servers are stand-ins.
 */
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { AccountService } from "../src/core/account-service";
import { needsVerifiedCaller } from "../src/core/authorize";
import { BackupService } from "../src/core/backup-service";
import type { Keychain } from "../src/core/keychain";
import { ScheduleService } from "../src/core/schedule-service";
import { SettingsService, WEB_PAGES, webLinks } from "../src/core/settings-service";
import { UpdateService, manifestName, manifestUpdater } from "../src/core/update-service";
import { AccountLinkError, type LinkedAccount } from "../src/engine/account";
import { createBackup, pruneBackups, readBackup } from "../src/engine/backup";
import { type DesktopSettings, defaultSettings } from "../src/engine/settings";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

async function temp(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-settings-"));
  folders.push(dir);
  return dir;
}

function store(initial: Partial<DesktopSettings> = {}) {
  let settings: DesktopSettings = { ...defaultSettings("/tmp/Downloads", [], "test"), ...initial };
  const saved: Partial<DesktopSettings>[] = [];
  return {
    settings: () => settings,
    save: async (changes: Partial<DesktopSettings>) => {
      saved.push(changes);
      settings = { ...settings, ...changes };
    },
    saved,
  };
}

function memoryKeychain(available = true): Keychain & { map: Map<string, string> } {
  const map = new Map<string, string>();
  return {
    map,
    available: async () => available,
    get: async (n) => map.get(n) ?? null,
    set: async (n, s) => {
      if (!available) throw new Error("no keyring");
      map.set(n, s);
    },
    remove: async (n) => void map.delete(n),
  };
}

describe("settings service", () => {
  it("every web link points at a page that exists in apps/web", () => {
    const app = resolve(__dirname, "../../web/src/app");
    for (const path of Object.values(WEB_PAGES)) {
      const page = [join(app, `.${path}`, "page.tsx"), join(app, "(site)", `.${path}`, "page.tsx")].some((f) => existsSync(f));
      expect(page, path).toBe(true);
    }
  });

  it("offers dashboard links over https only", () => {
    expect(webLinks("https://qalaa.example/")).toEqual({
      vault: "https://qalaa.example/dashboard/passwords",
      groups: "https://qalaa.example/dashboard/groups",
      breaches: "https://qalaa.example/dashboard/breach",
      download: "https://qalaa.example/download",
    });
    expect(webLinks("http://qalaa.example")).toBeNull();
    expect(webLinks("not a url")).toBeNull();
  });

  it("saves accepted changes and tells the host", async () => {
    const s = store();
    const changed: Partial<DesktopSettings>[] = [];
    const service = new SettingsService({ version: "1.2.3", platform: "linux", settings: s.settings, save: s.save, changed: (c) => changed.push(c), now: () => new Date(2026, 0, 5, 9) });
    const view = await service.update({ theme: "dark", language: "ar", scanSchedule: { frequency: "daily", day: 0, hour: 10 } });
    expect(view.theme).toBe("dark");
    expect(view.language).toBe("ar");
    expect(view.nextScan).toBe(new Date(2026, 0, 5, 10).toISOString());
    expect(view.nextBackup).toBeNull(); // no folders or destination yet
    expect(changed).toHaveLength(1);
  });

  it("refuses unknown keys and values it can't use, saving nothing", async () => {
    const s = store();
    const service = new SettingsService({ version: "1", platform: "linux", settings: s.settings, save: s.save });
    await expect(service.update({ backupFolders: ["/"] })).rejects.toMatchObject({ code: "not_allowed" });
    await expect(service.update({ theme: "purple" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.update({ backupKeep: 0 })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.update({ theme: "dark", scanSchedule: { frequency: "hourly" } })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.update({})).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.update(null)).rejects.toMatchObject({ code: "bad_params" });
    expect(s.saved).toEqual([]);
  });

  it("protective preferences need a verified caller; look-and-feel doesn't", () => {
    expect(needsVerifiedCaller("settings.update", { theme: "dark", language: "en" })).toBe(false);
    expect(needsVerifiedCaller("settings.update", { scanSchedule: { frequency: "off", day: 0, hour: 0 } })).toBe(false);
    for (const key of ["serverUrl", "cloudLookup", "useClamav", "allowRemote", "autoUpdate"]) {
      expect(needsVerifiedCaller("settings.update", { theme: "dark", [key]: true }), key).toBe(true);
    }
    expect(needsVerifiedCaller("settings.update", null)).toBe(true);
    for (const method of ["account.link", "account.unlink", "backup.set_destination", "backup.set_password", "backup.restore"]) {
      expect(needsVerifiedCaller(method, {}), method).toBe(true);
    }
    for (const method of ["settings.get", "account.get", "updates.get", "updates.check", "backup.get", "backup.run", "backup.verify"]) {
      expect(needsVerifiedCaller(method, {}), method).toBe(false);
    }
  });
});

describe("account service", () => {
  const linked: LinkedAccount = { server: "https://qalaa.example", deviceId: "d1", token: "secret-token", email: "person@example.com" } as LinkedAccount;

  function make(register: (code: string) => Promise<LinkedAccount>, unlinkRemote: () => Promise<void> = async () => undefined) {
    let saved: LinkedAccount | null | undefined;
    let allowRemote = true;
    const events: string[] = [];
    const service = new AccountService({
      load: async () => null,
      save: async (a) => void (saved = a),
      register,
      unlinkRemote,
      allowRemote: () => allowRemote,
      disallowRemote: async () => void (allowRemote = false),
      linked: () => events.push("linked"),
      unlinked: async () => void events.push("unlinked"),
    });
    return { service, events, saved: () => saved, allowRemote: () => allowRemote };
  }

  it("links with a code, never showing the token", async () => {
    const m = make(async (code) => (code === "ABCD-1234" ? linked : Promise.reject(new Error("wrong"))));
    const status = await m.service.link({ code: " ABCD-1234 " });
    expect(status).toMatchObject({ linked: true, email: "person@example.com", server: "https://qalaa.example", remoteAgent: false });
    expect(JSON.stringify(status)).not.toContain("secret-token");
    expect(m.saved()).toEqual(linked);
    expect(m.events).toEqual(["linked"]);
    await expect(m.service.link({ code: "ABCD-1234" })).rejects.toMatchObject({ code: "already_linked" });
  });

  it("checks the code's shape and maps the server's answers", async () => {
    const bad = make(async () => {
      throw new AccountLinkError("That code has expired.", 404);
    });
    await expect(bad.service.link({ code: "x" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(bad.service.link({ code: "abc def" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(bad.service.link({ code: "ABCD-1234" })).rejects.toMatchObject({ code: "bad_code" });
    const down = make(async () => {
      throw new TypeError("fetch failed");
    });
    await expect(down.service.link({ code: "ABCD-1234" })).rejects.toMatchObject({ code: "unreachable" });
    const refused = make(async () => {
      throw new AccountLinkError("Server error", 500);
    });
    await expect(refused.service.link({ code: "ABCD-1234" })).rejects.toMatchObject({ code: "failed" });
    expect(bad.service.status().linked).toBe(false);
  });

  it("refuses a second link while one is under way", async () => {
    let finish: (a: LinkedAccount) => void = () => {};
    const m = make(() => new Promise((r) => (finish = r)));
    const first = m.service.link({ code: "ABCD-1234" });
    await expect(m.service.link({ code: "ABCD-1234" })).rejects.toMatchObject({ code: "busy" });
    finish(linked);
    await expect(first).resolves.toMatchObject({ linked: true });
  });

  it("unlinks even when the server can't be reached, and turns remote scans off", async () => {
    const m = make(
      async () => linked,
      async () => {
        throw new Error("offline");
      },
    );
    await m.service.link({ code: "ABCD-1234" });
    const status = await m.service.unlink();
    expect(status).toMatchObject({ linked: false, email: null, allowRemote: false });
    expect(m.saved()).toBeNull();
    expect(m.events).toEqual(["linked", "unlinked"]);
    // A second unlink changes nothing.
    await m.service.unlink();
    expect(m.events).toEqual(["linked", "unlinked"]);
  });
});

describe("backup service", () => {
  async function setup(keychain = memoryKeychain()) {
    const dir = await temp();
    const source = join(dir, "Documents");
    const destination = join(dir, "Backups");
    await mkdir(join(source, "sub"), { recursive: true });
    await writeFile(join(source, "a.txt"), "first file");
    await writeFile(join(source, "sub", "b.txt"), "second file");
    const s = store();
    const events: unknown[] = [];
    const service = new BackupService({
      platform: "linux",
      settings: s.settings,
      save: s.save,
      keychain,
      create: (f, d, p, on) => createBackup(f, d, p, on),
      prune: pruneBackups,
      read: (f, p, t, on) => readBackup(f, p, t, on),
      emit: (_e, payload) => events.push(payload),
    });
    await service.load();
    return { dir, source, destination, s, service, events, keychain };
  }

  it("backs up, lists, checks and restores into an empty folder only", async () => {
    const t = await setup();
    await t.service.addFolder({ path: t.source });
    await t.service.setDestination({ path: t.destination });
    await expect(t.service.run()).rejects.toMatchObject({ code: "no_password" });
    let status = await t.service.setPassword({ password: "correct horse battery" });
    expect(status).toMatchObject({ hasPassword: true, keychain: true });
    expect(t.keychain.map.get("backup-password")).toBe("correct horse battery");
    expect(JSON.stringify(status)).not.toContain("correct horse");

    const summary = await t.service.run();
    expect(summary.files).toBe(2);
    expect(t.events.at(-1)).toBeNull(); // progress cleared when done
    status = await t.service.status();
    expect(status.backups).toHaveLength(1);
    expect(status.lastBackup?.files).toBe(2);
    expect(status.lastError).toBeNull();
    const file = status.backups[0]!.name;

    await expect(t.service.verify({ file, password: "wrong password!" })).rejects.toMatchObject({ code: "failed" });
    await expect(t.service.verify({ file, password: "correct horse battery" })).resolves.toMatchObject({ files: 2, file });

    const target = join(t.dir, "Restored");
    const restored = await t.service.restore({ file, password: "correct horse battery", target });
    expect(restored).toMatchObject({ files: 2, restoredTo: target });
    // Each backed-up folder comes back under its own name.
    expect(await readFile(join(target, "Documents", "sub", "b.txt"), "utf8")).toBe("second file");
    // Restoring again into the now non-empty folder is refused: nothing is overwritten.
    await expect(t.service.restore({ file, password: "correct horse battery", target })).rejects.toMatchObject({ code: "failed" });
  });

  it("opens only backups listed in the destination, by name", async () => {
    const t = await setup();
    await t.service.setDestination({ path: t.destination });
    await mkdir(t.destination, { recursive: true });
    for (const file of ["../secret.sbk", "/etc/passwd", "Qalaa-backup-20260101-000000.sbk/../x", "notes.txt"]) {
      await expect(t.service.verify({ file, password: "whatever123" }), file).rejects.toMatchObject({ code: "bad_params" });
    }
    await expect(t.service.verify({ file: "Qalaa-backup-20260101-000000.sbk", password: "whatever123" })).rejects.toMatchObject({ code: "not_found" });
  });

  it("checks typed paths: absolute, existing, and never nesting the destination", async () => {
    const t = await setup();
    await expect(t.service.addFolder({ path: "Documents" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(t.service.addFolder({ path: join(t.dir, "missing") })).rejects.toMatchObject({ code: "not_found" });
    await expect(t.service.addFolder({ path: join(t.source, "a.txt") })).rejects.toMatchObject({ code: "not_found" });
    await expect(t.service.addFolder({ path: "/tmp/x\0y" })).rejects.toMatchObject({ code: "bad_params" });
    await t.service.addFolder({ path: t.source });
    await expect(t.service.setDestination({ path: join(t.source, "sub") })).rejects.toMatchObject({ code: "not_allowed" });
    await expect(t.service.setDestination({ path: join(t.source, "a.txt") })).rejects.toMatchObject({ code: "bad_params" });
    await t.service.removeFolder({ path: t.source });
    await t.service.setDestination({ path: join(t.source, "sub") });
    await expect(t.service.addFolder({ path: t.source })).rejects.toMatchObject({ code: "not_allowed" });
    expect(t.s.settings().backupFolders).toEqual([]);
  });

  it("keeps the password for this session only where there is no keychain, and clears it", async () => {
    const t = await setup(memoryKeychain(false));
    await expect(t.service.setPassword({ password: "short" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(t.service.setPassword({ password: "line one\nline two" })).rejects.toMatchObject({ code: "bad_params" });
    expect(await t.service.setPassword({ password: "a long enough password" })).toMatchObject({ hasPassword: true, keychain: false });
    expect(t.keychain.map.size).toBe(0);
    expect(await t.service.adoptPassword("another long password")).toBe(false); // one is already set
    expect(await t.service.setPassword({ password: null })).toMatchObject({ hasPassword: false });
    expect(await t.service.adoptPassword("another long password")).toBe(true);
  });

  it("runs one backup at a time and records a failure", async () => {
    const t = await setup();
    await t.service.addFolder({ path: t.source });
    await t.service.setDestination({ path: t.destination });
    await t.service.setPassword({ password: "correct horse battery" });
    const first = t.service.run();
    expect(t.service.isRunning()).toBe(true);
    await expect(t.service.run()).rejects.toMatchObject({ code: "busy" });
    await first;
    expect(t.service.isRunning()).toBe(false);
    // The destination became a file: the backup can't be written, and the failure is kept for the view.
    await rm(t.destination, { recursive: true });
    await writeFile(t.destination, "not a folder");
    await expect(t.service.run()).rejects.toBeTruthy();
    expect((await t.service.status()).lastError).toBeTruthy();
  });
});

describe("schedule service", () => {
  function make(initial: Partial<DesktopSettings>, now: Date, options: { silent?: boolean; scanning?: boolean } = {}) {
    const s = store(initial);
    const ran: string[] = [];
    const emitted: unknown[] = [];
    const service = new ScheduleService({
      settings: s.settings,
      save: s.save,
      silent: () => options.silent ?? false,
      scanning: () => options.scanning ?? false,
      scan: async (kind) => {
        ran.push(`scan:${kind}`);
        return { scanned: 10, malicious: 1, suspicious: 1 };
      },
      backupRunning: () => false,
      backup: async () => {
        ran.push("backup");
        return { files: 3 };
      },
      emit: (_e, outcome) => emitted.push(outcome),
      now: () => now,
    });
    return { s, service, ran, emitted };
  }

  const monday = new Date(2026, 0, 5, 13); // a Monday, 13:00 local
  const daily = { frequency: "daily" as const, day: 0, hour: 12 };

  it("starts counting the first time it runs instead of scanning at once", async () => {
    const m = make({ scanSchedule: daily, lastScheduledScan: null }, monday);
    expect(await m.service.tick()).toEqual([]);
    expect(m.s.settings().lastScheduledScan).toBe(monday.toISOString());
  });

  it("runs a due scan once, recording it before it starts", async () => {
    const m = make({ scanSchedule: daily, scheduledScanKind: "full", lastScheduledScan: new Date(2026, 0, 4, 13).toISOString() }, monday);
    const started = await m.service.tick();
    expect(m.s.settings().lastScheduledScan).toBe(monday.toISOString());
    expect(await Promise.all(started)).toEqual([{ kind: "scan", ok: true, scanned: 10, threats: 2 }]);
    expect(m.ran).toEqual(["scan:full"]);
    expect(await m.service.tick()).toEqual([]); // not again until the next slot
  });

  it("waits while silent or while another scan runs", async () => {
    const last = new Date(2026, 0, 4, 13).toISOString();
    expect(await make({ scanSchedule: daily, lastScheduledScan: last }, monday, { silent: true }).service.tick()).toEqual([]);
    expect(await make({ scanSchedule: daily, lastScheduledScan: last }, monday, { scanning: true }).service.tick()).toEqual([]);
  });

  it("backs up only once folders and a destination are set", async () => {
    const base = { backupSchedule: daily, lastScheduledScan: monday.toISOString(), lastBackup: null };
    const none = make(base, monday);
    expect(await none.service.tick()).toEqual([]);
    expect(none.service.next().backup).toBeNull();
    const ready = make({ ...base, backupFolders: ["/home/x/Documents"], backupDestination: "/media/backup" }, monday);
    expect(ready.service.next().backup).toBe(new Date(2026, 0, 6, 12).toISOString());
    const outcomes = await Promise.all(await ready.service.tick());
    expect(outcomes).toEqual([{ kind: "backup", ok: true, files: 3 }]);
    await new Promise((r) => setImmediate(r));
    expect(ready.emitted).toEqual(outcomes);
  });
});

describe("update service", () => {
  it("names the release manifest for each system", () => {
    expect(manifestName("win32")).toBe("latest.yml");
    expect(manifestName("darwin")).toBe("latest-mac.yml");
    expect(manifestName("linux")).toBe("latest-linux.yml");
  });

  function fetcher(body: string, status = 200): { fetch: typeof fetch; urls: string[] } {
    const urls: string[] = [];
    return { urls, fetch: (async (url: string) => (urls.push(String(url)), new Response(body, { status }))) as unknown as typeof fetch };
  }

  it("the background service only reports a newer version; it never installs", async () => {
    const f = fetcher("version: 2.0.0\nfiles: []\n");
    const updater = manifestUpdater({ platform: "linux", version: "1.0.0", serverUrl: () => "https://qalaa.example/", development: false, fetcher: f.fetch });
    const service = new UpdateService({ version: "1.0.0", updater, autoUpdate: () => true });
    const status = await service.check();
    expect(f.urls).toEqual(["https://qalaa.example/downloads/desktop/latest-linux.yml"]);
    expect(status).toMatchObject({ update: { state: "manual", version: "2.0.0", reason: "download" }, installs: false, canInstall: false });
    await expect(service.install()).rejects.toMatchObject({ code: "not_ready" });
  });

  it("reports up to date, server errors, and never checks from a development copy", async () => {
    const same = manifestUpdater({ platform: "win32", version: "2.0.0", serverUrl: () => "https://q.example", development: false, fetcher: fetcher("version: 2.0.0\n").fetch, now: () => new Date("2026-01-01T00:00:00Z") });
    expect(await same.check()).toEqual({ state: "none", checkedAt: "2026-01-01T00:00:00.000Z" });
    const broken = manifestUpdater({ platform: "win32", version: "1.0.0", serverUrl: () => "https://q.example", development: false, fetcher: fetcher("", 503).fetch });
    expect(await broken.check()).toMatchObject({ state: "error" });
    const f = fetcher("version: 9.0.0\n");
    const dev = manifestUpdater({ platform: "linux", version: "dev", serverUrl: () => "https://q.example", development: true, fetcher: f.fetch });
    expect(await dev.check()).toMatchObject({ state: "manual", reason: "development" });
    expect(f.urls).toEqual([]);
  });

  it("installs only a verified update the host itself can install", async () => {
    let state: { state: "ready"; version: string } | { state: "idle" } = { state: "idle" };
    let installed = 0;
    const service = new UpdateService({
      version: "1.0.0",
      autoUpdate: () => false,
      updater: {
        state: () => state,
        check: async () => (state = { state: "ready", version: "1.1.0" }),
        install: async () => void installed++,
      },
    });
    await expect(service.install()).rejects.toMatchObject({ code: "not_ready" });
    expect(await service.check()).toMatchObject({ canInstall: true, installs: true });
    await service.install();
    expect(installed).toBe(1);
  });
});

/** The same file is decoded by the Rust client's tests (apps/desktop-native/crates/qalaa-ipc). */
const SETTINGS_FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/settings.json");

it("settings, account, update and backup replies match the fixture the Rust client decodes", async () => {
  const now = new Date("2026-11-30T09:00:00.000Z");
  const s = store({
    serverUrl: "https://qalaa.example",
    scanSchedule: { frequency: "weekly", day: 0, hour: 12 },
    backupSchedule: { frequency: "daily", day: 0, hour: 20 },
    backupFolders: ["/home/me/Documents"],
    backupDestination: "/media/me/backup",
    lastScheduledScan: "2026-11-29T12:00:00.000Z",
    lastBackup: { at: "2026-11-29T20:00:00.000Z", file: "/media/me/backup/Qalaa-backup-20261129-200000.sbk", files: 120, bytes: 52_428_800 },
  });
  const settings = new SettingsService({ version: "1.4.0", platform: "linux", settings: s.settings, save: s.save, now: () => now }).get();
  const account = new AccountService({
    load: async () => null,
    save: async () => undefined,
    register: async () => ({ server: "https://qalaa.example", deviceId: "d1", token: "never-shown", email: "me@example.com" }),
    unlinkRemote: async () => undefined,
    allowRemote: () => false,
    disallowRemote: async () => undefined,
  });
  const linked = await account.link({ code: "ABCD-1234" });
  const updates = new UpdateService({
    version: "1.4.0",
    autoUpdate: () => true,
    updater: { state: () => ({ state: "manual", version: "1.5.0", reason: "download" }), check: async () => ({ state: "idle" }) },
  }).status();
  const backup = {
    folders: ["/home/me/Documents"],
    destination: "/media/me/backup",
    hasPassword: true,
    keychain: true,
    running: true,
    progress: { files: 12, bytes: 4096, current: "Documents/report.pdf" },
    lastBackup: s.settings().lastBackup,
    lastError: null,
    keep: 5,
    backups: [{ name: "Qalaa-backup-20261129-200000.sbk", bytes: 52_430_000, modified: "2026-11-29T20:01:00.000Z" }],
  };
  // The next slots are in local time; pin them so the fixture doesn't depend on the time zone.
  expect(settings.nextScan && settings.nextBackup).toBeTruthy();
  const fixture = { settings: { ...settings, nextScan: "2026-12-06T12:00:00.000Z", nextBackup: "2026-11-30T20:00:00.000Z" }, account: linked, updates, backup };
  if (process.env.UPDATE_FIXTURES) await writeFile(SETTINGS_FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(SETTINGS_FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
