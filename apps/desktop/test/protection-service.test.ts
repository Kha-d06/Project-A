import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import { createHandlers } from "../src/core/handlers";
import { type ProtectionDeps, type ProtectionSettings, ProtectionService } from "../src/core/protection-service";
import { createDaemonHost } from "../src/daemon";
import { EICAR } from "../src/engine/rules";
import type { ScanResult } from "../src/engine/types";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

const clean = (path: string) => ({ path, name: path, size: 1, sha256: null, verdict: "no_known_threat", findings: [], engines: [], scannedAt: "2026-11-25T12:00:00Z" }) as unknown as ScanResult;

type Hooks = Parameters<ProtectionDeps["onAccess"]["startResponder"]>[0];

function fakes(overrides: Partial<ProtectionDeps> = {}, start: Partial<ProtectionSettings> = {}) {
  let settings: ProtectionSettings = { scanRemovable: false, watchSystemChanges: false, autoQuarantine: false, watchEnabled: true, watchFolders: ["/home/me/Downloads"], ransomwareWatch: true, ransomwareDecoys: true, protectedFolders: ["/home/me/Documents"], onAccessScan: false, ...start };
  const calls: string[] = [];
  const events: { event: string; payload: unknown }[] = [];
  let hooks: Hooks | null = null;
  let decoyStore: Record<string, string> = {};
  const deps: ProtectionDeps = {
    platform: "linux",
    settings: () => settings,
    saveSettings: async (changes) => {
      settings = { ...settings, ...changes };
      calls.push(`save ${JSON.stringify(changes)}`);
    },
    scanAutomatic: async (path) => calls.push(`auto ${path}`),
    scanFile: async (path) => clean(path),
    isExcluded: (path) => path.includes("/excluded/"),
    emit: (event, payload) => events.push({ event, payload }),
    folderWatcher: { set: (f) => calls.push(`watch ${f.join(",")}`) },
    ransomwareMonitor: { set: (f) => calls.push(`ransomware ${f.join(",")}`), setDecoys: (r) => calls.push(`decoys ${Object.keys(r).length}`) },
    decoys: {
      load: async () => decoyStore,
      save: async (r) => {
        decoyStore = r;
      },
      plant: async (f) => Object.fromEntries(f.map((x) => [`${x}/.qalaa-decoy.docx`, "sha"])),
      tampered: async () => [],
      remove: async (p) => {
        calls.push(`unlink ${p}`);
      },
    },
    onAccess: {
      supported: true,
      status: async () => ({ state: settings.onAccessScan ? "active" : "absent", manageable: true }),
      enable: async () => {
        calls.push("pkexec enable");
      },
      disable: async () => {
        calls.push("pkexec disable");
      },
      startResponder: async (h) => {
        hooks = h;
        calls.push("responder start");
        return { stop: async () => void calls.push("responder stop") };
      },
      burst: { feed: (e) => (e.path.endsWith(".locked") ? { reason: "many files rewritten", files: 40 } : null), clear: (pid) => calls.push(`clear ${pid}`) },
      signal: async (pid, action) => {
        calls.push(`signal ${action} ${pid}`);
      },
    },
    cfa: { status: async () => ({ supported: true, state: "off", folders: [], allowedApps: [] }), apply: async (a, p) => void calls.push(`cfa ${a} ${p ?? ""}`) },
    terminal: {
      status: async () => ({ command: "/home/me/.local/bin/qalaa", shells: [{ shell: "bash", rc: "/home/me/.bashrc", enabled: false }] }),
      enable: async () => ({ changed: ["/home/me/.bashrc"], setup: { command: "q", shells: [] } }),
      disable: async () => ({ changed: [], setup: { command: "q", shells: [] } }),
    },
    acceptChanged: async (files) => void calls.push(`accept ${files.join(",")}`),
    wifi: async () => ({ ssid: "Cafe", security: "", risk: "open" }),
    updates: async () => ({ updates: [{ name: "openssl", current: "3.0.1", available: "3.0.2" }], source: "apt" }),
    now: () => Date.parse("2026-11-25T12:00:00Z"),
    ...overrides,
  };
  return { svc: new ProtectionService(deps), calls, events, hooks: () => hooks!, settings: () => settings };
}

function systemFakes(calls: string[]) {
  let onDrive: (mount: string) => void = () => undefined;
  const system = {
    drives: { start: (f: (m: string) => void) => void ((onDrive = f), calls.push("drives start")), stop: () => void calls.push("drives stop") },
    dropFolders: ["/tmp", "/home/me/.local/bin"],
    persistenceFolders: ["/home/me/.config/autostart"],
    drops: { start: () => undefined, set: (f: string[]) => void calls.push(`drops ${f.join(",")}`) },
    persistence: { start: () => undefined, set: (f: string[]) => void calls.push(`startup ${f.join(",")}`) },
    looksRunnable: async (path: string) => !path.endsWith(".txt"),
    readText: async (path: string) =>
      path.includes("qalaa") ? "[Desktop Entry]\nHidden=true\n" : "[Desktop Entry]\nName=Updater\nExec=/tmp/.x/upd --quiet\n",
    parseStartup: (path: string, text: string) => {
      const exec = /^Exec=(.*)$/m.exec(text)?.[1];
      return exec ? { name: path.split("/").pop()!, command: exec } : null;
    },
    startupWarnings: (command: string) => (command.startsWith("/tmp/") ? ["Runs from a temporary folder"] : []),
    scanDrive: async (mount: string) => {
      calls.push(`scan drive ${mount}`);
      if (mount.includes("busy")) throw new Error("A scan is already running.");
      return { scanned: 12, malicious: 1, suspicious: 0 };
    },
    record: async (path: string) => void calls.push(`record ${path}`),
    log: (kind: string, level: string, message: string) => void calls.push(`log ${kind} ${level}: ${message}`),
  };
  return { system, drive: (mount: string) => onDrive(mount) };
}

describe("drives and system changes", () => {
  it("notes every drive, and scans it only when asked to", async () => {
    const calls: string[] = [];
    const { system } = systemFakes(calls);
    const { svc, events } = fakes({ system });
    await svc.start();
    expect(calls).toContain("drives start");
    await svc.onDrive("/media/me/USB");
    expect(calls).toContain("log removable info: Drive connected: /media/me/USB");
    expect(calls.some((c) => c.startsWith("scan drive"))).toBe(false);
    await svc.setRemovable({ on: true });
    await svc.onDrive("/media/me/USB");
    expect(calls).toContain("scan drive /media/me/USB");
    expect(calls).toContain("log removable warning: 1 threat(s) on /media/me/USB");
    expect(events.at(-1)).toEqual({ event: "alert", payload: { kind: "removable", mount: "/media/me/USB", scanned: 12, threats: 1 } });
    await svc.onDrive("/media/me/busy");
    expect(calls.at(-1)).toBe("log removable warning: Drive /media/me/busy wasn't scanned: A scan is already running.");
    await svc.onDrive("/media/me/excluded/x");
    expect(calls.filter((c) => c.startsWith("scan drive"))).toHaveLength(2);
    await svc.stop();
    expect(calls).toContain("drives stop");
  });

  it("watches drop folders and startup locations only while switched on", async () => {
    const calls: string[] = [];
    const { system } = systemFakes(calls);
    const { svc } = fakes({ system });
    await svc.start();
    expect(calls).toContain("drops ");
    const on = await svc.setSystemWatch({ on: true });
    expect(on.systemWatch).toEqual({ supported: true, on: true });
    expect(calls).toContain("drops /tmp,/home/me/.local/bin");
    expect(calls).toContain("startup /home/me/.config/autostart");
    await svc.setSystemWatch({ on: false });
    expect(calls.filter((c) => c.startsWith("drops")).at(-1)).toBe("drops ");
    expect(calls.filter((c) => c.startsWith("startup")).at(-1)).toBe("startup ");
    const { svc: windows } = fakes({ platform: "win32" });
    await expect(windows.setSystemWatch({ on: true })).rejects.toMatchObject({ code: "unavailable" });
    expect((await windows.status()).systemWatch).toEqual({ supported: false, on: false });
  });

  it("lists a dropped program only when it isn't clean", async () => {
    const calls: string[] = [];
    const { system } = systemFakes(calls);
    const bad = (path: string) => ({ ...clean(path), verdict: "malicious" }) as ScanResult;
    const { svc } = fakes({ system, scanFile: async (path) => (path.includes("evil") ? bad(path) : clean(path)) });
    await svc.onDroppedFile("/tmp/notes.txt");
    await svc.onDroppedFile("/tmp/tool");
    await svc.onDroppedFile("/home/me/excluded/evil");
    expect(calls).toEqual([]);
    await svc.onDroppedFile("/tmp/evil");
    expect(calls).toEqual(["log system-watch alert: malicious: /tmp/evil", "record /tmp/evil"]);
  });

  it("announces new startup entries, with warnings, and ignores Qalaa's own changes", async () => {
    const calls: string[] = [];
    const { system } = systemFakes(calls);
    const { svc, events } = fakes({ system });
    await svc.onStartupFile("/home/me/.config/autostart/updater.desktop");
    expect(calls).toEqual(["log startup alert: New startup entry: updater.desktop (/tmp/.x/upd --quiet)"]);
    expect(events.at(-1)).toEqual({ event: "alert", payload: { kind: "startup", name: "updater.desktop", command: "/tmp/.x/upd --quiet", warnings: ["Runs from a temporary folder"] } });
    await svc.onStartupFile("/home/me/.config/autostart/qalaa-off.desktop");
    expect(calls).toHaveLength(1);
  });

  it("switches automatic quarantine, and says so in the status", async () => {
    const { svc, settings } = fakes();
    expect((await svc.setAutoQuarantine({ on: true })).autoQuarantine).toBe(true);
    expect(settings().autoQuarantine).toBe(true);
    await expect(svc.setAutoQuarantine({})).rejects.toMatchObject({ code: "bad_params" });
  });
});

describe("watched folders", () => {
  it("adds an existing folder once, re-applies the watcher, and removes it again", async () => {
    const { svc, calls, settings } = fakes({ isDirectory: async (p) => p !== "/home/me/Gone" });
    const status = await svc.addWatchFolder({ path: "/home/me/Desktop" });
    expect(status.realtime.folders).toEqual(["/home/me/Downloads", "/home/me/Desktop"]);
    expect(calls).toContain("watch /home/me/Downloads,/home/me/Desktop");
    await svc.addWatchFolder({ path: "/home/me/Desktop" });
    expect(settings().watchFolders).toHaveLength(2);
    await expect(svc.addWatchFolder({ path: "/home/me/Gone" })).rejects.toMatchObject({ code: "not_found" });
    await expect(svc.addWatchFolder({ path: "Desktop" })).rejects.toMatchObject({ code: "bad_params" });
    expect((await svc.removeWatchFolder({ path: "/home/me/Downloads" })).realtime.folders).toEqual(["/home/me/Desktop"]);
    expect(calls.at(-1)).toMatch(/^(watch|ransomware|decoys)/);
  });

  it("stops at 20 folders", async () => {
    const { svc } = fakes({ isDirectory: async () => true }, { watchFolders: Array.from({ length: 20 }, (_, i) => `/data/f${i}`) });
    await expect(svc.addWatchFolder({ path: "/data/one-more" })).rejects.toMatchObject({ code: "bad_params" });
  });
});

describe("protection service", () => {
  it("starts the watchers and plants decoys in the protected folders", async () => {
    const { svc, calls } = fakes();
    await svc.start();
    expect(calls).toEqual(["watch /home/me/Downloads", "ransomware /home/me/Documents", "decoys 0", "decoys 1"]);
    expect((await svc.status()).ransomware).toMatchObject({ on: true, decoyCount: 1, folders: ["/home/me/Documents"], halted: [] });
  });

  it("reports decoys changed while the service was stopped", async () => {
    const { svc, events } = fakes({ decoys: { load: async () => ({ "/d/x": "s" }), save: async () => {}, plant: async () => ({}), tampered: async () => [{ path: "/d/x", state: "missing" }], remove: async () => {} } });
    await svc.start();
    expect(events[0]).toMatchObject({ event: "alert", payload: { kind: "ransomware" } });
    expect((await svc.status()).ransomware.lastAlert?.reasons[0]).toMatch(/while Qalaa was not running/);
  });

  it("toggles follow the settings: off stops watching and removes decoys", async () => {
    const { svc, calls } = fakes();
    await svc.start();
    calls.length = 0;
    await svc.setRealtime({ on: false });
    expect(calls).toContain("watch ");
    await svc.setRansomware({ on: false });
    expect(calls).toContain("ransomware ");
    expect(calls).toContain("unlink /home/me/Documents/.qalaa-decoy.docx");
    await expect(svc.setRealtime({ on: "yes" })).rejects.toMatchObject({ code: "bad_params" });
  });

  it("scans new files except excluded ones", async () => {
    const { svc, calls } = fakes();
    svc.onNewFile("/home/me/Downloads/setup.exe");
    svc.onNewFile("/home/me/excluded/big.iso");
    await new Promise((r) => setTimeout(r, 0));
    expect(calls).toEqual(["auto /home/me/Downloads/setup.exe"]);
  });

  it("protected folders must be full paths", async () => {
    const { svc, settings } = fakes();
    await svc.addFolder({ path: "/home/me/Pictures" });
    expect(settings().protectedFolders).toEqual(["/home/me/Documents", "/home/me/Pictures"]);
    await expect(svc.addFolder({ path: "Pictures" })).rejects.toMatchObject({ code: "bad_params" });
    await svc.removeFolder({ path: "/home/me/Documents" });
    expect(settings().protectedFolders).toEqual(["/home/me/Pictures"]);
  });

  it("on-access: helper install via pkexec, responder, and a failed install leaves it off", async () => {
    const { svc, calls, settings } = fakes();
    const on = await svc.setOnAccess({ on: true });
    expect(calls).toEqual(["responder start", "pkexec enable", 'save {"onAccessScan":true}']);
    expect(on.onAccess).toMatchObject({ on: true, state: "active", responder: true });
    await svc.setOnAccess({ on: false });
    expect(calls.slice(-3)).toEqual(["pkexec disable", "responder stop", 'save {"onAccessScan":false}']);

    const refused = fakes({}, {});
    refused.svc["deps"].onAccess.enable = async () => {
      throw new Error("Request dismissed");
    };
    await expect(refused.svc.setOnAccess({ on: true })).rejects.toMatchObject({ code: "failed", message: "Request dismissed" });
    expect(refused.settings().onAccessScan).toBe(false);
    expect(refused.calls).toContain("responder stop");
    expect(settings().onAccessScan).toBe(false);

    const windows = fakes({ onAccess: { ...fakes()["svc"]["deps"].onAccess, supported: false } });
    await expect(windows.svc.setOnAccess({ on: true })).rejects.toMatchObject({ code: "unavailable" });
  });

  it("freezes a ransomware-like process only in protected folders, then resumes or removes it", async () => {
    const { svc, calls, events, hooks } = fakes({}, { onAccessScan: true });
    await svc.start();
    expect(hooks().feed(4242, "/home/me/Documents/a.locked")).toMatchObject({ reason: "many files rewritten" });
    expect(hooks().feed(4242, "/tmp/a.locked")).toBeNull();
    hooks().onHalt(4242, "many files rewritten", 40);
    expect(events.at(-1)).toMatchObject({ event: "alert", payload: { kind: "ransomware", halted: 4242 } });
    expect((await svc.status()).ransomware.halted).toEqual([{ pid: 4242, reason: "many files rewritten", files: 40, at: "2026-11-25T12:00:00.000Z" }]);
    await expect(svc.resolveHalted({ pid: 1, action: "kill" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(svc.resolveHalted({ pid: 4242, action: "explode" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(svc.resolveHalted({ pid: 999, action: "kill" })).rejects.toMatchObject({ code: "not_found" });
    await svc.resolveHalted({ pid: 4242, action: "kill" });
    expect(calls).toContain("signal kill 4242");
    expect(calls).toContain("clear 4242");
    expect((await svc.status()).ransomware.halted).toEqual([]);
    // A blocked open is recorded like any automatic scan.
    hooks().onBlocked("/home/me/Downloads/x.exe", clean("/home/me/Downloads/x.exe"));
    expect(calls).toContain("auto /home/me/Downloads/x.exe");
  });

  it("ransomware watch off: the on-access feed no longer freezes anything", async () => {
    const { svc, hooks } = fakes({}, { onAccessScan: true, ransomwareWatch: false });
    await svc.start();
    expect(hooks().feed(7, "/home/me/Documents/a.locked")).toBeNull();
  });

  it("Controlled Folder Access is Windows only, with full paths", async () => {
    const linux = fakes();
    await expect(linux.svc.cfaApply({ action: "enable" })).rejects.toMatchObject({ code: "unavailable" });
    expect((await linux.svc.status()).cfa).toBeNull();
    const win = fakes({ platform: "win32" });
    await win.svc.cfaApply({ action: "add-folder", path: "D:\\Work" });
    expect(win.calls).toContain("cfa add-folder D:\\Work");
    await expect(win.svc.cfaApply({ action: "add-folder", path: "Work" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(win.svc.cfaApply({ action: "format-c" })).rejects.toMatchObject({ code: "bad_params" });
    expect((await win.svc.status()).cfa).toMatchObject({ supported: true, state: "off" });
  });

  it("terminal protection: Qalaa's own shell-profile edit is accepted by integrity checks", async () => {
    const { svc, calls } = fakes();
    const status = await svc.setTerminal({ on: true });
    expect(calls).toContain("accept /home/me/.bashrc");
    expect(status.terminal).toMatchObject({ supported: true, command: "/home/me/.local/bin/qalaa" });
    const win = fakes({ platform: "win32" });
    await expect(win.svc.setTerminal({ on: true })).rejects.toMatchObject({ code: "unavailable" });
    expect((await win.svc.status()).terminal.supported).toBe(false);
  });

  it("Wi-Fi and updates: each failure is reported as unknown, not as fine", async () => {
    const { svc } = fakes();
    expect(await svc.system()).toMatchObject({ wifi: { ssid: "Cafe", risk: "open" }, updates: { count: 1, source: "apt" } });
    const broken = fakes({ wifi: async () => Promise.reject(new Error("no nmcli")), updates: async () => null });
    expect(await broken.svc.system()).toMatchObject({ wifi: null, updates: null });
  });
});

describe.skipIf(process.platform === "win32")("protection over the daemon", () => {
  it("a new download is scanned by the real watcher and engine, quarantined and announced", { timeout: 30_000 }, async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-protect-"));
    folders.push(dataDir);
    const downloads = join(dataDir, "Downloads");
    await mkdir(downloads);
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ watchFolders: [downloads], protectedFolders: [], serverUrl: "http://127.0.0.1:9", cloudLookup: false, useClamav: false, onAccessScan: false }));
    const events: { event: string; payload: unknown }[] = [];
    const host = await createDaemonHost(dataDir, (event, payload) => events.push({ event, payload }));
    const h = createHandlers(host, (event, payload) => events.push({ event, payload }));
    await host.protection.start();
    try {
      const status = (await h["protection.get"]!(undefined)) as { realtime: { on: boolean }; onAccess: { supported: boolean } };
      expect(status.realtime.on).toBe(true);
      expect(status.onAccess.supported).toBe(process.platform === "linux");
      const dropped = join(downloads, "invoice.com");
      await writeFile(dropped, EICAR);
      await vi.waitFor(() => expect(events.some((e) => e.event === "threat.blocked")).toBe(true), { timeout: 15_000, interval: 100 });
      await expect(stat(dropped)).rejects.toThrow(); // moved into the encrypted quarantine
      const list = (await h["quarantine.list"]!(undefined)) as { items: { name: string }[] };
      expect(list.items.map((i) => i.name)).toEqual(["invoice.com"]);

      // Real-time off from Home: a new file is no longer picked up.
      await h["settings.set"]!({ watchEnabled: false });
      expect(((await h["protection.get"]!(undefined)) as { realtime: { on: boolean } }).realtime.on).toBe(false);
      expect(JSON.parse(await readFile(join(dataDir, "settings.json"), "utf8")).watchEnabled).toBe(false);
    } finally {
      await host.protection.stop();
    }
  });
});

describe.skipIf(process.platform === "win32")("drives over the daemon", () => {
  it("a connected drive is noted, scanned by the real engine when asked, and announced", { timeout: 30_000 }, async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-drives-"));
    folders.push(dataDir);
    const drives = join(dataDir, "drives");
    await mkdir(drives);
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ watchFolders: [], protectedFolders: [], serverUrl: "http://127.0.0.1:9", cloudLookup: false, useClamav: false, scanRemovable: false }));
    vi.stubEnv("QALAA_TEST_REMOVABLE_ROOT", drives);
    const events: { event: string; payload: unknown }[] = [];
    const host = await createDaemonHost(dataDir, (event, payload) => events.push({ event, payload }));
    const h = createHandlers(host, (event, payload) => events.push({ event, payload }));
    await host.protection.start();
    try {
      // Off: the drive is noted in Qalaa's log, not scanned.
      await mkdir(join(drives, "FIRST"));
      await vi.waitFor(() => expect(host.monitor.securityLog({ limit: 50 }).events.some((e) => e.message === `Drive connected: ${join(drives, "FIRST")}`)).toBe(true), { timeout: 10_000, interval: 100 });
      expect(events.some((e) => e.event === "scan.started")).toBe(false);
      // On (a strengthening change: any client): the next drive is scanned.
      expect(((await h["protection.removable"]!({ on: true })) as { drives: { scan: boolean } }).drives.scan).toBe(true);
      const usb = join(drives, "USB");
      await mkdir(join(usb, "docs"), { recursive: true });
      await writeFile(join(usb, "docs", "invoice.com"), EICAR);
      await writeFile(join(usb, "readme.txt"), "hello");
      await vi.waitFor(() => expect(events.some((e) => e.event === "alert" && (e.payload as { kind?: string }).kind === "removable")).toBe(true), { timeout: 15_000, interval: 100 });
      const alert = events.find((e) => e.event === "alert" && (e.payload as { kind?: string }).kind === "removable")!.payload;
      expect(alert).toMatchObject({ kind: "removable", mount: usb, threats: 1 });
      expect(((await h["scan.get"]!(undefined)) as { results: { name: string; verdict: string }[] }).results).toContainEqual(expect.objectContaining({ name: "invoice.com", verdict: "malicious" }));
      expect(JSON.parse(await readFile(join(dataDir, "settings.json"), "utf8")).scanRemovable).toBe(true);
    } finally {
      await host.protection.stop();
      vi.unstubAllEnvs();
    }
  });
});

/** The same file is decoded by the Rust client's tests (apps/desktop-native/crates/qalaa-ipc). */
const PROTECTION_FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/protection.json");

it("protection replies match the fixture the Rust client decodes", async () => {
  const linux = fakes({ system: systemFakes([]).system }, { onAccessScan: true, scanRemovable: true, watchSystemChanges: true, autoQuarantine: true });
  await linux.svc.start();
  linux.hooks().onHalt(4242, "40 files rewritten in 10 seconds", 40);
  linux.svc.ransomwareAlert({ reasons: ["a hidden decoy file that nothing should touch was changed (.qalaa-decoy.docx in Documents)"], examples: ["/home/me/Documents/.qalaa-decoy.docx"] });
  const windows = fakes({ platform: "win32", cfa: { status: async () => ({ supported: true, state: "audit", folders: ["D:\\Work"], allowedApps: ["C:\\Tools\\sync.exe"] }), apply: async () => {} } });
  const fixture = { linux: await linux.svc.status(), windows: await windows.svc.status(), system: await linux.svc.system() };
  if (process.env.UPDATE_FIXTURES) await writeFile(PROTECTION_FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(PROTECTION_FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
