/**
 * The system monitor and process explorer service (core/monitor-service.ts):
 * leased live readings, unavailable vs empty lists, the minute history in a
 * real SQLite file, and the checks in front of ending or freezing a process.
 * The system engines are stand-ins so the tests are the same on every OS.
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { LEASE_MS, type MonitorEngine, MonitorService } from "../src/core/monitor-service";
import type { ProcessInfo } from "../src/engine/explorer";
import type { Snapshot } from "../src/engine/monitor";
import { Telemetry } from "../src/engine/telemetry";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

const snapshot = (cpu = 12.5): Snapshot => ({
  at: "2026-12-04T10:00:00.000Z",
  cpu: { total: cpu, cores: [10, 15], speedMhz: [2400, 2400], model: "Test CPU", temperature: null },
  memory: { total: 8_000_000_000, used: 2_000_000_000 },
  swap: null,
  disk: { readPerSec: 1024, writePerSec: 2048, iops: 3, used: 50_000_000_000, size: 100_000_000_000 },
  network: null,
  gpus: [],
  load: [0.5, 0.4, 0.3],
  uptimeSeconds: 3600,
});

const proc = (pid: number, name: string, extra: Partial<ProcessInfo> = {}): ProcessInfo => ({
  pid,
  ppid: 1,
  name,
  path: `/usr/bin/${name}`,
  commandLine: `/usr/bin/${name}`,
  user: "person",
  threads: 4,
  handles: null,
  memoryBytes: 10_000_000,
  state: "S",
  ...extra,
});

function engine(overrides: Partial<MonitorEngine> = {}) {
  let list: ProcessInfo[] = [proc(1, "systemd", { ppid: 0, user: "root" }), proc(2, "kthreadd", { ppid: 0, path: null }), proc(40, "kworker/0:1", { ppid: 2, path: null }), proc(500, "editor"), proc(600, "gnome-shell")];
  const controlled: [number, string][] = [];
  const e: MonitorEngine = {
    sample: vi.fn(async () => snapshot()),
    connections: async () => [{ protocol: "tcp", local: "127.0.0.1:5432", remote: null, state: "LISTEN", process: "postgres", pid: 700 }],
    services: async () => [{ name: "ssh.service", description: "OpenSSH server", state: "running", startup: "enabled" }],
    serviceDetails: async (name) => (name === "ssh.service" ? { name, description: "OpenSSH server", account: "root", command: "/usr/sbin/sshd -D", startup: "enabled", dependsOn: ["network.target"], requiredBy: [] } : null),
    controlService: vi.fn(async () => undefined),
    setServiceStartup: vi.fn(async () => undefined),
    recentEvents: async () => [{ at: "2026-12-04T09:59:00.000Z", level: "warning", source: "kernel", message: "usb 1-1: device descriptor read error", security: false }],
    securityEvents: async () => ({ events: [{ at: "2026-12-04T09:58:00.000Z", level: "warning", source: "sshd", message: "Failed password for invalid user admin", security: true }], note: null }),
    followJournal: vi.fn(() => () => undefined),
    processes: async () => list,
    sha256: async () => "ab".repeat(32),
    signature: async () => ({ status: "package", signer: "editor (dpkg)", detail: null }),
    controlProcess: vi.fn(async (pid: number, action: string) => {
      controlled.push([pid, action]);
    }),
    ...overrides,
  };
  return { e, controlled, setList: (next: ProcessInfo[]) => (list = next) };
}

async function service(platform: NodeJS.Platform = "linux", overrides: Partial<MonitorEngine> = {}, withTelemetry = true) {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-monitor-"));
  folders.push(dir);
  const telemetry = withTelemetry ? await Telemetry.open(join(dir, "telemetry.db")) : null;
  const events: [string, unknown][] = [];
  let now = Date.parse("2026-12-04T10:00:00.000Z");
  const fake = engine(overrides);
  const monitor = new MonitorService({ platform, engine: fake.e, telemetry, selfPids: [900, 901], emit: (event, payload) => events.push([event, payload]), now: () => now });
  return { monitor, events, telemetry, fake, advance: (ms: number) => (now += ms) };
}

describe("live readings", () => {
  it("start samples, emits monitor.sample and follows the journal; stop ends both", async () => {
    const { monitor, events, fake } = await service();
    const status = monitor.start();
    expect(status.sampling).toBe(true);
    await vi.waitFor(() => expect(events.some(([e]) => e === "monitor.sample")).toBe(true));
    expect(fake.e.followJournal).toHaveBeenCalledTimes(1);
    monitor.start(); // renewing the lease doesn't start a second timer or journal
    expect(fake.e.followJournal).toHaveBeenCalledTimes(1);
    expect(monitor.stop().sampling).toBe(false);
  });

  it("stops by itself when the lease isn't renewed", async () => {
    const { monitor, advance } = await service();
    monitor.start();
    advance(LEASE_MS + 1);
    expect(await monitor.tick()).toBeNull();
    expect(monitor.status().sampling).toBe(false);
  });

  it("keeps the last three minutes and carries the GPU reading over", async () => {
    let n = 0;
    const { monitor } = await service("linux", {
      sample: async () => ({ ...snapshot(n), gpus: n++ === 0 ? [{ name: "GPU", utilization: 30, memoryUsed: 1, memoryTotal: 2, temperature: null }] : [] }),
    });
    monitor.start();
    for (let i = 0; i < 100; i++) await monitor.tick();
    const { live } = monitor.status();
    expect(live.length).toBe(90);
    expect(live.at(-1)!.gpus[0]!.name).toBe("GPU");
    monitor.stop();
  });

  it("reports what each platform supports", async () => {
    expect((await service("win32")).monitor.status().supports).toEqual({ suspend: false, serviceControl: true, serviceStartup: true, liveLog: false });
    expect((await service("darwin")).monitor.status().supports).toEqual({ suspend: true, serviceControl: false, serviceStartup: false, liveLog: false });
  });
});

describe("history and the security log", () => {
  it("records a reading a minute and reads it back; unavailable without the database", async () => {
    const { monitor, telemetry } = await service();
    monitor.startRecording(async () => snapshot(40));
    await vi.waitFor(() => expect(telemetry!.history(1, 144, Date.now() + 60_000).length).toBe(1));
    monitor.stopRecording();
    monitor.log("process", "warning", "Ended editor (PID 500)");
    expect(monitor.securityLog({ limit: 5 })).toMatchObject({ available: true, events: [{ kind: "process", message: "Ended editor (PID 500)" }] });
    expect(monitor.history({ hours: 9999 }).hours).toBe(168);
    const none = (await service("linux", {}, false)).monitor;
    expect(none.history()).toEqual({ available: false, hours: 24, points: [] });
    expect(none.securityLog()).toEqual({ available: false, events: [] });
    expect(none.status().historyAvailable).toBe(false);
    none.log("x", "info", "never throws");
  });
});

describe("lists", () => {
  it("distinguishes a list the system won't give from an empty one", async () => {
    const { monitor } = await service("linux", { connections: async () => null, services: async () => [], recentEvents: async () => { throw new Error("journalctl missing"); } });
    expect(await monitor.connections()).toMatchObject({ available: false, items: [] });
    expect(await monitor.services()).toMatchObject({ available: true, items: [] });
    expect(await monitor.events()).toMatchObject({ available: false });
  });

  it("refuses service changes the platform can't make and bad parameters", async () => {
    const mac = (await service("darwin")).monitor;
    await expect(mac.serviceControl({ name: "x", action: "stop" })).rejects.toMatchObject({ code: "unsupported" });
    const { monitor, fake } = await service();
    await expect(monitor.serviceControl({ name: "ssh.service", action: "rm -rf" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(monitor.serviceStartup({ name: "ssh.service", enabled: "yes" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(monitor.serviceDetails({ name: "missing" })).rejects.toMatchObject({ code: "not_found" });
    await monitor.serviceControl({ name: "ssh.service", action: "restart" });
    expect(fake.e.controlService).toHaveBeenCalledWith("ssh.service", "restart");
    expect(monitor.securityLog().events[0]!.message).toBe("Service ssh.service: restart");
  });

  it("maps a refused administrator prompt to failed", async () => {
    const { monitor } = await service("linux", { setServiceStartup: async () => { throw new Error("Request dismissed"); } });
    await expect(monitor.serviceStartup({ name: "ssh.service", enabled: false })).rejects.toMatchObject({ code: "failed", message: "Request dismissed" });
  });
});

describe("process control", () => {
  it("marks system processes, kernel threads and Qalaa itself as protected", async () => {
    const { monitor, fake } = await service();
    fake.setList([proc(1, "systemd"), proc(40, "kworker/0:1", { ppid: 2, path: null }), proc(500, "editor"), proc(600, "gnome-shell"), proc(900, "qalaa-daemon")]);
    const rows = (await monitor.processes()).items;
    expect(Object.fromEntries(rows.map((r) => [r.name, r.protected]))).toEqual({ systemd: true, "kworker/0:1": true, editor: false, "gnome-shell": true, "qalaa-daemon": true });
  });

  it("only acts on a process from the list, with the same name, still the same program", async () => {
    const { monitor, fake } = await service();
    const { controlled } = fake;
    await expect(monitor.processControl({ pid: 500, name: "editor", action: "end" })).rejects.toMatchObject({ code: "not_found" });
    await monitor.processes();
    await expect(monitor.processControl({ pid: 500, name: "other", action: "end" })).rejects.toMatchObject({ code: "not_found" });
    await expect(monitor.processControl({ pid: 500, name: "editor", action: "kill -9" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(monitor.processControl({ pid: 1, name: "systemd", action: "end" })).rejects.toMatchObject({ code: "not_allowed" });
    await expect(monitor.processControl({ pid: 600, name: "gnome-shell", action: "suspend" })).rejects.toMatchObject({ code: "not_allowed" });
    // The PID was reused by another program after the list was shown.
    fake.setList([proc(500, "editor", { path: "/tmp/editor" })]);
    await expect(monitor.processControl({ pid: 500, name: "editor", action: "end" })).rejects.toMatchObject({ code: "changed" });
    expect(controlled).toEqual([]);
    fake.setList([proc(500, "editor")]);
    await monitor.processes();
    await monitor.processControl({ pid: 500, name: "editor", action: "suspend" });
    expect(controlled).toEqual([[500, "suspend"]]);
    expect(monitor.securityLog().events[0]!.message).toBe("Suspended editor (PID 500)");
  });

  it("maps permission and vanished-process errors", async () => {
    const error = (code: string) => Object.assign(new Error(code), { code });
    for (const [code, expected] of [["EPERM", "not_allowed"], ["ESRCH", "changed"]] as const) {
      const { monitor } = await service("linux", { controlProcess: async () => { throw error(code); } });
      await monitor.processes();
      await expect(monitor.processControl({ pid: 500, name: "editor", action: "end" })).rejects.toMatchObject({ code: expected });
    }
  });

  it("doesn't offer suspending on Windows", async () => {
    const { monitor } = await service("win32");
    await monitor.processes();
    await expect(monitor.processControl({ pid: 500, name: "editor", action: "suspend" })).rejects.toMatchObject({ code: "unsupported" });
  });

  it("inspects only a listed program file", async () => {
    const { monitor } = await service();
    await expect(monitor.inspect({ pid: 500 })).rejects.toMatchObject({ code: "not_found" });
    await monitor.processes();
    expect(await monitor.inspect({ pid: 500 })).toEqual({ pid: 500, path: "/usr/bin/editor", sha256: "ab".repeat(32), signature: { status: "package", signer: "editor (dpkg)", detail: null } });
    await expect(monitor.inspect({ pid: 40 })).rejects.toMatchObject({ code: "not_found" });
    await expect(monitor.inspect({ path: "/etc/shadow" })).rejects.toMatchObject({ code: "bad_params" });
  });
});

describe("over qalaa-ipc", () => {
  it("needs a verified caller for every change to a process or service", () => {
    for (const method of ["monitor.process_control", "monitor.service_control", "monitor.service_startup"]) expect(needsVerifiedCaller(method, {})).toBe(true);
    for (const method of ["monitor.get", "monitor.start", "monitor.processes", "monitor.inspect", "monitor.history"]) expect(needsVerifiedCaller(method, {})).toBe(false);
  });

  it("serves the monitor methods, and says when there is no monitor", async () => {
    const { monitor } = await service();
    const handlers = createHandlers({ version: "test", monitor } as never, () => undefined);
    expect(await handlers["monitor.processes"]!(undefined)).toMatchObject({ available: true });
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["monitor.get"]!(undefined)).rejects.toMatchObject({ code: "unavailable" });
  });
});

const MONITOR_FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/monitor.json");

it("monitor replies match the fixture the Rust client decodes", async () => {
  const { monitor } = await service();
  monitor.log("process", "warning", "Ended editor (PID 500)");
  await monitor.tick();
  const status = { ...monitor.status(), live: [snapshot()] };
  const processes = await monitor.processes();
  const fixture = {
    status,
    sample: { ...snapshot(), network: { rxPerSec: 100, txPerSec: 50 }, swap: { total: 2_000_000_000, used: 0 }, gpus: [{ name: "GPU", utilization: null, memoryUsed: 512, memoryTotal: 4096, temperature: 55 }] },
    history: { available: true, hours: 24, points: [{ at: "2026-12-04T09:00:00.000Z", cpu: 10.5, memory: 25, rx: 100, tx: 50, read: 1024, write: 2048 }] },
    securityLog: { ...monitor.securityLog(), events: monitor.securityLog().events.map((e) => ({ ...e, at: "2026-12-04T10:00:00.000Z" })) },
    processes,
    connections: await monitor.connections(),
    services: await monitor.services(),
    serviceDetails: await monitor.serviceDetails({ name: "ssh.service" }),
    events: await monitor.events(),
    securityEvents: { ...(await monitor.securityEvents()), note: "Run as administrator to read the Windows security log." },
    unavailable: { available: false, items: [], checkedAt: "2026-12-04T10:00:00.000Z", note: null },
    inspect: await monitor.inspect({ pid: 500 }),
  };
  if (process.env.UPDATE_FIXTURES) await writeFile(MONITOR_FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(MONITOR_FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
