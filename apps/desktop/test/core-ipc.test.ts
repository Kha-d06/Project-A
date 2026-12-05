import { mkdir, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { type Socket, createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, onTestFinished, vi } from "vitest";

import { createHandlers, toggleChanges } from "../src/core/handlers";
import { type HomeInput, buildHome } from "../src/core/home";
import { ipcPaths } from "../src/core/paths";
import { IpcError, METHOD_NAME, parseRequest } from "../src/core/protocol";
import { type IpcServer, assertPrivateDir, startIpcServer } from "../src/core/server";
import { createDaemonHost } from "../src/daemon";

const NOW = new Date("2026-11-24T12:00:00Z");
const base: HomeInput = {
  now: NOW,
  platform: "linux",
  watchEnabled: true,
  onAccessScan: false,
  ransomwareWatch: true,
  networkWatch: true,
  cloudLookup: false,
  signatures: { count: 1000, updatedAt: "2026-11-24T06:00:00Z", error: null },
  lastScanAt: "2026-11-23T12:00:00Z",
  lastNetworkScanAt: "2026-11-20T12:00:00Z",
  lastBackupAt: "2026-11-22T12:00:00Z",
  lastBackupError: null,
  backupConfigured: true,
  quarantineCount: 0,
  recentThreats: 0,
  ransomwareAlertAt: null,
  updateAvailable: null,
  silentUntil: null,
};

describe("Home model", () => {
  it("a well-kept computer is protected, with freshness on each check", () => {
    const home = buildHome(base);
    expect(home.state).toBe("protected");
    expect(home.score).toBe(100);
    expect(home.checks.find((c) => c.id === "signatures")?.checkedAt).toBe("2026-11-24T06:00:00Z");
    expect(home.actions).toEqual([]);
    expect(home.toggles.find((t) => t.key === "onAccessScan")?.available).toBe(true);
    expect(buildHome({ ...base, platform: "win32" }).toggles.find((t) => t.key === "onAccessScan")?.available).toBe(false);
  });

  it("puts the most urgent actions first", () => {
    const home = buildHome({ ...base, watchEnabled: false, recentThreats: 2, backupConfigured: false, signatures: { count: 0, updatedAt: null, error: "offline" } });
    expect(home.state).toBe("at_risk");
    expect(home.actions.map((a) => a.id)).toEqual(["review_threats", "turn_on_realtime", "update_signatures", "set_up_backup"]);
    expect(home.actions[1]?.command).toEqual({ method: "settings.set", params: { watchEnabled: true } });
    expect(home.score).toBeLessThan(60);
  });

  it("stale checks ask for attention, never-run ones are unknown", () => {
    const home = buildHome({ ...base, lastScanAt: "2026-10-01T00:00:00Z", lastNetworkScanAt: null });
    expect(home.checks.find((c) => c.id === "last_scan")?.status).toBe("attention");
    expect(home.checks.find((c) => c.id === "network")?.status).toBe("unknown");
    expect(home.actions.map((a) => a.id)).toEqual(["quick_scan", "scan_network"]);
    expect(home.state).toBe("attention");
  });
});

describe("protocol and handlers", () => {
  it("parses requests strictly", () => {
    expect(parseRequest('{"id":3,"method":"home.get"}')).toEqual({ id: 3, method: "home.get", params: undefined });
    for (const bad of ["nope", "[]", '{"method":"home.get"}', '{"id":1,"method":"Home Get!"}']) expect(() => parseRequest(bad)).toThrow(IpcError);
  });

  it("every method the service serves can be named in a request", () => {
    // Before this check, names with an underscore ("backup.set_destination") were refused as bad requests.
    const host = { version: "t", homeInput: async () => base, updateToggles: async () => {}, quickScan: async () => ({ scanned: 0, malicious: 0, suspicious: 0 }), updateSignatures: async () => {} };
    const names = Object.keys(createHandlers(host, () => {}));
    expect(names.length).toBeGreaterThan(80);
    for (const method of names) expect(METHOD_NAME.test(method), method).toBe(true);
    expect(parseRequest('{"id":1,"method":"backup.set_destination"}').method).toBe("backup.set_destination");
    for (const bad of ["__proto__", "_x", "Backup.run", "a", "x".repeat(42), "scan quick"]) expect(METHOD_NAME.test(bad), bad).toBe(false);
  });

  it("only Home toggles can change, only to booleans", () => {
    expect(toggleChanges({ watchEnabled: false })).toEqual({ watchEnabled: false });
    expect(() => toggleChanges({ serverUrl: "https://evil.example" })).toThrow(/can't be changed/);
    expect(() => toggleChanges({ watchEnabled: "yes" })).toThrow(/true or false/);
    expect(() => toggleChanges({})).toThrow();
  });

  it("refuses to turn on what this system can't do", async () => {
    const host = { version: "t", homeInput: async () => ({ ...base, platform: "darwin" as const }), updateToggles: async () => {}, quickScan: async () => ({ scanned: 0, malicious: 0, suspicious: 0 }), updateSignatures: async () => {} };
    const handlers = createHandlers(host, () => {});
    await expect(handlers["settings.set"]?.({ onAccessScan: true })).rejects.toThrow(/isn't available/);
  });
});

class Client {
  private buffer = "";
  private waiting = new Map<number, (value: Record<string, unknown>) => void>();
  readonly events: Record<string, unknown>[] = [];
  closed = false;
  private constructor(private readonly socket: Socket) {
    socket.setEncoding("utf8");
    socket.on("close", () => (this.closed = true));
    socket.on("data", (chunk: string) => {
      this.buffer += chunk;
      let i: number;
      while ((i = this.buffer.indexOf("\n")) >= 0) {
        const message = JSON.parse(this.buffer.slice(0, i)) as Record<string, unknown>;
        this.buffer = this.buffer.slice(i + 1);
        if (typeof message.id === "number") this.waiting.get(message.id)?.(message);
        else this.events.push(message);
      }
    });
  }
  static connect(endpoint: string): Promise<Client> {
    return new Promise((resolve, reject) => {
      const socket = createConnection(endpoint, () => resolve(new Client(socket)));
      socket.once("error", reject);
    });
  }
  private next = 1;
  call(method: string, params?: unknown): Promise<Record<string, unknown>> {
    const id = this.next++;
    return new Promise((resolve) => {
      this.waiting.set(id, resolve);
      this.socket.write(`${JSON.stringify({ id, method, params })}\n`);
    });
  }
  end() {
    this.socket.end();
  }
}

const servers: IpcServer[] = [];
afterEach(async () => {
  while (servers.length) await servers.pop()?.close();
});

describe.skipIf(process.platform === "win32")("daemon over a Unix socket", () => {
  it("serves Home, applies toggles, broadcasts changes, and rejects strangers", { timeout: 30_000 }, async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-daemon-"));
    const downloads = join(dataDir, "watched");
    await (await import("node:fs/promises")).mkdir(downloads);
    await writeFile(join(downloads, "notes.txt"), "hello");
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ watchFolders: [downloads], serverUrl: "http://127.0.0.1:9" }));
    const endpoint = join(dataDir, "d.sock");
    const paths = { ...ipcPaths("linux", { QALAA_IPC_ENDPOINT: endpoint }, dataDir) };

    let server: IpcServer | null = null;
    const broadcast = (event: Parameters<IpcServer["broadcast"]>[0], payload: unknown) => server?.broadcast(event, payload);
    // As runDaemon does: services that raise events themselves (scans) use the same broadcast.
    const host = await createDaemonHost(dataDir, broadcast);
    const handlers = createHandlers(host, broadcast);
    server = await startIpcServer(paths, handlers, { version: host.version });
    servers.push(server);

    // The token file is private to this user.
    expect((await stat(paths.tokenFile)).mode & 0o777).toBe(0o600);
    expect((await stat(endpoint)).mode & 0o777).toBe(0o600);
    const token = (await readFile(paths.tokenFile, "utf8")).trim();

    const stranger = await Client.connect(endpoint);
    const refused = await stranger.call("home.get");
    expect(refused.error).toMatchObject({ code: "unauthorized" });
    const wrong = await Client.connect(endpoint);
    expect((await wrong.call("hello", { token: "0".repeat(64) })).error).toMatchObject({ code: "unauthorized" });

    const client = await Client.connect(endpoint);
    expect((await client.call("hello", { token, client: "test" })).result).toMatchObject({ protocol: 1 });
    const home = (await client.call("home.get")).result as { toggles: { key: string; on: boolean }[] };
    expect(home.toggles.find((t) => t.key === "networkWatch")?.on).toBe(false);

    const updated = (await client.call("settings.set", { networkWatch: true })).result as { toggles: { key: string; on: boolean }[] };
    expect(updated.toggles.find((t) => t.key === "networkWatch")?.on).toBe(true);
    expect(JSON.parse(await readFile(join(dataDir, "settings.json"), "utf8")).networkWatch).toBe(true);
    expect(client.events.at(-1)).toMatchObject({ event: "home.changed" });

    // No on/off value: treated as lowering protection, so an unverified (Node-listener) caller is refused first.
    expect((await client.call("settings.set", { serverUrl: "https://evil.example" })).error).toMatchObject({ code: "caller_unverified" });
    expect((await client.call("vault.dump")).error).toMatchObject({ code: "unknown_method" });
    expect((await client.call("__proto__")).error).toMatchObject({ code: "bad_request" });

    const scan = (await client.call("scan.quick")).result as { scanned: number };
    expect(scan.scanned).toBe(1);
    // The Guardian pet reacts to these.
    const names = client.events.map((e) => e.event);
    expect(names.indexOf("scan.started")).toBeLessThan(names.indexOf("scan.finished"));
    expect(client.events.find((e) => e.event === "scan.finished")).toMatchObject({ payload: { scanned: 1, malicious: 0, suspicious: 0 } });
    expect(JSON.parse(await readFile(join(dataDir, "history.json"), "utf8"))).toHaveLength(1);

    // A second service on the same endpoint refuses to start.
    await expect(startIpcServer(paths, handlers, { version: "x" })).rejects.toThrow(/already running/);
    client.end();
    stranger.end();
    wrong.end();
  });

  it("serves the Settings view's methods; protective changes need a verified caller", { timeout: 30_000 }, async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-daemon-settings-"));
    const folder = join(dataDir, "Documents");
    await (await import("node:fs/promises")).mkdir(folder);
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ serverUrl: "https://qalaa.example", language: "en" }));
    const endpoint = join(dataDir, "d.sock");
    const paths = { ...ipcPaths("linux", { QALAA_IPC_ENDPOINT: endpoint }, dataDir) };
    let server: IpcServer | null = null;
    const broadcast = (event: Parameters<IpcServer["broadcast"]>[0], payload: unknown) => server?.broadcast(event, payload);
    const host = await createDaemonHost(dataDir, broadcast);
    server = await startIpcServer(paths, createHandlers(host, broadcast), { version: host.version });
    servers.push(server);
    const client = await Client.connect(endpoint);
    await client.call("hello", { token: (await readFile(paths.tokenFile, "utf8")).trim(), client: "test" });

    const view = (await client.call("settings.get")).result as { language: string; web: { download: string } | null };
    expect(view.language).toBe("en");
    expect(view.web?.download).toBe("https://qalaa.example/download");
    // Look-and-feel: any client that knows the token.
    const changed = (await client.call("settings.update", { language: "ar", theme: "dark" })).result as { language: string; theme: string };
    expect(changed).toMatchObject({ language: "ar", theme: "dark" });
    expect(client.events.some((e) => e.event === "settings.changed")).toBe(true);
    expect(JSON.parse(await readFile(join(dataDir, "settings.json"), "utf8")).theme).toBe("dark");
    // Where data goes and what protects the computer: refused before the handler runs.
    for (const [method, params] of [
      ["settings.update", { serverUrl: "https://evil.example" }],
      ["settings.update", { theme: "light", allowRemote: true }],
      ["account.link", { code: "ABCD-1234" }],
      ["account.unlink", {}],
      ["home.silent", { hours: 8 }],
      ["protection.watch_add", { path: folder }],
      ["protection.watch_remove", { path: folder }],
      ["backup.set_destination", { path: folder }],
      ["backup.set_password", { password: "a long enough password" }],
      ["backup.restore", { file: "Qalaa-backup-20260101-000000.sbk", password: "x", target: folder }],
    ] as const) {
      expect((await client.call(method, params)).error, method).toMatchObject({ code: "caller_unverified" });
    }
    expect(JSON.parse(await readFile(join(dataDir, "settings.json"), "utf8")).serverUrl).toBe("https://qalaa.example");

    expect((await client.call("account.get")).result).toMatchObject({ linked: false, remoteAgent: true });
    // Ending silent mode, and the read-only system tools: any client that knows the token.
    expect((await client.call("home.silent", { hours: 0 })).result).toMatchObject({ silentUntil: null });
    expect((await client.call("tools.storage")).result).toMatchObject({ checkedAt: expect.any(String) });
    expect(((await client.call("tools.interfaces")).result as { interfaces: { name: string }[] }).interfaces.length).toBeGreaterThan(0);
    expect((await client.call("tools.dns_lookup", { query: "127.0.0.1" })).result).toMatchObject({ addresses: [{ class: "loopback" }] });
    // The background service only reports updates; it never installs one.
    expect((await client.call("updates.get")).result).toMatchObject({ installs: false, canInstall: false });
    expect((await client.call("updates.install")).error).toMatchObject({ code: "not_ready" });
    const backup = (await client.call("backup.add_folder", { path: folder })).result as { folders: string[]; hasPassword: boolean };
    expect(backup.folders).toEqual([folder]);
    expect((await client.call("backup.run")).error).toMatchObject({ code: "not_set_up" });
    expect((await client.call("backup.verify", { file: "../../etc/passwd", password: "x" })).error).toMatchObject({ code: "bad_params" });
    client.end();
  });
});

describe.skipIf(process.platform !== "linux")("the background service's monitor (real system readings)", () => {
  it("leases live readings, lists real processes, and refuses changes from an unverified caller", { timeout: 30_000 }, async () => {
    const { spawn } = await import("node:child_process");
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-daemon-monitor-"));
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ language: "en" }));
    const endpoint = join(dataDir, "d.sock");
    const paths = { ...ipcPaths("linux", { QALAA_IPC_ENDPOINT: endpoint }, dataDir) };
    let server: IpcServer | null = null;
    const broadcast = (event: Parameters<IpcServer["broadcast"]>[0], payload: unknown) => server?.broadcast(event, payload);
    const host = await createDaemonHost(dataDir, broadcast);
    server = await startIpcServer(paths, createHandlers(host, broadcast), { version: host.version });
    servers.push(server);
    const client = await Client.connect(endpoint);
    await client.call("hello", { token: (await readFile(paths.tokenFile, "utf8")).trim(), client: "test" });
    const sleeper = spawn("sleep", ["30"], { stdio: "ignore" });
    try {
      const started = (await client.call("monitor.start")).result as { sampling: boolean; historyAvailable: boolean };
      expect(started).toMatchObject({ sampling: true, historyAvailable: true });
      await vi.waitFor(() => expect(client.events.some((e) => e.event === "monitor.sample")).toBe(true), { timeout: 10_000 });
      const sample = client.events.find((e) => e.event === "monitor.sample")!.payload as { cpu: { total: number }; memory: { total: number } };
      expect(sample.memory.total).toBeGreaterThan(0);
      const list = (await client.call("monitor.processes")).result as { available: boolean; items: { pid: number; name: string; protected: boolean }[] };
      expect(list.available).toBe(true);
      expect(list.items.find((p) => p.pid === sleeper.pid)).toMatchObject({ name: "sleep", protected: false });
      expect(list.items.find((p) => p.pid === process.pid)).toMatchObject({ protected: true });
      // Ending a process, or changing a service, needs a verified caller: refused before the handler runs.
      for (const [method, params] of [
        ["monitor.process_control", { pid: sleeper.pid, name: "sleep", action: "end" }],
        ["monitor.service_control", { name: "ssh.service", action: "stop" }],
        ["monitor.service_startup", { name: "ssh.service", enabled: false }],
      ] as const) {
        expect((await client.call(method, params)).error, method).toMatchObject({ code: "caller_unverified" });
      }
      expect(sleeper.exitCode).toBeNull();
      // The same check a verified caller goes through, on the real process.
      const exited = new Promise((resolve) => sleeper.once("exit", resolve));
      await host.monitor.processControl({ pid: sleeper.pid, name: "sleep", action: "end" });
      await exited;
      expect((await client.call("monitor.security_log", { limit: 5 })).result).toMatchObject({ available: true, events: [{ kind: "process" }] });
      expect((await client.call("monitor.stop")).result).toMatchObject({ sampling: false });
    } finally {
      sleeper.kill();
      host.monitor.stopRecording();
      client.end();
    }
  });
});

describe.skipIf(process.platform !== "linux")("the background service's tools", () => {
  // A heavy test (a real service, real files, the junk finder): 60 s under a fully parallel run.
  it("previews shredding for any client, but shreds only for a verified caller", { timeout: 60_000 }, async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-daemon-tools-"));
    // The junk finder walks the home folder's caches: give it an empty home, so the test
    // doesn't depend on (and time out on) whatever the machine running it has cached.
    const realHome = process.env.HOME;
    process.env.HOME = await mkdtemp(join(tmpdir(), "qalaa-home-"));
    onTestFinished(() => {
      process.env.HOME = realHome;
    });
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ language: "en" }));
    const victim = join(dataDir, "..", `${dataDir.split("/").pop()}-victim.txt`);
    await writeFile(victim, "keep me");
    const endpoint = join(dataDir, "d.sock");
    const paths = { ...ipcPaths("linux", { QALAA_IPC_ENDPOINT: endpoint }, dataDir) };
    let server: IpcServer | null = null;
    const broadcast = (event: Parameters<IpcServer["broadcast"]>[0], payload: unknown) => server?.broadcast(event, payload);
    const host = await createDaemonHost(dataDir, broadcast);
    server = await startIpcServer(paths, createHandlers(host, broadcast), { version: host.version });
    servers.push(server);
    const client = await Client.connect(endpoint);
    await client.call("hello", { token: (await readFile(paths.tokenFile, "utf8")).trim(), client: "test" });
    try {
      expect((await client.call("tools.junk")).result).toMatchObject({ categories: expect.any(Array) });
      expect((await client.call("tools.firewall")).result).toEqual({ supported: false, blocked: [], listed: false });
      const preview = (await client.call("tools.shred_check", { paths: [victim, dataDir] })).result as { items: { reason: string | null }[]; ticket: string };
      expect(preview.items.map((i) => i.reason)).toEqual([null, "system"]);
      expect((await client.call("tools.shred", { ticket: preview.ticket })).error).toMatchObject({ code: "caller_unverified" });
      expect((await client.call("tools.firewall_block", { path: "/usr/bin/curl" })).error).toMatchObject({ code: "caller_unverified" });
      expect(await readFile(victim, "utf8")).toBe("keep me");
      // Disk space, duplicates, programs: read-only, any client.
      const files = join(dataDir, "files");
      await mkdir(files);
      await writeFile(join(files, "a.txt"), "same");
      await writeFile(join(files, "b.txt"), "same");
      expect((await client.call("tools.space", { path: files })).result).toMatchObject({ files: 2, bytes: 8 });
      const dupes = (await client.call("tools.duplicates", { path: files })).result as { groups: { paths: string[] }[] };
      expect(dupes.groups.map((g) => g.paths)).toEqual([[join(files, "a.txt"), join(files, "b.txt")]]);
      expect((await client.call("tools.space", { path: "relative" })).error).toMatchObject({ code: "bad_params" });
      expect((await client.call("tools.apps")).result).toMatchObject({ apps: expect.any(Array) });
      const check = (await client.call("tools.process_check")).result as { supported: boolean; programs: { pids: number[] }[] };
      expect(check.supported).toBe(true);
      expect(check.programs.some((p) => p.pids.includes(process.pid))).toBe(true);
    } finally {
      host.monitor.stopRecording();
      client.end();
      await rm(victim, { force: true });
    }
  });
});

describe.skipIf(process.platform !== "linux")("History & reports over a real socket", () => {
  it("lists the scan history and saves labelled exports without the IPC token", { timeout: 60_000 }, async () => {
    const dataDir = await mkdtemp(join(tmpdir(), "qalaa-daemon-reports-"));
    const exports = join(dataDir, "exports");
    vi.stubEnv("QALAA_EXPORT_DIR", exports);
    await writeFile(join(dataDir, "settings.json"), JSON.stringify({ language: "en" }));
    const endpoint = join(dataDir, "d.sock");
    const paths = { ...ipcPaths("linux", { QALAA_IPC_ENDPOINT: endpoint }, dataDir) };
    let server: IpcServer | null = null;
    const broadcast = (event: Parameters<IpcServer["broadcast"]>[0], payload: unknown) => server?.broadcast(event, payload);
    const host = await createDaemonHost(dataDir, broadcast);
    server = await startIpcServer(paths, createHandlers(host, broadcast), { version: host.version });
    servers.push(server);
    const client = await Client.connect(endpoint);
    const token = (await readFile(paths.tokenFile, "utf8")).trim();
    await client.call("hello", { token, client: "test" });
    try {
      expect((await client.call("reports.history")).result).toMatchObject({ entries: [], total: 0, threats: 0 });
      // The token appears in Qalaa's own log, then must not appear in the export of that log.
      host.monitor.log("test", "info", `diagnostic token=${token} and ${token}`);
      const saved = (await client.call("reports.export", { kind: "activity_log", format: "csv" })).result as { path: string; folder: string; signed: boolean; sha256: string };
      expect(saved.folder).toBe(exports);
      expect(saved.signed).toBe(false);
      const text = await readFile(saved.path, "utf8");
      expect(text).toContain("diagnostic token=[removed]");
      expect(text).not.toContain(token);
      expect(text).toContain("not signed");
      const inventory = (await client.call("reports.export", { kind: "inventory", format: "html" })).result as { path: string };
      expect(await readFile(inventory.path, "utf8")).toContain("Hardware inventory");
      expect((await client.call("reports.export", { kind: "security", format: "pdf" })).error).toMatchObject({ code: "bad_params" });
    } finally {
      vi.unstubAllEnvs();
      host.monitor.stopRecording();
      client.end();
    }
  });
});

describe.skipIf(process.platform === "win32")("the socket folder", () => {
  it("must be this user's, closed to others, with a parent others can't write to", async () => {
    const { chmod, mkdir, symlink } = await import("node:fs/promises");
    const base = await mkdtemp(join(tmpdir(), "qalaa-sockdir-"));
    const good = join(base, "qalaa");
    await mkdir(good, { mode: 0o700 });
    await chmod(base, 0o700);
    await expect(assertPrivateDir(good)).resolves.toBeUndefined();

    await chmod(good, 0o755);
    await expect(assertPrivateDir(good)).rejects.toThrow(/other users/);
    await chmod(good, 0o700);

    await chmod(base, 0o777);
    await expect(assertPrivateDir(good)).rejects.toThrow(/Other users can write/);
    await chmod(base, 0o700);

    // Another user's folder (simulated by claiming a different uid).
    await expect(assertPrivateDir(good, (process.getuid?.() ?? 0) + 1)).rejects.toThrow(/another user/);

    const link = join(base, "link");
    await symlink(good, link);
    await expect(assertPrivateDir(link)).rejects.toThrow(/plain folder/);
  });
});

