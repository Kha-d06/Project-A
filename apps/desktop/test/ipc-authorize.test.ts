/**
 * Caller authentication for qalaa-ipc:
 * - the policy (which requests lower protection);
 * - the Node listener: callers are unverified, so those requests are refused;
 * - the native gate (qalaa-ipc-gate), when its binary is built: peers are
 *   checked by the kernel, verified callers may make those requests, and a
 *   connection from another user is refused before it can send anything.
 *
 * Build the gate for the last group with
 *   cargo build -p qalaa-ipc-gate --manifest-path ../desktop-native/Cargo.toml
 * or point QALAA_IPC_GATE_TEST at a binary.
 */
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { type Socket, createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { SENSITIVE_METHODS, needsVerifiedCaller } from "../src/core/authorize";
import { findIpcGate, isPackagedRuntime } from "../src/core/paths";
import { type IpcServer, parseGateMessage, startIpcServer } from "../src/core/server";

const servers: IpcServer[] = [];
afterEach(async () => {
  while (servers.length) await servers.pop()?.close();
});

describe("which requests need a verified caller", () => {
  it("always: restoring from quarantine, exclusions, trusting, resuming halted processes", () => {
    for (const method of ["quarantine.restore", "scan.exclude", "listeners.trust", "network.trust", "protection.halted", "protection.folder_remove", "vpn.guard"]) {
      expect(needsVerifiedCaller(method, { on: true }), method).toBe(true);
    }
  });

  it("switches only when they turn something off, or the parameters are unclear", () => {
    expect(needsVerifiedCaller("protection.realtime", { on: true })).toBe(false);
    expect(needsVerifiedCaller("protection.realtime", { on: false })).toBe(true);
    expect(needsVerifiedCaller("protection.realtime", {})).toBe(true);
    expect(needsVerifiedCaller("protection.realtime", undefined)).toBe(true);
    expect(needsVerifiedCaller("protection.realtime", { on: "false" })).toBe(true);
    expect(needsVerifiedCaller("settings.set", { networkWatch: true, safeDns: true })).toBe(false);
    expect(needsVerifiedCaller("settings.set", { networkWatch: true, safeDns: false })).toBe(true);
    expect(needsVerifiedCaller("settings.set", { serverUrl: "https://x" })).toBe(true);
    expect(needsVerifiedCaller("privacy.lock", { device: "camera", block: true })).toBe(false);
    expect(needsVerifiedCaller("privacy.lock", { device: "camera", block: false })).toBe(true);
    expect(needsVerifiedCaller("vpn.killswitch", { on: false })).toBe(true);
    expect(needsVerifiedCaller("safedns.adblock", { on: false })).toBe(true);
  });

  it("not: reading status, scanning, quarantining, blocking", () => {
    for (const method of ["home.get", "scan.quick", "quarantine.add", "quarantine.list", "listeners.block", "behaviour.stop"]) {
      expect(needsVerifiedCaller(method, undefined), method).toBe(false);
    }
    expect(SENSITIVE_METHODS).toContain("quarantine.restore");
  });
});

describe("gate messages are parsed strictly", () => {
  it("accepts the documented shapes and rejects anything else", () => {
    expect(parseGateMessage('{"t":"ready"}')).toEqual({ t: "ready" });
    expect(parseGateMessage('{"t":"open","c":3,"uid":1000,"pid":9}')).toMatchObject({ t: "open", c: 3, uid: 1000, pid: 9 });
    expect(parseGateMessage('{"t":"line","c":3,"d":"{}"}')).toEqual({ t: "line", c: 3, d: "{}" });
    expect(parseGateMessage('{"t":"open","c":0}')).toBeNull();
    expect(parseGateMessage('{"t":"open","c":-1}')).toBeNull();
    expect(parseGateMessage('{"t":"line","c":3}')).toBeNull();
    expect(parseGateMessage('{"t":"open","c":3,"uid":-5}')).toMatchObject({ uid: undefined });
    expect(parseGateMessage('{"t":"verified","c":3}')).toBeNull();
    expect(parseGateMessage("not json")).toBeNull();
  });
});

describe("finding the gate", () => {
  it("never searches PATH, and needs an absolute, executable file", async () => {
    const seen: string[] = [];
    const found = await findIpcGate({ PATH: "/usr/bin", QALAA_IPC_GATE: "relative/gate" }, "/opt/qalaa/qalaa", undefined, "linux", async (p) => (seen.push(p), false));
    expect(found).toBeNull();
    expect(seen).toEqual(["/opt/qalaa/qalaa-ipc-gate"]);
    expect(await findIpcGate({}, "/opt/qalaa/qalaa", "/opt/qalaa/resources", "linux", async (p) => p === "/opt/qalaa/resources/bin/qalaa-ipc-gate")).toBe("/opt/qalaa/resources/bin/qalaa-ipc-gate");
  });

  it("packaged builds are told apart from development runs", () => {
    expect(isPackagedRuntime({ resourcesPath: "/opt/q/resources", execPath: "/opt/q/qalaa" } as never)).toBe(true);
    expect(isPackagedRuntime({ resourcesPath: "/x/node_modules/electron/dist/resources", execPath: "/x/node_modules/electron/dist/electron" } as never)).toBe(false);
    expect(isPackagedRuntime({ resourcesPath: "/r", execPath: "/r/e", defaultApp: true } as never)).toBe(false);
    expect(isPackagedRuntime({ execPath: "/usr/bin/node" } as never)).toBe(false);
  });

  it("a packaged build without the gate refuses to start (no weaker listener)", async () => {
    const dir = await mkdtemp(join(tmpdir(), "qalaa-gate-req-"));
    const paths = { endpoint: join(dir, "d.sock"), socketDir: null, tokenFile: join(dir, "t"), endpointFile: null };
    await expect(startIpcServer(paths, {}, { version: "t" }, { gate: null, requireGate: true })).rejects.toThrow(/qalaa-ipc-gate/);
    expect(existsSync(paths.endpoint)).toBe(false);
  });
});

function open(endpoint: string): Promise<Socket> {
  return new Promise((ok, fail) => {
    const socket = createConnection(endpoint, () => ok(socket));
    socket.once("error", fail);
  });
}

function call(socket: Socket, id: number, method: string, params?: unknown): Promise<Record<string, unknown>> {
  return new Promise((ok, fail) => {
    let buffer = "";
    const onData = (chunk: Buffer) => {
      buffer += chunk.toString();
      for (const line of buffer.split("\n").slice(0, -1)) {
        const message = JSON.parse(line) as Record<string, unknown>;
        if (message.id === id) {
          socket.off("data", onData);
          ok(message);
        }
      }
    };
    socket.on("data", onData);
    socket.once("close", () => fail(new Error("closed")));
    socket.write(`${JSON.stringify({ id, method, params })}\n`);
  });
}

function handlersWithLog() {
  const ran: string[] = [];
  const handler = (name: string) => async () => (ran.push(name), { ok: name });
  return { ran, handlers: { "quarantine.restore": handler("quarantine.restore"), "protection.realtime": handler("protection.realtime"), "home.get": handler("home.get") } };
}

async function setupServer(gate: string | null, onSecurityEvent?: (e: unknown) => void) {
  const root = await mkdtemp(join(tmpdir(), "qalaa-auth-"));
  const socketDir = join(root, "sock");
  const paths = { endpoint: join(socketDir, "d.sock"), socketDir, tokenFile: join(root, "ipc-token"), endpointFile: null };
  const { ran, handlers } = handlersWithLog();
  const server = await startIpcServer(paths, handlers, { version: "t" }, { gate, onSecurityEvent: onSecurityEvent as never });
  servers.push(server);
  return { paths, ran, server, token: (await readFile(paths.tokenFile, "utf8")).trim() };
}

describe.skipIf(process.platform === "win32")("the Node listener (no gate): callers are unverified", () => {
  it("refuses to restore from quarantine or switch protection off, before the handler runs", async () => {
    const events: unknown[] = [];
    const { paths, ran, token } = await setupServer(null, (e) => events.push(e));
    const socket = await open(paths.endpoint);
    expect((await call(socket, 1, "hello", { token })).result).toMatchObject({ callerVerified: false });
    expect((await call(socket, 2, "quarantine.restore", { id: "x" })).error).toMatchObject({ code: "caller_unverified" });
    expect((await call(socket, 3, "protection.realtime", { on: false })).error).toMatchObject({ code: "caller_unverified" });
    expect((await call(socket, 4, "protection.realtime", { on: true })).result).toEqual({ ok: "protection.realtime" });
    expect((await call(socket, 5, "home.get")).result).toEqual({ ok: "home.get" });
    expect(ran).toEqual(["protection.realtime", "home.get"]);
    expect(events).toHaveLength(2);
    socket.destroy();
  });
});

const builtGate = resolve(__dirname, "../../desktop-native/target/debug/qalaa-ipc-gate");
const gateBinary = process.env.QALAA_IPC_GATE_TEST ?? (existsSync(builtGate) ? builtGate : null);

describe.skipIf(process.platform === "win32" || !gateBinary)("through qalaa-ipc-gate", () => {
  it("verified callers may restore and switch off; the token is still required", async () => {
    const { paths, ran, server, token } = await setupServer(gateBinary);
    expect(server.mode).toBe("gate");
    const stranger = await open(paths.endpoint);
    expect((await call(stranger, 1, "quarantine.restore", { id: "x" })).error).toMatchObject({ code: "unauthorized" });
    const socket = await open(paths.endpoint);
    expect((await call(socket, 1, "hello", { token })).result).toMatchObject({ callerVerified: true });
    expect((await call(socket, 2, "quarantine.restore", { id: "x" })).result).toEqual({ ok: "quarantine.restore" });
    expect((await call(socket, 3, "protection.realtime", { on: false })).result).toEqual({ ok: "protection.realtime" });
    expect(ran).toEqual(["quarantine.restore", "protection.realtime"]);
    socket.destroy();
  });

  it("the socket is owner-only and goes away with the service", async () => {
    const { paths, server } = await setupServer(gateBinary);
    const { mode } = await import("node:fs/promises").then((fs) => fs.stat(paths.endpoint));
    expect(mode & 0o777).toBe(0o600);
    await servers.splice(servers.indexOf(server), 1)[0]!.close();
    expect(existsSync(paths.endpoint)).toBe(false);
  });

  it.skipIf(process.getuid?.() !== 0)("a connection from another user is refused by the gate before it can send anything", async () => {
    const events: { kind: string; detail: Record<string, unknown> }[] = [];
    const { paths, token } = await setupServer(gateBinary, (e) => events.push(e as never));
    // Open the folder and socket to everyone, as a misconfiguration would, so only the gate's own check stands.
    await chmod(join(paths.socketDir!, ".."), 0o755);
    await chmod(paths.socketDir!, 0o755);
    await chmod(paths.endpoint, 0o666);
    const tokenCopy = join(await mkdtemp(join(tmpdir(), "qalaa-tok-")), "t");
    await mkdir(join(tokenCopy, ".."), { recursive: true });
    await writeFile(tokenCopy, token, { mode: 0o644 });
    await chmod(join(tokenCopy, ".."), 0o755);
    const script = `const s=require("net").createConnection(${JSON.stringify(paths.endpoint)},()=>{s.write(JSON.stringify({id:1,method:"hello",params:{token:require("fs").readFileSync(${JSON.stringify(tokenCopy)},"utf8")}})+"\\n")});let got="";s.on("data",d=>got+=d);s.on("close",()=>{process.stdout.write(JSON.stringify({got}));});s.on("error",e=>process.stdout.write(JSON.stringify({error:e.code})));`;
    const output = await new Promise<string>((ok) => {
      const child = spawn(process.execPath, ["-e", script], { uid: 65534, gid: 65534 });
      let out = "";
      child.stdout.on("data", (d) => (out += d));
      child.on("exit", () => ok(out));
    });
    // Even holding the token, the other user got nothing back.
    // The gate closed the connection unanswered (writing into it may fail with EPIPE).
    expect(output.endsWith(JSON.stringify({ got: "" }))).toBe(true);
    expect(output).not.toContain("protocol");
    await new Promise((r) => setTimeout(r, 100));
    expect(events).toContainEqual(expect.objectContaining({ kind: "refused_peer", detail: expect.objectContaining({ reason: "other_user", uid: 65534 }) }));
  });

  it("when the gate dies, its connections close and nothing falls back to Node", async () => {
    const { paths, token, server } = await setupServer(gateBinary);
    const socket = await open(paths.endpoint);
    await call(socket, 1, "hello", { token });
    const { readdirSync, readFileSync } = await import("node:fs");
    const pid = readdirSync("/proc")
      .filter((d) => /^\d+$/.test(d))
      .find((d) => {
        try {
          return readFileSync(`/proc/${d}/cmdline`, "utf8").includes(`--endpoint\0${paths.endpoint}`);
        } catch {
          return false;
        }
      });
    expect(pid).toBeDefined();
    process.kill(Number(pid), "SIGKILL");
    await new Promise((r) => socket.once("close", r));
    for (let i = 0; i < 50 && server.clients() > 0; i++) await new Promise((r) => setTimeout(r, 20));
    expect(server.clients()).toBe(0);
    expect(server.mode).toBe("gate");
  });
});

describe("the Electron shell and the daemon share one data folder", () => {
  it("names the old Electron folder after the package, and moves it only when the shared one doesn't exist", async () => {
    const { adoptLegacyDataDir, dataDirFor, legacyElectronDataDir } = await import("../src/core/paths");
    const env = { XDG_CONFIG_HOME: "/home/u/.config" };
    expect(legacyElectronDataDir("linux", env)).toBe("/home/u/.config/@sentinel/desktop");
    expect(dataDirFor("linux", env)).toBe("/home/u/.config/Qalaa Desktop");
    const moves: string[] = [];
    const fs = (present: string[]) => ({ existsSync: (p: string) => present.includes(p), renameSync: (a: string, b: string) => void moves.push(`${a} -> ${b}`), mkdirSync: () => undefined });
    expect(adoptLegacyDataDir("/old", "/new", fs(["/old"]))).toBe(true);
    expect(adoptLegacyDataDir("/old", "/new", fs(["/old", "/new"]))).toBe(false);
    expect(adoptLegacyDataDir("/old", "/new", fs([]))).toBe(false);
    expect(moves).toEqual(["/old -> /new"]);
  });
});
