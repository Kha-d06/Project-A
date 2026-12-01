/**
 * The qalaa-ipc server. Shared by the headless daemon and the Electron shell.
 * Clients must say `hello` with the token first; requests are answered in
 * order per connection; events go to every authenticated client.
 *
 * Two ways to listen:
 * - **Through qalaa-ipc-gate** (native, preferred, required in packaged builds):
 *   the gate owns the socket or pipe, checks each peer's user with the
 *   operating system, and relays lines over its stdin/stdout. Its connections
 *   carry a verified caller, which requests that weaken protection need
 *   (authorize.ts).
 * - **Node's own listener** (development only, when no gate binary exists):
 *   the same token rules, but callers are unverified, so those requests are
 *   refused. There is no fallback from the gate to this at run time.
 */
import { type ChildProcessWithoutNullStreams, spawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { chmod, lstat, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { type Server, type Socket, createConnection, createServer } from "node:net";

import { type Caller, UNVERIFIED, needsVerifiedCaller } from "./authorize";
import type { Handler } from "./handlers";
import { type IpcPaths, validPipeName } from "./paths";
import { type EventMessage, IpcError, MAX_LINE_BYTES, PROTOCOL_VERSION, type Response, parseRequest } from "./protocol";

/** A connection that hasn't said hello with the token by then is closed. */
export const HELLO_DEADLINE_MS = 5_000;
/** Connections at once, and of those, ones that haven't authenticated yet. */
export const MAX_CONNECTIONS = 64;
export const MAX_UNAUTHENTICATED = 8;
/** How long the gate may take to create the endpoint. */
const GATE_READY_MS = 10_000;

export interface IpcServer {
  broadcast(event: string, payload: unknown): void;
  close(): Promise<void>;
  clients(): number;
  /** "gate" when connections come through qalaa-ipc-gate, "node" otherwise. */
  mode: "gate" | "node";
}

export interface ServerOptions {
  helloDeadlineMs?: number;
  maxUnauthenticated?: number;
  /** Path of qalaa-ipc-gate, or null when it isn't installed. */
  gate?: string | null;
  /** Refuse to start without the gate (packaged builds). */
  requireGate?: boolean;
  /** Told about connections the gate turned away and requests refused for want of a verified caller. */
  onSecurityEvent?: (event: { kind: "refused_peer" | "unverified_caller"; detail: Record<string, unknown> }) => void;
}

/** Reads the token, creating one (mode 0600) the first time. */
export async function loadToken(file: string): Promise<string> {
  try {
    const existing = (await readFile(file, "utf8")).trim();
    if (/^[a-f0-9]{64}$/.test(existing)) return existing;
  } catch {
    // create below
  }
  const token = randomBytes(32).toString("hex");
  await writeFile(file, token, { mode: 0o600 });
  await chmod(file, 0o600).catch(() => undefined);
  return token;
}

/** The id of a request, even one that fails validation, so the client gets its answer. */
function requestId(line: string): number {
  try {
    const id = (JSON.parse(line) as { id?: unknown }).id;
    return typeof id === "number" && Number.isInteger(id) && id >= 0 ? id : 0;
  } catch {
    return 0;
  }
}

function sameToken(a: string, b: string): boolean {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

/**
 * The socket's folder must belong to this user and be closed to everyone else,
 * and so must its parent unless root owns it. Otherwise another user who created
 * the folder first (the /tmp fallback when XDG_RUNTIME_DIR isn't set) could
 * swap the socket and collect the token from the next client.
 */
export async function assertPrivateDir(dir: string, uid: number | undefined = process.getuid?.()): Promise<void> {
  if (uid === undefined) return; // Windows: no socket folder
  const info = await lstat(dir);
  if (!info.isDirectory() || info.isSymbolicLink()) throw new Error(`${dir} isn't a plain folder, so the background service won't listen there.`);
  if (info.uid !== uid) throw new Error(`${dir} belongs to another user, so the background service won't listen there.`);
  if (info.mode & 0o077) throw new Error(`${dir} can be opened by other users, so the background service won't listen there.`);
  const parent = await lstat(dirname(dir));
  if (parent.uid !== uid && parent.uid !== 0) throw new Error(`${dirname(dir)} belongs to another user, so the background service won't listen there.`);
  if (parent.uid === uid && parent.mode & 0o022) throw new Error(`Other users can write to ${dirname(dir)}, so the background service won't listen there.`);
}

/** True when another process already answers on this endpoint. */
export function endpointInUse(endpoint: string): Promise<boolean> {
  return new Promise((resolve) => {
    const probe = createConnection(endpoint);
    probe.once("connect", () => {
      probe.destroy();
      resolve(true);
    });
    probe.once("error", () => resolve(false));
  });
}

/** One client connection, whichever way it arrived. */
interface Conn {
  caller: Caller;
  send(line: string): void;
  /** Closes after what was sent. */
  end(): void;
  destroy(): void;
  isClosed(): boolean;
}

/** Messages from the gate (see crates/qalaa-ipc-gate/src/relay.rs). */
type GateUp =
  | { t: "ready" }
  | { t: "open"; c: number; uid?: number; pid?: number; exe?: string }
  | { t: "line"; c: number; d: string }
  | { t: "close"; c: number }
  | { t: "refused"; uid?: number; pid?: number; reason: string };

export function parseGateMessage(line: string): GateUp | null {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return null;
  }
  if (!value || typeof value !== "object") return null;
  const m = value as Record<string, unknown>;
  const id = typeof m.c === "number" && Number.isSafeInteger(m.c) && m.c > 0 ? m.c : null;
  const num = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : undefined);
  switch (m.t) {
    case "ready":
      return { t: "ready" };
    case "open":
      return id === null ? null : { t: "open", c: id, uid: num(m.uid), pid: num(m.pid), exe: typeof m.exe === "string" ? m.exe.slice(0, 1024) : undefined };
    case "line":
      return id === null || typeof m.d !== "string" ? null : { t: "line", c: id, d: m.d };
    case "close":
      return id === null ? null : { t: "close", c: id };
    case "refused":
      return { t: "refused", uid: num(m.uid), pid: num(m.pid), reason: typeof m.reason === "string" ? m.reason.slice(0, 64) : "unknown" };
    default:
      return null;
  }
}

/** Splits a byte stream into lines, giving up on one longer than the protocol allows. */
function lineSplitter(onLine: (line: string) => void, onTooLong: () => void) {
  let buffer = "";
  return (chunk: string) => {
    buffer += chunk;
    if (Buffer.byteLength(buffer) > MAX_LINE_BYTES && !buffer.includes("\n")) {
      buffer = "";
      onTooLong();
      return;
    }
    let newline: number;
    while ((newline = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (line) onLine(line);
    }
  };
}

export async function startIpcServer(paths: IpcPaths, handlers: Record<string, Handler>, info: { version: string }, options: ServerOptions = {}): Promise<IpcServer> {
  const helloDeadlineMs = options.helloDeadlineMs ?? HELLO_DEADLINE_MS;
  const maxUnauthenticated = options.maxUnauthenticated ?? MAX_UNAUTHENTICATED;
  if (!options.gate && options.requireGate) {
    throw new Error("The background service's secure listener (qalaa-ipc-gate) is missing, so it won't accept connections. Reinstall Qalaa.");
  }
  const token = await loadToken(paths.tokenFile);
  if (await endpointInUse(paths.endpoint)) throw new Error("Another Qalaa background service is already running.");
  // Windows: this run's pipe has a fresh random name; a previous run's is in the endpoint file.
  if (paths.endpointFile) {
    const previous = (await readFile(paths.endpointFile, "utf8").catch(() => "")).trim();
    if (validPipeName(previous) && (await endpointInUse(previous))) throw new Error("Another Qalaa background service is already running.");
  }
  if (paths.socketDir) {
    await mkdir(paths.socketDir, { recursive: true, mode: 0o700 });
    await chmod(paths.socketDir, 0o700).catch(() => undefined);
    await assertPrivateDir(paths.socketDir);
  }
  // A stale socket file from a crash; endpointInUse() showed nobody answers on it.
  if (process.platform !== "win32") await rm(paths.endpoint, { force: true });

  const authed = new Set<Conn>();
  let unauthenticated = 0;
  const sendMessage = (conn: Conn, message: Response | EventMessage) => conn.send(JSON.stringify(message));

  /** Admission, the hello deadline and per-connection request ordering, for either transport. */
  function accept(conn: Conn): { onLine: (line: string) => void; onClose: () => void } | null {
    // Too many connections still waiting to say hello: refuse more (exhaustion).
    if (unauthenticated >= maxUnauthenticated) {
      conn.destroy();
      return null;
    }
    unauthenticated += 1;
    let counted = true;
    const settle = () => {
      if (counted) unauthenticated -= 1;
      counted = false;
      clearTimeout(deadline);
    };
    const deadline = setTimeout(() => {
      if (!authed.has(conn)) conn.destroy();
    }, helloDeadlineMs);
    deadline.unref?.();
    let queue = Promise.resolve();
    return {
      onLine: (line) => {
        queue = queue.then(() => handle(conn, line, settle));
      },
      onClose: () => {
        authed.delete(conn);
        settle();
      },
    };
  }

  async function handle(conn: Conn, line: string, authenticated: () => void) {
    if (conn.isClosed()) return;
    let id = requestId(line);
    try {
      const request = parseRequest(line);
      id = request.id;
      if (!authed.has(conn)) {
        const given = (request.params as { token?: unknown } | undefined)?.token;
        if (request.method !== "hello" || typeof given !== "string" || !sameToken(given, token)) {
          sendMessage(conn, { id, error: { code: "unauthorized", message: "Say hello with the token first." } });
          conn.end();
          return;
        }
        authed.add(conn);
        authenticated();
        sendMessage(conn, { id, result: { protocol: PROTOCOL_VERSION, version: info.version, callerVerified: conn.caller.verified } });
        return;
      }
      const handler = Object.hasOwn(handlers, request.method) ? handlers[request.method] : undefined;
      if (!handler) throw new IpcError("unknown_method", `No method "${request.method}".`);
      // Checked before the handler runs: nothing of the request is acted on.
      if (needsVerifiedCaller(request.method, request.params) && !conn.caller.verified) {
        options.onSecurityEvent?.({ kind: "unverified_caller", detail: { method: request.method } });
        throw new IpcError(
          "caller_unverified",
          "This change lowers your protection, so it needs a connection whose user Windows, macOS or Linux has confirmed. Make it from the Qalaa app, or reinstall Qalaa if this keeps happening.",
        );
      }
      sendMessage(conn, { id, result: await handler(request.params) });
    } catch (error) {
      const code = error instanceof IpcError ? error.code : "failed";
      const message = error instanceof Error ? error.message : String(error);
      sendMessage(conn, { id, error: { code, message } });
    }
  }

  const close = options.gate ? await listenThroughGate(options.gate) : await listenWithNode();

  // Published only after the endpoint exists, readable only by this user (the data folder's ACL).
  if (paths.endpointFile) {
    const temporary = `${paths.endpointFile}.${process.pid}.tmp`;
    await writeFile(temporary, paths.endpoint, { mode: 0o600 });
    await rename(temporary, paths.endpointFile);
  }

  return {
    mode: options.gate ? "gate" : "node",
    broadcast(event, payload) {
      for (const conn of authed) sendMessage(conn, { event, payload });
    },
    clients: () => authed.size,
    close: async () => {
      for (const conn of authed) conn.destroy();
      await close();
      // Remove the endpoint file only if it still names this run's pipe.
      if (!paths.endpointFile) return;
      const current = await readFile(paths.endpointFile, "utf8").catch(() => "");
      if (current.trim() === paths.endpoint) await rm(paths.endpointFile, { force: true }).catch(() => undefined);
    },
  };

  async function listenWithNode(): Promise<() => Promise<void>> {
    const server: Server = createServer((socket: Socket) => {
      let closed = false;
      const conn: Conn = {
        caller: UNVERIFIED,
        send: (line) => {
          if (!socket.destroyed) socket.write(`${line}\n`);
        },
        end: () => socket.end(),
        destroy: () => socket.destroy(),
        isClosed: () => closed || socket.destroyed,
      };
      const session = accept(conn);
      if (!session) return;
      socket.setEncoding("utf8");
      socket.on("error", () => socket.destroy());
      socket.on("close", () => {
        closed = true;
        session.onClose();
      });
      socket.on("data", lineSplitter(session.onLine, () => socket.destroy()));
    });
    server.maxConnections = MAX_CONNECTIONS;
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(paths.endpoint, () => resolve());
    });
    if (process.platform !== "win32") await chmod(paths.endpoint, 0o600).catch(() => undefined);
    return () => new Promise<void>((resolve) => server.close(() => resolve()));
  }

  async function listenThroughGate(gatePath: string): Promise<() => Promise<void>> {
    let child: ChildProcessWithoutNullStreams | null = null;
    let stopping = false;
    let restarts = 0;
    const conns = new Map<number, { conn: Conn; session: ReturnType<typeof accept>; closed: boolean }>();

    const toGate = (message: { t: "line"; c: number; d: string } | { t: "close"; c: number }) => {
      if (child && !child.stdin.destroyed) child.stdin.write(`${JSON.stringify(message)}\n`);
    };
    const drop = (id: number) => {
      const entry = conns.get(id);
      if (!entry || entry.closed) return;
      entry.closed = true;
      conns.delete(id);
      entry.session?.onClose();
    };

    const onGateMessage = (message: GateUp, ready: () => void) => {
      switch (message.t) {
        case "ready":
          ready();
          return;
        case "refused":
          options.onSecurityEvent?.({ kind: "refused_peer", detail: { reason: message.reason, uid: message.uid, pid: message.pid } });
          return;
        case "open": {
          if (conns.has(message.c)) return;
          const entry = { conn: null as unknown as Conn, session: null as ReturnType<typeof accept>, closed: false };
          entry.conn = {
            caller: Object.freeze({ verified: true, uid: message.uid, pid: message.pid, exe: message.exe }),
            send: (line) => {
              if (!entry.closed) toGate({ t: "line", c: message.c, d: line });
            },
            end: () => {
              toGate({ t: "close", c: message.c });
              drop(message.c);
            },
            destroy: () => {
              toGate({ t: "close", c: message.c });
              drop(message.c);
            },
            isClosed: () => entry.closed,
          };
          conns.set(message.c, entry);
          entry.session = accept(entry.conn);
          if (!entry.session) conns.delete(message.c);
          return;
        }
        case "line": {
          const entry = conns.get(message.c);
          if (!entry || entry.closed) return;
          if (Buffer.byteLength(message.d) > MAX_LINE_BYTES || message.d.includes("\n")) {
            entry.conn.destroy();
            return;
          }
          if (message.d.trim()) entry.session?.onLine(message.d.trim());
          return;
        }
        case "close":
          drop(message.c);
          return;
      }
    };

    const start = () =>
      new Promise<void>((resolve, reject) => {
        const proc = spawn(gatePath, ["--endpoint", paths.endpoint], { stdio: ["pipe", "pipe", "pipe"], windowsHide: true });
        child = proc;
        let isReady = false;
        const timer = setTimeout(() => {
          if (!isReady) {
            proc.kill();
            reject(new Error("The secure listener (qalaa-ipc-gate) didn't start in time."));
          }
        }, GATE_READY_MS);
        const ready = () => {
          if (isReady) return;
          isReady = true;
          clearTimeout(timer);
          resolve();
        };
        let errors = "";
        // Writes to a gate that just died fail with EPIPE; its exit is handled below.
        proc.stdin.on("error", () => undefined);
        proc.stderr.setEncoding("utf8");
        proc.stderr.on("data", (chunk: string) => {
          errors = (errors + chunk).slice(-2000);
        });
        proc.stdout.setEncoding("utf8");
        // The gate is trusted code, but its lines are still parsed strictly and bounded.
        proc.stdout.on(
          "data",
          lineSplitter(
            (line) => {
              const message = parseGateMessage(line);
              if (message) onGateMessage(message, ready);
            },
            () => proc.kill(),
          ),
        );
        proc.on("error", (error) => {
          clearTimeout(timer);
          if (!isReady) reject(error);
        });
        proc.on("exit", (code) => {
          clearTimeout(timer);
          // Every connection went with it: fail closed, never fall back to the Node listener.
          for (const id of [...conns.keys()]) drop(id);
          if (!isReady) {
            reject(new Error(`The secure listener (qalaa-ipc-gate) stopped: ${errors.trim() || `exit code ${code}`}`));
            return;
          }
          if (stopping) return;
          restarts += 1;
          const wait = Math.min(30_000, 1_000 * 2 ** Math.min(restarts, 5));
          setTimeout(() => {
            if (stopping) return;
            if (process.platform !== "win32") void rm(paths.endpoint, { force: true }).catch(() => undefined);
            start().catch(() => undefined);
          }, wait).unref?.();
        });
      });

    await start();
    return async () => {
      stopping = true;
      const proc = child as ChildProcessWithoutNullStreams | null;
      if (!proc || proc.exitCode !== null || proc.signalCode !== null) return;
      await new Promise<void>((resolve) => {
        proc.once("exit", () => resolve());
        // Closing stdin makes the gate remove its endpoint and exit.
        proc.stdin.end();
        setTimeout(() => proc.kill(), 2_000).unref?.();
      });
    };
  }
}
