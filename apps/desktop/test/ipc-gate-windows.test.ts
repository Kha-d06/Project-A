/**
 * qalaa-ipc-gate on Windows, run on a real Windows machine (CI job
 * desktop-windows-gate). Needs QALAA_IPC_GATE_TEST pointing at the built gate.
 * What it can't do: a second Windows user (docs/windows-pipe-test.md, V2 and V6).
 */
import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, readFile } from "node:fs/promises";
import { type Socket, createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import { freshPipeName } from "../src/core/paths";
import { type IpcServer, startIpcServer } from "../src/core/server";

const gate = process.env.QALAA_IPC_GATE_TEST;
const servers: IpcServer[] = [];
afterEach(async () => {
  while (servers.length) await servers.pop()?.close();
});

function call(socket: Socket, id: number, method: string, params?: unknown): Promise<Record<string, unknown>> {
  return new Promise((ok, fail) => {
    let buffer = "";
    socket.on("data", (chunk: Buffer) => {
      buffer += chunk.toString();
      for (const line of buffer.split("\n").slice(0, -1)) {
        const message = JSON.parse(line) as Record<string, unknown>;
        if (message.id === id) ok(message);
      }
    });
    socket.once("close", () => fail(new Error("closed")));
    socket.write(`${JSON.stringify({ id, method, params })}\n`);
  });
}

async function start() {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-wgate-"));
  const paths = { endpoint: freshPipeName("ci"), socketDir: null, tokenFile: join(dir, "ipc-token"), endpointFile: join(dir, "ipc-endpoint") };
  const server = await startIpcServer(paths, { "quarantine.restore": async () => "restored" }, { version: "t" }, { gate });
  servers.push(server);
  return { paths, server, token: (await readFile(paths.tokenFile, "utf8")).trim() };
}

describe.runIf(process.platform === "win32" && gate)("qalaa-ipc-gate on Windows", () => {
  it("relays, and the caller is verified by token SID", async () => {
    const { paths, token } = await start();
    expect((await readFile(paths.endpointFile!, "utf8")).trim()).toBe(paths.endpoint);
    const socket = await new Promise<Socket>((ok) => {
      const s = createConnection(paths.endpoint, () => ok(s));
    });
    expect((await call(socket, 1, "hello", { token })).result).toMatchObject({ callerVerified: true });
    expect((await call(socket, 2, "quarantine.restore", {})).result).toBe("restored");
    socket.destroy();
  });

  // Reads the ACL with a cold PowerShell start: 2.1 s on one CI run, 6.6 s on another, past
  // Vitest's 5 s default. The assertions are unchanged.
  it("the pipe's ACL grants only the current user", { timeout: 30_000 }, async () => {
    const { paths } = await start();
    const name = paths.endpoint.replace(/^\\\\\.\\pipe\\/, "");
    const script = `$acl = [System.IO.Directory]::GetAccessControl('\\\\.\\pipe\\${name}'); $acl.Access | ForEach-Object { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value + '|' + $_.AccessControlType + '|' + $_.FileSystemRights }; 'OWNER|' + $acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value; 'ME|' + [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value`;
    const out = execFileSync("powershell", ["-NoProfile", "-Command", script], { encoding: "utf8" }).trim().split(/\r?\n/);
    const me = out.find((l) => l.startsWith("ME|"))!.slice(3);
    const entries = out.filter((l) => !l.startsWith("ME|") && !l.startsWith("OWNER|"));
    expect(out).toContain(`OWNER|${me}`);
    expect(entries.length).toBeGreaterThan(0);
    for (const entry of entries) expect(entry.split("|")[0], entry).toBe(me);
  });

  it("a second gate on a name that already exists fails instead of sharing it", async () => {
    const { paths } = await start();
    const code = await new Promise<number | null>((ok) => {
      const second = spawn(gate!, ["--endpoint", paths.endpoint]);
      second.on("exit", (c) => ok(c));
    });
    expect(code).toBe(1);
  });
});
