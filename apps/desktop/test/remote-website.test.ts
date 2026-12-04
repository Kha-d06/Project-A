/**
 * The website-to-daemon workflow, end to end, against the real Qalaa API
 * (services/api on SQLite): an account on the website makes a link code, the
 * background service links with it and offers its folders, the website starts
 * a folder scan, the service scans and reports a detection by name and hash
 * (no path), and a quarantine command from the website moves only that file.
 *
 * Runs when the API's Python environment is present (services/api/.venv, or
 * QALAA_API_PYTHON); otherwise it is skipped and says so, never passed. CI
 * sets QALAA_REQUIRE_API, which turns a missing environment into a failure.
 */
import { type ChildProcess, spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import { createHandlers } from "../src/core/handlers";
import { createDaemonHost } from "../src/daemon";

const API_DIR = resolve(__dirname, "../../../services/api");
const PYTHON = process.env.QALAA_API_PYTHON ?? join(API_DIR, ".venv", "bin", "python");
const available = existsSync(PYTHON) && process.platform === "linux";
if (!available) {
  // CI sets QALAA_REQUIRE_API so a missing environment fails the run instead of skipping quietly.
  if (process.env.QALAA_REQUIRE_API) throw new Error(`QALAA_REQUIRE_API is set but there is no API Python environment at ${PYTHON}`);
  console.warn(`remote-website.test.ts skipped: no API Python environment at ${PYTHON}`);
}

const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

const cleanup: (() => Promise<void> | void)[] = [];
afterAll(async () => {
  for (const step of cleanup.reverse()) await step();
});

function freePort(): Promise<number> {
  return new Promise((done, fail) => {
    const server = createServer();
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      server.close(() => (typeof address === "object" && address ? done(address.port) : fail(new Error("no port"))));
    });
  });
}

async function until<T>(what: string, check: () => Promise<T | null | undefined | false>, ms = 30_000): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const value = await check().catch(() => null);
    if (value) return value;
    if (Date.now() > end) throw new Error(`Timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 250));
  }
}

async function startApi(work: string): Promise<string> {
  const env = {
    ...process.env,
    SENTINEL_ENVIRONMENT: "test",
    SENTINEL_DATABASE_URL: `sqlite:///${join(work, "api.db")}`,
    SENTINEL_RATE_LIMIT_BACKEND: "memory",
    SENTINEL_RUN_SCANS_INLINE: "true",
    SENTINEL_UPLOAD_DIR: join(work, "uploads"),
    SENTINEL_SESSION_COOKIE_SECURE: "false",
    SENTINEL_FEED_SYNC_ENABLED: "false",
  };
  const run = (args: string[]): ChildProcess => spawn(PYTHON, args, { cwd: API_DIR, env, stdio: ["ignore", "ignore", "pipe"] });
  await new Promise<void>((done, fail) => {
    const setup = run(["-c", "from app.models import Base; from app.core.db import get_engine; Base.metadata.create_all(get_engine())"]);
    setup.on("exit", (code) => (code === 0 ? done() : fail(new Error(`API schema setup exited ${code}`))));
  });
  const port = await freePort();
  const api = run(["-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", String(port)]);
  let log = "";
  api.stderr?.on("data", (chunk) => (log = (log + String(chunk)).slice(-4000)));
  cleanup.push(() => void api.kill());
  const base = `http://127.0.0.1:${port}`;
  await until(`the API to start (${log})`, async () => (await fetch(`${base}/api/v1/user/devices`)).status === 401);
  return base;
}

/** A signed-in website session: a cookie and the CSRF header, as the web app sends them. */
async function website(base: string) {
  const registered = await fetch(`${base}/api/v1/auth/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@example.com", password: "correct horse battery" }),
  });
  expect(registered.status).toBe(201);
  const cookie = registered.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
  const csrf = ((await registered.json()) as { csrf_token: string }).csrf_token;
  return async <T>(path: string, body?: unknown): Promise<{ status: number; json: T }> => {
    const response = await fetch(`${base}/api/v1${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { Cookie: cookie, "X-CSRF-Token": csrf, ...(body === undefined ? {} : { "Content-Type": "application/json" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    return { status: response.status, json: (await response.json().catch(() => null)) as T };
  };
}

interface DeviceView {
  id: string;
  online: boolean;
  allow_remote: boolean;
  folders: { id: string; label: string }[];
  recent_commands: { id: string; kind: string; status: string; result: Record<string, unknown> | null }[];
}

describe.skipIf(!available)("website to background service, against the real API", () => {
  it("links, offers folders, runs a scan and a quarantine started on the website", { timeout: 120_000 }, async () => {
    const work = await mkdtemp(join(tmpdir(), "qalaa-remote-web-"));
    cleanup.push(() => rm(work, { recursive: true, force: true }));
    const base = await startApi(work);
    const site = await website(base);

    // The person's computer: Downloads holds a test file every scanner detects.
    const home = join(work, "home");
    const downloads = join(home, "Downloads");
    await mkdir(downloads, { recursive: true });
    const sample = join(downloads, "invoice.com");
    await writeFile(sample, EICAR);
    await writeFile(join(downloads, "notes.txt"), "shopping list");
    const dataDir = join(work, "data");
    await mkdir(dataDir);
    await writeFile(
      join(dataDir, "settings.json"),
      JSON.stringify({ language: "en", serverUrl: base, allowRemote: true, watchFolders: [downloads], cloudLookup: false, watchEnabled: false, ransomwareWatch: false }),
    );
    vi.stubEnv("SENTINEL_DESKTOP_HOME", home);
    cleanup.push(() => {
      vi.unstubAllEnvs();
    });
    const events: [string, unknown][] = [];
    const host = await createDaemonHost(dataDir, (event, payload) => events.push([event, payload]));
    cleanup.push(() => {
      host.remote.stop();
      host.monitor.stopRecording();
    });
    const handlers = createHandlers(host, () => undefined);
    expect(await handlers["remote.get"]!(undefined)).toMatchObject({ linked: false, running: false });

    // 1. The website makes a link code; the service links with it and starts the agent.
    const code = (await site<{ code: string }>("/extension/link-codes", {})).json.code;
    expect(await handlers["account.link"]!({ code })).toMatchObject({ linked: true, remoteAgent: true });
    const device = await until("the computer to appear on the website", async () => {
      const list = (await site<DeviceView[]>("/user/devices")).json;
      return list.find((d) => d.online && d.allow_remote && d.folders.length);
    });
    expect(device.folders).toContainEqual({ id: "watch-0", label: "Downloads" });
    expect(JSON.stringify(device)).not.toContain(home); // labels only, never paths

    // 2. A folder scan started on the website runs here and reports names and hashes only.
    const command = await site<{ id: string }>(`/user/devices/${device.id}/commands`, { kind: "folder_scan", folder_id: "watch-0" });
    expect(command.status).toBe(201);
    const scanned = await until("the scan result", async () => {
      const view = (await site<DeviceView[]>("/user/devices")).json[0]!;
      return view.recent_commands.find((c) => c.id === command.json.id && c.status === "done");
    }, 60_000);
    const result = scanned.result as { scanned: number; malicious: number; detections: { name: string; folder: string; verdict: string; sha256: string }[] };
    expect(result).toMatchObject({ malicious: 1 });
    expect(result.scanned).toBeGreaterThanOrEqual(2);
    expect(result.detections).toEqual([expect.objectContaining({ name: "invoice.com", folder: "Downloads", verdict: "malicious" })]);
    expect(JSON.stringify(result)).not.toContain(home);
    const hash = result.detections[0]!.sha256;
    expect(hash).toMatch(/^[0-9a-f]{64}$/);

    // 3. Quarantine from the website: only that file moves.
    const quarantine = await site<{ id: string }>(`/user/devices/${device.id}/commands`, { kind: "quarantine", sha256: [hash] });
    expect(quarantine.status).toBe(201);
    await until("the quarantine result", async () => {
      const view = (await site<DeviceView[]>("/user/devices")).json[0]!;
      return view.recent_commands.find((c) => c.id === quarantine.json.id && c.status === "done" && c.result?.quarantined === 1);
    }, 60_000);
    expect(existsSync(sample)).toBe(false);
    expect(await readFile(join(downloads, "notes.txt"), "utf8")).toBe("shopping list");
    expect((await host.scans!.quarantineList()).map((q) => q.originalPath)).toEqual([sample]);

    // 4. Every interface sees what the account did, over qalaa-ipc.
    const status = (await handlers["remote.get"]!(undefined)) as { running: boolean; lastContact: string | null; activity: { message: string }[] };
    expect(status.running).toBe(true);
    expect(status.lastContact).not.toBeNull();
    expect(status.activity.map((a) => a.message)).toEqual(["1 file(s) moved to quarantine from your Qalaa account", "Scan of Downloads started from your Qalaa account"]);
    expect(events.some(([event]) => event === "remote.activity")).toBe(true);
  });
});
