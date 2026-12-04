/**
 * Scans started from the person's Qalaa account, run by the background service
 * (core/remote-service.ts and ScanService.remote / quarantineByHash): the agent
 * starts and stops with the link, folders are offered by id and label only, the
 * account's actions are kept and announced, and a quarantine moves only files
 * this computer found that still have the hash they were found with.
 */
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { RemoteService, offeredFolders, personalFolders, sha256File } from "../src/core/remote-service";
import { ScanService } from "../src/core/scan-service";
import type { LinkedAccount } from "../src/engine/account";
import { Quarantine } from "../src/engine/quarantine";
import type { ScanContext } from "../src/engine/scanner";
import type { ScanResult } from "../src/engine/types";
import { isDirectory, walk } from "../src/engine/walk";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});
async function temp() {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-remote-svc-"));
  folders.push(dir);
  return dir;
}

const account: LinkedAccount = { deviceId: "d1", token: "sdv_test", email: "a@example.com", server: "https://qalaa.test" };

function fakeServer(commands: unknown[]) {
  const paths: string[] = [];
  const fetcher = vi.fn(async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname.replace("/api/v1", "");
    paths.push(path);
    if (path === "/devices/heartbeat") return Response.json({ pending_commands: commands.length });
    if (path === "/devices/commands") return Response.json(commands.splice(0));
    if (path === "/devices/wait") return new Promise<Response>(() => undefined); // held open
    return new Response(null, { status: 204 });
  });
  return { paths, fetcher: fetcher as unknown as typeof fetch };
}

function remote(linked: { current: LinkedAccount | null }, fetcher: typeof fetch, extra: Partial<ConstructorParameters<typeof RemoteService>[0]> = {}) {
  const emitted: unknown[] = [];
  const service = new RemoteService({
    account: () => linked.current,
    allowRemote: () => true,
    folders: () => offeredFolders(["/home/me/Downloads"], ["/home/me/Documents"]),
    homeFolder: () => "/home/me",
    status: () => ({ protection: "watching" }),
    version: () => "test",
    scan: vi.fn(async () => ({ scanned: 2, malicious: 0, suspicious: 0, quarantined: 0, detections: [] })),
    quarantineByHash: vi.fn(async (hashes: string[]) => hashes.length),
    updateSignatures: vi.fn(async () => undefined),
    unlinked: () => {
      linked.current = null;
    },
    emit: (_event, payload) => emitted.push(payload),
    fetcher,
    now: () => Date.parse("2026-12-04T10:00:00.000Z"),
    ...extra,
  });
  return { service, emitted };
}

describe("folders offered to the account", () => {
  it("are watched folders first, then personal folders not already watched", () => {
    expect(offeredFolders(["/home/me/Downloads", "/home/me/Documents"], ["/home/me/Documents", "/home/me/Desktop"])).toEqual([
      { id: "watch-0", label: "Downloads", path: "/home/me/Downloads" },
      { id: "watch-1", label: "Documents", path: "/home/me/Documents" },
      { id: "desktop", label: "Desktop", path: "/home/me/Desktop" },
    ]);
  });

  it("are only personal folders that exist", async () => {
    const home = await temp();
    await mkdir(join(home, "Pictures"));
    expect(personalFolders(home)).toEqual([join(home, "Pictures")]);
  });
});

describe("the remote service", () => {
  it("runs only while linked, and stops on request", async () => {
    const linked = { current: null as LinkedAccount | null };
    const { paths, fetcher } = fakeServer([]);
    const { service } = remote(linked, fetcher);
    service.start();
    expect(service.status()).toMatchObject({ linked: false, running: false });
    expect(paths).toEqual([]);
    linked.current = account;
    service.start();
    await vi.waitFor(() => expect(service.status().lastContact).not.toBeNull());
    expect(service.status()).toMatchObject({ linked: true, allowed: true, running: true, lastError: null });
    service.stop();
    expect(service.status().running).toBe(false);
  });

  it("gives folders by id and label only, and keeps what the account asked for", async () => {
    const linked = { current: account as LinkedAccount | null };
    const { fetcher } = fakeServer([{ id: "c1", kind: "folder_scan", args: { folder_id: "watch-0" } }]);
    const logged: string[] = [];
    const { service, emitted } = remote(linked, fetcher, { log: (m) => logged.push(m) });
    await service.agent.tick();
    const status = service.status();
    expect(status.folders).toEqual([
      { id: "watch-0", label: "Downloads" },
      { id: "documents", label: "Documents" },
    ]);
    expect(JSON.stringify(status)).not.toContain("/home/me");
    expect(status.activity).toEqual([{ at: "2026-12-04T10:00:00.000Z", message: "Scan of Downloads started from your Qalaa account" }]);
    expect(emitted).toEqual(status.activity);
    expect(logged).toEqual(["Scan of Downloads started from your Qalaa account"]);
  });

  it("says when the account removed this computer", async () => {
    const linked = { current: account as LinkedAccount | null };
    const fetcher = vi.fn(async () => new Response(null, { status: 401 })) as unknown as typeof fetch;
    const { service } = remote(linked, fetcher);
    await service.agent.tick();
    expect(service.status()).toMatchObject({ linked: false, lastError: "This computer was removed from your Qalaa account." });
  });

  it("is read over qalaa-ipc without a verified caller; turning it on stays a setting", async () => {
    expect(needsVerifiedCaller("remote.get", {})).toBe(false);
    expect(needsVerifiedCaller("settings.update", { allowRemote: true })).toBe(true);
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["remote.get"]!(undefined)).rejects.toMatchObject({ code: "unavailable" });
  });
});

/** Files whose content says "BAD" are malicious. */
async function fakeScan(path: string): Promise<ScanResult> {
  const text = await readFile(path, "utf8");
  const bad = text.includes("BAD");
  return {
    path,
    name: path.split("/").pop()!,
    size: text.length,
    sha256: createHash("sha256").update(text).digest("hex"),
    verdict: bad ? "malicious" : "no_known_threat",
    findings: bad ? [{ severity: "critical", rule: "t", title: "Known test threat", detail: "" }] : [],
    engines: ["signatures"],
    scannedAt: "2026-12-04T10:00:00.000Z",
  };
}

describe.skipIf(process.platform === "win32")("remote scans in the scan service", () => {
  async function setup() {
    const dir = await temp();
    const downloads = join(dir, "Downloads");
    await mkdir(downloads);
    const events: string[] = [];
    const svc = new ScanService({
      historyFile: join(dir, "history.json"),
      quarantine: new Quarantine(join(dir, "quarantine")),
      scanFile: fakeScan,
      context: () => ({ signatures: {} }) as unknown as ScanContext,
      walk,
      isDirectory,
      watchFolders: () => [downloads],
      exclusions: () => [],
      saveExclusions: async () => undefined,
      emit: (event) => events.push(event),
      platform: "linux",
    });
    await svc.load();
    return { svc, downloads, events };
  }

  it("report detections by name, folder label and hash, never the path", async () => {
    const { svc, downloads, events } = await setup();
    await writeFile(join(downloads, "bad.exe"), "BAD");
    await writeFile(join(downloads, "ok.txt"), "fine");
    const outcome = await svc.remote([{ path: downloads, label: "Downloads" }]);
    expect(outcome).toMatchObject({ scanned: 2, malicious: 1, suspicious: 0 });
    expect(outcome.detections).toEqual([expect.objectContaining({ name: "bad.exe", folder: "Downloads", verdict: "malicious", title: "Known test threat" })]);
    expect(JSON.stringify(outcome)).not.toContain(downloads);
    expect(svc.status().last).toMatchObject({ kind: "remote", scanned: 2 });
    expect(events[0]).toBe("scan.started");
  });

  it("quarantine only found files that still have their hash", async () => {
    const { svc, downloads } = await setup();
    const bad = join(downloads, "bad.exe");
    const changed = join(downloads, "changed.exe");
    await writeFile(bad, "BAD");
    await writeFile(changed, "BAD too");
    await writeFile(join(downloads, "ok.txt"), "fine");
    const outcome = await svc.remote([{ path: downloads, label: "Downloads" }]);
    const hashes = outcome.detections.map((d) => d.sha256).filter((h): h is string => h !== null);
    const okHash = createHash("sha256").update("fine").digest("hex");
    await writeFile(changed, "BAD, edited since"); // no longer the file that was found
    expect(await svc.quarantineByHash([...hashes, okHash, "f".repeat(64)], sha256File)).toBe(1);
    expect(existsSync(bad)).toBe(false);
    expect(existsSync(changed)).toBe(true);
    expect(existsSync(join(downloads, "ok.txt"))).toBe(true);
    expect(svc.details({ path: bad }).quarantined).not.toBeNull();
    expect(await svc.quarantineByHash(hashes, sha256File)).toBe(0); // already moved
  });
});

const FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/remote.json");

it("remote replies match the fixture the Rust client decodes", async () => {
  const { fetcher } = fakeServer([{ id: "c1", kind: "folder_scan", args: { folder_id: "watch-0" } }]);
  const unlinked = remote({ current: null }, fetcher).service.status();
  const { service } = remote({ current: account }, fetcher);
  service.start();
  await vi.waitFor(() => expect(service.status().activity).toHaveLength(1));
  const status = service.status();
  service.stop();
  const fixture = { unlinked, linked: { ...status, lastContact: "2026-12-04T10:00:00.000Z" } };
  if (process.env.UPDATE_FIXTURES) await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
