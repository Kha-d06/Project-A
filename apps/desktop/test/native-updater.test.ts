/**
 * The native updater (core/native-updater.ts) against a release feed signed
 * with a throwaway ed25519 key made for this test: only a newer, unexpired,
 * signed release whose file matches the manifest is downloaded and handed to
 * the installer; everything else is refused, and what was refused is deleted.
 */
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it, vi } from "vitest";

import { artifactName, nativeUpdater, reportPendingUpdate } from "../src/core/native-updater";
import { UpdateService } from "../src/core/update-service";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});
async function temp() {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-updater-"));
  folders.push(dir);
  return dir;
}

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const PUBLIC_HEX = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(12).toString("hex");
const other = generateKeyPairSync("ed25519").privateKey;
const NOW = Date.parse("2026-12-05T10:00:00.000Z");

function feed(options: { version?: string; expires?: string; signer?: typeof privateKey; tamper?: boolean; files?: string[]; larger?: boolean } = {}) {
  const version = options.version ?? "0.3.0";
  const payload = Buffer.from(`installer bytes for ${version}`);
  const name = artifactName("windows-installer", version, "x64")!;
  const manifest = Buffer.from(
    JSON.stringify({
      format: 1,
      product: "qalaa-desktop",
      version,
      expires: options.expires ?? "2027-01-01T00:00:00.000Z",
      files: (options.files ?? [name]).map((n) => ({ name: n, sha512: createHash("sha512").update(payload).digest("base64"), size: payload.length })),
    }),
  );
  const signature = sign(null, manifest, options.signer ?? privateKey).toString("base64");
  const served = options.tamper ? Buffer.from(`evil bytes for ${version}!!`) : options.larger ? Buffer.concat([payload, Buffer.from("more")]) : payload;
  const fetcher = vi.fn(async (input: string | URL | Request) => {
    const path = new URL(String(input)).pathname;
    if (path.endsWith("/release-manifest.json")) return new Response(manifest);
    if (path.endsWith("/release-manifest.json.sig")) return new Response(signature);
    if (path.endsWith(`/${name}`)) return new Response(served);
    return new Response(null, { status: 404 });
  }) as unknown as typeof fetch;
  return { fetcher, name, payload };
}

async function updater(f: ReturnType<typeof feed>, extra: Partial<Parameters<typeof nativeUpdater>[0]> = {}) {
  const dir = await temp();
  const installed: string[] = [];
  const emitted: [string, unknown][] = [];
  const u = nativeUpdater({
    kind: "windows-installer",
    arch: "x64",
    version: "0.2.0",
    serverUrl: () => "https://qalaa.example",
    dir,
    autoDownload: () => true,
    keys: [PUBLIC_HEX],
    fetcher: f.fetcher,
    now: () => NOW,
    emit: (e, p) => emitted.push([e, p]),
    install: async (file) => void installed.push(file),
    ...extra,
  });
  return { u, dir, installed, emitted };
}

describe("checking and downloading", () => {
  it("downloads a newer signed release, verifies it, and hands it to the installer", async () => {
    const f = feed();
    const { u, dir, installed, emitted } = await updater(f);
    expect(await u.check()).toEqual({ state: "ready", version: "0.3.0" });
    expect(await readFile(join(dir, f.name))).toEqual(f.payload);
    expect(emitted).toEqual([["update.available", { version: "0.3.0" }]]);
    await u.install!();
    expect(installed).toEqual([join(dir, f.name)]);
    expect(JSON.parse(await readFile(join(dir, "pending.json"), "utf8"))).toMatchObject({ version: "0.3.0", from: "0.2.0" });
  });

  it("refuses a manifest signed by another key", async () => {
    const { u, dir } = await updater(feed({ signer: other }));
    expect(await u.check()).toEqual({ state: "manual", version: "0.3.0", reason: "unverified" });
    expect(await readdir(dir).catch(() => [])).toEqual([]);
  });

  it("without a pinned key, only says a version exists", async () => {
    const { u } = await updater(feed(), { keys: [] });
    expect(await u.check()).toEqual({ state: "manual", version: "0.3.0", reason: "unsigned-build" });
  });

  it("refuses an expired manifest, and never goes back to an older or the same version", async () => {
    expect(await (await updater(feed({ expires: "2026-12-01T00:00:00.000Z" }))).u.check()).toMatchObject({ state: "error", message: expect.stringContaining("expired") });
    expect(await (await updater(feed({ version: "0.1.9" }))).u.check()).toMatchObject({ state: "none" });
    expect(await (await updater(feed({ version: "0.2.0" }))).u.check()).toMatchObject({ state: "none" });
  });

  it("deletes a download that doesn't match the signed release", async () => {
    const { u, dir } = await updater(feed({ tamper: true }));
    expect(await u.check()).toMatchObject({ state: "error", message: expect.stringContaining("didn't match") });
    expect(await readdir(dir)).toEqual([]);
    await expect(u.install!()).rejects.toThrow(/no verified update/);
  });

  it("stops a download that runs past the signed size", async () => {
    const { u, dir } = await updater(feed({ larger: true }));
    expect(await u.check()).toMatchObject({ state: "error", message: expect.stringContaining("larger") });
    expect(await readdir(dir)).toEqual([]);
  });

  it("a release without this system's file, and package installs, point to the download", async () => {
    expect(await (await updater(feed({ files: ["something-else.zip"] }))).u.check()).toMatchObject({ state: "manual", reason: "download" });
    expect(await (await updater(feed(), { kind: "linux-package" })).u.check()).toMatchObject({ state: "manual", reason: "package-manager" });
    expect(await (await updater(feed(), { kind: "development" })).u.check()).toMatchObject({ state: "manual", reason: "development" });
  });

  it("asks before downloading when automatic updates are off", async () => {
    const { u, dir } = await updater(feed(), { autoDownload: () => false });
    expect(await u.check()).toEqual({ state: "available", version: "0.3.0" });
    expect(await readdir(dir).catch(() => [])).toEqual([]);
  });
});

describe("installing", () => {
  it("checks the file again right before installing, and deletes it if it changed", async () => {
    const f = feed();
    const { u, dir, installed } = await updater(f);
    await u.check();
    await writeFile(join(dir, f.name), "replaced by something else");
    await expect(u.install!()).rejects.toThrow(/changed after it was checked/);
    expect(installed).toEqual([]);
    expect(existsSync(join(dir, f.name))).toBe(false);
  });

  it("over qalaa-ipc: installs only a verified, downloaded update", async () => {
    const { u } = await updater(feed());
    const service = new UpdateService({ version: "0.2.0", updater: u, autoUpdate: () => true });
    expect(service.status()).toMatchObject({ installs: true, canInstall: false });
    await expect(service.install()).rejects.toMatchObject({ code: "not_ready" });
    await service.check();
    expect(service.status()).toMatchObject({ canInstall: true, update: { state: "ready", version: "0.3.0" } });
    await service.install();
  });

  it("the next start reports whether the update installed", async () => {
    const dir = await temp();
    const emitted: unknown[] = [];
    await writeFile(join(dir, "pending.json"), JSON.stringify({ version: "0.3.0" }));
    expect(await reportPendingUpdate(dir, "0.3.0", (_e, p) => emitted.push(p))).toBe("installed");
    expect(await reportPendingUpdate(dir, "0.3.0", (_e, p) => emitted.push(p))).toBeNull();
    await writeFile(join(dir, "pending.json"), JSON.stringify({ version: "0.4.0" }));
    expect(await reportPendingUpdate(dir, "0.3.0", (_e, p) => emitted.push(p))).toBe("failed");
    expect(emitted).toEqual([{ version: "0.3.0", ok: true }, { version: "0.4.0", ok: false }]);
  });
});

it("names the files the packaging script makes", () => {
  expect(artifactName("windows-installer", "1.2.3", "x64")).toBe("Qalaa-Setup-1.2.3-x64.exe");
  expect(artifactName("mac-bundle", "1.2.3", "arm64")).toBe("Qalaa-1.2.3-mac-aarch64.zip");
  expect(artifactName("linux-portable", "1.2.3", "x64")).toBe("qalaa-1.2.3-linux-x86_64.tar.gz");
  expect(artifactName("linux-package", "1.2.3", "x64")).toBeNull();
});

it("knows how the running copy was installed", async () => {
  const { installKind } = await import("../src/core/native-updater");
  expect(installKind("linux", "/usr/bin/node", false)).toBe("development");
  expect(installKind("win32", "C:\\Users\\me\\AppData\\Local\\Programs\\Qalaa\\qalaa-daemon.exe", true)).toBe("windows-installer");
  expect(installKind("darwin", "/Applications/Qalaa.app/Contents/MacOS/qalaa-daemon", true)).toBe("mac-bundle");
  expect(installKind("linux", "/opt/qalaa/qalaa-daemon", true)).toBe("linux-package");
  expect(installKind("linux", "/home/me/apps/qalaa/qalaa-daemon", true)).toBe("linux-portable");
});
