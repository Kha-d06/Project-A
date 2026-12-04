/**
 * Updates for the native suite (background service, tray, window), without
 * Electron. Uses the same signed release manifest as before
 * (engine/release-verify.ts):
 *
 *  1. release-manifest.json + .sig from the update feed; the ed25519
 *     signature must be by a key pinned in this build (RELEASE_KEYS), the
 *     manifest unexpired and its version newer than this one (no downgrades).
 *  2. The file for this system must be listed in the manifest; it's
 *     downloaded to a .partial file, never past the listed size, hashed while
 *     it arrives, and kept only if size and SHA-512 match. Anything else is
 *     deleted and reported.
 *  3. Installing checks the file's hash again, then hands it to the system's
 *     own route: the per-user installer on Windows (silent; it stops and
 *     restarts Qalaa), or a swap of the app folder on macOS and the portable
 *     Linux build that keeps the previous folder until the new version has
 *     started. Debian/RPM packages are updated by the package manager.
 *
 * Without a pinned key, nothing is installed: the person is pointed to the
 * release page. Private signing keys never exist on a user's computer.
 */
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { mkdir, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";

import { RELEASE_KEYS, type ReleaseManifest, parseReleaseManifest } from "../engine/release-verify";
import { signatureValid } from "../engine/scan-bundle";
import { type UpdateState, feedUrl, isNewer } from "../engine/updates";
import type { Updater } from "./update-service";

/** How this copy was installed, which decides how it updates. */
export type InstallKind = "windows-installer" | "mac-bundle" | "linux-portable" | "linux-package" | "development";

/** The release file for this system and version (names made by scripts/package-native.mjs). */
export function artifactName(kind: InstallKind, version: string, arch: string): string | null {
  const a = arch === "x64" ? "x86_64" : arch === "arm64" ? "aarch64" : arch;
  switch (kind) {
    case "windows-installer":
      return `Qalaa-Setup-${version}-x64.exe`;
    case "mac-bundle":
      return `Qalaa-${version}-mac-${a}.zip`;
    case "linux-portable":
      return `qalaa-${version}-linux-${a}.tar.gz`;
    default:
      return null;
  }
}

export interface NativeUpdaterDeps {
  kind: InstallKind;
  arch: string;
  version: string;
  serverUrl: () => string;
  /** Where downloads are kept (the data folder's "updates"). */
  dir: string;
  autoDownload: () => boolean;
  keys?: string[];
  fetcher?: typeof fetch;
  now?: () => number;
  emit?: (event: "update.available" | "update.installed", payload: unknown) => void;
  /** Hands a verified file to the system's installer; replaced in tests. */
  install?: (file: string, kind: InstallKind) => Promise<void>;
}

/** Downloads `url` to `file`, at most `size` bytes, returning the SHA-512 (base64) of what arrived. */
async function download(fetcher: typeof fetch, url: string, file: string, size: number, progress: (n: number) => void): Promise<{ sha512: string; bytes: number }> {
  const response = await fetcher(url, { signal: AbortSignal.timeout(30 * 60_000) });
  if (!response.ok || !response.body) throw new Error(`the server answered ${response.status}`);
  const hash = createHash("sha512");
  let bytes = 0;
  const out = createWriteStream(file, { mode: 0o600 });
  try {
    for await (const chunk of Readable.fromWeb(response.body as import("node:stream/web").ReadableStream)) {
      const buffer = chunk as Buffer;
      bytes += buffer.length;
      if (bytes > size) throw new Error("the download is larger than the signed release says");
      hash.update(buffer);
      if (!out.write(buffer)) await new Promise<void>((r) => out.once("drain", () => r()));
      progress(bytes);
    }
  } finally {
    await new Promise<void>((resolve) => out.end(() => resolve()));
  }
  return { sha512: hash.digest("base64"), bytes };
}

async function sha512Of(file: string): Promise<string> {
  const hash = createHash("sha512");
  for await (const chunk of createReadStream(file)) hash.update(chunk as Buffer);
  return hash.digest("base64");
}

export function nativeUpdater(deps: NativeUpdaterDeps): Updater & { ready(): { file: string; version: string } | null } {
  let current: UpdateState = { state: "idle" };
  let ready: { file: string; version: string; entry: ReleaseManifest["files"][number] } | null = null;
  const fetcher = deps.fetcher ?? fetch;
  const keys = deps.keys ?? RELEASE_KEYS;
  const now = () => (deps.now ?? Date.now)();

  async function fetchBytes(url: string): Promise<Buffer> {
    const response = await fetcher(url, { signal: AbortSignal.timeout(20_000) });
    if (!response.ok) throw new Error(`the server answered ${response.status}`);
    return Buffer.from(await response.arrayBuffer());
  }

  const installs = deps.kind === "windows-installer" || deps.kind === "mac-bundle" || deps.kind === "linux-portable";
  const updater: Updater & { ready(): { file: string; version: string } | null } = {
    state: () => current,
    ready: () => (ready ? { file: ready.file, version: ready.version } : null),
    async check() {
      if (deps.kind === "development") {
        current = { state: "manual", version: deps.version, reason: "development" };
        return current;
      }
      current = { state: "checking" };
      try {
        const base = feedUrl(deps.serverUrl());
        const manifestBytes = await fetchBytes(`${base}/release-manifest.json`);
        const manifest = parseReleaseManifest(manifestBytes);
        if (!manifest) throw new Error("the release manifest can't be read");
        if (!isNewer(manifest.version, deps.version)) {
          current = { state: "none", checkedAt: new Date(now()).toISOString() };
          return current;
        }
        // Not signed by a pinned key: say a version exists, install nothing.
        if (!keys.length) {
          current = { state: "manual", version: manifest.version, reason: "unsigned-build" };
          return current;
        }
        const signature = (await fetchBytes(`${base}/release-manifest.json.sig`)).toString("utf8");
        if (!signatureValid(manifestBytes, signature, keys)) {
          current = { state: "manual", version: manifest.version, reason: "unverified" };
          return current;
        }
        if (Date.parse(manifest.expires) < now()) throw new Error("the signed release manifest has expired");
        deps.emit?.("update.available", { version: manifest.version });
        if (deps.kind === "linux-package") {
          current = { state: "manual", version: manifest.version, reason: "package-manager" };
          return current;
        }
        const name = artifactName(deps.kind, manifest.version, deps.arch);
        const entry = name ? manifest.files.find((f) => f.name === name) : undefined;
        if (!entry) {
          current = { state: "manual", version: manifest.version, reason: "download" };
          return current;
        }
        if (!deps.autoDownload()) {
          current = { state: "available", version: manifest.version };
          return current;
        }
        await mkdir(deps.dir, { recursive: true });
        const file = join(deps.dir, entry.name);
        const partial = `${file}.partial`;
        await rm(partial, { force: true });
        current = { state: "downloading", percent: 0 };
        let got: { sha512: string; bytes: number };
        try {
          got = await download(fetcher, `${base}/${encodeURIComponent(entry.name)}`, partial, entry.size, (n) => {
            current = { state: "downloading", percent: Math.min(100, Math.round((n / entry.size) * 100)) };
          });
        } catch (error) {
          await rm(partial, { force: true });
          throw error;
        }
        if (got.bytes !== entry.size || got.sha512 !== entry.sha512) {
          await rm(partial, { force: true });
          throw new Error("the download didn't match the signed release, so it was deleted");
        }
        await rename(partial, file);
        ready = { file, version: manifest.version, entry };
        current = { state: "ready", version: manifest.version };
      } catch (error) {
        current = { state: "error", message: (error instanceof Error ? error.message : String(error)).slice(0, 300) };
      }
      return current;
    },
    async install() {
      if (!ready || current.state !== "ready") throw new Error("There's no verified update ready to install.");
      // The file could have changed since it was checked: check again, right before handing it over.
      const size = (await stat(ready.file)).size;
      if (size !== ready.entry.size || (await sha512Of(ready.file)) !== ready.entry.sha512) {
        await rm(ready.file, { force: true });
        ready = null;
        current = { state: "error", message: "The downloaded update changed after it was checked, so it was deleted." };
        throw new Error(current.message);
      }
      // The next start compares its version with this, and reports installed or failed.
      await writeFile(join(deps.dir, "pending.json"), JSON.stringify({ version: ready.version, from: deps.version, at: new Date(now()).toISOString() }), { mode: 0o600 });
      await (deps.install ?? systemInstall)(ready.file, deps.kind);
    },
  };
  // A copy that can't install by itself (development, Debian/RPM packages) offers no install.
  if (!installs) delete updater.install;
  return updater;
}

/** How the running copy was installed, from where its program is. */
export function installKind(platform: NodeJS.Platform, execPath: string, singleExecutable: boolean): InstallKind {
  if (!singleExecutable) return "development";
  if (platform === "win32") return "windows-installer";
  if (platform === "darwin") return /\.app\/Contents\/MacOS\//.test(execPath) ? "mac-bundle" : "development";
  return execPath.startsWith("/opt/qalaa/") || execPath.startsWith("/usr/") ? "linux-package" : "linux-portable";
}

/** At start: the outcome of an update this computer began installing, reported once. */
export async function reportPendingUpdate(dir: string, version: string, emit: (event: "update.installed", payload: unknown) => void): Promise<"installed" | "failed" | null> {
  const file = join(dir, "pending.json");
  const pending = await readFile(file, "utf8").then(
    (t) => JSON.parse(t) as { version?: string },
    () => null,
  );
  if (!pending?.version) return null;
  await rm(file, { force: true });
  const ok = !isNewer(pending.version, version);
  emit("update.installed", { version: pending.version, ok });
  return ok ? "installed" : "failed";
}

/** The system's own way to install a verified file. */
async function systemInstall(file: string, kind: InstallKind): Promise<void> {
  if (kind === "windows-installer") {
    // The per-user installer stops Qalaa, replaces the files, registers again and starts it.
    spawn(file, ["/S"], { detached: true, stdio: "ignore", windowsHide: true }).unref();
    return;
  }
  throw new Error(kind === "linux-package" ? "Update with your package manager." : "Install this update from the downloaded file; Qalaa doesn't replace this kind of installation by itself.");
}
