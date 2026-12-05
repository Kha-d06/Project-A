/** Reading the update manifests the server publishes under /downloads/. */

export interface DesktopFile {
  file: string;
  /** Base64 SHA-512, as the release manifest lists it. */
  sha512: string;
}

export interface DesktopReleases {
  version: string;
  windows: DesktopFile | null;
  mac: DesktopFile | null;
  deb: DesktopFile | null;
  portable: DesktopFile | null;
}

/**
 * release-manifest.json (the file the desktop app's updater checks against its
 * signature): the version and each package by name. Only plain file names are
 * accepted; the page builds every link itself under /downloads/desktop/.
 */
export function parseReleaseManifest(json: unknown): DesktopReleases | null {
  if (!json || typeof json !== "object") return null;
  const m = json as { format?: unknown; product?: unknown; version?: unknown; files?: unknown };
  if (m.format !== 1 || m.product !== "qalaa-desktop" || typeof m.version !== "string" || !/^[0-9][\w.-]*$/.test(m.version) || !Array.isArray(m.files)) return null;
  const listed: DesktopFile[] = [];
  for (const f of m.files as unknown[]) {
    const entry = f as { name?: unknown; sha512?: unknown };
    if (typeof entry?.name !== "string" || typeof entry.sha512 !== "string" || !/^[\w.\-]+$/.test(entry.name)) continue;
    listed.push({ file: entry.name, sha512: entry.sha512 });
  }
  const pick = (test: RegExp) => listed.find((f) => test.test(f.file)) ?? null;
  return {
    version: m.version,
    windows: pick(/^Qalaa-Setup-.*\.exe$/),
    mac: pick(/^Qalaa-.*-mac-.*\.dmg$/),
    deb: pick(/^qalaa_.*\.deb$/),
    portable: pick(/^qalaa-.*-linux-.*\.tar\.gz$/),
  };
}

export interface AndroidRelease {
  version: string;
  file: string;
  sha256: string;
}

export function parseAndroid(json: unknown): AndroidRelease | null {
  if (!json || typeof json !== "object") return null;
  const value = json as Record<string, unknown>;
  const { version, file, sha256 } = value;
  if (typeof version !== "string" || typeof file !== "string" || typeof sha256 !== "string") return null;
  if (!/^[\w.\-]+\.apk$/.test(file) || !/^[0-9a-f]{64}$/.test(sha256)) return null;
  return { version, file, sha256 };
}

