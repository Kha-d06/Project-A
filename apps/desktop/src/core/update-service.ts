/**
 * Application updates for any interface over qalaa-ipc. How an update is
 * found and installed depends on the host, so it comes in as an `Updater`:
 *
 * - the classic Electron app: electron-updater, which installs only an update
 *   that passed the signed-manifest check (engine/release-verify.ts), and only
 *   when the person chooses to (main.ts);
 * - the background service: `manifestUpdater` below, which only reads the
 *   server's release manifest and reports that a newer version exists. It never
 *   downloads or installs anything: the person installs from the release page,
 *   where the files are signed and listed with SHA-256 sums.
 *
 * Nothing here skips the signature check; a host that can't verify an update
 * doesn't install it.
 */
import { type UpdateState, feedUrl, isNewer, versionFromManifest } from "../engine/updates";
import { IpcError } from "./protocol";

export interface Updater {
  state(): UpdateState;
  check(): Promise<UpdateState>;
  /** Only where the host can install a verified update itself. */
  install?(): Promise<void>;
}

export interface UpdateStatus {
  version: string;
  autoUpdate: boolean;
  update: UpdateState;
  /** A verified update is downloaded and can be installed now. */
  canInstall: boolean;
  /** This host installs updates itself (false: it only reports them). */
  installs: boolean;
}

export class UpdateService {
  constructor(
    private readonly deps: {
      version: string;
      updater: Updater;
      autoUpdate: () => boolean;
    },
  ) {}

  status(): UpdateStatus {
    const update = this.deps.updater.state();
    return {
      version: this.deps.version,
      autoUpdate: this.deps.autoUpdate(),
      update,
      canInstall: update.state === "ready" && typeof this.deps.updater.install === "function",
      installs: typeof this.deps.updater.install === "function",
    };
  }

  async check(): Promise<UpdateStatus> {
    await this.deps.updater.check();
    return this.status();
  }

  async install(): Promise<UpdateStatus> {
    const { update } = this.status();
    if (update.state !== "ready" || !this.deps.updater.install) throw new IpcError("not_ready", "There's no verified update ready to install.");
    await this.deps.updater.install();
    return this.status();
  }
}

/** The manifest the release workflow publishes for this system. */
export function manifestName(platform: NodeJS.Platform): string {
  return platform === "win32" ? "latest.yml" : platform === "darwin" ? "latest-mac.yml" : "latest-linux.yml";
}

/** Check-only: compares the server's release manifest with this version. */
export function manifestUpdater(deps: {
  platform: NodeJS.Platform;
  version: string;
  serverUrl: () => string;
  /** A development copy (not installed from a release) never checks. */
  development: boolean;
  fetcher?: typeof fetch;
  now?: () => Date;
}): Updater {
  let current: UpdateState = { state: "idle" };
  const fetcher = deps.fetcher ?? fetch;
  return {
    state: () => current,
    async check() {
      if (deps.development) {
        current = { state: "manual", version: deps.version, reason: "development" };
        return current;
      }
      current = { state: "checking" };
      try {
        const response = await fetcher(`${feedUrl(deps.serverUrl())}/${manifestName(deps.platform)}`, { signal: AbortSignal.timeout(15_000) });
        if (!response.ok) throw new Error(`the server answered ${response.status}`);
        const version = versionFromManifest(await response.text());
        if (!version) throw new Error("the release manifest has no version");
        current = isNewer(version, deps.version) ? { state: "manual", version, reason: "download" } : { state: "none", checkedAt: (deps.now?.() ?? new Date()).toISOString() };
      } catch (error) {
        current = { state: "error", message: (error instanceof Error ? error.message : String(error)).slice(0, 300) };
      }
      return current;
    },
  };
}
