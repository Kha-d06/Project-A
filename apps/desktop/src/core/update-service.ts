/**
 * Application updates over qalaa-ipc. How an update is found, verified and
 * installed comes in as an `Updater` (core/native-updater.ts: the signed
 * release manifest, a pinned ed25519 key, the file's SHA-512). Nothing here
 * skips that check; an updater that can't verify an update doesn't install it.
 */
import type { UpdateState } from "../engine/updates";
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
