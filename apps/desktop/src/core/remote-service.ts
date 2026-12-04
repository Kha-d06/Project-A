/**
 * Scans started from the person's Qalaa account, run by whichever host serves
 * qalaa-ipc: the background service, or the classic window while it still runs
 * in its place. The agent itself is unchanged (engine/remote.ts): it only
 * acts when this computer is linked and "Allow scans from my Qalaa account" is
 * on, offers folders by id and label, reports names, verdicts and hashes (no
 * paths, no contents), and quarantines only files this computer itself found.
 *
 * This service starts and stops the agent with the account link, keeps a short
 * list of what the account asked for, and gives every interface the same
 * status over qalaa-ipc (`remote.get`). Turning remote scans on or off stays a
 * setting (`allowRemote`), which needs a verified caller.
 */
import { createHash } from "node:crypto";
import { createReadStream, existsSync } from "node:fs";
import { basename, join } from "node:path";

import type { LinkedAccount } from "../engine/account";
import { type OfferedFolder, type RemoteHost, RemoteAgent } from "../engine/remote";

const ACTIVITY_KEEP = 20;

/** Watched folders first ("watch-0"…), then Documents, Desktop and Pictures when not already watched. */
export function offeredFolders(watchFolders: readonly string[], personal: readonly string[]): OfferedFolder[] {
  const folders: OfferedFolder[] = watchFolders.map((path, index) => ({ id: `watch-${index}`, label: basename(path) || path, path }));
  const names = ["documents", "desktop", "pictures"] as const;
  personal.forEach((path, index) => {
    if (!watchFolders.includes(path)) folders.push({ id: names[index] ?? `folder-${index}`, label: basename(path) || path, path });
  });
  return folders;
}

/** A file's SHA-256, read in chunks (a quarantine command checks the file still has the hash it was found with). */
export function sha256File(path: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = createHash("sha256");
    createReadStream(path)
      .on("data", (chunk) => hash.update(chunk))
      .on("error", reject)
      .on("end", () => resolve(hash.digest("hex")));
  });
}

/** Documents, Desktop and Pictures in the home folder, where they exist (the background service has no Electron paths). */
export function personalFolders(home: string): string[] {
  return ["Documents", "Desktop", "Pictures"].map((name) => join(home, name)).filter((path) => existsSync(path));
}

export interface RemoteStatus {
  linked: boolean;
  /** "Allow scans from my Qalaa account" (a setting). */
  allowed: boolean;
  running: boolean;
  /** What the account can choose from: id and label only. */
  folders: { id: string; label: string }[];
  lastContact: string | null;
  lastError: string | null;
  /** What the account asked for, newest first. */
  activity: { at: string; message: string }[];
}

export interface RemoteDeps extends Omit<RemoteHost, "activity"> {
  emit?: (event: "remote.activity", payload: { at: string; message: string }) => void;
  log?: (message: string) => void;
  /** Also told of each action (the classic window shows a notification). */
  activity?: (message: string) => void;
  fetcher?: typeof fetch;
  now?: () => number;
}

export class RemoteService {
  readonly agent: RemoteAgent;
  private running = false;
  private recent: { at: string; message: string }[] = [];
  private readonly now: () => number;

  constructor(private readonly deps: RemoteDeps) {
    this.now = deps.now ?? Date.now;
    this.agent = new RemoteAgent({ ...deps, activity: (message) => this.record(message) }, deps.fetcher);
  }

  private record(message: string): void {
    const entry = { at: new Date(this.now()).toISOString(), message };
    this.recent = [entry, ...this.recent].slice(0, ACTIVITY_KEEP);
    this.deps.log?.(message);
    this.deps.emit?.("remote.activity", entry);
    this.deps.activity?.(message);
  }

  /** Runs while this computer is linked; the agent itself waits while remote scans are off. */
  start(): void {
    if (this.running || !this.deps.account()) return;
    this.running = true;
    this.agent.start();
  }

  stop(): void {
    this.running = false;
    this.agent.stop();
  }

  linkState(): { lastContact: string | null; lastError: string | null } {
    return { lastContact: this.agent.lastContact, lastError: this.agent.lastError };
  }

  status(): RemoteStatus {
    return {
      linked: this.deps.account() !== null,
      allowed: this.deps.allowRemote(),
      running: this.running,
      folders: this.deps.folders().map(({ id, label }) => ({ id, label })),
      lastContact: this.agent.lastContact,
      lastError: this.agent.lastError,
      activity: this.recent,
    };
  }

  /** For tests and the account service: the current link. */
  account(): LinkedAccount | null {
    return this.deps.account();
  }
}
