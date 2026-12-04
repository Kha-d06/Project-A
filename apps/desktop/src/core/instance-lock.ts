/**
 * One background service per user. The endpoint check in server.ts can't stop
 * two services that start at the same moment (login and a manual start): both
 * see nobody listening. This lock file is created with O_EXCL, so only one
 * start can own it; a lock left by a crashed run is taken over only after it
 * has been moved aside atomically and its process is confirmed gone.
 */
import { randomBytes } from "node:crypto";
import { open, readFile, rename, rm } from "node:fs/promises";

export interface InstanceLock {
  file: string;
  release(): Promise<void>;
}

export type Alive = (pid: number) => boolean;

export const processAlive: Alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    // EPERM: it exists but belongs to someone else, which still counts as running.
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
};

function holder(text: string): number | null {
  const pid = Number.parseInt(text.trim().split(/\s+/)[0] ?? "", 10);
  return Number.isInteger(pid) && pid > 0 ? pid : null;
}

async function create(file: string, pid: number): Promise<boolean> {
  try {
    const handle = await open(file, "wx", 0o600);
    await handle.writeFile(`${pid} ${new Date().toISOString()}\n`);
    await handle.close();
    return true;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
    throw error;
  }
}

/**
 * The lock, or null when another live service holds it.
 * `pid` and `alive` are for tests.
 */
export async function acquireInstanceLock(file: string, pid: number = process.pid, alive: Alive = processAlive): Promise<InstanceLock | null> {
  for (let attempt = 0; attempt < 3; attempt++) {
    if (await create(file, pid)) {
      return {
        file,
        async release() {
          // Only our own lock: never one a later service took over.
          if (holder(await readFile(file, "utf8").catch(() => "")) === pid) await rm(file, { force: true });
        },
      };
    }
    const current = holder(await readFile(file, "utf8").catch(() => ""));
    if (current !== null && current !== pid && alive(current)) return null;
    // Stale (or unreadable): move it aside under a unique name, then check what was moved.
    // If another start replaced it in between, what we moved is theirs: put it back.
    const aside = `${file}.${randomBytes(6).toString("hex")}.stale`;
    try {
      await rename(file, aside);
    } catch {
      continue; // gone already, or someone else moved it: try to create again
    }
    const moved = holder(await readFile(aside, "utf8").catch(() => ""));
    if (moved !== null && moved !== pid && alive(moved)) {
      await rename(aside, file).catch(() => undefined);
      return null;
    }
    await rm(aside, { force: true });
  }
  return null;
}
