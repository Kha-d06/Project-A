/**
 * The rest of the Tools view for any interface over qalaa-ipc: what is using
 * disk space in a folder, duplicate files, installed programs, and a check of
 * every running program. Engines unchanged (engine/utilities.ts,
 * engine/processes.ts, the scanner); this only moves the logic that lived in
 * the classic app's main process.
 *
 * Also the storage inspector (disks, their health, volumes) and two network
 * tools: a DNS lookup and per-interface traffic counters.
 *
 * Everything here reads; nothing is deleted, uninstalled or stopped. Duplicates
 * and large files are shown so the person can deal with them in their own file
 * manager (or the shredder); programs are removed with the system's own tools,
 * which each row names.
 */
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";

import type { DnsAnswer, InterfaceStats } from "../engine/nettools";
import type { RunningProcess, ProcessConcern } from "../engine/processes";
import type { StorageReport } from "../engine/storage";
import type { ScanResult } from "../engine/types";
import type { DuplicateGroup, FileEntry, FolderSize, InstalledApp } from "../engine/utilities";
import { IpcError } from "./protocol";

/** Files read from one folder at most, as in the classic app. */
export const MAX_FILES = 200_000;

type Verdict = ScanResult["verdict"];

export interface UtilitiesEngine {
  walk: (root: string, limit: number, skip: (path: string) => boolean) => AsyncIterable<string>;
  isExcluded: (path: string) => boolean;
  largestFiles: (files: FileEntry[], limit: number) => FileEntry[];
  folderBreakdown: (files: FileEntry[], root: string) => FolderSize[];
  findDuplicates: (files: FileEntry[], hash: (path: string, bytes: number) => Promise<string | null>) => Promise<DuplicateGroup[]>;
  installedApps: () => Promise<InstalledApp[]>;
  listProcesses: () => Promise<RunningProcess[] | null>;
  groupByExecutable: (processes: RunningProcess[]) => { path: string; name: string; pids: number[]; deleted: boolean }[];
  concernsFor: (process: RunningProcess) => ProcessConcern[];
  scanFile: (path: string) => Promise<{ verdict: Verdict; findings: { title: string }[] }>;
  /** null when the system tools it reads aren't there. */
  storage?: () => Promise<StorageReport | null>;
  lookup?: (query: string) => Promise<DnsAnswer>;
  interfaces?: () => Promise<InterfaceStats[]>;
}

export interface UtilitiesDeps {
  platform: NodeJS.Platform;
  engine: UtilitiesEngine;
  now?: () => number;
}

export interface ProgramCheck {
  name: string;
  path: string;
  pids: number[];
  concerns: ProcessConcern[];
  verdict: Verdict | null;
  title: string | null;
}

/** A sha256 of the first `bytes` of a file, or the whole file when bytes is 0. */
export function hashFile(path: string, bytes: number): Promise<string | null> {
  return new Promise((resolve) => {
    const hash = createHash("sha256");
    const stream = createReadStream(path, bytes > 0 ? { end: bytes - 1 } : {});
    stream.on("data", (chunk) => hash.update(chunk));
    stream.on("end", () => resolve(hash.digest("hex")));
    stream.on("error", () => resolve(null));
  });
}

export class UtilitiesService {
  /** Executable scan results, reused while the file is unchanged (path → size+mtime). */
  private programCache = new Map<string, { stamp: string; verdict: Verdict; title: string | null }>();
  private busy = false;
  private readonly now: () => number;

  constructor(private readonly deps: UtilitiesDeps) {
    this.now = deps.now ?? Date.now;
  }

  private checkedAt(): string {
    return new Date(this.now()).toISOString();
  }

  private async folder(params: unknown): Promise<string> {
    const path = (params as { path?: unknown } | undefined)?.path;
    if (typeof path !== "string" || !path || path.length > 4096 || path.includes("\0")) throw new IpcError("bad_params", 'Expected "path": a folder.');
    const absolute = this.deps.platform === "win32" ? /^[a-z]:\\/i.test(path.replace(/\//g, "\\")) : path.startsWith("/");
    if (!absolute) throw new IpcError("bad_params", "Use the full path.");
    const info = await stat(path).catch(() => null);
    if (!info?.isDirectory()) throw new IpcError("not_found", "That folder doesn't exist.");
    return path;
  }

  /** One walk at a time: these read every file in a folder. */
  private async gather(params: unknown): Promise<{ root: string; files: FileEntry[]; truncated: boolean }> {
    const root = await this.folder(params);
    if (this.busy) throw new IpcError("busy", "A folder is already being read. Wait for it to finish.");
    this.busy = true;
    try {
      const files: FileEntry[] = [];
      for await (const path of this.deps.engine.walk(root, MAX_FILES, (p) => this.deps.engine.isExcluded(p))) {
        try {
          files.push({ path, size: (await stat(path)).size });
        } catch {
          // skip unreadable files
        }
      }
      // Same order on every file system, so ties come out the same way.
      files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
      return { root, files, truncated: files.length >= MAX_FILES };
    } finally {
      this.busy = false;
    }
  }

  /** The largest files under a folder and the size of each folder directly in it. */
  async space(params: unknown): Promise<{ root: string; largest: FileEntry[]; folders: FolderSize[]; files: number; bytes: number; truncated: boolean; checkedAt: string }> {
    const { root, files, truncated } = await this.gather(params);
    return {
      root,
      largest: this.deps.engine.largestFiles(files, 50),
      folders: this.deps.engine.folderBreakdown(files, root),
      files: files.length,
      bytes: files.reduce((n, f) => n + f.size, 0),
      truncated,
      checkedAt: this.checkedAt(),
    };
  }

  /** Files with identical contents (same size, then a partial and a full sha256). */
  async duplicates(params: unknown): Promise<{ root: string; groups: DuplicateGroup[]; wasted: number; truncated: boolean; checkedAt: string }> {
    const { root, files, truncated } = await this.gather(params);
    const groups = await this.deps.engine.findDuplicates(files, hashFile);
    return { root, groups, wasted: groups.reduce((n, g) => n + g.wasted, 0), truncated, checkedAt: this.checkedAt() };
  }

  /** Installed programs, each with how to remove it through the system. */
  /** Disks with their health where the system reports it, and volumes with their use. */
  async storage(): Promise<StorageReport & { supported: boolean; checkedAt: string }> {
    const report = (await this.deps.engine.storage?.().catch(() => null)) ?? null;
    return { supported: report !== null, disks: report?.disks ?? [], volumes: report?.volumes ?? [], checkedAt: new Date(this.now()).toISOString() };
  }

  /** A host name's addresses, mail servers and TXT records, or an address's reverse names. */
  async dnsLookup(params: unknown): Promise<DnsAnswer> {
    const query = (params as { query?: unknown } | undefined)?.query;
    if (typeof query !== "string" || !query.trim() || query.length > 300) throw new IpcError("bad_params", "Expected a host name or an IP address.");
    if (!this.deps.engine.lookup) throw new IpcError("unavailable", "DNS lookup isn't available here.");
    return this.deps.engine.lookup(query.trim());
  }

  /** Each network interface's addresses and traffic counters. */
  async interfaces(): Promise<{ interfaces: InterfaceStats[]; checkedAt: string }> {
    if (!this.deps.engine.interfaces) throw new IpcError("unavailable", "Network interfaces can't be read here.");
    return { interfaces: await this.deps.engine.interfaces(), checkedAt: new Date(this.now()).toISOString() };
  }

  async apps(): Promise<{ apps: InstalledApp[]; checkedAt: string }> {
    const apps = await this.deps.engine.installedApps().catch(() => []);
    return { apps, checkedAt: this.checkedAt() };
  }

  /**
   * Every running program's executable, scanned (cached while unchanged) and
   * checked for unusual locations. Read-only: nothing is stopped.
   */
  async processCheck(): Promise<{ supported: boolean; checkedAt: string; programs: ProgramCheck[]; unreadable: number }> {
    const processes = await this.deps.engine.listProcesses();
    if (!processes) return { supported: false, checkedAt: this.checkedAt(), programs: [], unreadable: 0 };
    const programs: ProgramCheck[] = [];
    for (const group of this.deps.engine.groupByExecutable(processes)) {
      const concerns = this.deps.engine.concernsFor({ pid: group.pids[0]!, name: group.name, path: group.path, deleted: group.deleted });
      let verdict: Verdict | null = null;
      let title: string | null = null;
      try {
        const info = await stat(group.path);
        const stamp = `${info.size}:${info.mtimeMs}`;
        const cached = this.programCache.get(group.path);
        if (cached && cached.stamp === stamp) {
          ({ verdict, title } = cached);
        } else {
          const result = await this.deps.engine.scanFile(group.path);
          verdict = result.verdict;
          title = result.findings[0]?.title ?? null;
          this.programCache.set(group.path, { stamp, verdict, title });
        }
      } catch {
        // Deleted or unreadable executable: the location rules still apply.
      }
      programs.push({ name: group.name, path: group.path, pids: group.pids.slice(0, 20), concerns, verdict, title });
    }
    const rank = (p: ProgramCheck) => (p.verdict === "malicious" ? 0 : p.verdict === "suspicious" ? 1 : p.concerns.length ? 2 : 3);
    programs.sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
    return { supported: true, checkedAt: this.checkedAt(), programs, unreadable: processes.filter((p) => !p.path).length };
  }
}
