/**
 * The rest of the Tools view (core/utilities-service.ts): disk space and
 * duplicates on real temporary folders, installed programs, and the
 * running-programs check with its scan cache. Everything here only reads.
 */
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { type UtilitiesEngine, UtilitiesService } from "../src/core/utilities-service";
import type { RunningProcess } from "../src/engine/processes";
import * as processes from "../src/engine/processes";
import * as utilities from "../src/engine/utilities";
import { walk } from "../src/engine/walk";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

async function temp(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-utilities-"));
  folders.push(dir);
  return dir;
}

function setup(options: { running?: RunningProcess[] | null; engine?: Partial<UtilitiesEngine>; excluded?: (path: string) => boolean } = {}) {
  const scanned: string[] = [];
  const service = new UtilitiesService({
    platform: "linux",
    now: () => Date.parse("2026-12-04T10:00:00.000Z"),
    engine: {
      walk: (root, limit, skip) => walk(root, limit, skip),
      isExcluded: options.excluded ?? (() => false),
      largestFiles: (files, limit) => utilities.largestFiles(files, limit),
      folderBreakdown: (files, root) => utilities.folderBreakdown(files, root),
      findDuplicates: (files, hash) => utilities.findDuplicates(files, hash),
      installedApps: async () => utilities.parseDpkg("curl\t8.5.0\nbash\t5.2\n"),
      listProcesses: async () => (options.running === undefined ? [] : options.running),
      groupByExecutable: (list) => processes.groupByExecutable(list),
      concernsFor: (process) => processes.concernsFor(process, "/home/me"),
      scanFile: async (path) => {
        scanned.push(path);
        return path.endsWith("bad") ? { verdict: "malicious" as const, findings: [{ title: "Test signature" }] } : { verdict: "no_known_threat" as const, findings: [] };
      },
      ...options.engine,
    },
  });
  return { service, scanned };
}

async function tree(): Promise<string> {
  const root = await temp();
  await mkdir(join(root, "Videos"));
  await mkdir(join(root, "Docs"));
  await writeFile(join(root, "Videos", "big.bin"), Buffer.alloc(5000, 1));
  await writeFile(join(root, "Docs", "a.txt"), "same contents");
  await writeFile(join(root, "Docs", "b.txt"), "same contents");
  await writeFile(join(root, "Docs", "c.txt"), "other content");
  await writeFile(join(root, "empty.txt"), "");
  return root;
}

describe("disk space", () => {
  it("lists the largest files and each top folder's size", async () => {
    const root = await tree();
    const { service } = setup();
    const space = await service.space({ path: root });
    expect(space.largest[0]).toEqual({ path: join(root, "Videos", "big.bin"), size: 5000 });
    expect(space.folders.map((f) => [f.path, f.size])).toEqual([
      [join(root, "Videos"), 5000],
      [join(root, "Docs"), 39],
      [join(root, "empty.txt"), 0],
    ]);
    expect(space).toMatchObject({ root, files: 5, bytes: 5039, truncated: false, checkedAt: "2026-12-04T10:00:00.000Z" });
  });

  it("skips the person's exclusions and refuses what isn't a full folder path", async () => {
    const root = await tree();
    const { service } = setup({ excluded: (p) => p.includes("Videos") });
    expect((await service.space({ path: root })).bytes).toBe(39);
    await expect(service.space({ path: "Docs" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.space({ path: join(root, "nope") })).rejects.toMatchObject({ code: "not_found" });
    await expect(service.space({ path: join(root, "empty.txt") })).rejects.toMatchObject({ code: "not_found" });
    await expect(service.space({})).rejects.toMatchObject({ code: "bad_params" });
  });

  it("reads one folder at a time", async () => {
    const root = await tree();
    const { service } = setup();
    const first = service.space({ path: root });
    await expect(service.duplicates({ path: root })).rejects.toMatchObject({ code: "busy" });
    await first;
  });
});

describe("duplicates", () => {
  it("finds identical files by content, not by size alone", async () => {
    const root = await tree();
    const { service } = setup();
    const result = await service.duplicates({ path: root });
    expect(result.groups).toHaveLength(1);
    expect(result.groups[0]!.paths.sort()).toEqual([join(root, "Docs", "a.txt"), join(root, "Docs", "b.txt")]);
    expect(result.wasted).toBe(13);
  });
});

describe("installed programs", () => {
  it("lists them with how to remove each through the system", async () => {
    const { service } = setup();
    expect((await service.apps()).apps).toEqual([
      { name: "bash", version: "5.2", removeHint: "sudo apt remove bash" },
      { name: "curl", version: "8.5.0", removeHint: "sudo apt remove curl" },
    ]);
    const failing = setup({ engine: { installedApps: async () => Promise.reject(new Error("no dpkg")) } }).service;
    expect((await failing.apps()).apps).toEqual([]);
  });
});

describe("running programs", () => {
  it("scans each executable once while unchanged, ranks problems first and stops nothing", async () => {
    const dir = await temp();
    const good = join(dir, "good");
    const bad = join(dir, "bad");
    await writeFile(good, "ok");
    await writeFile(bad, "x");
    const running: RunningProcess[] = [
      { pid: 10, name: "good", path: good },
      { pid: 11, name: "good", path: good },
      { pid: 12, name: "bad", path: bad },
      { pid: 13, name: "kthread", path: null },
      { pid: 14, name: "dropper", path: "/tmp/dropper", deleted: true },
    ];
    const { service, scanned } = setup({ running });
    const first = await service.processCheck();
    expect(first.supported).toBe(true);
    expect(first.unreadable).toBe(1);
    expect(first.programs.map((p) => [p.name, p.verdict])).toEqual([
      ["bad", "malicious"],
      ["dropper", null],
      ["good", "no_known_threat"],
    ]);
    expect(first.programs[0]!.title).toBe("Test signature");
    expect(first.programs[1]!.concerns).toEqual(expect.arrayContaining(["temp_folder", "deleted_executable"]));
    expect(first.programs[2]!.pids).toEqual([10, 11]);
    await service.processCheck();
    expect(scanned.sort()).toEqual([bad, good]);
    await writeFile(good, "changed");
    await service.processCheck();
    expect(scanned.filter((p) => p === good)).toHaveLength(2);
  });

  it("says when the process list can't be read", async () => {
    expect(await setup({ running: null }).service.processCheck()).toMatchObject({ supported: false, programs: [] });
  });
});

describe("over qalaa-ipc", () => {
  it("needs no verified caller: every one of these only reads", () => {
    for (const method of ["tools.space", "tools.duplicates", "tools.apps", "tools.process_check"]) expect(needsVerifiedCaller(method, {})).toBe(false);
  });

  it("says when the service isn't there", async () => {
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["tools.space"]!({ path: "/" })).rejects.toMatchObject({ code: "unavailable" });
  });
});

const FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/utilities.json");

it("utilities replies match the fixture the Rust client decodes", async () => {
  const root = await tree();
  const dir = await temp();
  const bad = join(dir, "bad");
  await writeFile(bad, "x");
  const { service } = setup({ running: [{ pid: 12, name: "bad", path: bad }, { pid: 14, name: "dropper", path: "/tmp/dropper", deleted: true }] });
  const swap = (value: unknown) => JSON.parse(JSON.stringify(value).split(root).join("/home/me/Stuff").split(dir).join("/opt/tools"));
  const fixture = {
    space: swap(await service.space({ path: root })),
    duplicates: swap(await service.duplicates({ path: root })),
    apps: await service.apps(),
    processCheck: swap(await service.processCheck()),
    processCheckUnsupported: { supported: false, checkedAt: "2026-12-04T10:00:00.000Z", programs: [], unreadable: 0 },
  };
  if (process.env.UPDATE_FIXTURES) await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(FIXTURE, "utf8"))).toEqual(fixture);
});
