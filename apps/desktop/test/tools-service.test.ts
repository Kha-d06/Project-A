/**
 * The Tools view's service (core/tools-service.ts): junk clean-up, the
 * shredder's preview-then-ticket flow on real temporary files, and program
 * blocking that reports a rule only once the firewall lists it.
 */
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { TICKET_MS, type ToolsEngine, ToolsService } from "../src/core/tools-service";
import * as tools from "../src/engine/tools";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

async function temp(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-tools-"));
  folders.push(dir);
  return dir;
}

async function setup(options: { platform?: NodeJS.Platform; firewall?: Partial<ToolsEngine> } = {}) {
  const home = await temp();
  const data = join(home, ".qalaa");
  await mkdir(data);
  const log: string[] = [];
  let now = Date.parse("2026-12-04T10:00:00.000Z");
  let blocked: string[] = [];
  const platform = options.platform ?? "linux";
  const cache = join(home, "cache");
  await mkdir(cache);
  const service = new ToolsService({
    platform,
    log: (kind, _level, message) => log.push(`${kind}: ${message}`),
    now: () => now,
    engine: {
      junkCategories: () => [{ id: "app-cache", label: "Application caches", roots: [cache], minAgeMs: 0 }],
      measureJunk: (c) => tools.measureJunk(c),
      cleanJunk: (c, ids) => tools.cleanJunk(c, ids),
      shredGuard: () => tools.shredGuard("linux", home, [data]),
      shredRefusal: (path, guard) => tools.shredRefusal(path, guard, "linux"),
      shred: (path, passes) => tools.shred(path, passes),
      firewallSupported: () => platform !== "linux",
      checkProgramPath: (path) => tools.checkProgramPath(path),
      blockedPrograms: async () => blocked,
      blockProgram: async (path) => {
        blocked = [...blocked, path];
      },
      unblockProgram: async (path) => {
        blocked = blocked.filter((p) => p !== path);
      },
      ...options.firewall,
    },
  });
  return { service, home, data, cache, log, advance: (ms: number) => (now += ms) };
}

describe("junk clean-up", () => {
  it("measures, cleans only the chosen categories, and refuses unknown ones", async () => {
    const { service, cache, log } = await setup();
    await writeFile(join(cache, "a.bin"), Buffer.alloc(2048));
    const measured = await service.junk();
    expect(measured.categories).toEqual([{ id: "app-cache", label: "Application caches", files: 1, bytes: 2048 }]);
    await expect(service.junkClean({ ids: ["system32"] })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.junkClean({ ids: [] })).rejects.toMatchObject({ code: "bad_params" });
    const cleaned = await service.junkClean({ ids: ["app-cache"] });
    expect(cleaned).toMatchObject({ files: 1, bytes: 2048 });
    expect(cleaned.categories[0]).toMatchObject({ files: 0 });
    expect(existsSync(join(cache, "a.bin"))).toBe(false);
    expect(log).toEqual(["cleanup: Removed 1 junk files (0 MB)"]);
  });
});

describe("the shredder", () => {
  it("previews exactly what would be destroyed and refuses system folders, the home folder and Qalaa's data", async () => {
    const { service, home, data } = await setup();
    const folder = join(home, "Old");
    await mkdir(folder);
    await writeFile(join(folder, "one.txt"), "secret one");
    await writeFile(join(folder, "two.txt"), "secret two!");
    const preview = await service.shredCheck({ paths: [folder, home, data, "/etc", "relative/path", join(home, "missing")] });
    const byPath = Object.fromEntries(preview.items.map((i) => [i.path, i]));
    expect(byPath[folder]).toMatchObject({ refusal: null, kind: "folder", files: 2, bytes: 21 });
    expect(byPath[home]).toMatchObject({ reason: "home" });
    expect(byPath[home]!.refusal).toMatch(/home folder/);
    expect(byPath["/etc"]).toMatchObject({ reason: "system" });
    expect(byPath["relative/path"]).toMatchObject({ reason: "full_path" });
    expect(byPath[join(home, "missing")]).toMatchObject({ reason: "missing" });
    expect(byPath[data]!.refusal).toMatch(/Qalaa's own data/);
    expect(byPath["/etc"]!.refusal).toMatch(/system folder/);
    expect(byPath["relative/path"]!.refusal).toBe("Use the full path.");
    expect(byPath[join(home, "missing")]!.refusal).toBe("Not found.");
    expect(preview.ticket).toMatch(/^[0-9a-f]{32}$/);
    expect(preview.files).toBe(2);
  });

  it("shreds a previewed list once; tickets expire and can't be reused or invented", async () => {
    const { service, home, log, advance } = await setup();
    const file = join(home, "secret.txt");
    await writeFile(file, "x".repeat(5000));
    await expect(service.shred({ ticket: "0".repeat(32) })).rejects.toMatchObject({ code: "expired" });
    const late = await service.shredCheck({ paths: [file] });
    advance(TICKET_MS + 1);
    await expect(service.shred({ ticket: late.ticket })).rejects.toMatchObject({ code: "expired" });
    expect(existsSync(file)).toBe(true);
    const preview = await service.shredCheck({ paths: [file] });
    expect(await service.shred({ ticket: preview.ticket, passes: 99 })).toEqual({ files: 1, bytes: 5000, refused: [] });
    expect(existsSync(file)).toBe(false);
    await expect(service.shred({ ticket: preview.ticket })).rejects.toMatchObject({ code: "expired" });
    expect(log).toEqual(["shredder: Shredded 1 file(s)"]);
  });

  it("gives no ticket when nothing can be shredded", async () => {
    const { service, home } = await setup();
    expect(await service.shredCheck({ paths: [home] })).toMatchObject({ ticket: null, expiresAt: null });
    await expect(service.shredCheck({ paths: "/tmp/x" })).rejects.toMatchObject({ code: "bad_params" });
  });
});

describe("program blocking", () => {
  it("isn't offered on Linux", async () => {
    const { service } = await setup();
    expect(await service.firewall()).toEqual({ supported: false, blocked: [], listed: false });
    await expect(service.firewallBlock({ path: "/usr/bin/curl" })).rejects.toMatchObject({ code: "unsupported" });
  });

  it("blocks an existing program, confirmed by the firewall's own list, and logs it", async () => {
    const { service, home, log } = await setup({ platform: "darwin" });
    const program = join(home, "tool");
    await writeFile(program, "#!/bin/sh\n", { mode: 0o755 });
    await expect(service.firewallBlock({ path: join(home, "nope") })).rejects.toMatchObject({ code: "not_found" });
    await expect(service.firewallBlock({ path: 'C:\\evil" & calc' })).rejects.toMatchObject({ code: "bad_params" });
    expect(await service.firewallBlock({ path: program })).toEqual({ supported: true, blocked: [program], listed: true });
    expect(await service.firewallUnblock({ path: program })).toEqual({ supported: true, blocked: [], listed: true });
    expect(log).toEqual([`firewall: Blocked network access: ${program}`, `firewall: Unblocked network access: ${program}`]);
  });

  it("doesn't claim a block the firewall didn't confirm, and reports a refused prompt", async () => {
    const { home } = await setup();
    const program = join(home, "tool");
    await writeFile(program, "x");
    const silent = (await setup({ platform: "darwin", firewall: { blockProgram: async () => undefined } })).service;
    await expect(silent.firewallBlock({ path: program })).rejects.toMatchObject({ code: "not_confirmed" });
    const refused = (await setup({ platform: "win32", firewall: { blockProgram: async () => { throw new Error("The operation was cancelled by the user."); } } })).service;
    await expect(refused.firewallBlock({ path: program })).rejects.toMatchObject({ code: "failed", message: "The operation was cancelled by the user." });
  });
});

describe("over qalaa-ipc", () => {
  it("needs a verified caller to shred or change the firewall, not to look", () => {
    for (const method of ["tools.shred", "tools.firewall_block", "tools.firewall_unblock"]) expect(needsVerifiedCaller(method, {})).toBe(true);
    for (const method of ["tools.junk", "tools.junk_clean", "tools.shred_check", "tools.firewall"]) expect(needsVerifiedCaller(method, {})).toBe(false);
  });

  it("says when the tools aren't there", async () => {
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["tools.junk"]!(undefined)).rejects.toMatchObject({ code: "unavailable" });
  });
});

const TOOLS_FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/tools.json");

it("tools replies match the fixture the Rust client decodes", async () => {
  const { service, home, cache } = await setup({ platform: "darwin" });
  await writeFile(join(cache, "a.bin"), Buffer.alloc(100));
  const file = join(home, "old.txt");
  await writeFile(file, "abc");
  const program = join(home, "tool");
  await writeFile(program, "x");
  const rel = (p: string) => p.replace(home, "/home/me");
  const preview = await service.shredCheck({ paths: [file, home] });
  const fixture = {
    junk: await service.junk(),
    junkClean: await service.junkClean({ ids: ["app-cache"] }),
    shredCheck: { ...preview, ticket: "0123456789abcdef0123456789abcdef", items: preview.items.map((i) => ({ ...i, path: rel(i.path) })) },
    shred: { files: 1, bytes: 3, refused: [] },
    firewall: { ...(await service.firewallBlock({ path: program })), blocked: ["/Applications/Tool.app"] },
    firewallUnsupported: { supported: false, blocked: [], listed: false },
  };
  if (process.env.UPDATE_FIXTURES) await writeFile(TOOLS_FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(TOOLS_FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
