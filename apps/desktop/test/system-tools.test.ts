/**
 * What the Phase 3 audit found only in the classic window, now in the shared
 * services: silent mode (settings-service.ts), the storage inspector and the
 * DNS and interface tools (utilities-service.ts), and their authorization.
 * Watched folders, drives and system-change watching are tested with the
 * protection service.
 */
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { SettingsService } from "../src/core/settings-service";
import { type UtilitiesEngine, UtilitiesService } from "../src/core/utilities-service";
import { lookup } from "../src/engine/nettools";
import { type DesktopSettings, defaultSettings } from "../src/engine/settings";
import { parseLsblkStorage } from "../src/engine/storage";

const NOW = Date.parse("2026-12-04T10:00:00.000Z");

const LSBLK = JSON.stringify({
  blockdevices: [
    {
      name: "nvme0n1", type: "disk", size: 512110190592, model: "Example NVMe 512GB", rota: false, fstype: null, fssize: null, fsused: null, label: null, mountpoints: [null],
      children: [{ name: "nvme0n1p2", type: "part", size: 511000000000, model: null, rota: false, fstype: "ext4", fssize: 502000000000, fsused: 201000000000, label: "root", mountpoints: ["/"] }],
    },
  ],
});

/** A resolver with fixed answers, so the lookup is the real engine code without the network. */
const resolver = {
  resolve4: async (name: string) => (name === "qalaa.example" ? ["203.0.113.10"] : Promise.reject(new Error("ENOTFOUND"))),
  resolve6: async () => [] as string[],
  resolveMx: async (name: string) => (name === "qalaa.example" ? [{ exchange: "mx.qalaa.example", priority: 10 }] : []),
  resolveTxt: async (name: string) => (name === "qalaa.example" ? [["v=spf1 -all"]] : []),
  reverse: async () => ["router.lan"],
} as unknown as Parameters<typeof lookup>[1];

function utilities(engine: Partial<UtilitiesEngine> = {}) {
  return new UtilitiesService({
    platform: "linux",
    now: () => NOW,
    engine: {
      storage: async () => parseLsblkStorage(LSBLK),
      lookup: (query) => lookup(query, resolver),
      interfaces: async () => [{ name: "eth0", addresses: ["192.168.1.20"], mac: "aa:bb:cc:dd:ee:ff", rxBytes: 1_000_000, txBytes: 250_000, rxPackets: 900, txPackets: 400, errors: 0, drops: 2 }],
      ...engine,
    } as UtilitiesEngine,
  });
}

describe("storage and network tools", () => {
  it("list disks and volumes, and say when the system can't tell", async () => {
    const report = await utilities().storage();
    expect(report.supported).toBe(true);
    expect(report.disks[0]).toMatchObject({ name: "nvme0n1", kind: "ssd" });
    expect(report.volumes[0]).toMatchObject({ mount: "/", fileSystem: "ext4", usedBytes: 201000000000 });
    expect(await utilities({ storage: async () => null }).storage()).toMatchObject({ supported: false, disks: [], volumes: [] });
    expect(await utilities({ storage: async () => Promise.reject(new Error("no lsblk")) }).storage()).toMatchObject({ supported: false });
  });

  it("look up names and addresses, and refuse what isn't one", async () => {
    const service = utilities();
    expect(await service.dnsLookup({ query: "https://qalaa.example/login" })).toMatchObject({
      query: "qalaa.example",
      addresses: [{ address: "203.0.113.10", family: 4, class: "documentation" }],
      mx: [{ exchange: "mx.qalaa.example", priority: 10 }],
      txt: ["v=spf1 -all"],
      error: null,
    });
    expect(await service.dnsLookup({ query: "192.168.1.1" })).toMatchObject({ addresses: [{ class: "private" }], reverse: ["router.lan"] });
    expect((await service.dnsLookup({ query: "not a host!" })).error).toBe("That is not a host name or an IP address.");
    await expect(service.dnsLookup({ query: "" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.dnsLookup({ query: "a".repeat(301) })).rejects.toMatchObject({ code: "bad_params" });
    expect((await service.interfaces()).interfaces[0]).toMatchObject({ name: "eth0", drops: 2 });
  });
});

describe("silent mode", () => {
  function settingsService() {
    let settings: DesktopSettings = { ...defaultSettings("/home/me"), silentUntil: null };
    const changed: unknown[] = [];
    const service = new SettingsService({
      version: "test",
      platform: "linux",
      settings: () => settings,
      save: async (changes) => {
        settings = { ...settings, ...changes };
      },
      changed: (c) => changed.push(c),
      now: () => new Date(NOW),
    });
    return { service, changed, settings: () => settings };
  }

  it("starts for at most 24 hours and ends with 0", async () => {
    const { service, changed, settings } = settingsService();
    expect(await service.silence({ hours: 2 })).toEqual({ silentUntil: "2026-12-04T12:00:00.000Z" });
    expect(settings().silentUntil).toBe("2026-12-04T12:00:00.000Z");
    expect(await service.silence({ hours: 0 })).toEqual({ silentUntil: null });
    expect(changed).toEqual([{ silentUntil: "2026-12-04T12:00:00.000Z" }, { silentUntil: null }]);
    for (const hours of [-1, 25, Number.NaN, "2"]) await expect(service.silence({ hours })).rejects.toMatchObject({ code: "bad_params" });
  });
});

describe("over qalaa-ipc", () => {
  it("needs a verified caller to start silent mode or change watched folders, not to read or end", () => {
    expect(needsVerifiedCaller("home.silent", { hours: 4 })).toBe(true);
    expect(needsVerifiedCaller("home.silent", {})).toBe(true);
    expect(needsVerifiedCaller("home.silent", { hours: 0 })).toBe(false);
    expect(needsVerifiedCaller("protection.watch_add", { path: "/home/me/Desktop" })).toBe(true);
    expect(needsVerifiedCaller("protection.watch_remove", { path: "/home/me/Downloads" })).toBe(true);
    for (const method of ["tools.storage", "tools.dns_lookup", "tools.interfaces"]) expect(needsVerifiedCaller(method, {})).toBe(false);
    // Drive scanning, system-change watching and automatic quarantine: off needs a verified caller, on doesn't.
    for (const method of ["protection.removable", "protection.system_watch", "protection.auto_quarantine"]) {
      expect(needsVerifiedCaller(method, { on: false }), method).toBe(true);
      expect(needsVerifiedCaller(method, {}), method).toBe(true);
      expect(needsVerifiedCaller(method, { on: true }), method).toBe(false);
    }
  });

  it("says when the service isn't there", async () => {
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    for (const method of ["tools.storage", "tools.interfaces", "home.silent", "protection.watch_add"]) {
      await expect(bare[method]!({ hours: 0, path: "/x" })).rejects.toMatchObject({ code: "unavailable" });
    }
  });
});

const FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/system-tools.json");

it("storage and network tool replies match the fixture the Rust client decodes", async () => {
  const service = utilities();
  const fixture = {
    storage: await service.storage(),
    storageUnsupported: await utilities({ storage: async () => null }).storage(),
    lookup: await service.dnsLookup({ query: "qalaa.example" }),
    reverse: await service.dnsLookup({ query: "192.168.1.1" }),
    lookupError: await service.dnsLookup({ query: "nope!" }),
    interfaces: await service.interfaces(),
    silent: { silentUntil: "2026-12-04T12:00:00.000Z" },
  };
  if (process.env.UPDATE_FIXTURES) await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
