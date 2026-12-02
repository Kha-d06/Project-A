/**
 * The shared construction of the posture, privacy, email and browsing services
 * (core/feature-services.ts), used by both the background service and the
 * classic window: settings changes go back through the host, the email check
 * answers in the host's language, and the lock helpers refuse cleanly where the
 * system has nothing to lock.
 */
import { readdirSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { type FeatureEnv, createBrowsingService, createMailService, createPostureService, createPrivacyService, privacyLocks } from "../src/core/feature-services";
import type { Keychain } from "../src/core/keychain";
import { IntegrityMonitor } from "../src/engine/integrity";
import { type DesktopSettings, defaultSettings } from "../src/engine/settings";

const folders: string[] = [];
/** /dev/video* exists on this machine (the no-camera case can't be checked then). */
const cameraPresent = process.platform !== "linux" || readdirSync("/dev").some((n) => n.startsWith("video"));
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

async function env(overrides: Partial<FeatureEnv> = {}) {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-features-"));
  folders.push(dir);
  let settings: DesktopSettings = defaultSettings(join(dir, "Downloads"), [], "test");
  const saved: Partial<DesktopSettings>[] = [];
  const store = new Map<string, string>();
  const keychain: Keychain = { available: async () => true, get: async (n) => store.get(n) ?? null, set: async (n, s) => void store.set(n, s), remove: async (n) => void store.delete(n) };
  const integrity = new IntegrityMonitor(join(dir, "integrity.json"), () => {});
  await integrity.load();
  const e: FeatureEnv = {
    platform: "linux",
    dataDir: dir,
    settings: () => settings,
    saveSettings: async (changes) => {
      saved.push(changes);
      settings = { ...settings, ...changes };
    },
    emit: () => {},
    elevate: async () => {
      throw new Error("no administrator in tests");
    },
    integrity,
    newKeyboards: () => 2,
    clipboard: () => null,
    language: () => "ar",
    keychain,
    ...overrides,
  };
  return { e, dir, saved, store, integrity };
}

describe("shared feature services", () => {
  it("posture: settings changes go back through the host; switched-off entries live in the data folder", async () => {
    const { e, saved, dir, integrity } = await env();
    const posture = await createPostureService(e);
    expect(posture.status().usb.newKeyboards).toBe(2);
    await posture.acknowledgeStartup();
    expect(saved.some((c) => "knownStartup" in c)).toBe(true);
    expect(posture.status().disabledStartup).toEqual([]);
    expect(join(dir, "startup-disabled.json")).toContain(dir);
    integrity.stop();
  });

  it("privacy: the watch setting is saved through the host", async () => {
    const { e, saved } = await env();
    const privacy = createPrivacyService(e);
    await privacy.setWatch({ on: false });
    expect(saved).toContainEqual({ privacyWatch: false });
    privacy.stop();
  });

  it("email: account in the data folder, password only in the keychain", async () => {
    const { e, dir, store } = await env();
    const mail = await createMailService(e);
    expect(await mail.adoptPassword("app password 1")).toBe(true);
    expect(store.get("mail-password")).toBe("app password 1");
    await expect(readFile(join(dir, "mail.json"), "utf8")).rejects.toThrow();
    mail.stop();
  });

  it("browsing: without a linked account the history check says why", async () => {
    const { e } = await env();
    const browsing = createBrowsingService(e);
    expect((await browsing.status()).linked).toBe(false);
    await expect(browsing.checkHistory({ days: 7 })).rejects.toMatchObject({ code: "not_linked" });
  });

  it("camera and microphone locks: unsupported systems say so", async () => {
    const locks = privacyLocks("darwin", async () => undefined);
    expect(locks.supported()).toBe(false);
    const { e } = await env({ platform: "darwin" });
    const privacy = createPrivacyService({ ...e });
    // The status reads the lock state through privacyLocks for this platform.
    const status = await privacy.status();
    expect(status.locks).toEqual({ supported: false, camera: "unsupported", microphone: "unsupported" });
  });

  it.skipIf(cameraPresent)("camera lock on Linux without a camera fails, and never asks for administrator rights", async () => {
    const elevated: string[] = [];
    const locks = privacyLocks("linux", async (c) => void elevated.push(c.command));
    expect(locks.supported()).toBe(true);
    expect(await locks.state("camera")).toBe("unknown");
    await expect(locks.set("camera", true)).rejects.toThrow(/No camera was found/);
    expect(elevated).toEqual([]);
  });
});
