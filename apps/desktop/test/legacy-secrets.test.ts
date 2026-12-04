/**
 * Moving passwords saved by earlier (Electron) versions into the keychain,
 * without Electron (engine/os-crypt.ts, core/legacy-secrets.ts). The blobs
 * are made here exactly as Chromium's OSCrypt makes them; every password is a
 * fake one for the test.
 */
import { createCipheriv, randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import type { Keychain } from "../src/core/keychain";
import { MAX_ATTEMPTS, migrateLegacySecrets, systemSources } from "../src/core/legacy-secrets";
import { CBC_IV, cbcKey, decryptLegacy, localStateKey } from "../src/engine/os-crypt";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});
async function temp() {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-legacy-"));
  folders.push(dir);
  return dir;
}

const FAKE_MAIL = "fake-mail-pässword-for-tests";
const FAKE_BACKUP = "fake backup passphrase 1234";

function cbcBlob(prefix: "v10" | "v11", secret: string, password: string, iterations: number): Buffer {
  const c = createCipheriv("aes-128-cbc", cbcKey(password, iterations), CBC_IV);
  return Buffer.concat([Buffer.from(prefix), c.update(secret, "utf8"), c.final()]);
}
function gcmBlob(secret: string, key: Buffer): Buffer {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  const body = Buffer.concat([c.update(secret, "utf8"), c.final()]);
  return Buffer.concat([Buffer.from("v10"), nonce, body, c.getAuthTag()]);
}

function memoryKeychain(options: { available?: boolean; failSet?: boolean; lie?: boolean } = {}) {
  const items = new Map<string, string>();
  const keychain: Keychain = {
    available: async () => options.available ?? true,
    get: async (name) => (options.lie && items.has(name) ? "something else" : (items.get(name) ?? null)),
    set: async (name, secret) => {
      if (options.failSet) throw new Error("denied");
      items.set(name, secret);
    },
    remove: async (name) => void items.delete(name),
  };
  return { keychain, items };
}

const linuxV10 = { platform: "linux" as const };

describe("reading OSCrypt blobs", () => {
  it("Linux v10 (no keyring) and v11 (keyring password)", async () => {
    expect(await decryptLegacy(cbcBlob("v10", FAKE_MAIL, "peanuts", 1), linuxV10)).toEqual({ secret: FAKE_MAIL, reason: null });
    const v11 = cbcBlob("v11", FAKE_MAIL, "keyring-pw", 1);
    expect((await decryptLegacy(v11, { platform: "linux", secretServicePassword: async () => "keyring-pw" })).secret).toBe(FAKE_MAIL);
    expect(await decryptLegacy(v11, { platform: "linux", secretServicePassword: async () => null })).toMatchObject({ secret: null, reason: expect.stringContaining("keyring") });
    expect((await decryptLegacy(v11, { platform: "linux", secretServicePassword: async () => "wrong" })).secret).toBeNull();
  });

  it("macOS v10 (Keychain password, 1003 rounds)", async () => {
    const blob = cbcBlob("v10", FAKE_BACKUP, "mac-safe-storage", 1003);
    expect((await decryptLegacy(blob, { platform: "darwin", keychainPassword: async () => "mac-safe-storage" })).secret).toBe(FAKE_BACKUP);
    expect((await decryptLegacy(blob, { platform: "darwin", keychainPassword: async () => null })).reason).toMatch(/Keychain item/);
  });

  it("Windows v10 (AES-GCM key from Local State, unlocked by DPAPI) and bare DPAPI", async () => {
    const key = randomBytes(32);
    const protectedKey = randomBytes(40);
    const localState = JSON.stringify({ os_crypt: { encrypted_key: Buffer.concat([Buffer.from("DPAPI"), protectedKey]).toString("base64") } });
    expect(localStateKey(localState)).toEqual(protectedKey);
    const sources = {
      platform: "win32" as const,
      localState: async () => localState,
      unprotect: async (data: Buffer) => (data.equals(protectedKey) ? key : data.subarray(0, 4).toString() === "DPAP" ? null : Buffer.from(FAKE_MAIL)),
    };
    expect((await decryptLegacy(gcmBlob(FAKE_MAIL, key), sources)).secret).toBe(FAKE_MAIL);
    // Tampered: the tag check fails.
    const tampered = gcmBlob(FAKE_MAIL, key);
    tampered[20] = tampered[20]! ^ 1;
    expect((await decryptLegacy(tampered, sources)).secret).toBeNull();
    expect((await decryptLegacy(Buffer.from("not-a-prefix-dpapi-blob"), sources)).secret).toBe(FAKE_MAIL);
    expect((await decryptLegacy(gcmBlob(FAKE_MAIL, key), { ...sources, localState: async () => "{}" })).reason).toMatch(/Local State/);
  });

  it("damaged data gives no secret, never garbage", async () => {
    const blob = cbcBlob("v10", FAKE_MAIL, "peanuts", 1);
    expect((await decryptLegacy(blob.subarray(0, blob.length - 3), linuxV10)).secret).toBeNull();
    expect((await decryptLegacy(Buffer.from("v10"), linuxV10)).secret).toBeNull();
    expect((await decryptLegacy(Buffer.from("zzz-unknown"), linuxV10)).reason).toMatch(/format/);
  });
});

async function setup(files: Record<string, Buffer | null>) {
  const dir = await temp();
  for (const [name, blob] of Object.entries(files)) if (blob) await writeFile(join(dir, name), blob);
  return dir;
}
const marker = async (dir: string) => JSON.parse(await readFile(join(dir, "legacy-migration.json"), "utf8"));
const blobs = { mail: cbcBlob("v10", FAKE_MAIL, "peanuts", 1), backup: cbcBlob("v10", FAKE_BACKUP, "peanuts", 1) };

describe("the one-time migration", () => {
  it("moves both, verifies them in the keychain, then removes the old files", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail, "backup-key.bin": blobs.backup });
    const { keychain, items } = memoryKeychain();
    const logged: string[] = [];
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10, log: (m) => logged.push(m) });
    expect(report["mail-password"]).toMatchObject({ state: "migrated", attempts: 1, reason: null });
    expect(report["backup-password"]).toMatchObject({ state: "migrated" });
    expect(items.get("mail-password")).toBe(FAKE_MAIL);
    expect(items.get("backup-password")).toBe(FAKE_BACKUP);
    expect(existsSync(join(dir, "mail-key.bin")) || existsSync(join(dir, "backup-key.bin"))).toBe(false);
    // No password in the marker or the log.
    const written = JSON.stringify(await marker(dir)) + logged.join("\n");
    expect(written).not.toContain(FAKE_MAIL);
    expect(written).not.toContain(FAKE_BACKUP);
  });

  it("does nothing more on later starts", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail });
    const { keychain, items } = memoryKeychain();
    await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    items.set("mail-password", "changed by the person since");
    const again = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    expect(again["mail-password"]).toMatchObject({ state: "migrated", attempts: 1 });
    expect(items.get("mail-password")).toBe("changed by the person since");
  });

  it("with no old files, records nothing to move", async () => {
    const dir = await setup({});
    const report = await migrateLegacySecrets({ dataDir: dir, keychain: memoryKeychain().keychain, sources: linuxV10 });
    expect(report["mail-password"]!.state).toBe("none");
    expect(report["backup-password"]!.state).toBe("none");
  });

  it("never overwrites a password already in the keychain", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail });
    const { keychain, items } = memoryKeychain();
    items.set("mail-password", "newer password");
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    expect(report["mail-password"]).toMatchObject({ state: "kept_existing" });
    expect(items.get("mail-password")).toBe("newer password");
    expect(existsSync(join(dir, "mail-key.bin"))).toBe(true);
  });

  it("finishes an interrupted run: the keychain already has the same password", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail });
    const { keychain, items } = memoryKeychain();
    items.set("mail-password", FAKE_MAIL); // written before the stop; the old file wasn't removed yet
    await writeFile(join(dir, "legacy-migration.json"), JSON.stringify({ "mail-password": { state: "unreadable", at: "x", attempts: 1, reason: null } }));
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    expect(report["mail-password"]).toMatchObject({ state: "migrated", attempts: 2 });
    expect(existsSync(join(dir, "mail-key.bin"))).toBe(false);
  });

  it("damaged old data: kept, retried at most three starts in all", async () => {
    const dir = await setup({ "mail-key.bin": Buffer.from("v10 damaged bytes!!") });
    const { keychain, items } = memoryKeychain();
    for (let i = 1; i <= MAX_ATTEMPTS + 2; i++) await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    expect((await marker(dir))["mail-password"]).toMatchObject({ state: "unreadable", attempts: MAX_ATTEMPTS });
    expect(items.size).toBe(0);
    expect(existsSync(join(dir, "mail-key.bin"))).toBe(true);
  });

  it("keychain unavailable: nothing moved, nothing counted, retried next start", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail });
    const off = memoryKeychain({ available: false });
    for (let i = 0; i < 5; i++) await migrateLegacySecrets({ dataDir: dir, keychain: off.keychain, sources: linuxV10 });
    expect((await marker(dir))["mail-password"]).toMatchObject({ state: "keychain_unavailable", attempts: 0 });
    const on = memoryKeychain();
    expect((await migrateLegacySecrets({ dataDir: dir, keychain: on.keychain, sources: linuxV10 }))["mail-password"]!.state).toBe("migrated");
  });

  it("a keychain that refuses, or gives a different password back, keeps the old file", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail, "backup-key.bin": blobs.backup });
    const refuses = memoryKeychain({ failSet: true });
    expect((await migrateLegacySecrets({ dataDir: dir, keychain: refuses.keychain, sources: linuxV10 }))["mail-password"]).toMatchObject({ state: "failed" });
    expect(existsSync(join(dir, "mail-key.bin"))).toBe(true);

    const dir2 = await setup({ "mail-key.bin": blobs.mail });
    const lies = memoryKeychain({ lie: true });
    const report = await migrateLegacySecrets({ dataDir: dir2, keychain: lies.keychain, sources: linuxV10 });
    // It gave back something else after the write: the write is undone and the old file kept.
    expect(report["mail-password"]).toMatchObject({ state: "failed" });
    expect(lies.items.has("mail-password")).toBe(false);
    expect(existsSync(join(dir2, "mail-key.bin"))).toBe(true);
  });

  it("a write that doesn't read back the same is removed again", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail });
    const items = new Map<string, string>();
    let wrote = false;
    const keychain: Keychain = {
      available: async () => true,
      get: async (name) => (wrote ? "truncated" : (items.get(name) ?? null)),
      set: async (name, secret) => {
        items.set(name, secret);
        wrote = true;
      },
      remove: async (name) => void items.delete(name),
    };
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    expect(report["mail-password"]).toMatchObject({ state: "failed", reason: expect.stringContaining("same password back") });
    expect(items.has("mail-password")).toBe(false);
    expect(existsSync(join(dir, "mail-key.bin"))).toBe(true);
  });

  it("one entry failing doesn't stop the other (partial migration)", async () => {
    const dir = await setup({ "mail-key.bin": Buffer.from("v10 damaged"), "backup-key.bin": blobs.backup });
    const { keychain, items } = memoryKeychain();
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10 });
    expect(report["mail-password"]!.state).toBe("unreadable");
    expect(report["backup-password"]!.state).toBe("migrated");
    expect(items.get("backup-password")).toBe(FAKE_BACKUP);
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("an old file it may not open: reported, kept", async () => {
    const dir = await setup({ "mail-key.bin": blobs.mail });
    await chmod(join(dir, "mail-key.bin"), 0o000);
    const report = await migrateLegacySecrets({ dataDir: dir, keychain: memoryKeychain().keychain, sources: linuxV10 });
    expect(report["mail-password"]).toMatchObject({ state: "unreadable", reason: expect.stringContaining("permission denied") });
    await chmod(join(dir, "mail-key.bin"), 0o600);
  });

  it("a password the service wouldn't accept isn't moved", async () => {
    const dir = await setup({ "backup-key.bin": cbcBlob("v10", "short", "peanuts", 1) });
    const { keychain, items } = memoryKeychain();
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: linuxV10, accept: (_n, s) => s.length >= 8 });
    expect(report["backup-password"]!.state).toBe("failed");
    expect(items.size).toBe(0);
  });
});

describe.skipIf(process.platform === "win32")("running keychain tools", () => {
  it("a tool that exits without reading its input doesn't crash the service (EPIPE)", async () => {
    const { runWithStdin } = await import("../src/core/keychain");
    // `true` reads nothing; 8 MB can't fit in the pipe, so the write fails after it exits.
    await expect(runWithStdin("true", [], "x".repeat(8 * 1024 * 1024))).resolves.toBe("");
    const sources = systemSources("linux", await temp());
    expect(await sources.secretServicePassword!().catch(() => "threw")).not.toBe("threw");
  });
});

describe.runIf(process.platform === "win32")("on real Windows DPAPI", () => {
  it("unlocks a Local State key protected for this user and reads a v10 blob", async () => {
    const dir = await temp();
    const key = randomBytes(32);
    const { execFileSync } = await import("node:child_process");
    const script =
      "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Security; $in=[Console]::In.ReadToEnd().Trim(); " +
      "[Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Protect([Convert]::FromBase64String($in), $null, 'CurrentUser'))";
    const protectedKey = Buffer.from(execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { input: key.toString("base64") }).toString().trim(), "base64");
    await writeFile(join(dir, "Local State"), JSON.stringify({ os_crypt: { encrypted_key: Buffer.concat([Buffer.from("DPAPI"), protectedKey]).toString("base64") } }));
    await writeFile(join(dir, "mail-key.bin"), gcmBlob(FAKE_MAIL, key));
    const { keychain, items } = memoryKeychain();
    const report = await migrateLegacySecrets({ dataDir: dir, keychain, sources: systemSources("win32", dir) });
    expect(report["mail-password"]).toMatchObject({ state: "migrated" });
    expect(items.get("mail-password")).toBe(FAKE_MAIL);
  }, 60_000);
});
