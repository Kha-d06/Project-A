import { describe, expect, it } from "vitest";

import { fromBase64, toBase64 } from "./vault";
import { generateSharingKeys, keyFingerprint, openSealed, pinStatus, sealLegacyForTests, sealTo } from "./vault-sharing";

const ITEM = (recipientId: string) => ({ purpose: "item" as const, recipientId });

describe("vault sharing crypto (format 2)", () => {
  it("seals to a recipient and only they can open it", async () => {
    const recipient = await generateSharingKeys();
    const other = await generateSharingKeys();
    const sealed = await sealTo(recipient.publicKey, "super-secret-login", ITEM("bob"));

    expect(await openSealed(recipient, sealed, ITEM("bob"))).toEqual({ plaintext: "super-secret-login", format: 2 });
    // Someone else's key cannot read it.
    await expect(openSealed(other, sealed, ITEM("bob"))).rejects.toBeTruthy();
  });

  it("writes a versioned header: 'QS' then format byte 2", async () => {
    const recipient = await generateSharingKeys();
    const bytes = fromBase64((await sealTo(recipient.publicKey, "x", ITEM("bob"))).ciphertext);
    expect([...bytes.slice(0, 3)]).toEqual([0x51, 0x53, 0x02]);
    expect(bytes.length).toBe(3 + 12 + 1 + 16);
  });

  it("is bound to its purpose and recipient", async () => {
    const recipient = await generateSharingKeys();
    const sealed = await sealTo(recipient.publicKey, "login", ITEM("bob"));
    // A login share presented as an emergency snapshot, or to another account id, doesn't open.
    await expect(openSealed(recipient, sealed, { purpose: "emergency", recipientId: "bob" })).rejects.toBeTruthy();
    await expect(openSealed(recipient, sealed, ITEM("carol"))).rejects.toBeTruthy();
  });

  it("refuses a tampered, truncated or re-keyed share", async () => {
    const recipient = await generateSharingKeys();
    const sealed = await sealTo(recipient.publicKey, "login", ITEM("bob"));
    const bytes = fromBase64(sealed.ciphertext);
    const flipped = Uint8Array.from(bytes);
    flipped[flipped.length - 1]! ^= 1;
    await expect(openSealed(recipient, { ...sealed, ciphertext: toBase64(flipped) }, ITEM("bob"))).rejects.toBeTruthy();
    await expect(openSealed(recipient, { ...sealed, ciphertext: toBase64(bytes.slice(0, 20)) }, ITEM("bob"))).rejects.toBeTruthy();
    await expect(openSealed(recipient, { ...sealed, ciphertext: "" }, ITEM("bob"))).rejects.toBeTruthy();
    const otherEphemeral = (await generateSharingKeys()).publicKey;
    await expect(openSealed(recipient, { ...sealed, ephemeral: otherEphemeral }, ITEM("bob"))).rejects.toBeTruthy();
  });

  it("refuses unknown purposes and malformed recipient ids", async () => {
    const recipient = await generateSharingKeys();
    await expect(sealTo(recipient.publicKey, "x", { purpose: "other" as never, recipientId: "bob" })).rejects.toThrow(/purpose/);
    await expect(sealTo(recipient.publicKey, "x", ITEM(""))).rejects.toThrow(/recipient/);
    await expect(sealTo(recipient.publicKey, "x", ITEM("a:b"))).rejects.toThrow(/recipient/);
  });

  it("uses a fresh ephemeral key each time (different ciphertext for the same input)", async () => {
    const recipient = await generateSharingKeys();
    const a = await sealTo(recipient.publicKey, "same", ITEM("bob"));
    const b = await sealTo(recipient.publicKey, "same", ITEM("bob"));
    expect(a.ciphertext).not.toBe(b.ciphertext);
    expect(a.ephemeral).not.toBe(b.ephemeral);
    expect((await openSealed(recipient, a, ITEM("bob"))).plaintext).toBe("same");
    expect((await openSealed(recipient, b, ITEM("bob"))).plaintext).toBe("same");
  });

  it("round-trips a larger JSON payload (an emergency snapshot)", async () => {
    const recipient = await generateSharingKeys();
    const ctx = { purpose: "emergency" as const, recipientId: "bob" };
    const payload = JSON.stringify({ wrappedKey: "x".repeat(200), note: "emergency" });
    const sealed = await sealTo(recipient.publicKey, payload, ctx);
    expect(JSON.parse((await openSealed(recipient, sealed, ctx)).plaintext).note).toBe("emergency");
  });
});

describe("vault sharing crypto (format 1, legacy)", () => {
  it("still opens shares made before format 2, and says so", async () => {
    const recipient = await generateSharingKeys();
    const old = await sealLegacyForTests(recipient.publicKey, "old-login");
    expect(await openSealed(recipient, old, ITEM("bob"))).toEqual({ plaintext: "old-login", format: 1 });
  });

  it("refuses a legacy share for the wrong key", async () => {
    const recipient = await generateSharingKeys();
    const other = await generateSharingKeys();
    const old = await sealLegacyForTests(recipient.publicKey, "old-login");
    await expect(openSealed(other, old, ITEM("bob"))).rejects.toBeTruthy();
  });
});

describe("sharing key fingerprints", () => {
  it("are stable per key, differ between keys, and read as 8 groups of 4", async () => {
    const a = await generateSharingKeys();
    const b = await generateSharingKeys();
    const fa = await keyFingerprint(a.publicKey);
    expect(fa).toMatch(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
    expect(await keyFingerprint(a.publicKey)).toBe(fa);
    expect(await keyFingerprint(b.publicKey)).not.toBe(fa);
  });

  it("flag a recipient whose key changed since it was remembered", () => {
    const pinned = { u1: "aaaa bbbb" };
    expect(pinStatus(undefined, "u1", "aaaa bbbb")).toBe("new");
    expect(pinStatus(pinned, "u2", "cccc")).toBe("new");
    expect(pinStatus(pinned, "u1", "aaaa bbbb")).toBe("same");
    expect(pinStatus(pinned, "u1", "dddd eeee")).toBe("changed");
  });
});

