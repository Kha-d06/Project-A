import { describe, expect, it } from "vitest";

import { fromBase64, toBase64 } from "./vault";
import { generateSharingKeys, keyFingerprint, openSealed, pinStatus, sealOlderFormatForTests, sealTo } from "./vault-sharing";

const ITEM = (recipientId: string, senderId = "alice") => ({ purpose: "item" as const, recipientId, senderId });

async function people() {
  return { alice: await generateSharingKeys(), bob: await generateSharingKeys(), mallory: await generateSharingKeys() };
}

describe("vault sharing crypto (format 3, sender authenticated)", () => {
  it("seals from a sender to a recipient; only the recipient opens it, and the sender is verified", async () => {
    const { alice, bob, mallory } = await people();
    const sealed = await sealTo(bob.publicKey, "super-secret-login", ITEM("bob"), alice);
    expect(await openSealed(bob, sealed, ITEM("bob"), alice.publicKey)).toEqual({ plaintext: "super-secret-login", format: 3, senderVerified: true });
    // Someone else's key can't read it.
    await expect(openSealed(mallory, sealed, ITEM("bob"), alice.publicKey)).rejects.toBeTruthy();
  });

  it("writes a versioned header: 'QS' then format byte 3", async () => {
    const { alice, bob } = await people();
    const bytes = fromBase64((await sealTo(bob.publicKey, "x", ITEM("bob"), alice)).ciphertext);
    expect([...bytes.slice(0, 3)]).toEqual([0x51, 0x53, 0x03]);
    expect(bytes.length).toBe(3 + 12 + 1 + 16);
  });

  it("a share forged by someone else (the server, say) doesn't open as being from the claimed sender", async () => {
    const { alice, bob, mallory } = await people();
    // Mallory seals with her own static key but claims to be Alice.
    const forged = await sealTo(bob.publicKey, "phishing login", ITEM("bob", "alice"), mallory);
    await expect(openSealed(bob, forged, ITEM("bob", "alice"), alice.publicKey)).rejects.toBeTruthy();
    // It only opens against Mallory's key, which the recipient's fingerprint check then compares with Alice's.
    expect((await openSealed(bob, forged, ITEM("bob", "alice"), mallory.publicKey)).senderVerified).toBe(true);
  });

  it("is bound to purpose, recipient and sender id", async () => {
    const { alice, bob } = await people();
    const sealed = await sealTo(bob.publicKey, "login", ITEM("bob"), alice);
    await expect(openSealed(bob, sealed, { purpose: "emergency", recipientId: "bob", senderId: "alice" }, alice.publicKey)).rejects.toBeTruthy();
    await expect(openSealed(bob, sealed, ITEM("carol"), alice.publicKey)).rejects.toBeTruthy();
    await expect(openSealed(bob, sealed, ITEM("bob", "eve"), alice.publicKey)).rejects.toBeTruthy();
  });

  it("refuses to open without the sender's key rather than skip the check", async () => {
    const { alice, bob } = await people();
    const sealed = await sealTo(bob.publicKey, "login", ITEM("bob"), alice);
    await expect(openSealed(bob, sealed, ITEM("bob"), null)).rejects.toBeTruthy();
  });

  it("refuses a tampered, truncated or re-keyed share", async () => {
    const { alice, bob } = await people();
    const sealed = await sealTo(bob.publicKey, "login", ITEM("bob"), alice);
    const bytes = fromBase64(sealed.ciphertext);
    const flipped = Uint8Array.from(bytes);
    flipped[flipped.length - 1]! ^= 1;
    const open = (s: typeof sealed) => openSealed(bob, s, ITEM("bob"), alice.publicKey);
    await expect(open({ ...sealed, ciphertext: toBase64(flipped) })).rejects.toBeTruthy();
    await expect(open({ ...sealed, ciphertext: toBase64(bytes.slice(0, 20)) })).rejects.toBeTruthy();
    await expect(open({ ...sealed, ciphertext: "" })).rejects.toBeTruthy();
    await expect(open({ ...sealed, ephemeral: (await generateSharingKeys()).publicKey })).rejects.toBeTruthy();
    // A downgrade: the same bytes relabelled as format 2 don't open either.
    const relabelled = Uint8Array.from(bytes);
    relabelled[2] = 2;
    await expect(open({ ...sealed, ciphertext: toBase64(relabelled) })).rejects.toBeTruthy();
  });

  it("refuses unknown purposes and malformed ids", async () => {
    const { alice, bob } = await people();
    await expect(sealTo(bob.publicKey, "x", { purpose: "other" as never, recipientId: "bob", senderId: "alice" }, alice)).rejects.toThrow(/purpose/);
    await expect(sealTo(bob.publicKey, "x", ITEM(""), alice)).rejects.toThrow(/recipient/);
    await expect(sealTo(bob.publicKey, "x", ITEM("a:b"), alice)).rejects.toThrow(/recipient/);
    await expect(sealTo(bob.publicKey, "x", { purpose: "item", recipientId: "bob" }, alice)).rejects.toThrow(/sender/);
  });

  it("uses a fresh ephemeral key each time", async () => {
    const { alice, bob } = await people();
    const a = await sealTo(bob.publicKey, "same", ITEM("bob"), alice);
    const b = await sealTo(bob.publicKey, "same", ITEM("bob"), alice);
    expect(a.ciphertext).not.toBe(b.ciphertext);
    expect(a.ephemeral).not.toBe(b.ephemeral);
  });

  it("round-trips an emergency snapshot", async () => {
    const { alice, bob } = await people();
    const ctx = { purpose: "emergency" as const, recipientId: "bob", senderId: "alice" };
    const sealed = await sealTo(bob.publicKey, JSON.stringify({ note: "emergency" }), ctx, alice);
    expect(JSON.parse((await openSealed(bob, sealed, ctx, alice.publicKey)).plaintext).note).toBe("emergency");
  });

  it("works with key pairs made before deriveBits was a listed use", async () => {
    // Older clients generated sharing keys with ["deriveKey"] only; the PKCS8 is re-imported with both uses.
    const pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveKey"]);
    const old = {
      publicKey: toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey))),
      privateKey: toBase64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))),
    };
    const { bob } = await people();
    const sealed = await sealTo(bob.publicKey, "from an old key", ITEM("bob"), old);
    expect((await openSealed(bob, sealed, ITEM("bob"), old.publicKey)).plaintext).toBe("from an old key");
  });
});

describe("older formats are still opened, never written", () => {
  it("format 2: bound to purpose and recipient, sender not verified", async () => {
    const { bob } = await people();
    const old = await sealOlderFormatForTests(2, bob.publicKey, "v2-login", ITEM("bob"));
    expect(await openSealed(bob, old, ITEM("bob"), null)).toEqual({ plaintext: "v2-login", format: 2, senderVerified: false });
    await expect(openSealed(bob, old, ITEM("carol"), null)).rejects.toBeTruthy();
  });

  it("format 1: opens and says so", async () => {
    const { bob, mallory } = await people();
    const old = await sealOlderFormatForTests(1, bob.publicKey, "old-login", ITEM("bob"));
    expect(await openSealed(bob, old, ITEM("bob"), null)).toEqual({ plaintext: "old-login", format: 1, senderVerified: false });
    await expect(openSealed(mallory, old, ITEM("bob"), null)).rejects.toBeTruthy();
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

