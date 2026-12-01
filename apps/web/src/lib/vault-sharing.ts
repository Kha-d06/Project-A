/**
 * Client-side crypto for sharing vault entries and emergency access.
 *
 * Each user has an ECDH P-256 key pair. The private key lives inside the
 * encrypted vault; the public key is published to the server. The server only
 * ever relays ciphertext and public keys. The byte format is versioned; see
 * docs/vault-crypto.md §3 ("Shared-entry format").
 *
 * - Format 3 (written): the key mixes ECDH(ephemeral, recipient) with
 *   ECDH(sender's static key, recipient), through HKDF-SHA256, bound to the
 *   purpose, sender and recipient. Only someone holding the sender's private
 *   key (or the recipient's) can make a share that opens, so the recipient
 *   learns who sent it, provided the sender's public key is the right one.
 * - Format 2 (opened only): ephemeral ECDH + HKDF, bound to purpose and
 *   recipient; the sender is not authenticated.
 * - Format 1 (opened only): raw ECDH output as the AES key, no context.
 *
 * The server also hands out everyone's public keys, so a compromised server
 * could substitute its own. Defences, on this device:
 * - a fingerprint of each key (SHA-256 of the key, 128 bits shown as 8 groups),
 *   which two people can compare in person or by phone;
 * - the fingerprint is remembered inside the encrypted vault the first time you
 *   share with someone or accept from them; a different key later has to be
 *   confirmed before anything is sealed to it or accepted from it.
 */
import { fromBase64, toBase64 } from "./vault";

const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

export interface SharingKeyPair {
  publicKey: string; // base64 SPKI
  privateKey: string; // base64 PKCS8 — store wrapped inside the vault
}

/** Generate a fresh sharing key pair (exported as base64 for storage/transport). */
export async function generateSharingKeys(): Promise<SharingKeyPair> {
  const pair = await crypto.subtle.generateKey(ECDH, true, ["deriveKey", "deriveBits"]);
  const publicKey = toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", pair.publicKey)));
  const privateKey = toBase64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey)));
  return { publicKey, privateKey };
}

async function importPublic(base64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("spki", fromBase64(base64), ECDH, false, []);
}

async function importPrivate(base64: string): Promise<CryptoKey> {
  return crypto.subtle.importKey("pkcs8", fromBase64(base64), ECDH, false, ["deriveKey", "deriveBits"]);
}

/**
 * What a sealed payload is for, and between whom. Bound into the key
 * derivation and the AES-GCM additional data, so a share of one login can't be
 * presented as an emergency-access snapshot, redirected to someone else, or
 * attributed to a different sender.
 */
export type SharePurpose = "item" | "emergency";
export interface ShareContext {
  purpose: SharePurpose;
  /** The recipient's account id; the recipient checks it against their own. */
  recipientId: string;
  /** The sender's account id (format 3). */
  senderId?: string;
}

const MAGIC = [0x51, 0x53] as const; // "QS"
const IV_BYTES = 12;
const TAG_BYTES = 16;
const enc = new TextEncoder();

function validId(id: string | undefined, what: string): string {
  if (!id || id.includes(":") || id.length > 128) throw new Error(`invalid ${what} id`);
  return id;
}

function label(format: 2 | 3, ctx: ShareContext): string {
  if (ctx.purpose !== "item" && ctx.purpose !== "emergency") throw new Error("unknown share purpose");
  const recipient = validId(ctx.recipientId, "recipient");
  if (format === 2) return `qalaa-share:2:${ctx.purpose}:${recipient}`;
  return `qalaa-share:3:${ctx.purpose}:${validId(ctx.senderId, "sender")}:${recipient}`;
}

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};

async function bits(privateKey: CryptoKey, publicKey: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256));
}

/** HKDF-SHA256 over the concatenated ECDH secrets, salted with the public keys in a fixed order. */
async function aesKey(secrets: Uint8Array[], publicKeys: Uint8Array[], info: string, usage: KeyUsage): Promise<CryptoKey> {
  const ikm = concat(...secrets);
  const base = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
  ikm.fill(0);
  for (const s of secrets) s.fill(0);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: concat(...publicKeys), info: enc.encode(info) }, base, { name: "AES-GCM", length: 256 }, false, [usage]);
}

export interface SealedShare {
  /** base64("QS" ‖ version ‖ iv(12) ‖ AES-GCM ciphertext+tag); format 1 has no header. */
  ciphertext: string;
  ephemeral: string; // base64 SPKI of the sender's ephemeral public key
}

/**
 * Encrypt a payload to a recipient (format 3). `sender` is the sender's own
 * sharing key pair; `ctx.senderId` their account id.
 */
export async function sealTo(recipientPublicKey: string, payload: string, ctx: ShareContext, sender: SharingKeyPair): Promise<SealedShare> {
  const info = label(3, ctx);
  const recipientSpki = fromBase64(recipientPublicKey);
  const recipient = await importPublic(recipientPublicKey);
  const ephemeral = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]);
  const ephemeralSpki = new Uint8Array(await crypto.subtle.exportKey("spki", ephemeral.publicKey));
  const key = await aesKey(
    [await bits(ephemeral.privateKey, recipient), await bits(await importPrivate(sender.privateKey), recipient)],
    [ephemeralSpki, fromBase64(sender.publicKey), recipientSpki],
    info,
    "encrypt",
  );
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(info) }, key, enc.encode(payload)));
  return { ciphertext: toBase64(concat(Uint8Array.from([...MAGIC, 3]), iv, sealed)), ephemeral: toBase64(ephemeralSpki) };
}

export interface OpenedShare {
  plaintext: string;
  /** 3 = sender authenticated; 2 = bound to purpose and recipient only; 1 = legacy, no binding. */
  format: 1 | 2 | 3;
  /** True only for format 3: it was made with the private key matching `senderPublicKey`. */
  senderVerified: boolean;
}

async function decrypt(key: CryptoKey, bytes: Uint8Array, offset: number, info: string | null): Promise<string> {
  const params: AesGcmParams = { name: "AES-GCM", iv: bytes.slice(offset, offset + IV_BYTES) };
  if (info !== null) params.additionalData = enc.encode(info);
  return new TextDecoder().decode(await crypto.subtle.decrypt(params, key, bytes.slice(offset + IV_BYTES)));
}

/**
 * Decrypt a sealed share. Format 3 needs the sender's public key (from the
 * server, checked by the caller against the fingerprint remembered for them)
 * and `ctx.senderId`; it fails rather than open without them. Formats 1 and 2
 * still open, reported as such, so shares made before the upgrade keep working.
 * Throws if the share doesn't open.
 */
export async function openSealed(myKeys: SharingKeyPair, sealed: SealedShare, ctx: ShareContext, senderPublicKey?: string | null): Promise<OpenedShare> {
  const bytes = fromBase64(sealed.ciphertext);
  const mine = await importPrivate(myKeys.privateKey);
  const ephemeralSpki = fromBase64(sealed.ephemeral);
  const ephemeral = await importPublic(sealed.ephemeral);
  const headed = bytes.length >= 3 + IV_BYTES + TAG_BYTES && bytes[0] === MAGIC[0] && bytes[1] === MAGIC[1];
  if (headed && bytes[2] === 3) {
    if (!senderPublicKey) throw new Error("The sender's sharing key isn't available, so this share can't be checked.");
    const info = label(3, ctx);
    try {
      const key = await aesKey([await bits(mine, ephemeral), await bits(mine, await importPublic(senderPublicKey))], [ephemeralSpki, fromBase64(senderPublicKey), fromBase64(myKeys.publicKey)], info, "decrypt");
      return { plaintext: await decrypt(key, bytes, 3, info), format: 3, senderVerified: true };
    } catch {
      // Not from that sender, tampered, or a format-1 IV that starts with the header (1 in 2^24).
    }
  }
  if (headed && bytes[2] === 2) {
    const info = label(2, ctx);
    try {
      const key = await aesKey([await bits(mine, ephemeral)], [ephemeralSpki, fromBase64(myKeys.publicKey)], info, "decrypt");
      return { plaintext: await decrypt(key, bytes, 3, info), format: 2, senderVerified: false };
    } catch {
      // As above.
    }
  }
  if (bytes.length < IV_BYTES + TAG_BYTES) throw new Error("sealed share is too short");
  const legacy = await crypto.subtle.deriveKey({ name: "ECDH", public: ephemeral }, mine, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
  return { plaintext: await decrypt(legacy, bytes, 0, null), format: 1, senderVerified: false };
}

/** Older formats, kept only so tests can prove old shares still open. Never used to send. */
export async function sealOlderFormatForTests(format: 1 | 2, recipientPublicKey: string, payload: string, ctx: ShareContext): Promise<SealedShare> {
  const recipientSpki = fromBase64(recipientPublicKey);
  const recipient = await importPublic(recipientPublicKey);
  const ephemeral = await crypto.subtle.generateKey(ECDH, true, ["deriveBits", "deriveKey"]);
  const ephemeralSpki = new Uint8Array(await crypto.subtle.exportKey("spki", ephemeral.publicKey));
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  if (format === 1) {
    const key = await crypto.subtle.deriveKey({ name: "ECDH", public: recipient }, ephemeral.privateKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, enc.encode(payload)));
    return { ciphertext: toBase64(concat(iv, sealed)), ephemeral: toBase64(ephemeralSpki) };
  }
  const info = label(2, ctx);
  const key = await aesKey([await bits(ephemeral.privateKey, recipient)], [ephemeralSpki, recipientSpki], info, "encrypt");
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(info) }, key, enc.encode(payload)));
  return { ciphertext: toBase64(concat(Uint8Array.from([...MAGIC, 2]), iv, sealed)), ephemeral: toBase64(ephemeralSpki) };
}

/** "1a2b 3c4d …": the first 128 bits of SHA-256 over the public key, for comparing by eye. */
export async function keyFingerprint(publicKeyBase64: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", fromBase64(publicKeyBase64)));
  const hex = [...digest.slice(0, 16)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return hex.match(/.{4}/g)!.join(" ");
}

export type PinStatus = "new" | "same" | "changed";

/** Compares a recipient's current key fingerprint with the one remembered for them. */
export function pinStatus(pinned: Record<string, string> | undefined, userId: string, fingerprint: string): PinStatus {
  const known = pinned?.[userId];
  if (!known) return "new";
  return known === fingerprint ? "same" : "changed";
}

