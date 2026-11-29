/**
 * Client-side crypto for sharing vault entries and emergency access.
 *
 * Each user has an ECDH P-256 key pair. The private key is wrapped by the vault
 * key and kept inside the encrypted vault; the public key is published to the
 * server. To share, the sender derives a shared secret from an ephemeral key
 * pair and the recipient's public key (ECDH), then encrypts with AES-256-GCM.
 * The server only ever relays the ciphertext and the ephemeral public key.
 * The byte format is versioned; see docs/vault-crypto.md ("Shared entries").
 * Format 2 derives the AES key with HKDF-SHA256 and binds the purpose and
 * recipient; format 1 shares are still opened, never created.
 *
 * Not provided: proof of who sent a share. The sender is what the server says;
 * the payload is not signed.
 *
 * The server also hands out the recipients' public keys, so a compromised server
 * could hand out its own instead. Two defences, both on this device:
 * - a fingerprint of each key (SHA-256 of the key, 128 bits shown as 8 groups),
 *   which the two people can compare in person or by phone;
 * - the fingerprint is remembered (inside the encrypted vault) the first time
 *   you share with someone, and a different key later is a warning that has to
 *   be confirmed before anything is sealed to it.
 */
import { fromBase64, toBase64 } from "./vault";

const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;

export interface SharingKeyPair {
  publicKey: string; // base64 SPKI
  privateKey: string; // base64 PKCS8 — store wrapped inside the vault
}

/** Generate a fresh sharing key pair (exported as base64 for storage/transport). */
export async function generateSharingKeys(): Promise<SharingKeyPair> {
  const pair = await crypto.subtle.generateKey(ECDH, true, ["deriveKey"]);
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

/** Format 1 (legacy, opened only): the raw ECDH secret used directly as the AES key, no context. */
async function legacyAesKey(privateKey: CryptoKey, publicKey: CryptoKey): Promise<CryptoKey> {
  return crypto.subtle.deriveKey({ name: "ECDH", public: publicKey }, privateKey, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}

/**
 * What a sealed payload is for. It is bound into the key derivation and the
 * AES-GCM additional data, so a share of one login can't be presented as an
 * emergency-access snapshot, or redirected to a different recipient.
 */
export type SharePurpose = "item" | "emergency";
export interface ShareContext {
  purpose: SharePurpose;
  /** The recipient's account id; the recipient checks it against their own. */
  recipientId: string;
}

/** Format 2 header: "QS" and the version byte. */
const V2_MAGIC = [0x51, 0x53, 0x02] as const;
const IV_BYTES = 12;
const enc = new TextEncoder();

function contextLabel(ctx: ShareContext): string {
  if (ctx.purpose !== "item" && ctx.purpose !== "emergency") throw new Error("unknown share purpose");
  if (!ctx.recipientId || ctx.recipientId.includes(":")) throw new Error("invalid recipient id");
  return `qalaa-share:2:${ctx.purpose}:${ctx.recipientId}`;
}

/**
 * Format 2 key: HKDF-SHA256 over the ECDH secret, salted with both public
 * keys (ephemeral first), with the purpose and recipient as the info string.
 */
async function v2AesKey(privateKey: CryptoKey, publicKey: CryptoKey, ephemeralSpki: Uint8Array, recipientSpki: Uint8Array, label: string, usage: KeyUsage): Promise<CryptoKey> {
  const secret = new Uint8Array(await crypto.subtle.deriveBits({ name: "ECDH", public: publicKey }, privateKey, 256));
  const ikm = await crypto.subtle.importKey("raw", secret, "HKDF", false, ["deriveKey"]);
  secret.fill(0);
  const salt = new Uint8Array(ephemeralSpki.length + recipientSpki.length);
  salt.set(ephemeralSpki);
  salt.set(recipientSpki, ephemeralSpki.length);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: enc.encode(label) }, ikm, { name: "AES-GCM", length: 256 }, false, [usage]);
}

export interface SealedShare {
  /** Format 2: base64("QS" 0x02 ‖ iv(12) ‖ AES-GCM ciphertext+tag). Format 1: base64(iv(12) ‖ ciphertext+tag). */
  ciphertext: string;
  ephemeral: string; // base64 SPKI of the sender's ephemeral public key
}

/** Encrypt a payload to a recipient's public key (always format 2). */
export async function sealTo(recipientPublicKey: string, payload: string, ctx: ShareContext): Promise<SealedShare> {
  const label = contextLabel(ctx);
  const recipientSpki = fromBase64(recipientPublicKey);
  const ephemeral = await crypto.subtle.generateKey(ECDH, true, ["deriveBits"]);
  const ephemeralSpki = new Uint8Array(await crypto.subtle.exportKey("spki", ephemeral.publicKey));
  const aes = await v2AesKey(ephemeral.privateKey, await importPublic(recipientPublicKey), ephemeralSpki, recipientSpki, label, "encrypt");
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: enc.encode(label) }, aes, enc.encode(payload)));
  const combined = new Uint8Array(V2_MAGIC.length + IV_BYTES + sealed.length);
  combined.set(V2_MAGIC);
  combined.set(iv, V2_MAGIC.length);
  combined.set(sealed, V2_MAGIC.length + IV_BYTES);
  return { ciphertext: toBase64(combined), ephemeral: toBase64(ephemeralSpki) };
}

export interface OpenedShare {
  plaintext: string;
  /** 1 = legacy share made before format 2: not bound to a purpose or recipient. */
  format: 1 | 2;
}

/**
 * Decrypt a sealed share with my private key and public key. Format 2 is
 * tried when the header is present; a format-1 share (no header) is still
 * opened so shares made before the upgrade keep working, and is reported as
 * such. Throws if neither opens it.
 */
export async function openSealed(myKeys: SharingKeyPair, sealed: SealedShare, ctx: ShareContext): Promise<OpenedShare> {
  const label = contextLabel(ctx);
  const bytes = fromBase64(sealed.ciphertext);
  const priv = await importPrivate(myKeys.privateKey);
  const ephemeralSpki = fromBase64(sealed.ephemeral);
  const pub = await importPublic(sealed.ephemeral);
  const minimum = IV_BYTES + 16;
  if (bytes.length >= V2_MAGIC.length + minimum && V2_MAGIC.every((b, i) => bytes[i] === b)) {
    try {
      const aes = await v2AesKey(priv, pub, ephemeralSpki, fromBase64(myKeys.publicKey), label, "decrypt");
      const iv = bytes.slice(V2_MAGIC.length, V2_MAGIC.length + IV_BYTES);
      const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: enc.encode(label) }, aes, bytes.slice(V2_MAGIC.length + IV_BYTES));
      return { plaintext: new TextDecoder().decode(plain), format: 2 };
    } catch {
      // A format-1 ciphertext whose random IV happens to start with the header
      // (1 in 2^24): fall through and try it as format 1.
    }
  }
  if (bytes.length < minimum) throw new Error("sealed share is too short");
  const aes = await legacyAesKey(priv, pub);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, IV_BYTES) }, aes, bytes.slice(IV_BYTES));
  return { plaintext: new TextDecoder().decode(plain), format: 1 };
}

/** Format 1 sealing, kept only so tests can prove old shares still open. Never used to send. */
export async function sealLegacyForTests(recipientPublicKey: string, payload: string): Promise<SealedShare> {
  const ephemeral = await crypto.subtle.generateKey(ECDH, true, ["deriveKey"]);
  const aes = await crypto.subtle.deriveKey({ name: "ECDH", public: await importPublic(recipientPublicKey) }, ephemeral.privateKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, enc.encode(payload)));
  const combined = new Uint8Array(IV_BYTES + sealed.length);
  combined.set(iv);
  combined.set(sealed, IV_BYTES);
  return { ciphertext: toBase64(combined), ephemeral: toBase64(new Uint8Array(await crypto.subtle.exportKey("spki", ephemeral.publicKey))) };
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

