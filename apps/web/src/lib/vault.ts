/**
 * End-to-end encrypted password vault (browser side).
 *
 * - The master password never leaves the browser. Argon2id (64 MiB, 3 passes,
 *   1 lane, random 16-byte salt; libsodium's crypto_pwhash) turns it into a
 *   key-encryption key. Vaults created before that use PBKDF2-SHA256 (600,000
 *   iterations) and are moved to Argon2id after a successful unlock, by
 *   re-wrapping the same vault key: the contents aren't re-encrypted, and the
 *   old wrapping stays in place until the new one is verified and saved
 *   (docs/vault-migration-spec.md). The KDF and its parameters are stored
 *   with the vault, and checked against fixed bounds before use.
 * - A random AES-256-GCM vault key encrypts the vault. It is stored on the
 *   server only wrapped (encrypted) by the key-encryption key, and is held in
 *   memory as a non-extractable CryptoKey while the vault is unlocked.
 * - Both encryptions bind the account id and their purpose as associated data,
 *   so a vault or key copied into another account, or swapped between the two
 *   fields, fails to decrypt.
 * - The plaintext is padded to a multiple of 1 KiB, so the stored size does not
 *   reveal the exact number or length of entries.
 * - Changing the master password generates a new vault key and re-encrypts.
 */

import sodium from "libsodium-wrappers-sumo";

export const KDF_ITERATIONS = 600_000;
/** The weakest PBKDF2 setting still opened (the server's own floor). */
export const MIN_PBKDF2_ITERATIONS = 310_000;
/** New and migrated vaults. */
export const ARGON2ID_DEFAULT = { memory_kib: 65_536, passes: 3, parallelism: 1 } as const;
/** Accepted range: never below OWASP's minimum (19 MiB, 2 passes), never absurdly high. */
export const ARGON2ID_BOUNDS = { memory_kib: [19_456, 1_048_576], passes: [2, 10] } as const;
export const MIN_MASTER_LENGTH = 12;
const PAD_TO = 1024;

export type VaultItemKind = "login" | "note" | "passkey";

export interface VaultItem {
  id: string;
  kind: VaultItemKind;
  title: string;
  username: string;
  password: string;
  url: string;
  notes: string;
  created: string;
  updated: string;
  /** When the password field last changed, for the "old password" check. */
  passwordChanged: string;
  /**
   * Two-factor secret for a login: an otpauth:// URI or a bare base32 secret.
   * Stored only inside the encrypted vault; codes are generated on the device.
   */
  totp?: string;
  /**
   * A stored passkey (WebAuthn credential), kept so it is backed up and visible
   * across devices. JSON produced when the user exports/imports a passkey.
   */
  passkey?: string;
}

export interface VaultDoc {
  format: 1;
  items: VaultItem[];
  /** This user's ECDH sharing key pair, generated on first use of sharing. */
  sharing?: {
    publicKey: string;
    privateKey: string;
    /** Recipients' key fingerprints, remembered at first share (user id → fingerprint). */
    pinned?: Record<string, string>;
  };
}

export type KdfParams =
  | { name: "PBKDF2-SHA256"; iterations: number; salt: string }
  | { name: "Argon2id"; memory_kib: number; passes: number; parallelism: 1; salt: string };

export class UnsupportedKdf extends Error {
  constructor(reason: string) {
    super(reason);
  }
}

export interface StoredVault {
  kdf: KdfParams;
  wrapped_key: string;
  data: string;
  version: number;
  /** Whether the server currently accepts moving this vault to Argon2id (kill switch). Absent on older servers. */
  kdf_migration?: boolean;
  /** The vault key wrapped under a recovery kit (optional; see createRecovery). */
  recovery?: StoredRecovery | null;
}

export interface StoredRecovery {
  /** base64(iv 12 ‖ AES-GCM(KEKᵣ, raw vault key)), associated data "sentinel-vault:1:<uid>:recovery". */
  wrapped_key: string;
  /** base64 of the first 8 bytes of SHA-256(recovery key): tells kits apart without revealing them. */
  kit_id: string;
  created_at: string;
}

export class WrongMasterPassword extends Error {
  constructor() {
    super("That master password does not open this vault.");
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function random(size: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(size));
}

function aad(userId: string, purpose: "key" | "data" | "recovery"): Uint8Array<ArrayBuffer> {
  return encoder.encode(`sentinel-vault:1:${userId}:${purpose}`);
}

/** Refuses parameters outside the bounds, whoever supplied them (the server included). */
export function checkKdf(kdf: KdfParams): KdfParams {
  const saltBytes = (() => {
    try {
      return fromBase64(kdf.salt).length;
    } catch {
      return 0;
    }
  })();
  if (saltBytes < 16 || saltBytes > 64) throw new UnsupportedKdf("The vault's key-derivation salt is invalid.");
  if (kdf.name === "PBKDF2-SHA256") {
    if (!Number.isInteger(kdf.iterations) || kdf.iterations < MIN_PBKDF2_ITERATIONS || kdf.iterations > 10_000_000) {
      throw new UnsupportedKdf("The vault's key-derivation settings are weaker than Qalaa allows.");
    }
    return kdf;
  }
  if (kdf.name === "Argon2id") {
    const [minMem, maxMem] = ARGON2ID_BOUNDS.memory_kib;
    const [minPasses, maxPasses] = ARGON2ID_BOUNDS.passes;
    if (!Number.isInteger(kdf.memory_kib) || kdf.memory_kib < minMem || kdf.memory_kib > maxMem || !Number.isInteger(kdf.passes) || kdf.passes < minPasses || kdf.passes > maxPasses || kdf.parallelism !== 1) {
      throw new UnsupportedKdf("The vault's key-derivation settings are outside what Qalaa allows.");
    }
    return kdf;
  }
  throw new UnsupportedKdf("This vault was saved by a newer version of Qalaa. Update the app or extension to open it.");
}

/** Raw Argon2id output (32 bytes), via libsodium's audited implementation. */
export async function argon2id(master: string, salt: Uint8Array, memoryKib: number, passes: number): Promise<Uint8Array<ArrayBuffer>> {
  await sodium.ready;
  // The NFC string is UTF-8-encoded by libsodium itself (the same bytes as TextEncoder);
  // the salt is copied so its type is this realm's Uint8Array whatever the caller passed.
  const out = sodium.crypto_pwhash(32, master.normalize("NFC"), Uint8Array.from(salt), passes, memoryKib * 1024, sodium.crypto_pwhash_ALG_ARGON2ID13);
  return new Uint8Array(out);
}

async function keyEncryptionKey(master: string, kdf: KdfParams): Promise<CryptoKey> {
  checkKdf(kdf);
  const salt = fromBase64(kdf.salt);
  if (kdf.name === "Argon2id") {
    const raw = await argon2id(master, salt, kdf.memory_kib, kdf.passes);
    try {
      return await crypto.subtle.importKey("raw", raw, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
    } finally {
      raw.fill(0);
    }
  }
  const material = await crypto.subtle.importKey("raw", encoder.encode(master.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: kdf.iterations },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["wrapKey", "unwrapKey"],
  );
}

/** Fresh Argon2id parameters with a new salt. */
export function newArgon2idKdf(): KdfParams {
  return { name: "Argon2id", ...ARGON2ID_DEFAULT, salt: toBase64(random(16)) };
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

export function pad(json: string): Uint8Array<ArrayBuffer> {
  const bytes = encoder.encode(json);
  const size = Math.ceil((bytes.length + 1) / PAD_TO) * PAD_TO;
  const out = new Uint8Array(size).fill(0x20); // trailing spaces are valid JSON whitespace
  out.set(bytes);
  return out;
}

export async function encryptDoc(key: CryptoKey, doc: VaultDoc, userId: string): Promise<string> {
  const iv = random(12);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad(userId, "data") }, key, pad(JSON.stringify(doc)));
  return toBase64(concat(iv, new Uint8Array(ciphertext)));
}

export async function decryptDoc(key: CryptoKey, data: string, userId: string): Promise<VaultDoc> {
  const bytes = fromBase64(data);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes.slice(0, 12), additionalData: aad(userId, "data") }, key, bytes.slice(12));
  const doc = JSON.parse(decoder.decode(plain)) as VaultDoc;
  if (doc.format !== 1 || !Array.isArray(doc.items)) throw new Error("This vault was saved by a newer version of Qalaa.");
  return doc;
}

/** A new vault key, wrapped under the master password. Returns the key in non-extractable form. */
async function newVaultKey(master: string, userId: string, kdf: KdfParams) {
  const kek = await keyEncryptionKey(master, kdf);
  const extractable = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  const wrappedKey = await wrapWith(kek, extractable, userId);
  const key = await unwrap(kek, wrappedKey, userId);
  return { key, kdf, wrapped_key: toBase64(wrappedKey) };
}

async function wrapWith(kek: CryptoKey, vaultKey: CryptoKey, userId: string, role: "key" | "recovery" = "key"): Promise<Uint8Array<ArrayBuffer>> {
  const iv = random(12);
  const wrapped = await crypto.subtle.wrapKey("raw", vaultKey, kek, { name: "AES-GCM", iv, additionalData: aad(userId, role) });
  return concat(iv, new Uint8Array(wrapped));
}

function unwrap(kek: CryptoKey, wrappedKey: Uint8Array<ArrayBuffer>, userId: string, extractable = false, role: "key" | "recovery" = "key"): Promise<CryptoKey> {
  return crypto.subtle.unwrapKey(
    "raw",
    wrappedKey.slice(12),
    kek,
    { name: "AES-GCM", iv: wrappedKey.slice(0, 12), additionalData: aad(userId, role) },
    { name: "AES-GCM", length: 256 },
    extractable,
    ["encrypt", "decrypt"],
  );
}

/** A new vault, protected with Argon2id (or the given parameters, for tests and the old format). */
export async function createVault(master: string, userId: string, doc: VaultDoc = { format: 1, items: [] }, kdf: KdfParams = newArgon2idKdf()) {
  const fresh = await newVaultKey(master, userId, kdf);
  return { key: fresh.key, stored: { kdf: fresh.kdf, wrapped_key: fresh.wrapped_key, data: await encryptDoc(fresh.key, doc, userId) } };
}

export interface Unlocked {
  key: CryptoKey;
  doc: VaultDoc;
  /** The vault still uses PBKDF2: migrateVault() should move it to Argon2id. */
  needsMigration: boolean;
}

export async function unlockVault(stored: Pick<StoredVault, "kdf" | "wrapped_key" | "data">, master: string, userId: string): Promise<Unlocked> {
  const kek = await keyEncryptionKey(master, stored.kdf);
  let key: CryptoKey;
  try {
    key = await unwrap(kek, fromBase64(stored.wrapped_key), userId);
  } catch {
    throw new WrongMasterPassword();
  }
  return { key, doc: await decryptDoc(key, stored.data, userId), needsMigration: stored.kdf.name === "PBKDF2-SHA256" };
}

/**
 * The same vault key wrapped under Argon2id instead of PBKDF2, for the caller to
 * save with the vault's current version (a conflict means another device saved
 * first: keep the old wrapping and try at the next unlock). The contents aren't
 * re-encrypted. Before returning, the new wrapping is opened again from the
 * master password and used to decrypt the stored contents, so a wrapping that
 * wouldn't open is never offered for saving.
 */
export async function migrateVault(stored: Pick<StoredVault, "kdf" | "wrapped_key" | "data">, master: string, userId: string, kdf: KdfParams = newArgon2idKdf()) {
  if (stored.kdf.name !== "PBKDF2-SHA256") throw new UnsupportedKdf("This vault doesn't need moving.");
  if (kdf.name !== "Argon2id") throw new UnsupportedKdf("Vaults are only moved to Argon2id.");
  const oldKek = await keyEncryptionKey(master, stored.kdf);
  let vaultKey: CryptoKey;
  try {
    // Extractable only here, to wrap it again; the working key stays non-extractable.
    vaultKey = await unwrap(oldKek, fromBase64(stored.wrapped_key), userId, true);
  } catch {
    throw new WrongMasterPassword();
  }
  const wrapped = await wrapWith(await keyEncryptionKey(master, kdf), vaultKey, userId);
  const check = await unwrap(await keyEncryptionKey(master, kdf), wrapped, userId);
  await decryptDoc(check, stored.data, userId);
  return { kdf, wrapped_key: toBase64(wrapped), data: stored.data };
}

/** Everything new: salt, key-encryption key (Argon2id), vault key and ciphertext. */
export function changeMasterPassword(newMaster: string, userId: string, doc: VaultDoc, kdf: KdfParams = newArgon2idKdf()) {
  return createVault(newMaster, userId, doc, kdf);
}

/** Whether the vault is protected less strongly than this device last saw (served an old copy). */
export function kdfDowngraded(previous: KdfParams["name"] | null, current: KdfParams["name"]): boolean {
  return previous === "Argon2id" && current !== "Argon2id";
}

export function newItem(kind: VaultItemKind, fields: Partial<VaultItem> = {}, now = new Date()): VaultItem {
  const iso = now.toISOString();
  return {
    id: crypto.randomUUID(),
    kind,
    title: "",
    username: "",
    password: "",
    url: "",
    notes: "",
    created: iso,
    updated: iso,
    passwordChanged: iso,
    ...fields,
  };
}

// --- Recovery kit (docs/vault-migration-spec.md §5.4) ------------------------------

const RECOVERY_INFO = "qalaa-vault-recovery:1";

/** KEKᵣ = HKDF-SHA256(recovery key, salt = empty, info = "qalaa-vault-recovery:1"). */
async function recoveryKek(recoveryKey: Uint8Array): Promise<CryptoKey> {
  if (recoveryKey.length !== 32) throw new Error("A recovery key is 32 bytes.");
  const base = await crypto.subtle.importKey("raw", Uint8Array.from(recoveryKey), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: encoder.encode(RECOVERY_INFO) }, base, { name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
}

export async function recoveryKitId(recoveryKey: Uint8Array): Promise<string> {
  return toBase64(new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(recoveryKey))).slice(0, 8));
}

/**
 * A new recovery key and the vault key wrapped under it. The master password is
 * asked again: the working vault key is non-extractable, so it can't be wrapped
 * without opening the vault afresh. Before returning, the new wrapping is
 * unwrapped from the recovery key and used to decrypt the stored contents.
 */
export async function createRecovery(stored: Pick<StoredVault, "kdf" | "wrapped_key" | "data">, master: string, userId: string, now = new Date()) {
  let vaultKey: CryptoKey;
  try {
    vaultKey = await unwrap(await keyEncryptionKey(master, stored.kdf), fromBase64(stored.wrapped_key), userId, true);
  } catch {
    throw new WrongMasterPassword();
  }
  const recoveryKey = random(32);
  const kek = await recoveryKek(recoveryKey);
  const wrapped = await wrapWith(kek, vaultKey, userId, "recovery");
  await decryptDoc(await unwrap(kek, wrapped, userId, false, "recovery"), stored.data, userId);
  const recovery: StoredRecovery = { wrapped_key: toBase64(wrapped), kit_id: await recoveryKitId(recoveryKey), created_at: now.toISOString() };
  return { recoveryKey, recovery };
}

export class WrongRecoveryKit extends Error {
  constructor() {
    super("That recovery kit doesn't open this vault.");
  }
}

/**
 * Opens the vault with a recovery key instead of the master password, and
 * returns its contents. The caller then sets a new master password with
 * changeMasterPassword (a new vault key, so this kit's wrapping stops working)
 * and saves with `recovery: null`, offering a new kit.
 */
export async function recoverWithKit(stored: Pick<StoredVault, "data" | "recovery">, recoveryKey: Uint8Array, userId: string): Promise<VaultDoc> {
  if (!stored.recovery) throw new WrongRecoveryKit();
  if ((await recoveryKitId(recoveryKey)) !== stored.recovery.kit_id) throw new WrongRecoveryKit();
  let key: CryptoKey;
  try {
    key = await unwrap(await recoveryKek(recoveryKey), fromBase64(stored.recovery.wrapped_key), userId, false, "recovery");
  } catch {
    throw new WrongRecoveryKit();
  }
  try {
    return await decryptDoc(key, stored.data, userId);
  } catch {
    // A kit for an earlier vault key (the master password was changed since).
    throw new WrongRecoveryKit();
  }
}
