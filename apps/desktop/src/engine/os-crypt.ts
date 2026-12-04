/**
 * Reading secrets that earlier (Electron) versions of Qalaa saved with
 * `safeStorage`, without Electron. safeStorage is Chromium's OSCrypt:
 *
 * - Linux: "v11" + AES-128-CBC with a key derived (PBKDF2-SHA1, 1 round,
 *   salt "saltysalt") from a password the app kept in the Secret Service;
 *   "v10" when no keyring was available, from the fixed password "peanuts".
 * - macOS: "v10" + AES-128-CBC, key derived (1003 rounds) from the password
 *   in the login Keychain item "<app name> Safe Storage".
 * - Windows: "v10" + AES-256-GCM (12-byte nonce, 16-byte tag) with a key kept
 *   in "Local State" under os_crypt.encrypted_key, protected by DPAPI for this
 *   Windows user; very old builds stored a bare DPAPI blob.
 *
 * Only decryption is here, for a one-time move into the system keychain
 * (core/legacy-secrets.ts). Nothing is written in this format.
 */
import { createDecipheriv, pbkdf2Sync } from "node:crypto";

export const SALT = "saltysalt";
export const CBC_IV = Buffer.alloc(16, 0x20);

/** The names an earlier version could have run under (packaged, then development). */
export const LEGACY_APP_NAMES = ["Qalaa Desktop", "@sentinel/desktop"];

export function cbcKey(password: string, iterations: number): Buffer {
  return pbkdf2Sync(password, SALT, iterations, 16, "sha1");
}

/** A decrypted secret must be text a person could type; a wrong key gives bytes that aren't. */
export function plausibleSecret(bytes: Buffer): string | null {
  const text = bytes.toString("utf8");
  if (!text || Buffer.from(text, "utf8").compare(bytes) !== 0) return null; // invalid UTF-8
  if (/[\u0000-\u001f\u007f]/.test(text) || text.length > 4096) return null;
  return text;
}

export function decryptCbc(body: Buffer, key: Buffer): string | null {
  try {
    const decipher = createDecipheriv("aes-128-cbc", key, CBC_IV);
    return plausibleSecret(Buffer.concat([decipher.update(body), decipher.final()]));
  } catch {
    return null; // bad padding: wrong key or damaged data
  }
}

export function decryptGcm(blob: Buffer, key: Buffer): string | null {
  if (blob.length < 3 + 12 + 16 || key.length !== 32) return null;
  try {
    const nonce = blob.subarray(3, 15);
    const tag = blob.subarray(blob.length - 16);
    const decipher = createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAuthTag(tag);
    return plausibleSecret(Buffer.concat([decipher.update(blob.subarray(15, blob.length - 16)), decipher.final()]));
  } catch {
    return null; // authentication failed
  }
}

export type Prefix = "v10" | "v11" | null;

export function prefixOf(blob: Buffer): Prefix {
  const head = blob.subarray(0, 3).toString("latin1");
  return head === "v10" || head === "v11" ? head : null;
}

/** os_crypt.encrypted_key from Local State: the DPAPI-protected AES key, without its "DPAPI" tag. */
export function localStateKey(localState: string): Buffer | null {
  try {
    const encoded = (JSON.parse(localState) as { os_crypt?: { encrypted_key?: unknown } }).os_crypt?.encrypted_key;
    if (typeof encoded !== "string") return null;
    const raw = Buffer.from(encoded, "base64");
    return raw.subarray(0, 5).toString("latin1") === "DPAPI" ? raw.subarray(5) : null;
  } catch {
    return null;
  }
}

/** What reading an old secret needs from the system, per platform (all injectable for tests). */
export interface OsCryptSources {
  platform: NodeJS.Platform;
  /** Linux "v11": the password the app kept in the Secret Service, if any. */
  secretServicePassword?: () => Promise<string | null>;
  /** macOS: the password in the "<name> Safe Storage" Keychain item, if any. */
  keychainPassword?: () => Promise<string | null>;
  /** Windows: Local State's text, if present. */
  localState?: () => Promise<string | null>;
  /** Windows: DPAPI CryptUnprotectData for this user. */
  unprotect?: (data: Buffer) => Promise<Buffer | null>;
}

/** The secret in an OSCrypt blob, or null when it can't be read here (and why). */
export async function decryptLegacy(blob: Buffer, sources: OsCryptSources): Promise<{ secret: string | null; reason: string | null }> {
  const prefix = prefixOf(blob);
  const body = blob.subarray(3);
  switch (sources.platform) {
    case "linux": {
      if (prefix === "v10") return result(decryptCbc(body, cbcKey("peanuts", 1)), "The saved data is damaged.");
      if (prefix === "v11") {
        const password = (await sources.secretServicePassword?.()) ?? null;
        if (!password) return { secret: null, reason: "The keyring that held the old key isn't available (it may be locked)." };
        return result(decryptCbc(body, cbcKey(password, 1)), "The saved data doesn't match the keyring's key.");
      }
      return { secret: null, reason: "The saved data isn't in a format Qalaa recognises." };
    }
    case "darwin": {
      if (prefix !== "v10") return { secret: null, reason: "The saved data isn't in a format Qalaa recognises." };
      const password = (await sources.keychainPassword?.()) ?? null;
      if (!password) return { secret: null, reason: "The Keychain item that held the old key isn't available." };
      return result(decryptCbc(body, cbcKey(password, 1003)), "The saved data doesn't match the Keychain's key.");
    }
    case "win32": {
      if (prefix === "v10") {
        const protectedKey = localStateKey((await sources.localState?.()) ?? "");
        if (!protectedKey) return { secret: null, reason: "The old key file (Local State) is missing or damaged." };
        const key = (await sources.unprotect?.(protectedKey)) ?? null;
        if (!key) return { secret: null, reason: "Windows couldn't unlock the old key for this user." };
        return result(decryptGcm(blob, key), "The saved data is damaged.");
      }
      const bare = (await sources.unprotect?.(blob)) ?? null;
      return result(bare ? plausibleSecret(bare) : null, "Windows couldn't unlock the saved data for this user.");
    }
    default:
      return { secret: null, reason: "Not available on this system." };
  }
}

function result(secret: string | null, reason: string): { secret: string | null; reason: string | null } {
  return secret === null ? { secret: null, reason } : { secret, reason: null };
}
