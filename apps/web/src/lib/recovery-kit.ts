/**
 * The text form of a vault recovery key (docs/vault-migration-spec.md §5.4):
 *
 *   QALAA-RK1-XXXX-XXXX-…-XXXX-CCCC
 *
 * - 32 random bytes in Crockford base32 (digits and letters without I, L, O,
 *   U), 52 characters in 13 groups of 4.
 * - CCCC: the low 20 bits of CRC-32 over the 32 bytes, in the same alphabet.
 *   Every single mistyped character and every swap of two neighbouring
 *   characters changes it (checked exhaustively in the tests), so typos are
 *   caught before anything is decrypted.
 *
 * Reading is forgiving in the usual Crockford way: any case, I and L read as 1,
 * O as 0, spaces and dashes ignored.
 */

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const PREFIX = "QALAA-RK1";
const KEY_CHARS = 52; // ceil(256 / 5)

let table: Uint32Array | null = null;
export function crc32(bytes: Uint8Array): number {
  if (!table) {
    table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      table[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (const b of bytes) crc = table[(crc ^ b) & 0xff]! ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function toBase32(bytes: Uint8Array): string {
  let out = "";
  let buffer = 0;
  let bits = 0;
  for (const b of bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
    buffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += ALPHABET[(buffer << (5 - bits)) & 31];
  return out;
}

function checksumChars(bytes: Uint8Array): string {
  const value = crc32(bytes) & 0xfffff;
  let out = "";
  for (let shift = 15; shift >= 0; shift -= 5) out += ALPHABET[(value >>> shift) & 31];
  return out;
}

export function formatRecoveryKit(key: Uint8Array): string {
  if (key.length !== 32) throw new Error("A recovery key is 32 bytes.");
  const groups = (toBase32(key) + checksumChars(key)).match(/.{4}/g)!;
  return `${PREFIX}-${groups.join("-")}`;
}

export type KitProblem = "format" | "checksum";

/** The 32 bytes from a typed or scanned kit, or what's wrong with it. */
export function parseRecoveryKit(text: string): { key: Uint8Array } | { problem: KitProblem } {
  const cleaned = text
    .toUpperCase()
    .replace(/[\s-]/g, "")
    .replace(/^QALAARK[1IL]/, "");
  const normalised = cleaned.replace(/[IL]/g, "1").replace(/O/g, "0");
  if (normalised.length !== KEY_CHARS + 4 || /[^0-9A-HJKMNP-TV-Z]/.test(normalised)) return { problem: "format" };
  const values = [...normalised].map((c) => ALPHABET.indexOf(c));
  const key = new Uint8Array(32);
  let buffer = 0;
  let bits = 0;
  let at = 0;
  for (const v of values.slice(0, KEY_CHARS)) {
    buffer = (buffer << 5) | v;
    bits += 5;
    if (bits >= 8) {
      key[at++] = (buffer >>> (bits - 8)) & 0xff;
      bits -= 8;
      buffer &= (1 << bits) - 1;
    }
  }
  // The 4 leftover bits are padding and must be zero.
  if (buffer !== 0) return { problem: "format" };
  if (checksumChars(key) !== normalised.slice(KEY_CHARS)) return { problem: "checksum" };
  return { key };
}

/** The last group, which the person types back to show they kept a copy. */
export function lastGroup(kit: string): string {
  return kit.slice(-4);
}
