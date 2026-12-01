import { describe, expect, it } from "vitest";

import { crc32, formatRecoveryKit, lastGroup, parseRecoveryKit } from "./recovery-kit";
import {
  type StoredVault,
  WrongMasterPassword,
  WrongRecoveryKit,
  changeMasterPassword,
  createRecovery,
  createVault,
  recoverWithKit,
  unlockVault,
} from "./vault";

const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const FAST = { name: "Argon2id" as const, memory_kib: 19456, passes: 2, parallelism: 1 as const, salt: btoa("s".repeat(16)) };
const key = (seed: number) => Uint8Array.from({ length: 32 }, (_, i) => (i * 37 + seed * 101) & 0xff);
const body = (kit: string) => kit.replace(/^QALAA-RK1-/, "").replace(/-/g, "");
const regroup = (chars: string) => `QALAA-RK1-${chars.match(/.{4}/g)!.join("-")}`;

describe("recovery kit text", () => {
  it("CRC-32 is the standard one", () => {
    expect(crc32(new TextEncoder().encode("123456789")).toString(16)).toBe("cbf43926");
  });

  it("round-trips, in 14 groups after the prefix, read in any case with Crockford's look-alikes", () => {
    const k = key(1);
    const kit = formatRecoveryKit(k);
    expect(kit).toMatch(/^QALAA-RK1(-[0-9A-HJKMNP-TV-Z]{4}){14}$/);
    expect(parseRecoveryKit(kit)).toEqual({ key: k });
    expect(parseRecoveryKit(kit.toLowerCase().replace(/-/g, " "))).toEqual({ key: k });
    const withLookalikes = kit.replace(/1/g, "l").replace(/0/g, "O");
    expect(parseRecoveryKit(withLookalikes)).toEqual({ key: k });
    expect(lastGroup(kit)).toBe(kit.slice(-4));
  });

  it("catches every single-character typo in the key part (all positions, all values)", () => {
    // CRC is linear: whether an error is caught depends only on the error, not on the key.
    const chars = body(formatRecoveryKit(key(2)));
    let checked = 0;
    for (let p = 0; p < 52; p++) {
      for (let v = 1; v < 32; v++) {
        const wrong = chars.slice(0, p) + ALPHABET[ALPHABET.indexOf(chars[p]!) ^ v] + chars.slice(p + 1);
        expect("key" in parseRecoveryKit(regroup(wrong)), `position ${p} xor ${v}`).toBe(false);
        checked++;
      }
    }
    expect(checked).toBe(52 * 31);
  });

  it("catches every swap of two neighbouring, different characters in the key part (all patterns)", () => {
    const chars = body(formatRecoveryKit(key(3)));
    for (let p = 0; p < 51; p++) {
      for (let v = 1; v < 32; v++) {
        // A swap of a and b changes both positions by a ^ b; apply that pattern directly.
        const a = ALPHABET[ALPHABET.indexOf(chars[p]!) ^ v]!;
        const b = ALPHABET[ALPHABET.indexOf(chars[p + 1]!) ^ v]!;
        const wrong = chars.slice(0, p) + a + b + chars.slice(p + 2);
        expect("key" in parseRecoveryKit(regroup(wrong)), `swap pattern at ${p} xor ${v}`).toBe(false);
      }
    }
  });

  it("catches typos in the checksum and swaps across the boundary, over many keys", () => {
    for (let seed = 0; seed < 40; seed++) {
      const chars = body(formatRecoveryKit(key(seed)));
      for (let p = 51; p < 56; p++) {
        for (let v = 1; v < 32; v++) {
          const wrong = chars.slice(0, p) + ALPHABET[ALPHABET.indexOf(chars[p]!) ^ v] + chars.slice(p + 1);
          expect("key" in parseRecoveryKit(regroup(wrong))).toBe(false);
        }
        if (p < 55 && chars[p] !== chars[p + 1]) {
          const swapped = chars.slice(0, p) + chars[p + 1] + chars[p] + chars.slice(p + 2);
          expect("key" in parseRecoveryKit(regroup(swapped))).toBe(false);
        }
      }
    }
  });

  it("names the problem: wrong shape or wrong checksum", () => {
    expect(parseRecoveryKit("")).toEqual({ problem: "format" });
    expect(parseRecoveryKit("QALAA-RK1-ABCD")).toEqual({ problem: "format" });
    expect(parseRecoveryKit(formatRecoveryKit(key(4)).replace(/.$/, "U"))).toEqual({ problem: "format" });
    const chars = body(formatRecoveryKit(key(4)));
    const badSum = chars.slice(0, 55) + (chars[55] === "0" ? "1" : "0");
    expect(parseRecoveryKit(regroup(badSum))).toEqual({ problem: "checksum" });
  });
});

describe("recovering a vault with the kit", () => {
  async function vault() {
    const { key: k, stored } = await createVault("old master password", "me", { format: 1, items: [] }, FAST);
    return { k, stored: { ...stored, version: 1 } as StoredVault };
  }

  it("a kit made with the master password opens the vault without it", async () => {
    const { stored } = await vault();
    const { recoveryKey, recovery } = await createRecovery(stored, "old master password", "me");
    const withKit = { ...stored, recovery };
    expect(await recoverWithKit(withKit, recoveryKey, "me")).toEqual({ format: 1, items: [] });
    // Round trip through the printed text too.
    const parsed = parseRecoveryKit(formatRecoveryKit(recoveryKey));
    expect("key" in parsed && (await recoverWithKit(withKit, parsed.key, "me"))).toBeTruthy();
  });

  it("making a kit needs the master password", async () => {
    const { stored } = await vault();
    await expect(createRecovery(stored, "wrong", "me")).rejects.toBeInstanceOf(WrongMasterPassword);
  });

  it("another kit, another account's vault, or no kit stored: refused", async () => {
    const { stored } = await vault();
    const { recovery } = await createRecovery(stored, "old master password", "me");
    const other = await createRecovery(stored, "old master password", "me");
    await expect(recoverWithKit({ ...stored, recovery }, other.recoveryKey, "me")).rejects.toBeInstanceOf(WrongRecoveryKit);
    await expect(recoverWithKit({ ...stored, recovery: null }, other.recoveryKey, "me")).rejects.toBeInstanceOf(WrongRecoveryKit);
    const { recoveryKey } = await createRecovery(stored, "old master password", "me");
    const mine = await createRecovery(stored, "old master password", "me");
    // The recovery wrapping is bound to the account: copied to another, it doesn't open.
    await expect(recoverWithKit({ ...stored, recovery: mine.recovery }, mine.recoveryKey, "someone-else")).rejects.toBeTruthy();
    expect(recoveryKey).not.toEqual(mine.recoveryKey);
  });

  it("the recovery wrapping can't stand in for the master-password wrapping", async () => {
    const { stored } = await vault();
    const { recovery } = await createRecovery(stored, "old master password", "me");
    await expect(unlockVault({ ...stored, wrapped_key: recovery.wrapped_key }, "old master password", "me")).rejects.toBeInstanceOf(WrongMasterPassword);
  });

  it("after recovery, the new master password opens the vault and the old kit no longer does", async () => {
    const { stored } = await vault();
    const { recoveryKey, recovery } = await createRecovery(stored, "old master password", "me");
    const doc = await recoverWithKit({ ...stored, recovery }, recoveryKey, "me");
    const fresh = await changeMasterPassword("a brand new master password", "me", doc, FAST);
    const saved = { ...fresh.stored, version: 2, recovery: null };
    expect((await unlockVault(saved, "a brand new master password", "me")).doc).toEqual(doc);
    await expect(recoverWithKit({ ...saved, recovery }, recoveryKey, "me")).rejects.toBeInstanceOf(WrongRecoveryKit);
  });
});
