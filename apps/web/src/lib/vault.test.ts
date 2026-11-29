import { describe, expect, it } from "vitest";

import {
  ARGON2ID_DEFAULT,
  type KdfParams,
  UnsupportedKdf,
  WrongMasterPassword,
  argon2id,
  changeMasterPassword,
  createVault,
  decryptDoc,
  fromBase64,
  kdfDowngraded,
  migrateVault,
  newArgon2idKdf,
  newItem,
  pad,
  toBase64,
  unlockVault,
} from "./vault";
import { exportCsv, healthReport, importCsv, matchesSite, parseCsv, strengthLevel } from "./vault-tools";

// The cheapest settings the bounds allow keep the tests fast; real vaults use ARGON2ID_DEFAULT.
const FAST: KdfParams = { name: "Argon2id", memory_kib: 19_456, passes: 2, parallelism: 1, salt: toBase64(crypto.getRandomValues(new Uint8Array(16))) };
const fast = (): KdfParams => ({ ...FAST, salt: toBase64(crypto.getRandomValues(new Uint8Array(16))) });
// Vaults made before the move to Argon2id.
const legacy = (): KdfParams => ({ name: "PBKDF2-SHA256", iterations: 310_000, salt: toBase64(crypto.getRandomValues(new Uint8Array(16))) });
const USER = "7c0e4b2a-0000-4000-8000-000000000001";

describe("vault encryption", () => {
  it("round-trips, and the ciphertext reveals nothing", async () => {
    const doc = { format: 1 as const, items: [newItem("login", { title: "Bank", username: "me", password: "hunter2-very-secret" })] };
    const { stored } = await createVault("correct horse battery staple", USER, doc, fast());
    expect(atob(stored.data)).not.toContain("hunter2");
    expect(fromBase64(stored.wrapped_key)).toHaveLength(60);
    expect((fromBase64(stored.data).length - 28) % 1024).toBe(0);
    const { doc: opened, key } = await unlockVault(stored, "correct horse battery staple", USER);
    expect(opened.items[0]!.password).toBe("hunter2-very-secret");
    expect(key.extractable).toBe(false);
  });

  it("rejects a wrong master password and a vault moved to another account", async () => {
    const { stored } = await createVault("correct horse battery staple", USER, undefined, fast());
    await expect(unlockVault(stored, "correct horse battery stapler", USER)).rejects.toBeInstanceOf(WrongMasterPassword);
    await expect(unlockVault(stored, "correct horse battery staple", "another-user")).rejects.toBeInstanceOf(WrongMasterPassword);
  });

  it("detects tampering and data swapped between vaults", async () => {
    const a = await createVault("first master password", USER, undefined, fast());
    const b = await createVault("second master password", USER, undefined, fast());
    const bytes = fromBase64(a.stored.data);
    bytes[bytes.length - 1]! ^= 1;
    await expect(decryptDoc(a.key, toBase64(bytes), USER)).rejects.toThrow();
    await expect(decryptDoc(a.key, b.stored.data, USER)).rejects.toThrow();
  });

  it("changes the master password with a new key and salt", async () => {
    const doc = { format: 1 as const, items: [newItem("note", { title: "Wi-Fi", notes: "router: abc" })] };
    const before = await createVault("old master password", USER, doc, fast());
    const after = await changeMasterPassword("new master password!", USER, doc, fast());
    expect(after.stored.kdf.salt).not.toBe(before.stored.kdf.salt);
    expect(after.stored.wrapped_key).not.toBe(before.stored.wrapped_key);
    await expect(unlockVault(after.stored, "old master password", USER)).rejects.toBeInstanceOf(WrongMasterPassword);
    expect((await unlockVault(after.stored, "new master password!", USER)).doc.items[0]!.notes).toBe("router: abc");
  });

  it("pads to whole kilobytes", () => {
    expect(pad("{}").length).toBe(1024);
    expect(pad("x".repeat(1023)).length).toBe(1024);
    expect(pad("x".repeat(1024)).length).toBe(2048);
  });
});

describe("password health", () => {
  it("rates strength pessimistically", () => {
    for (const weak of ["password", "P@ssw0rd", "Summer2026!", "qwerty123", "aaaaaaaaaaaa", "abcdefgh1234"]) expect(strengthLevel(weak), weak).toBe("weak");
    expect(strengthLevel("orbit-candle-maple-jungle-velvet")).toBe("strong");
    expect(strengthLevel("t7#Kq9!vZp2@Lm4x")).toBe("strong");
  });

  it("finds reused, weak, old and breached passwords", () => {
    const now = new Date("2026-11-17T00:00:00Z");
    const a = newItem("login", { password: "shared-Secret-91x!", passwordChanged: "2024-01-01T00:00:00Z" }, now);
    const b = newItem("login", { password: "shared-Secret-91x!" }, now);
    const c = newItem("login", { password: "letmein" }, now);
    const d = newItem("login", { password: "k2#Vt9!pQz7@Lx4w" }, now);
    const note = newItem("note", { notes: "not a password" }, now);
    const report = healthReport([a, b, c, d, note], [d.id], now);
    expect(report.reused).toEqual([[a.id, b.id]]);
    expect(report.weak).toEqual([c.id]);
    expect(report.old).toEqual([a.id]);
    expect(report.score).toBe(0);
    expect(healthReport([d], [], now).score).toBe(100);
  });
});

describe("CSV", () => {
  it("parses quotes, commas and newlines", () => {
    expect(parseCsv('a,"b,c","d ""e""\nf"\r\n1,2,3\n')).toEqual([["a", "b,c", 'd "e"\nf'], ["1", "2", "3"]]);
  });

  it("imports Chrome, Firefox and Bitwarden exports", () => {
    const chrome = importCsv("name,url,username,password,note\nBank,https://bank.example,me,s3cret,\n,https://www.mail.example/login,me@x,pw2,\n");
    expect(chrome.items.map((i) => [i.title, i.password])).toEqual([["Bank", "s3cret"], ["mail.example", "pw2"]]);
    const firefox = importCsv('"url","username","password","httpRealm"\n"https://shop.example","a","b",""\n');
    expect(firefox.items[0]).toMatchObject({ title: "shop.example", username: "a", password: "b" });
    const bitwarden = importCsv("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,note,Alarm code,1234,,,,,,\n,,login,Forum,,,,https://forum.example,me,pw,\n");
    expect(bitwarden.items.map((i) => [i.kind, i.title])).toEqual([["note", "Alarm code"], ["login", "Forum"]]);
    expect(() => importCsv("a,b\n1,2\n")).toThrow(/no password/);
  });

  it("exports values exactly and re-imports them", () => {
    const items = [newItem("login", { title: 'Say "hi", ok', url: "https://x.example", username: "-me", password: '=1+2,"\n', notes: "" })];
    const again = importCsv(exportCsv(items)).items[0]!;
    expect([again.title, again.username, again.password]).toEqual(['Say "hi", ok', "-me", '=1+2,"\n']);
  });

  it("matches sites by host", () => {
    const item = newItem("login", { url: "https://www.bank.example/login" });
    expect(matchesSite(item, "bank.example")).toBe(true);
    expect(matchesSite(item, "online.bank.example")).toBe(true);
    expect(matchesSite(item, "bank.example.evil.test")).toBe(false);
  });
});

describe("Argon2id key derivation", () => {
  it("matches the reference implementation (argon2-cffi / libargon2) on known vectors", async () => {
    const hex = (b: Uint8Array) => [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
    expect(hex(await argon2id("correct horse battery staple", new TextEncoder().encode("qalaa-test-salt!"), 65_536, 3))).toBe("cf10a713dd27e797fb3c6952cd2c46db748173dad9def3868699ad21a57bf0c4");
    expect(hex(await argon2id("كلمة مرور طويلة جداً", Uint8Array.from({ length: 16 }, (_, i) => i), 19_456, 2))).toBe("42068c514fb1faf34dc8a4173a308c2e0030b2bd8f90d4825b62d42fead9eeb1");
  });

  it("new vaults use Argon2id with the default parameters", async () => {
    const kdf = newArgon2idKdf();
    expect(kdf).toMatchObject({ name: "Argon2id", ...ARGON2ID_DEFAULT });
    expect(fromBase64(kdf.salt)).toHaveLength(16);
    const { stored } = await createVault("correct horse battery staple", USER, undefined, fast());
    expect(stored.kdf.name).toBe("Argon2id");
    expect((await unlockVault(stored, "correct horse battery staple", USER)).needsMigration).toBe(false);
  });

  it("refuses parameters outside the bounds, whoever supplied them", async () => {
    const { stored } = await createVault("correct horse battery staple", USER, undefined, fast());
    const weaker: KdfParams[] = [
      { ...FAST, memory_kib: 1024 },
      { ...FAST, passes: 1 },
      { ...FAST, parallelism: 4 as 1 },
      { name: "PBKDF2-SHA256", iterations: 1_000, salt: FAST.salt },
      { ...FAST, salt: toBase64(new Uint8Array(4)) },
      { name: "scrypt", salt: FAST.salt } as unknown as KdfParams,
    ];
    for (const kdf of weaker) await expect(unlockVault({ ...stored, kdf }, "correct horse battery staple", USER)).rejects.toBeInstanceOf(UnsupportedKdf);
  });
});

describe("moving a PBKDF2 vault to Argon2id", () => {
  const doc = { format: 1 as const, items: [newItem("login", { title: "Bank", username: "me", password: "hunter2-very-secret" })] };

  it("still opens vaults made before the change, and says they need moving", async () => {
    const { stored } = await createVault("old master password", USER, doc, legacy());
    const opened = await unlockVault(stored, "old master password", USER);
    expect(opened.needsMigration).toBe(true);
    expect(opened.doc.items[0]!.password).toBe("hunter2-very-secret");
  });

  it("re-wraps the same vault key: contents untouched, the new wrapping opens, the old password still works", async () => {
    const { stored } = await createVault("old master password", USER, doc, legacy());
    const moved = await migrateVault(stored, "old master password", USER, fast());
    expect(moved.kdf.name).toBe("Argon2id");
    expect(moved.data).toBe(stored.data); // not re-encrypted
    expect(moved.wrapped_key).not.toBe(stored.wrapped_key);
    const reopened = await unlockVault(moved, "old master password", USER);
    expect(reopened.needsMigration).toBe(false);
    expect(reopened.doc).toEqual((await unlockVault(stored, "old master password", USER)).doc);
    await expect(unlockVault(moved, "wrong password!!", USER)).rejects.toBeInstanceOf(WrongMasterPassword);
  });

  it("an interrupted move leaves the original intact (nothing is saved until the new wrapping is verified)", async () => {
    const { stored } = await createVault("old master password", USER, doc, legacy());
    const snapshot = structuredClone(stored);
    // A wrong password, an already-moved vault, or a non-Argon2id target: refused, nothing produced.
    await expect(migrateVault(stored, "not the password", USER, fast())).rejects.toBeInstanceOf(WrongMasterPassword);
    await expect(migrateVault({ ...stored, kdf: fast() }, "old master password", USER)).rejects.toBeInstanceOf(UnsupportedKdf);
    await expect(migrateVault(stored, "old master password", USER, legacy())).rejects.toBeInstanceOf(UnsupportedKdf);
    // Corrupted contents fail verification, so no wrapping is offered for saving.
    const bytes = fromBase64(stored.data);
    bytes[bytes.length - 1]! ^= 1;
    await expect(migrateVault({ ...stored, data: toBase64(bytes) }, "old master password", USER, fast())).rejects.toThrow();
    // The caller's copy is never modified; it still opens as before.
    expect(stored).toEqual(snapshot);
    expect((await unlockVault(stored, "old master password", USER)).doc.items).toHaveLength(1);
  });

  it("notices a downgrade (a server serving the old PBKDF2 copy of a moved vault)", () => {
    expect(kdfDowngraded("Argon2id", "PBKDF2-SHA256")).toBe(true);
    expect(kdfDowngraded("Argon2id", "Argon2id")).toBe(false);
    expect(kdfDowngraded("PBKDF2-SHA256", "Argon2id")).toBe(false);
    expect(kdfDowngraded(null, "PBKDF2-SHA256")).toBe(false);
  });
});

