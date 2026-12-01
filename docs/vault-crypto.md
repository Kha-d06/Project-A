# Vault cryptography

> **Release condition: pending external cryptographic review.** Argon2id key
> derivation, the PBKDF2 → Argon2id migration and shared-entry formats 2 and 3 are
> implemented and tested (sections 1, 3 and 5). None of it has been reviewed by
> an independent cryptographer. Passing tests show the code does what this
> document says; they are not cryptographic approval. Public launch of the
> vault waits for the sign-off in [vault-migration-spec.md §10](vault-migration-spec.md#10-review-sign-off-required-before-any-write-path-merges).

This specifies what `apps/web/src/lib/vault.ts` and `lib/vault-sharing.ts` do
today, and what they protect against and what they don't. The browser extension imports the same module, so
it behaves identically.

## 1. Keys

```
master password ──NFC──► Argon2id (libsodium crypto_pwhash, 64 MiB, 3 passes, 1 lane, 16-byte random salt) ──► KEK (AES-256-GCM, wrap/unwrap only)
          (legacy vaults: PBKDF2-SHA256, 600,000 iterations, until migrated)                                     │ wraps
random 256-bit vault key (AES-256-GCM, non-extractable once unwrapped) ◄──────────────────────────────────────────┘
        ▲ also wrapped by (optional)
recovery key RK (32 random bytes, printed kit) ──HKDF-SHA256("qalaa-vault-recovery:1")──► KEKᵣ
        │ encrypts
vault document (JSON, padded to a multiple of 1 KiB)
```

- **KDF metadata is explicit and versioned** in the stored `kdf` object, discriminated by `name`:
  - `{"name": "Argon2id", "memory_kib", "passes", "parallelism", "salt"}` (all new vaults);
  - `{"name": "PBKDF2-SHA256", "iterations", "salt"}` (legacy, still opened).
- **Bounds**, checked by the client before deriving and by the server before storing:
  - Argon2id: memory 19,456 to 1,048,576 KiB, passes 2 to 10, parallelism 1, salt 16 to 64 bytes;
  - PBKDF2: at least 310,000 iterations, at most 10,000,000.

  A value outside them is refused (`UnsupportedKdf`), never silently clamped. An unknown `name` gets "saved by a newer version of Qalaa. Update the app or extension".
- **Library:** `libsodium-wrappers-sumo` 0.8.4 (ISC licence), exact version, WebAssembly. There is no custom Argon2 code. Known-answer vectors, cross-checked against the reference implementation via `argon2-cffi`, run in `vault.test.ts`; the extension's tests import the same module.

- **Master password:** never sent to the server, and separate from the account password. At least 12 characters (`MIN_MASTER_LENGTH`).
- **Wrapped key:** `iv (12 random bytes) ‖ AES-GCM(KEK, raw vault key)`, with associated data `sentinel-vault:1:<user id>:key`.
- **Vault data:** `iv (12 random bytes) ‖ AES-GCM(vault key, padded JSON)`, with associated data `sentinel-vault:1:<user id>:data`.
- **Nonces:** random 96-bit IVs. With one key encrypting at most a few thousand saves over a vault's life, the random-IV collision bound is far below concern.
- **Associated data** binds each ciphertext to the account and to its role. A vault copied into another account, or the two fields swapped, doesn't decrypt.
- **Changing the master password** generates a new salt, KEK *and* vault key, and re-encrypts everything (`changeMasterPassword`).
- **Stored on the server:** `kdf` (above), `wrapped_key`, `data`, `version`. The server can't decrypt any of them.

## 2. What's inside

The vault document holds:
- logins, notes and passkeys;
- TOTP secrets (`otpauth://` or base32), generated on the device;
- the person's sharing key pair, and the recipients' key fingerprints they have checked.

Keeping TOTP secrets in the vault puts both factors behind the master password. The interface says so and suggests a separate authenticator for email, banking and the Qalaa account itself.

## 3. Sharing and emergency access

- Each person has an ECDH P-256 key pair. The private key lives inside their encrypted vault; the public key is published.
- **To share:** generate an ephemeral key pair, run ECDH with the recipient's public key, and encrypt the entry with AES-256-GCM. The server relays the ciphertext and the ephemeral public key. The byte format is below.
- **Emergency access:** a snapshot of the vault is sealed the same way to the trusted contact, then released by the server after the waiting period unless the owner denies it.
- **Key verification:**
  - Each key has a fingerprint: the first 128 bits of SHA-256 over the SPKI, shown as 8 groups of 4 hex digits.
  - The recipient's fingerprint is remembered inside the vault at first share.
  - A different key later blocks sharing until the person confirms they compared it.
  - This is trust on first use. Comparing fingerprints in person or by phone is what makes the first share safe.

### Shared-entry format (versioned)

Both fields stay base64 on the wire, so the server's validation and storage are unchanged.

**Format 3** (written by all current clients; `lib/vault-sharing.ts`):

```
ctx     = "qalaa-share:3:" ‖ purpose ‖ ":" ‖ sender id ‖ ":" ‖ recipient id    purpose ∈ {item, emergency}
Z_e     = ECDH-P256(ephemeral private, recipient public)                         32 bytes
Z_s     = ECDH-P256(sender static private, recipient public)                     32 bytes
K       = HKDF-SHA256(IKM = Z_e ‖ Z_s, salt = SPKI(ephemeral) ‖ SPKI(sender) ‖ SPKI(recipient), info = ctx) → AES-256-GCM key
payload = 0x51 0x53 0x03 ("QS", version 3) ‖ IV (12 random bytes) ‖ AES-GCM(K, IV, plaintext, AAD = ctx)
```

The recipient computes `Z_e` from their private key and the ephemeral key, and `Z_s` from their private key and the **sender's static public key**.
- **Sender authentication:** `Z_s` can only be computed by holders of the sender's or the recipient's private key. A share that opens against the sender's public key was therefore made by the sender (or by the recipient themselves, which proves nothing to anyone else and needs nothing here).
  - There is no signature, so a share isn't proof to third parties (deniable), and the payload can't be shown to anyone as signed by the sender.
  - Like any static-static scheme, a stolen recipient key lets the thief forge shares *to that recipient* (key-compromise impersonation). That recipient's vault is already lost in that case.
- **Which key is the sender's:** the server returns the sender's id and current sharing key with each share (`sender_id`, `sender_public_key`; `grantor_id`, `grantor_public_key` for emergency access). The client accepts a format-3 share only if that key's fingerprint is the one it knows for the sender (from the group list), and it isn't a changed key the person hasn't confirmed. It then remembers the fingerprint, the same pin as for sending. **This is trust on first use:** a server that substitutes a sender's key before the first exchange goes undetected unless the two people compare fingerprints.
- **Binding:** the purpose, sender and recipient are in both the HKDF `info` and the AES-GCM associated data, and all three public keys are in the salt. A share can't be replayed for another purpose, redirected, or attributed to another sender.
- **Refused:**
  - unknown purposes, and empty ids or ids containing ":";
  - a format-3 share when the sender's key isn't available (it is never opened unverified);
  - any authentication failure;
  - format-3 bytes relabelled as format 2 (tested).
- **Key rotation:** a sender who later replaces their sharing key makes pending format-3 shares from them unopenable. They are re-sent.

**Format 2** (opened only, never written): as format 3 but with `Z_e` alone, the salt `SPKI(ephemeral) ‖ SPKI(recipient)`, and `ctx = "qalaa-share:2:" ‖ purpose ‖ ":" ‖ recipient id`. It is bound to purpose and recipient, but **the sender is not authenticated**.

**Format 1** (legacy; opened only): `IV (12) ‖ AES-GCM(ECDH output used directly as the key, no AAD)`. It has no header.

**How a payload is tried:**
1. If it starts with `QS 0x03` and the sender's key is given, as format 3.
2. If it starts with `QS 0x02`, as format 2.
3. Otherwise, or if those fail, as format 1. A format-1 IV starts with a header 1 time in 2^24, and the fallback still opens it.

`openSealed` reports the format and `senderVerified`. The interface adds an older-format share with a notice that the sender isn't verified, and doesn't pin anything for it. Grantors re-grant existing emergency access to move it to format 3.

## 4. Threats

| Threat | Protected? |
|---|---|
| Database or backup stolen | Yes. Offline guessing costs one Argon2id evaluation (64 MiB, 3 passes) per guess, or 600,000 PBKDF2 rounds for a vault not yet migrated. A weak master password is still guessable. Backups taken before a vault migrated keep the PBKDF2 wrapping. |
| Server downgrades the KDF | Refused by the server once a vault is Argon2id (`vault_kdf_downgrade`). A device that saw the vault on Argon2id warns if it is later served PBKDF2. Parameters below the bounds are refused on both sides. |
| Server operator reads vaults | Not with the stored data. |
| Server substitutes a sharing key | Detected after the first exchange in either direction (pinned fingerprint); undetected at the first one unless fingerprints are compared. |
| Server forges a share "from" someone | Format 3: refused unless made with the sender's private key, as named by the remembered fingerprint. Older formats: possible; they open with a "sender not verified" notice. |
| **Server serves malicious vault JavaScript** | **No.** The web vault runs the code the server sends. Script integrity hashes and the CSP don't change this (§6). Use the extension or the native app for vault work; they ship separately. Audit QA-12. |
| XSS on the dashboard | Limited by a nonce-based `strict-dynamic` CSP; any XSS on the vault page would still be serious. |
| Malware on the unlocked device | No. It can read memory and keystrokes. |
| Forgotten master password | Recoverable only with the recovery kit, if one was made (§5). Without the kit, the vault is lost. |
| Recovery kit stolen | Equivalent to the master password: it opens the vault. The interface says so and asks for it to be stored offline. The stored wrapping alone is useless (256-bit key). |
| Rollback (server serves an older vault) | Not prevented. The `version` counter stops lost updates between devices, but isn't authenticated. |

## 5. Argon2id migration (implemented; pending external review)

The full specification (key hierarchy, formats, algorithms, rollout, threats,
tests and sign-off) is [vault-migration-spec.md](vault-migration-spec.md).

- **New vaults** are created with Argon2id.
- **Existing PBKDF2 vaults are moved at unlock, never blind** (`migrateVault`, `UnlockVault`):
  1. The PBKDF2 unlock succeeds, which proves the master password.
  2. A fresh salt is generated, and the Argon2id KEK is derived from it.
  3. The *same* vault key is re-wrapped. The data ciphertext isn't touched.
  4. **Validation before persistence:** the new wrapping is unwrapped again with a freshly derived Argon2id key, and the data decrypted with it. Any failure abandons the move.
  5. One `PUT /vault` with `expected_version`. The server replaces `kdf` and `wrapped_key` in a single row update, so it holds either the old wrapping or the new one, never a mix.
  6. If the save fails (network error, 409 because another device saved first, kill switch, anything else), the person stays unlocked on the old copy, and the move is tried again at the next unlock.
- **No server-side job and no forced re-encryption.** The PBKDF2 unlock path stays for vaults that haven't moved.
- **Kill switch:** the server setting `VAULT_KDF_MIGRATION_ENABLED` (default on) is reported to clients as `kdf_migration`. Off: clients don't try, and the server refuses a PBKDF2 → Argon2id save (`vault_migration_disabled`). Vaults already moved keep working, and new vaults are still Argon2id.
- **Never back:** once a vault is Argon2id, the server refuses to store it under PBKDF2 again.
- **Rollout:** the specification's two-release split (read first, write later) assumed released clients that couldn't read Argon2id. No Qalaa client has been released (no tags or published extension builds), so web and extension gain reading and writing in the same commit. A pre-change build meeting a moved vault fails with an explicit "Unknown key-derivation method", not as a wrong password, so nothing is silently broken. If a client is released before this lands, use the kill switch to restore the split.
- **Recovery kit** (opt-in; [specification §5.4](vault-migration-spec.md)):
  - **Key:** RK is 32 random bytes. KEKᵣ = HKDF-SHA256(RK, salt = empty, info = `qalaa-vault-recovery:1`).
  - **Wrapping:** the vault key wrapped under KEKᵣ with associated data `sentinel-vault:1:<uid>:recovery`, stored as `recovery {wrapped_key, kit_id, created_at}`. `kit_id` is the first 8 bytes of SHA-256(RK).
  - **Text:** `QALAA-RK1-` followed by 52 Crockford base32 characters and a 4-character checksum (the low 20 bits of CRC-32).
    - Every single-character typo and every swap of neighbouring characters is caught. For the key part this was checked exhaustively over all error patterns (CRC is linear, so the result doesn't depend on the key); for the checksum part, over 40 keys.
  - **Making one:** asks for the master password again (the working vault key is non-extractable). The new wrapping is checked by decrypting the vault before it is offered. The kit is shown once, as text, a QR code and a download, and saved only after the person types its last group back.
  - **Recovering:**
    1. The checksum is checked before anything is decrypted.
    2. The vault is opened with the kit.
    3. A new master password sets a **new vault key** (Argon2id), and the same save removes the kit. The used kit stops working, and the person is asked to make another.
  - **Changing the master password** also removes the kit (new vault key). An omitted `recovery` field on save keeps it, so ordinary saves can't drop it.
  - **The server** stores only the wrapping. It can't open the vault, and it can't reset a vault.
- **Not measured:** unlock time on the three reference devices (specification §8). The 64 MiB / 3-pass default is the planned value; it must be measured before launch.

## 6. Web vault trust model

The vault page shows this in English and Arabic ("How far you are trusting this web page").

- **What protects the web vault:**
  - **Encryption on the device:** the server stores only ciphertext.
  - **A nonce-based `strict-dynamic` CSP** on every page. Scripts need the per-request nonce, and `object-src`, `base-uri` and `frame-ancestors` are locked. `'wasm-unsafe-eval'` is allowed so libsodium's WebAssembly can compile; it doesn't allow `eval` or `new Function`. `upgrade-insecure-requests` is set in production.
  - **Subresource Integrity** (`experimental.sri`, SHA-384). Script tags Next.js renders carry an `integrity` hash, so a chunk altered in a cache or proxy is refused.
- **Measured coverage, not total:** on a production build of this commit, 28 of 52 script references across `/`, `/sign-in`, `/tools/password` and `/dashboard` carried a hash, and all 28 matched the files. The other 24 are chunks Next.js inserts without an `integrity` attribute in this version (Turbopack; webpack covered fewer, 24 of 66). They are still nonce-gated and served from this origin under content-hashed names, but they aren't hash-pinned. Next.js lists SRI as experimental.
- **What none of this does:** it doesn't protect against the server itself. The page's code, the hashes and the CSP all come from the same server, so a compromised or malicious server can send different code with matching hashes, and that code can read the master password as it's typed. The web vault therefore gives **weaker guarantees than the extension or the native app**, whose code is installed ahead of time.
- **Self-hosted servers:** whoever operates the server, and anyone who compromises it, holds that position. Self-hosters also own TLS, patching, backups (which keep old PBKDF2 wrappings) and the reverse proxy, which must not strip the CSP header. People who don't fully trust the operator should use the extension or the native app for vault work.

Until vault code is delivered separately from the server (a signed bundle, or
vault work moved to the extension and native app), the web vault's end-to-end
encryption holds against a stolen database, not against a compromised web server.
