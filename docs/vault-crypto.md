# Vault cryptography

> **Release condition: pending external cryptographic review.** Argon2id key
> derivation, the PBKDF2 → Argon2id migration and shared-entry format 2 are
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

**Format 2** (written by all current clients; `lib/vault-sharing.ts`):

```
ctx     = "qalaa-share:2:" ‖ purpose ‖ ":" ‖ recipient account id     purpose ∈ {item, emergency}
Z       = ECDH-P256(ephemeral private, recipient public)               32 bytes (deriveBits)
K       = HKDF-SHA256(IKM = Z, salt = SPKI(ephemeral) ‖ SPKI(recipient), info = ctx) → AES-256-GCM key
payload = 0x51 0x53 0x02 ("QS", version 2) ‖ IV (12 random bytes) ‖ AES-GCM(K, IV, plaintext, AAD = ctx)
```

- **Purpose binding:** a share of one login can't be replayed as an emergency-access snapshot, or the reverse.
- **Recipient binding:** the recipient checks against their own account id, so a share can't be redirected to someone else, even someone holding the same key.
- **Key binding:** both public keys are in the HKDF salt, so the derived key commits to the exact key pair used.
- **Refused:** unknown purposes, an empty recipient id or one containing ":", payloads too short to hold the header, IV and tag, and any authentication failure.

**Format 1** (legacy; opened, never written): `IV (12) ‖ AES-GCM(ECDH output used directly as the key, no AAD)`.
- It has no header. A payload is tried as format 2 only if it starts with `QS 0x02`; otherwise, or if format 2 fails, as format 1. A format-1 IV starts with those bytes 1 time in 2^24, and the fallback still opens it.
- `openSealed` reports which format opened, so the interface can treat old shares differently later.
- Pending shares and emergency grants made before format 2 therefore keep working. A grantor who wants format 2 protection for an existing emergency grant re-grants it.

**Still not provided** (audit QA-14):
- **Sender authenticity:** shares aren't signed by the sender, so the server could forge a share that appears to come from someone. The sender shown is what the server says.
- **First-share key substitution:** see "Key verification" above.

## 4. Threats

| Threat | Protected? |
|---|---|
| Database or backup stolen | Yes. Offline guessing costs one Argon2id evaluation (64 MiB, 3 passes) per guess, or 600,000 PBKDF2 rounds for a vault not yet migrated. A weak master password is still guessable. Backups taken before a vault migrated keep the PBKDF2 wrapping. |
| Server downgrades the KDF | Refused by the server once a vault is Argon2id (`vault_kdf_downgrade`). A device that saw the vault on Argon2id warns if it is later served PBKDF2. Parameters below the bounds are refused on both sides. |
| Server operator reads vaults | Not with the stored data. |
| Server substitutes a sharing key | Detected after first share (pinned fingerprint); undetected at first share unless fingerprints are compared. |
| **Server serves malicious vault JavaScript** | **No.** The web vault runs the code the server sends. Script integrity hashes and the CSP don't change this (§6). Use the extension or the native app for vault work; they ship separately. Audit QA-12. |
| XSS on the dashboard | Limited by a nonce-based `strict-dynamic` CSP; any XSS on the vault page would still be serious. |
| Malware on the unlocked device | No. It can read memory and keystrokes. |
| Forgotten master password | Not recoverable today. See §5. |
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
- **Not done:** the recovery kit (§5 of the specification) isn't implemented. A forgotten master password still loses the vault.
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
