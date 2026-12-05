# Distribution: releases and the website

## GitHub Releases

`.github/workflows/release.yml`, on a pushed `v*` tag (or by hand, which only
uploads build artifacts):

| Job | Files |
| --- | --- |
| `desktop` (Ubuntu, Windows, macOS) | `qalaa_<v>_amd64.deb`, `qalaa-<v>-linux-x86_64.tar.gz`, `Qalaa-Setup-<v>-x64.exe`, `Qalaa-<v>-mac-aarch64.dmg` and `.zip` (scripts/package-native.mjs; signed when the certificates are configured, docs/code-signing.md) |
| `android` | `Qalaa-<v>.apk` (or `-debug.apk` without the release keystore) |
| `extensions` | `qalaa-extension-<v>-chrome.zip`, `qalaa-extension-<v>-firefox.xpi`, `qalaa-thunderbird-<v>.xpi` |
| `sbom` | CycloneDX SBOMs of every lockfile |
| `release` | `SHA256SUMS.txt` from the final files: checked with `sha256sum --strict -c`, again with Python's hashlib, and one line per file. The release is created as a **draft**; every uploaded file's name, size and GitHub-reported SHA-256 digest is compared with the local file, and only then is it published (`--latest`). A missing required file, a mismatch or a failed upload leaves it an unpublished draft. Title "Qalaa vX (unsigned preview)"; notes from `.github/release-notes.md` (Unsigned Preview notice, files, checksum commands) followed by GitHub's generated notes. |

The update signature (`release-manifest.json.sig`) is made offline afterwards
(docs/release-signing-key.md); no private key is in the repository or CI.

The guard job also refuses a tag that doesn't equal `apps/desktop/package.json`'s
version (the desktop files are named with it), and Linux release builds use the
same Rust flags as the reproducibility check.

| Level | State (2026-12-05) |
| --- | --- |
| Workflow implemented | Yes (`.github/workflows/release.yml`) |
| Workflow syntax validated | Yes: YAML parse and `scripts/check-workflows.py` (0 problems) |
| Release-job scripts tested locally | Yes: the required-file, checksum and notes steps run against stand-in files, including a missing file and a file altered after checksumming (both refused) |
| Package builds tested | Yes, outside the release workflow: CI job `desktop-package` builds, installs, upgrades and removes the same packages on Ubuntu, Windows and macOS |
| Release workflow executed | **No.** It runs only for a pushed `v*` tag, which the repository owner decides |
| Artifacts published and verified | **No.** No release exists yet |

Before the first release: the release signing ceremony (a pinned key in
`RELEASE_KEYS`) and the Windows and Apple certificates, or the decision to
publish unsigned previews (the notice above says so on the release, the
README and the website). Checks to run by hand afterwards:
docs/manual-verification.md.

## GitHub Pages for `apps/web`: not compatible

Checked against the code (2026-12-05). A static export (`output: "export"`)
would need to drop things the site relies on:

- **Per-request Content Security Policy nonce** (`src/proxy.ts`): the root
  layout reads `x-nonce` from the request for every page, so only scripts the
  app rendered can run. A static site has no request to make a nonce for;
  exporting it would mean dropping nonce-locked scripts, a security regression.
- **Language negotiation** (`src/lib/i18n/server.ts`): English or Arabic from a
  header, a cookie and `Accept-Language`, per request.
- **API proxy** (`src/app/api/v1/[...path]/route.ts`): keeps the session cookie
  first-party; GitHub Pages runs no server code.
- **Dashboard**, sign-in and the share target: need a server.

So the site stays a server deployment (`output: "standalone"`, the Compose
stack). No Pages workflow was added and no Pages URL exists. A static
marketing-only copy would be a second implementation of the public pages and
would still lose the CSP nonce; it was not built.

## Download links

- **README** "Downloads & Releases" and the **website's download page** link to
  <https://github.com/Kha-d06/Project-A/releases/latest> and its
  `SHA256SUMS.txt` (`/releases/latest/download/SHA256SUMS.txt`), never to a
  version-specific file. Both answer "Not Found" until the first release, and
  both say so.
- The website stays a server-hosted Next.js application; its download page
  still also lists copies a server operator publishes under `/downloads/`
  (`scripts/publish-downloads.sh`), read from the signed manifest's file list.
- The Unsigned Preview notice is on the README, the download page (English and
  Arabic) and the release notes template. Remove it only once the certificates
  and the signing ceremony are done and verified.
