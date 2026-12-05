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
| `release` | `SHA256SUMS.txt`, made from the final downloaded files and checked again with `sha256sum --strict -c` (and a count check) before `gh release create` uploads them all |

The update signature (`release-manifest.json.sig`) is made offline afterwards
(docs/release-signing-key.md); no private key is in the repository or CI.

Status (2026-12-05): **no release has been published.** Publishing means
pushing a `v*` tag, which the repository owner decides. Before the first one:
the release signing ceremony (a pinned key in `RELEASE_KEYS`), and the Windows
and Apple certificates, or a decision to publish unsigned builds with their
warnings. The packages themselves are built and installed on real Windows,
macOS and Linux machines in CI (`desktop-package`); their artifacts are kept
with each CI run, not as a release.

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

`README.md` and the website's download section point at release files only
once a release exists. None exists yet, so no download links were added.
