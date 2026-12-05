# Engineering completion report (5 December 2026)

Repository `Kha-d06/Project-A`, branch `ccr-87e2e2a2-qw0gbw`. CI evidence:
27 of 27 jobs passed on `837dd71`, `9bcc444` and `86c83ae` (checked through the
GitHub API, not taken from earlier summaries). **No release has been published.**
Nothing here was run on physical hardware: "CI" means GitHub-hosted virtual
machines.

Labels: **Implemented**, **Tested locally**, **Verified in CI**, **Verified on
real hardware**, **Blocked**, **Pending**.

---

## 1. `tar` security audit
**Status:** Implemented (by removal) · Verified in CI

- **Path:** `apps/desktop` → electron-builder 26.18.1 → app-builder-lib, and
  @electron/rebuild → node-gyp. Installed version was 7.5.23; the advisories
  cover `tar <=8.0.1`.
- **Age check:**
  - Every patched release (8.0.2 to 8.1.2) was published 28 Nov – 3 Dec 2026.
    On 4 Dec none was 14 days old, so nothing was pinned.
  - 8.0.2 becomes eligible on 12 Dec, 06:01 UTC.
- **Remediation:** removing Electron (`2d9e14a`) removed electron-builder.
  `tar` is now in no lockfile, and no override or threshold change was ever made.
- **Tests:** `npm audit --audit-level=high` in `apps/desktop` reports 0
  vulnerabilities, both locally and in the CI job `desktop`.
- **Remaining:** none for `tar`.

## 2. `cross-spawn` QA-28
**Status:** Implemented for the desktop (removed) · Blocked by the age rule for `apps/web` until 12 Dec 2026, 23:09 UTC

- **Upstream:** the fix is in 7.1.1, published 28 Nov 2026 at 23:09 UTC.
- **Desktop:** gone together with electron-builder.
- **Web:** `cross-spawn@7.0.6` still comes in through `eslint`, a
  development-only dependency.
  - The web CI gate (`npm audit --omit=dev --audit-level=high`) is clean.
  - The full audit, including development dependencies, still reports it.
- **Related (QA-30, minimatch in the web linter):** fixed in `3300676` by
  moving typescript-eslint from 8.72.2 to 8.73.0 and minimatch from 10.2.6 to
  11.0.9.
  - This closes the two moderate advisories.
  - Two transitive packages are held at older eligible versions:
    brace-expansion 5.0.13 and ignore 7.0.16.
  - Every changed lockfile entry is at least 14 days old.
  - One low advisory (GHSA-3924-r96c-gp9w) remains; it is fixed only in
    11.0.10, eligible from 14 Dec.
- **Tests:** web lint, typecheck, 187 tests and build pass.
- **Follow-up:** after 12 Dec 23:09 UTC, pin cross-spawn 7.1.1 with an npm
  override, re-audit, then run lint. After 14 Dec, update minimatch to 11.0.10.

## 3. macOS CI investigation
**Status:** Verified in CI

- **Cause:** the cancelled jobs on `23b2826` (run 47379366542) never got a
  runner and ran 0 steps. GitHub's job annotation reads: "The job was not
  acquired by Runner of type hosted even after multiple attempts", and notes
  limited macOS arm64 capacity.
- **Result:** on the re-run, both macOS jobs got runners and passed. Every
  macOS job has passed on `837dd71`, `9bcc444` and `86c83ae`.
- **Remaining:** none; this was runner capacity, not a code failure.

## 4. View 11 — Monitor & Process Explorer
**Status:** Implemented · Tested locally · Verified in CI

- **Commit:** `b269dba`. Code: `apps/desktop/src/core/monitor-service.ts`;
  native `monitor_view.rs`.
- **What it does:**
  - Live charts, connections, services and system log.
  - A process tree with threads, memory, SHA-256 and signature.
  - Suspend, resume and end. Ending or freezing a process requires a verified
    caller and confirmation.
- **Tests:** `monitor-service.test.ts` (16 passed today); the daemon socket
  test against real processes; Rust view and UI tests in the CI jobs
  `native` and `desktop-native`.

## 5. View 12 — Tools
**Status:** Implemented · Tested locally · Verified in CI

- **Commits:** `c59153d` and `780e483`. Code: `core/tools-service.ts`,
  `core/utilities-service.ts`; native `tools_view.rs`.
- **What it does:** junk clean-up, the file shredder, deep check, startup
  manager, per-program firewall block, disk space, duplicates, installed
  programs and a running-program check.
- **Shredder limitation:** the agreed SSD, copy-on-write and cloud-sync
  text is shown in English and Arabic.
- **Safety:** shredding and firewall changes need a verified caller and a
  preview ticket.
- **Tests:** `tools-service.test.ts` (10) and `utilities-service.test.ts`
  (10), both passed today; the core-ipc socket test; Rust tests in CI.

## 6. View 13 — History & Reports
**Status:** Implemented · Tested locally · Verified in CI

- **Commit:** `d8123a0`. Code: `core/reports-service.ts`;
  `reports_view.rs`.
- **What it does:** persistent history, and exports as HTML, CSV or JSON. The
  security-audit export is labelled as an ordinary export, not as signed
  evidence.
- **Tests:** `reports-service.test.ts` (10 passed today); Rust tests in CI.
- **Limitation:** no PDF export in the native app, by design, because it has
  no WebView to print with.

## 7. Website-triggered remote-scan agent
**Status:** Implemented · Tested locally · Verified in CI

- **Commit:** `f87ff58`. Code: `core/remote-service.ts`, `remote.get` over
  typed qalaa-ipc.
- **Authorization:** remote scans run only after the person turns on
  `allowRemote`, which needs a verified caller.
- **Privacy:** folders are identified by ID and label only, never by path.
  Quarantine applies only to files with a matching hash.
- **Tests:**
  - `remote-service.test.ts` (9 passed).
  - `remote-website.test.ts`, which drives the real API on SQLite from
    website to daemon. It passed today and runs in the CI job `desktop` with
    `QALAA_REQUIRE_API=1`.

## 8. Native lifecycle parity
**Status:** Implemented · Tested locally · Verified in CI (per scenario in
`docs/native-lifecycle-matrix.md`) · Pending on real hardware

- **Start at login** (`68e2d9b`):
  - systemd user unit or XDG autostart on Linux, a LaunchAgent on macOS, and
    a Task Scheduler task or Run key on Windows.
  - An O_EXCL lock keeps one service per user.
  - **CI job `desktop-lifecycle-os`:** registration and start pass on all
    three systems. Crash-restart passes on Linux and macOS; on Windows it is
    done by the tray and covered by unit tests only.
- **Tray, notifications and links** (`cca1a4e`, `qalaa-tray`):
  - **CI job `desktop-tray-linux`:** real D-Bus and dunst delivery,
    StatusNotifierItem tray, `xdg-open qalaa://` reaching SafePay, and
    invalid links refused.
  - **CI job `desktop-package`:** on macOS, `open qalaa://` reached the Apple
    Event handler and opened SafePay.
- **Tests:** `startup` (23), `notification-service` (11) and `integration` (7),
  all passed today; Rust tray tests.
- **Not verified:** that Windows and macOS notifications actually appear on
  screen. The level control is also missing from the native Settings window;
  a separate task for it has been suggested.

## 9. Keychain migration
**Status:** Implemented · Tested locally · Verified in CI (Linux gnome-keyring, Windows DPAPI) · Pending on real hardware

- **Commit:** `66f5eb2`. Code: `engine/os-crypt.ts`,
  `core/legacy-secrets.ts`; status via `migration.get`.
- **Behaviour:**
  - Idempotent; never overwrites an existing keychain entry.
  - Verifies by reading the password back before removing the old file.
  - Resumes after an interrupted run, with a limit of 3 attempts.
- **Tests:** `legacy-secrets.test.ts` (16 passed; the 2 Windows-only cases
  ran in CI); `test/legacy-linux.mjs` against a real keyring in CI.
- **Limitation:** not tried against a real earlier Electron install. The
  Secret Service attribute and Keychain item names follow Chromium's naming;
  if they differ, the old file is kept and the state is reported as
  `unreadable`.

## 10. Electron removal
**Status:** Implemented · Verified in CI

- **Commit:** `2d9e14a`.
  - **Removed:** `main.ts`, the renderer, `preload.ts`, the Electron
    end-to-end test, and the electron-builder helpers.
  - **Packages:** 285 removed; no remaining package changed version.
- **Guards:** CI fails if `electron`, `electron-builder` or
  `electron-updater` returns, if an Electron import or the renderer returns,
  or if a WebView crate appears in `Cargo.lock` (wry, webview2, webkit2gtk,
  tauri, tao, cef).
- **Tests:** 738 desktop tests (12 skipped), 137 Rust tests, clippy clean;
  27/27 in CI.
- **Limitation:** the qalaa:// link handling and a stopped service being
  started by the tray are covered by unit tests, not on hardware.

## 11. Cross-platform builds and resource budgets
**Status:** Verified in CI (builds and reproducibility) · Tested locally (resource figures) · Pending on real hardware

- **Packages:** CI job `desktop-package` builds and installs on Ubuntu
  (`.deb`), Windows (per-user NSIS) and macOS (`.app` and `.dmg`), then
  upgrades and removes them.
- **Reproducibility:** CI job `linux-packages` produced byte-identical
  `.deb` and `.tar.gz` from two checkouts on `837dd71` (fix: no build path in
  the SEA blob).
- **Measured** (development container, idle, 60 s; not hardware):

  | Component | CPU | Memory |
  | --- | --- | --- |
  | `qalaa-tray` | 0 ticks | 4.5 MB |
  | Service | 4.75 % | 141 MB |
  | `qalaa-ipc-gate` | 0 % | 2.2 MB |

  - The service figure was taken before the fix that stopped a PATH search
    for a missing `pactl` every 5 s, and it hasn't been re-measured since.
  - The only budget the repository defines is for the pet (under 30 MB and
    under 1 % CPU). No service or tray budget exists, and none was invented.
- **Follow-up:**
  - Re-measure the service on real hardware.
  - Decide whether a service budget is wanted.

## 12. GitHub Releases and distribution
**Status:** Implemented · Tested locally (release-job scripts) · Verified in CI (packages, documented checksum commands) · Pending (no release executed or published)

- **Workflow:** `.github/workflows/release.yml`, triggered by `v*` tags.
  - The tag must equal `apps/desktop`'s version.
  - Linux builds are reproducible.
  - Files built: Windows `.exe`; Linux `.deb` and `.tar.gz`; macOS `.dmg` and
    `.zip`; Android `.apk`; Chrome `.zip`, Firefox `.xpi` and Thunderbird
    `.xpi`; SBOMs.
  - The job fails if any required file is missing.
  - `SHA256SUMS.txt` is made from the final files and checked twice
    (`sha256sum` and Python's hashlib).
  - The release is created as a **draft**. Each upload's name, size and
    digest is compared before it is published.
  - Notes come from `.github/release-notes.md`, which starts with the
    Unsigned Preview notice.
- **Links:** the README and the website's download page (server-hosted,
  English and Arabic) link to `https://github.com/Kha-d06/Project-A/releases/latest`
  and its `SHA256SUMS.txt`. Both say "Not Found" until the first release.
- **Tests:**
  - **Locally:** the release-job steps ran against stand-in files; a missing
    file and an altered file were both refused. `releases.test.ts` (3); the
    page was rendered and checked in English and Arabic.
  - **In CI:** the documented PowerShell and macOS checksum commands ran on
    real Windows and macOS runners in `desktop-package`.
- **Not done:**
  - The release workflow has never run on a tag.
  - No artifacts are published.
  - GitHub Pages was not used: the site needs a server for its per-request
    CSP nonce, language negotiation, API proxy and dashboard
    (`docs/distribution.md`).

## 13. Outstanding risks and external gates
**Status:** Blocked or Pending; each needs the repository owner

| Gate | State |
| --- | --- |
| Windows Authenticode certificate | Blocked: none configured. Builds are unsigned and SmartScreen will warn. |
| Apple Developer ID and notarisation | Blocked: none configured. Builds are ad-hoc signed and Gatekeeper will warn. |
| Offline update-signing ceremony (`RELEASE_KEYS` pinned) | Pending: until then, no update installs automatically. |
| First `v*` release | Pending your authorisation. |
| Physical hardware, Windows and macOS notifications, upgrade from Electron, installers on real machines | Pending local verification: steps in `docs/manual-verification.md`. |
| cross-spawn (web linter) | Pending the age rule until 12 Dec 2026, 23:09 UTC. |
| minimatch low advisory (web linter) | Pending the age rule until 14 Dec 2026. |
| External crypto review, real-device Argon2id benchmark, two-user Windows VM run, R2–R9, W2.3 | Pending (unchanged from earlier reports). |

The Unsigned Preview notice stays in the README, the website and the release
notes until the certificates and the signing ceremony are done and verified.
