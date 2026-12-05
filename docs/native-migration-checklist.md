# Native migration and distribution checklist

The working record for the final roadmap: native parity (views 10 to 13 and the
remote-scan agent), removing the Electron shell, and release distribution.
Updated as each milestone lands. Evidence levels:

- **Implemented**: code or configuration exists.
- **Tested locally**: the relevant tests ran and passed in the development container.
- **Verified in CI**: the relevant GitHub Actions job passed.
- **Verified on real hardware**: confirmed on an actual target device.
- **Blocked / Pending**: an external, manual or unresolved dependency.

Architecture for every migrated feature: legacy handler → shared service in
`apps/desktop/src/core/` → typed qalaa-ipc contract (fixture checked by Vitest and
the Rust client) → thin Electron adapter → native Slint view (English and Arabic,
accessible labels, loading, empty, error, unsupported and success states).

## Phase 1: CI health and dependency audit

| Item | Status | Evidence |
| --- | --- | --- |
| tar audit finding (QA-30) | Resolved by removal (5 Dec 2026), verified in CI | `tar` came only through electron-builder; with Electron removed (`2d9e14a`) it is in no lockfile. `apps/desktop`: `npm audit --audit-level=high` 0 vulnerabilities (CI job `desktop`, 27/27 on `837dd71` and `9bcc444`). No pin or override was ever added. |
| cross-spawn (QA-28) | Blocked / Pending until 12 Dec 2026 23:09 UTC (apps/web only) | Gone from apps/desktop with electron-builder. Still in apps/web: `cross-spawn@7.0.6` through `eslint` (development only; the web CI gate `npm audit --omit=dev --audit-level=high` is clean). Fixed in 7.1.1, published 28 Nov 2026 23:09 UTC, so eligible 12 Dec 23:09 UTC. Override not added. |
| minimatch (QA-30, apps/web) | Moderate advisories fixed (`3300676`); one low pending until 14 Dec 2026 | typescript-eslint 8.72.2 → 8.73.0 (16 Nov) and minimatch 10.2.6 → 11.0.9 (16 Nov) fixed GHSA-g3hv-75wg-m249 and GHSA-c859-jr93-m5j4. GHSA-3924-r96c-gp9w (low) is fixed only in 11.0.10 (30 Nov, eligible 14 Dec). Development only. |
| macOS attack-simulation cancellation (`f762a36`) | Infrastructure cancellation | Job had no runner and no steps; GitHub annotation: "The job was not acquired by Runner of type hosted even after multiple attempts" (15 min acquisition window). Same on 1 Dec for `desktop-native-compile (macos-latest)`. Re-run (CI run 46912842299, attempt 2, 4 Dec 2026): `attack-desktop-os (macos-latest)` passed in under 2 minutes. Verified in CI. |

| desktop e2e failure on re-run of `23b2826` (CI run 47379366542, attempt 2) | Fixed in `b9eb29e` | `#dns-result` waited past 30 s: a reverse lookup of 127.0.0.1 on the runner had no time limit. Lookups now use a resolver with a 2.5 s timeout and one retry, and an 8 s cap per query (unit test with a resolver that never answers). Local e2e passed. Same attempt: `attack-desktop-os (macos-latest)` and `desktop-native-compile (macos-latest)` both got runners and passed. |

## Phase 2: native parity

| View / component | Status | Evidence |
| --- | --- | --- |
| View 10: Settings, account, updates, backups, schedules | Implemented, tested locally; CI: all jobs except the audit step (QA-28/QA-30) | Commit `f762a36` |
| View 11: Monitor and process explorer | Implemented, tested locally; verified in CI apart from the audit step (`b269dba`: typecheck, Vitest, gate tests and Electron e2e passed; the macOS attack job's first attempt was cancelled after 15 minutes in the queue with no runner, no steps and no log, so the cause can't be read from the API; the re-run got a runner and passed) | `core/monitor-service.ts` shared by the daemon and the Electron adapters; `monitor.*` methods; process and service changes in the verified-caller set; `monitor.json` fixture checked by Vitest and `contract.rs`; native page with Slint path charts, confirmation for every destructive change, EN/AR. Tests: `monitor-service.test.ts` (16), daemon socket test on real processes (`core-ipc.test.ts`), `monitor_view` unit tests (4), `ui.rs` Monitor section, Electron e2e (process explorer through the new service). Measured: +0.6% of one core and +9 MB in the daemon while sampling; window ~3% of one core on the page (Xvfb). Not measured on real hardware, Windows or macOS. |
| View 12: Tools (junk, shredder, deep check, startup, program blocking) | Implemented, tested locally; verified in CI apart from the audit step (`c59153d`: every job passed, including both macOS jobs and Windows, except the `desktop` job's `npm audit` step on the QA-28/QA-30 advisories, so Linux packaging was skipped there) | `core/tools-service.ts`: junk measure/clean, shredder with preview and a one-time five-minute ticket, firewall block/unblock through the OS firewall only, confirmed against its rule list. `tools.shred` and firewall changes in the verified-caller set. Startup manager (Security posture page) and the full deep check (Scan page) were already native; deep-check findings now also go into the Qalaa log in the daemon. Mandatory shredder limitation text (EN/AR, verbatim) on the native page and in the classic window. Tests: `tools-service.test.ts` (10, real files), daemon socket test, `tools_view` unit tests, `ui.rs` Tools section, Electron e2e (junk and shredder through the new service). |
| View 12b: disk space, duplicate finder, installed programs, running-programs check | Implemented, tested locally; CI on `780e483`: every job passed except the `desktop` job's `npm audit` step (QA-28/QA-30, so Linux packaging was skipped) and `desktop-windows-gate`, whose clipboard test hit Vitest's 5 s test timeout (the clipboard code is unchanged since `c59153d`, where the same test passed in 1.5 s; the test's budget is raised in the next commit, no assertion changed) | `core/utilities-service.ts` takes over the classic app's main-process logic (folder walk honouring exclusions, three-stage duplicate hashing, the system package list, the running-program scan with its unchanged-file cache). `tools.space`, `tools.duplicates`, `tools.apps`, `tools.process_check`; all read-only, so no verified caller needed; one folder walk at a time (`busy`). The classic window keeps its folder picker and calls the service. `utilities.json` fixture checked by Vitest and `contract.rs`. Native: three more Tools cards (folder path, program filter, running-program flags), EN/AR. Nothing is deleted, uninstalled or stopped from these lists. Tests: `utilities-service.test.ts` (10, real files), daemon socket test (real folder and real processes), `tools_view` unit tests (3 new), `ui.rs`, Electron e2e (clean-up tools through the new service). |
| View 13: History and reports | Implemented, tested locally; CI on `d8123a0`: the same two failures as `780e483` (audit step; Windows clipboard test timeout), every other job passed except `desktop-native-compile (macos-latest)`, still queued when checked | `core/reports-service.ts` shared by the daemon and the classic window: scan history (`reports.history`), exports (`reports.export`) of the three reports, the scan history, Qalaa's activity (audit) log and the system event log as HTML/CSV/JSON, saved by the daemon only into its own export folder (0700, files 0600, `wx` so nothing is overwritten). Secrets stripped before writing: URL credentials, secret-named key/value pairs, Authorization/Bearer values, JWTs, well-known key formats, private-key blocks, and the exact device and IPC tokens. Every export carries the notice that it is an ordinary export, not signed and not verified evidence; `signed: false` in the reply; the SHA-256 is described as change-detection only. The classic window renders through the same service and keeps its save dialog and PDF printing. Native page with EN/AR. Tests: `reports-service.test.ts` (10), daemon socket test (IPC token logged, then absent from the exported log), `reports.json` fixture checked by Vitest and `contract.rs`, `reports_view` unit tests, `ui.rs`, Electron e2e (labelled HTML report, PDF, CSV). PDF is not offered natively (no WebView to print with). |
| Remote-scan agent in the background service | Implemented, tested locally (including the real website-to-service workflow); CI pending | `core/remote-service.ts` wraps the unchanged agent (`engine/remote.ts`) for both hosts: it starts when the computer is linked, stops on unlink and shutdown, and keeps the last 20 things the account asked for. Scans run through `ScanService.remote` (the same exclusive scan as quick/custom, results in the shared history) and quarantine through `ScanService.quarantineByHash` (only files this computer found, only while they still have that hash). `remote.get` is read-only; turning remote scans on stays `settings.update { allowRemote }`, which needs a verified caller; the device token stays in the account service. Folders go to the server as id and label only. The classic window now uses the same service. Native: the Settings account card shows how many requests the account made and when (EN/AR). Tests: `remote-service.test.ts` (9), `remote-website.test.ts` against the real `services/api` on SQLite (website account and CSRF, link code, device and folder listing without paths, folder scan with an EICAR detection by name and hash, quarantine of only that file, status and `remote.activity` event); `remote.json` fixture checked by Vitest and `contract.rs`; settings view test. CI now installs the API in the `desktop` job and sets `QALAA_REQUIRE_API`, so that test fails instead of skipping if the environment is missing. Not verified: Windows and macOS hosts, a production server over HTTPS, a real phone or browser driving the website. |

## Phase 3: Electron removal

| Step | Status | Evidence |
| --- | --- | --- |
| Audit every `ipcMain` channel against qalaa-ipc | Done; tested locally | `docs/electron-ipc-audit.md`: 104 channels mapped, each named method checked to exist in `handlers.ts`. Gaps found and closed: silent mode (`home.silent`), watched folders (`protection.watch_add`/`watch_remove`), storage inspector (`tools.storage`), DNS lookup and interfaces (`tools.dns_lookup`, `tools.interfaces`), with tests and native views (EN/AR). |
| Settings keys only the classic window acts on | Implemented, tested locally; CI pending | Removable-drive scanning (`protection.removable`), system-change watching (`protection.system_watch`) and automatic quarantine (`protection.auto_quarantine`) now run in the background service with the same engine watchers; off needs a verified caller. Tests: `protection-service.test.ts` (unit tests, and a real-daemon test where a test drive with EICAR is connected, noted, scanned and announced), `system-tools.test.ts` (authorization), `protection.json` fixture and `contract.rs`, `view.rs` (toggles, alert text), `ui.rs`. Startup-entry and drop-folder watching are tested with fakes only (they watch the real home folder and `/tmp`). |
| Needs outside the channels (service start-up, installers, updates, notifications, tray, `qalaa://safepay` handler, legacy secret migration) | Implemented; verified in CI on real Ubuntu, Windows and macOS runners (details per scenario in docs/native-lifecycle-matrix.md) | Start at login `68e2d9b`; tray, notifications, links `cca1a4e`; legacy keychain migration `66f5eb2`; packages and signed updater `c7bb688`; Windows package fixes `0957386`, `0ef40a4`. CI jobs `desktop-lifecycle-os`, `desktop-tray-linux`, `desktop-package` (all three systems passed every check). Not verified: physical hardware; Windows/macOS notification delivery; an upgrade from an Electron build. |
| Remove the renderer, Electron dependencies, `main.ts` and build scripts | Done (5 Dec 2026); verified in CI: all 27 jobs passed on `837dd71` (the removal commit `2d9e14a` passed 26; `linux-packages` needed the reproducibility fix in `837dd71`) | `src/main.ts`, `src/preload.ts`, `src/renderer`, `test/e2e.mjs`, the electron-builder helpers and their test removed; `electron`, `electron-builder`, `electron-updater` and the renderer fonts removed from package.json (285 packages; no version of any remaining package changed); `npm audit --audit-level=high`: 0 vulnerabilities (the `tar` and `cross-spawn` findings came only through electron-builder). Workflows (ci, release, reproducible) build the native packages; CI fails if Electron or a WebView crate comes back. Local: Vitest 738 passed, 12 skipped; cargo clippy clean, cargo test 137 passed; web lint, typecheck, 184 tests, build. |

## Phase 4: releases and Pages

Pending: gated on Phase 3.

## External and manual gates

- External cryptographic review.
- Real-device Argon2id benchmark.
- QA-28 and QA-30 dependency age (12 Dec 2026).
- Signing ceremony and certificates.
- Two-user Windows VM test.
- Roadmap items R2 to R9 and W2.3.

## Milestone log

### View 11: Monitor and process explorer (4 Dec 2026)

- Files: `apps/desktop/src/core/monitor-service.ts` (new), `handlers.ts`, `authorize.ts`,
  `feature-services.ts`, `daemon.ts`, `main.ts`, `preload.ts`, `renderer/app.ts` (inspect by
  PID), tests `monitor-service.test.ts` (new) and `core-ipc.test.ts`; `qalaa-ipc` types,
  `tests/fixtures/monitor.json` and `contract.rs`; `qalaa-command` `monitor_view.rs` (new),
  `lib.rs`, `main.rs` (lease, events, actions, `--page`), `ui/app.slint`, `strings.rs`, `tests/ui.rs`.
- Tests run locally: typecheck; Vitest 627 (one unrelated DNS-helper timing test timed out under
  full-suite load and passed alone, 9/9); Electron e2e on Xvfb, all checks passed; cargo fmt,
  clippy `-D warnings`, `cargo test --workspace` all passing.
- Behaviour change in the classic window: "Details" now inspects by PID from the shown list instead
  of a free path, and ending or suspending requires the listed name and program to still match.
- Blockers: none new. Next target: View 12 (Tools).

### View 12: Tools (4 Dec 2026)

- Files: `apps/desktop/src/core/tools-service.ts` (new), `handlers.ts`, `authorize.ts`,
  `feature-services.ts`, `daemon.ts`, `main.ts`, `renderer/i18n.ts` (shredder limitation text),
  tests `tools-service.test.ts` (new) and `core-ipc.test.ts`; `qalaa-ipc` tool types,
  `tests/fixtures/tools.json`, `contract.rs`; `qalaa-command` `tools_view.rs` (new), `lib.rs`,
  `main.rs`, `ui/app.slint`, `strings.rs`, `tests/ui.rs`, `Cargo.toml` (workspace serde, already
  pinned and in the lockfile).
- Tests run locally: typecheck; Vitest 631 passed; Electron e2e all passed; cargo fmt, clippy
  `-D warnings`, `cargo test --workspace` all passing.
- Not verified: Windows Firewall and macOS application-firewall rules on real machines (the Linux
  container can only check the unsupported path and the command construction).
- Blockers: none new. Next target: View 12b, then View 13 (History and reports).

### View 12b: disk space, duplicates, installed programs, running programs (4 Dec 2026)

- Files: `apps/desktop/src/core/utilities-service.ts` (new), `handlers.ts`, `feature-services.ts`
  (`createUtilitiesService`, `installedApps`), `daemon.ts`, `main.ts` (local walk, hashing,
  package listing and program cache removed; adapters call the service), tests
  `utilities-service.test.ts` (new) and `core-ipc.test.ts`; `qalaa-ipc` `SpaceReport`,
  `DuplicateReport`, `InstalledApps`, `ProcessCheck`, `tests/fixtures/utilities.json`,
  `contract.rs`; `qalaa-command` `tools_view.rs`, `lib.rs`, `main.rs`, `ui/app.slint`,
  `strings.rs`, `tests/ui.rs`.
- Tests run locally: typecheck; Vitest 641 passed; Electron e2e all passed; cargo fmt, clippy
  `-D warnings`, `cargo test --workspace` all passing.
- CI for `c59153d` (View 12): all jobs passed apart from the documented audit step.
- Not verified: `Get-Package` on Windows and `/Applications` on macOS on real machines (the
  parsers are unit-tested; the commands are unchanged from the classic app).
- Blockers: none new. Next target: View 13 (History and reports).

### View 13: History and reports (4 Dec 2026)

- Files: `apps/desktop/src/core/reports-service.ts` (new), `engine/reports.ts` (export kinds,
  notice in JSON/CSV/HTML), `handlers.ts`, `feature-services.ts` (`createReportsService`,
  `exportFolder`), `daemon.ts`, `main.ts` (report and event-export adapters use the service),
  tests `reports-service.test.ts` (new), `core-ipc.test.ts`, `e2e.mjs`; `qalaa-ipc`
  `ScanHistory`, `SavedExport`, `tests/fixtures/reports.json`, `contract.rs`; `qalaa-command`
  `reports_view.rs` (new), `lib.rs`, `main.rs`, `view.rs` (palette entries for Monitor, Tools,
  History & reports), `ui/app.slint`, `strings.rs`, `tests/ui.rs`.
- Tests run locally: typecheck; Vitest 652 passed; Electron e2e all passed; cargo fmt, clippy
  `-D warnings`, `cargo test --workspace` all passing.
- No verification mechanism exists for exports, so none is claimed: they are labelled as
  ordinary files everywhere.
- Not verified: the export folder and "Open folder" on Windows and macOS.
- Blockers: none new. Next target: the remote-scan agent in the daemon, then the Phase 3 audit.

### Remote-scan agent in the background service (4 Dec 2026)

- Files: `apps/desktop/src/core/remote-service.ts` (new), `core/scan-service.ts` (`remote`,
  `quarantineByHash`, detections from the shared scan), `core/handlers.ts` (`remote.get`,
  `remote.activity` event), `core/account-service.ts` (comment), `daemon.ts` (agent started with
  the link, stopped on unlink and shutdown), `main.ts` (classic window uses the same service);
  tests `remote-service.test.ts` and `remote-website.test.ts` (new), `core-ipc.test.ts`
  (`remoteAgent: true`), `clipboard-windows.test.ts` (30 s budget); `qalaa-ipc` `RemoteStatus`,
  `tests/fixtures/remote.json`, `contract.rs`; `qalaa-command` `view.rs`, `main.rs`, `strings.rs`,
  `tests/ui.rs`; `.github/workflows/ci.yml` (API environment in the `desktop` job).
- Tests run locally: typecheck; Vitest 662 passed, 8 skipped (the website test ran against the
  real API); Electron e2e all passed; cargo fmt, clippy `-D warnings`, `cargo test --workspace`
  all passing.
- CI for `780e483` and `d8123a0` recorded above: the audit step (QA-28/QA-30) and a Windows
  clipboard test timeout, investigated from the job logs rather than inferred.
- Not verified: Windows and macOS, a production HTTPS server, real devices.
- Blockers: none new. Next target: the Phase 3 audit of every `ipcMain` channel.

### Phase 3 audit, first pass (4 Dec 2026)

- Files: `docs/electron-ipc-audit.md` (new); `apps/desktop/src/core/utilities-service.ts`
  (`storage`, `dnsLookup`, `interfaces`), `protection-service.ts` (`addWatchFolder`,
  `removeWatchFolder`), `settings-service.ts` (`silence`), `handlers.ts`, `authorize.ts`
  (`home.silent` when starting, watched-folder changes), `feature-services.ts`, `daemon.ts`; tests
  `system-tools.test.ts` (new), `protection-service.test.ts`, `core-ipc.test.ts` (refused without
  a verified caller over the real socket; storage, interfaces and lookup over the socket);
  `qalaa-ipc` storage, DNS and interface types, `tests/fixtures/system-tools.json`, `contract.rs`;
  `qalaa-command` `tools_view.rs` (storage, DNS, interfaces), `view.rs` (silent-mode line,
  watched folders), `lib.rs`, `main.rs`, `ui/app.slint`, `strings.rs`, `tests/ui.rs`.
- Tests run locally: typecheck; Vitest 670 passed, 8 skipped; Electron e2e all passed; cargo fmt,
  clippy `-D warnings`; `cargo test --workspace` 120 passed.
- Open: removable-drive scanning, system-change watching and the automatic-quarantine setter
  still run only in the classic window (found by checking the classic `settings` keys one by one).
- Next target: move those three into the background service, then CI, then removal.

### Drives, system changes and automatic quarantine in the background service (4 Dec 2026)

- Files: `apps/desktop/src/core/protection-service.ts` (`SystemWatchDeps`, `onDrive`,
  `onDroppedFile`, `onStartupFile`, three toggles, status fields), `handlers.ts`, `authorize.ts`,
  `daemon.ts` (engine `RemovableWatcher`/`DropWatcher` wired, `QALAA_TEST_REMOVABLE_ROOT` test
  hook as in the classic app); tests `protection-service.test.ts`, `system-tools.test.ts`,
  `ipc-gate-windows.test.ts` (30 s budget for its PowerShell ACL read, which timed out on
  `f87ff58`'s CI at 6.6 s; assertions unchanged); `qalaa-ipc` `ProtectionStatus` (`drives`,
  `system_watch`, `auto_quarantine`), `protection.json`; `qalaa-command` `view.rs` (toggles,
  `alert_notice`), `main.rs`, `strings.rs`, `tests/ui.rs`; `docs/electron-ipc-audit.md`.
- Tests run locally: typecheck; Vitest 676 passed, 8 skipped; Electron e2e all passed; Rust gates
  clippy `-D warnings` clean, `cargo test --workspace` 121 passed.
- CI for `f87ff58`: the website-to-service test ran against the API in the `desktop` job and
  passed (8.3 s); failures were the audit step (QA-28/QA-30) and the Windows ACL test timeout above.
- Next target: CI on this commit; then the Electron removal itself.

