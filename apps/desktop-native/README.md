# Qalaa native desktop

The native replacement for the Electron interface in `apps/desktop`. No browser
engine: Rust and [Slint](https://slint.dev) (royalty-free licence; the About
page shows the "Made with Slint" credit it requires).

```
crates/qalaa-ipc       client for qalaa-ipc, the local protocol to the background service
crates/qalaa-command   the command centre window: Home, Scan, Quarantine, Protection, Security posture, Privacy,
                       Email, Browsing check, Home network, VPN,
                       Ports, Credentials, Behaviour, Brokers, About (the rest of the classic views are being ported)
crates/qalaa-guardian-pet   Qalaa Guardian, the optional desktop mascot with quick actions
```

## How it fits together

The scanning engine stays in TypeScript (`apps/desktop/src/engine`). It runs as
a headless background service, `apps/desktop/dist/daemon.js`, which serves
`apps/desktop/src/core` over a Unix socket (mode 0600) or a per-user Windows
named pipe. Clients say `hello` with a token from a file only the user can read.
While the classic Electron app runs it serves the same methods itself, so the
native window works with either; only one of them ever runs.

`crates/qalaa-ipc/tests/fixtures/home.json` is written from the TypeScript Home
model and decoded by the Rust tests, so the two sides can't drift apart.

## Run it

```
cd apps/desktop && npm run build && node dist/daemon.js   # the background service
cd apps/desktop-native && cargo run -p qalaa-command       # the window
cargo run -p qalaa-command -- --lang ar                    # Arabic, right to left
```

Linux needs `libfontconfig1-dev libxkbcommon-dev libxkbcommon-x11-dev libwayland-dev` to build.

## Checks

```
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`tests/ui.rs` drives the real interface headlessly through Slint's testing
backend and finds elements by their accessible labels, as a screen reader does.

## Qalaa Guardian

`cargo run -p qalaa-guardian-pet -- --skin cyber-owl` (also `shield-fox`,
`mini-sentinel`; `--lang ar`). It only runs when started; nothing launches it
by default.

- A frameless, always-on-top window exactly the size of the pet (plus the card
  when open), resting above the taskbar in the corner of the current monitor.
- Click-through over its transparent margins via winit's `set_cursor_hittest`:
  `WS_EX_TRANSPARENT` on Windows, `ignoresMouseEvents` on macOS, the X11 input
  shape or Wayland input region on Linux. Hidden from the Windows taskbar.
- Wayland: runs through XWayland when it's there (always-on-top works on GNOME,
  KDE and wlroots that way). Without XWayland it opens as a normal window and
  the card says so.
- Moods come from the service's events (`scan.started`, `scan.finished`,
  `threat.blocked`, `alert`) through a pure state machine (`src/mood.rs`) that
  reports its next deadline, so no timer runs while nothing is happening.
- Budget, checked in CI by `scripts/pet-budget.sh`: under 30 MB resident and
  under 1% CPU over 20 idle seconds (measured here: 14.6 MB, 0.00%).

## Not done yet

- Guardian: no native wlr-layer-shell surface yet (XWayland covers it); the
  work area is assumed (a 48 px taskbar band) rather than read from the OS; it
  doesn't yet pause for fullscreen apps; drag-to-move with edge snapping exists
  as tested geometry but isn't wired to dragging; the ask box and the VPN,
  camera/mic, SafePay and TOTP actions wait for those service methods.

- Native today: Home, Scan, Quarantine, Protection, Security posture, Privacy,
  Email, Browsing check, Home network, VPN, Ports, Credentials, Behaviour,
  Brokers, Monitor, Tools, Settings and About. Posture, Privacy, Email, Browsing check,
  the monitor and the Settings services (preferences, account link, updates,
  encrypted backups, schedules) run on the same services in both hosts
  (`apps/desktop/src/core/feature-services.ts`), so the classic window and the
  native one share their state, files and keychain entries.
- Settings in the native window: language and appearance switch at once;
  schedules, the device name and the server address are saved through
  `settings.update`, which refuses unknown keys and unusable values rather than
  dropping them. Changing the server, cloud lookups, ClamAV, automatic updates
  or remote scans, linking or unlinking the account, the backup destination and
  password, and restoring a backup all need a caller verified by
  qalaa-ipc-gate. Backup folders and the restore target are typed full paths
  (no system file dialog yet); only backups listed in the destination can be
  checked or restored, and restoring writes only into a new or empty folder.
  Unlinking and restoring are confirmed first.
- Updates: the background service only checks the release manifest and points
  to the server's download page; it never downloads or installs anything. Only
  the classic app installs, and only an update that passed the signed-manifest
  check. The scheduler (scans and backups) now runs in whichever host runs.
- Monitor in the native window (`core/monitor-service.ts`): live processor,
  memory, disk, network and GPU charts drawn as native vector paths; a
  minute-by-minute history (last hour, 24 hours, 7 days) from the local
  telemetry.db; processes, services, connections, the system log, security
  events and Qalaa's own log. Live readings run only while a client holds a
  lease (renewed every 30 s, given back when the page is left, expiring a
  minute after the last renewal). Readings the system doesn't give show "not
  available", and a list the system refuses says so instead of looking empty.
  Ending, suspending or resuming a process and changing a service are confirmed
  in the window, need a caller verified by qalaa-ipc-gate, act only on a
  process from the list that still has the same name and program, and never on
  operating-system processes or Qalaa itself; each change goes into the Qalaa
  log. Exporting events and reports moves with History & reports (View 13).
  Measured on Linux (4 cores, Xvfb software rendering): live sampling adds about
  0.6% of one core and 9 MB to the background service; the window uses about 3%
  of one core on the Monitor page and none on Home.
- Tools in the native window (`core/tools-service.ts`): junk clean-up by
  category; the file shredder, which checks a typed list first (what will be
  destroyed, what is refused) and then shreds only that list, once, within five
  minutes, with the limitation on SSDs, copy-on-write file systems and synced
  drives always shown; blocking a program in the system's own firewall
  (Windows, macOS; not offered on Linux), shown as blocked only once the
  firewall lists the rule. Shredding and firewall changes need a verified
  caller. The startup manager is on the Security posture page and the deep
  check on the Scan page.
- Also on the Tools page (`core/utilities-service.ts`): what takes up space in a
  folder, duplicate files (same contents, checked by sha256), installed
  programs with how to remove each through the system, and a check of every
  running program (its file scanned, unusual locations flagged). These only
  read: nothing is deleted, uninstalled or stopped from them.
- History & reports in the native window (`core/reports-service.ts`): the scan
  history (all, or only files with threats), and saving the security audit,
  hardware inventory, performance snapshot, scan history, Qalaa's activity log
  and the system's event log as HTML, CSV or JSON. The service writes each file
  into its own export folder (Documents/Qalaa, or "Qalaa exports" in the home
  folder), never to a path a client names and never over an earlier file.
  Before anything is written, passwords, tokens and keys in the text, and
  Qalaa's own device and IPC tokens, are replaced with "[removed]". Every
  export says it is an ordinary file, not signed and not verified evidence; the
  SHA-256 shown after saving helps notice later changes and proves nothing
  about origin. PDF stays in the classic window, which prints it from the same
  HTML.
- Scans started from the website: the background service runs the remote-scan
  agent while the computer is linked (`remote.get` reports it). It offers
  folders by id and label only, and quarantines only files it found itself
  that still have the same hash. Settings shows the last contact with the
  server and how many requests the account made. Turning remote scans on stays
  a setting that needs a verified caller.
- Before Electron can go, every classic `ipcMain` channel still has to be
  audited against `src/core` (Phase 3 in docs/native-migration-checklist.md).
- Fonts: the window asks for IBM Plex Sans and falls back to the system font;
  the font files are not bundled yet. Tabular numerals are not set yet.
- Right-to-left: alignment and the order of the main regions are mirrored by
  hand (Slint has no layout direction yet); the score ring still fills clockwise.
