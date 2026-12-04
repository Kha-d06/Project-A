# Native desktop lifecycle

How the Qalaa background service starts, stays single, stops and is removed
without Electron. Code: `apps/desktop/src/engine/startup.ts` (files and
commands), `apps/desktop/src/core/startup-service.ts` (running them),
`apps/desktop/src/core/instance-lock.ts`, `apps/desktop/src/daemon.ts`.

## Start at login

| System | Mechanism | Where | Restart after a crash |
| --- | --- | --- | --- |
| Linux with a systemd user manager | user unit `qalaa-daemon.service` | `~/.config/systemd/user/` | yes: 5 s apart, at most 5 starts in 5 minutes; never after exit code 78 (broken install) |
| Linux without one (some containers, WSL, minimal desktops) | XDG autostart `qalaa-daemon.desktop` | `~/.config/autostart/` | no (reported as `restartsAfterCrash: false`) |
| macOS | LaunchAgent `app.qalaa.daemon` | `~/Library/LaunchAgents/` | yes, only after an unsuccessful exit, at most every 30 s |
| Windows | Task Scheduler task `\Qalaa\Background service` at this user's logon, least privilege, one instance | Task Scheduler library | Task Scheduler retries a task that fails to *start* (3 times, 1 minute apart); it doesn't watch a process that crashes later |
| Windows, where the task is refused | `HKCU\...\Run` value `QalaaBackgroundService` | registry | no |

None of these needs administrator rights. Every command runs as an argument
list (no shell). The written file is read back to report status: `current`
is false when the entry starts a different installation folder; the service
re-points such an entry at itself when it starts (`repair`), keeping it on or
off as it was. It never registers itself; the installer or the person does.

### Commands (installers and troubleshooting)

```
qalaa-daemon --startup enable       # register (or repair) and turn on
qalaa-daemon --startup enable-now   # same, and start the service now
qalaa-daemon --startup disable      # keep the entry, don't start at login
qalaa-daemon --startup remove       # uninstall: remove every entry, stop the service
qalaa-daemon --startup status       # JSON, read back from the system
```

During development, `node dist/daemon.js --startup …` does the same with the
development build.

Over qalaa-ipc: `startup.get`, and `startup.set {enabled}`. Turning it off
needs a verified caller (`authorize.ts`), like any switch that lowers
protection. In the native app: Settings, "Start Qalaa when I sign in".

## Tray icon, notifications and qalaa:// links (`qalaa-tray`)

`apps/desktop-native/crates/qalaa-tray`: a small native program (no WebView):
a tray icon with Open Qalaa, Quick scan, Protection details and Close; desktop
notifications; and the handler for `qalaa://safepay` links from the browser
extension.

- **Tray**: Windows and macOS through `tray-icon` (a winit event loop; on
  macOS a menu-bar item with no Dock icon); Linux through a StatusNotifierItem
  on the session bus (`ksni`, no GTK). GNOME shows StatusNotifierItems only
  with the AppIndicator extension; KDE, Xfce, Cinnamon, MATE and most others
  show them. The icon's colour and tooltip follow the service's Home state;
  scan actions are greyed out while the service isn't running. One tray per
  user (`tray.lock`).
- **Notifications**: the service decides (`core/notification-service.ts`):
  kinds and severities, whitelisted values only (counts, a threat's verdict,
  a port), the person's choice of all / important (default) / none
  (`notifications.set`, fewer needs a verified caller), silent mode holding all
  but critical notices, one per thing per 10 minutes, bursts over 5 a minute
  folded into one. Notices wait (up to 20) for the tray, which shows them
  through the system (org.freedesktop.Notifications, Windows toasts under
  AppUserModelID `app.qalaa.desktop`, macOS Notification Center) and reports
  what the system said: delivered, denied, unsupported or failed
  (`notifications.report`). Nothing is reported as shown before that.
- **Restarting the service**: where the system doesn't (Windows Task
  Scheduler, the Run key, XDG autostart), the tray starts an installed
  `qalaa-daemon` again after it disappears: only one it saw running, at most 3
  times in 10 minutes, 5 s / 30 s / 2 min apart.
- **qalaa:// links**: `qalaa-tray --open-url <link>` parses the link with a URL
  parser and accepts only `qalaa://safepay?url=<https address>` (one
  parameter, no user name or password, at most 4096 characters), then calls
  `safepay.launch` over qalaa-ipc with the service's token; the service checks
  the address again. The same address handed over twice within 5 seconds
  opens one browser. If the service isn't running, an installed
  `qalaa-daemon` is started and the link kept until it answers (up to 20 s).
  A refused link is shown as a notification with the reason.

### Registering the tray and the link handler

```
qalaa-daemon --integration install       # tray at login + qalaa:// handler
qalaa-daemon --integration install-now   # same, and start the tray now (macOS)
qalaa-daemon --integration remove        # uninstall
qalaa-daemon --integration status        # JSON
```

| System | Tray at login | qalaa:// links |
| --- | --- | --- |
| Linux | `~/.config/autostart/qalaa-tray.desktop` | `~/.local/share/applications/qalaa-url-handler.desktop` (`MimeType=x-scheme-handler/qalaa`), made default with `xdg-mime` |
| Windows | `HKCU\...\Run` value `QalaaTray` | `HKCU\Software\Classes\qalaa` (URL Protocol), command `"…\qalaa-tray.exe" --open-url "%1"` |
| macOS | LaunchAgent `app.qalaa.tray` | `CFBundleURLTypes` in the app bundle's Info.plist (packaging) |

Exec lines quote a path only when it needs quoting: xdg-open's generic mode
can't start a quoted program.

## Passwords saved by earlier (Electron) versions

Earlier versions kept the mailbox and backup passwords in `mail-key.bin` and
`backup-key.bin` in the data folder, encrypted with Electron's safeStorage
(Chromium OSCrypt). At start, before the mail and backup services read the
keychain, the background service moves them into the system keychain without
Electron (`engine/os-crypt.ts`, `core/legacy-secrets.ts`):

| System | Old format | Key |
| --- | --- | --- |
| Linux | `v11` AES-128-CBC / `v10` without a keyring | the app's password in the Secret Service (`application` = the app's name) / the fixed "peanuts" |
| macOS | `v10` AES-128-CBC (1003 PBKDF2 rounds) | Keychain item "Qalaa Desktop Safe Storage" (macOS asks the person before another program reads it) |
| Windows | `v10` AES-256-GCM, or a bare DPAPI blob | `Local State` → `os_crypt.encrypted_key`, unlocked with DPAPI for this user |

Rules: an existing keychain entry is never overwritten; a move counts only
when the keychain gives back exactly the same password (otherwise the write
is undone); the old file is deleted only after that; progress and plain-word
reasons are kept in `legacy-migration.json` (never a password); a start that
stopped after writing finishes the clean-up next time; an unreadable entry is
tried at most 3 starts; a keychain that isn't running yet doesn't count.
`migration.get` over qalaa-ipc reports the states.

Verified: unit tests with blobs made exactly as OSCrypt makes them, for every
platform and every failure case (`test/legacy-secrets.test.ts`); a real Linux
keyring (gnome-keyring) with the real service (`test/legacy-linux.mjs`, CI);
real DPAPI on Windows (same unit test file, CI). Not verified: an upgrade of
a machine that ran an actual earlier Electron build of Qalaa. The Secret
Service attribute and the Keychain item name follow Chromium's and
Electron's naming; if a real old install stored them differently, the entry
is reported `unreadable` with the reason and the old file is kept, so the
person can enter the password again and nothing is lost.

## Packages (no Electron)

`apps/desktop/scripts/package-native.mjs`. `stage` puts together, in
`release-native/stage/qalaa`: the background service as a Node single
executable (`qalaa-daemon`, the bundled `dist/daemon.js` injected into Node
with postject), the Rust programs (`qalaa-command`, `qalaa-tray`,
`qalaa-guardian-pet`, `qalaa-scan`, `qalaa-ipc-gate`, `qalaa-dns`), the Linux
helper scripts, the icon, and `files.json` with every file's SHA-256. Each
package is made only from that folder, and only after checking the files
still match `files.json`.

| Package | Installs to | At install | Uninstall |
| --- | --- | --- | --- |
| `.deb` | `/opt/qalaa`, menu entry, `/etc/xdg/autostart/qalaa-tray.desktop`, system qalaa:// handler | the tray's first start for each user registers that user's service (systemd user unit, or XDG autostart) and link handler, once | package files removed; a user's leftover unit or autostart entry no longer starts (`ConditionPathExists`, `TryExec`); data kept |
| portable `.tar.gz` | any folder | `./qalaa-daemon --startup enable-now`, `--integration install` (README) | `--startup remove`, `--integration remove`, delete the folder |
| Windows `Qalaa-Setup-*.exe` (NSIS, per user, no administrator rights) | `%LOCALAPPDATA%\Programs\Qalaa`, Start menu | `--startup enable-now` (logon task running `qalaa-tray --run-service`), `--integration install` (tray, qalaa://, notification identity), starts the tray | stops Qalaa, removes the task and registry entries and the files; data kept unless the box is ticked |
| macOS `Qalaa-*.dmg` with `Qalaa.app` | wherever it's copied | the tray is the bundle's program (`LSUIElement`), `CFBundleURLTypes` declares qalaa://; `--startup enable-now`, `--integration install-now` | `--integration remove`, `--startup remove`, delete the app |

On Windows the service (a console program) is started through
`qalaa-tray --run-service`, a windowed program that runs it with no console
and puts it in a job that ends with the task. Release builds of the window,
tray and pet are windowed programs too.

Signing: the staged single executable and the app are signed ad hoc on
macOS; Developer ID / Authenticode signing is done by the release workflow
with the release manager's certificates and is not part of these scripts.

## Updates

`core/native-updater.ts`, on the existing signed release manifest
(`engine/release-verify.ts`): ed25519 signature by a key pinned in the build,
unexpired, newer only (never a downgrade), the system's file listed; the file
is downloaded to a `.partial`, capped at the listed size, hashed as it
arrives and kept only if size and SHA-512 match; checked again just before
installing. Windows: the verified installer runs silently (it stops,
replaces and restarts Qalaa); the next start reports installed or failed
(`update.installed`, shown as a notification). `.deb`: the package manager.
macOS app and portable Linux: the verified file is downloaded and the
person installs it (replacing an app in place isn't automatic yet). With no
pinned key (`RELEASE_KEYS` empty until the signing ceremony) nothing is
installed; the person is pointed to the release page.

## One service per user

`daemon.lock` in the data folder is created with O_EXCL before anything else
starts. A second start (login entry plus a manual start, or two at once)
prints "Another Qalaa background service is already running." and exits 0,
so login managers don't restart it in a loop. A lock left by a crash is taken
over only after it has been moved aside atomically and its process is
confirmed gone. The lock is removed on a clean stop.

## Exit codes

| Code | Meaning | Login managers |
| --- | --- | --- |
| 0 | stopped normally, or another service already runs | not restarted |
| 1 | failed to start (for example the data folder can't be written) | restarted within the limits above |
| 78 | broken installation (qalaa-ipc-gate missing) | systemd doesn't restart; launchd throttles to every 30 s |

## Stopping

SIGTERM, SIGINT and SIGHUP (Windows sends SIGHUP to console programs at logoff
and shutdown) close the IPC listener, release the lock and exit; if closing
takes more than 5 seconds the service exits anyway.

## Logs

- Linux: `journalctl --user -u qalaa-daemon.service`
- macOS: `~/Library/Logs/Qalaa/daemon.log`
- Windows: `%APPDATA%\Qalaa Desktop\logs\daemon.log` (1 MB, then `daemon.log.1`)

The service doesn't log passwords, tokens or file contents.

## Verification

- `apps/desktop/test/startup.test.ts`: generated files read back exactly
  (paths with spaces, quotes, `%`, `$`, Arabic letters), each backend's
  commands, idempotency, repair after a move, uninstall, the lock under 12
  simultaneous starts, and two real services on one data folder.
- `apps/desktop/test/lifecycle-os.mjs`, CI job `desktop-lifecycle-os` on
  Ubuntu, macOS and Windows runners: the real systemd user manager, launchd
  and Task Scheduler.
- `apps/desktop/test/notification-service.test.ts`, `integration.test.ts`,
  `safepay.test.ts`; `qalaa-tray` unit tests (links, words in EN/AR, status,
  restart limits, lock, icon).
- `apps/desktop/test/tray-linux.mjs`, CI job `desktop-tray-linux`: on a real
  X/D-Bus session with the dunst notification server, the real service and
  the real tray: tray registered on the bus, a second tray refused, an EICAR
  scan's notice shown by dunst and reported delivered, invalid links refused,
  a valid link opening SafePay once, `xdg-open qalaa://…` reaching the tray's
  handler, and uninstall removing it all.

- `apps/desktop/test/native-updater.test.ts`: a throwaway ed25519 key signs a
  test feed; wrong key, expired, older or same version, tampered or oversized
  file, file changed before install, missing file, package installs.
- `apps/desktop/test/package-linux.sh`, `package-windows.ps1`,
  `package-macos.sh`, CI job `desktop-package` on Ubuntu, Windows and macOS
  runners: the real packages installed, started, upgraded and removed.

## Measured

`qalaa-tray` (release build, Linux, idle and connected, 60 s): 0 CPU ticks,
4.5 MB resident, 7 threads; binary 2.5 MB.
