# Manual and hardware verification (after the first `v*` release)

CI runs the packages on GitHub-hosted virtual machines
(docs/native-lifecycle-matrix.md). These checks need a person and real
computers. **None of them is done.** Mark an item done only with the date,
the machine (model, OS version) and what was seen; CI results, compilation
or mocked tests don't count.

| # | Verification item | Status |
| --- | --- | --- |
| 1 | Physical hardware testing | Pending local verification |
| 2 | Windows live desktop notifications | Pending local verification |
| 3 | macOS live desktop notifications | Pending local verification |
| 4 | Upgrade from an older Electron-based installation | Pending local verification |
| 5 | First tagged release artifact installation | Pending release |
| 6 | Cross-platform installer behaviour on physical systems | Pending local verification |

Before each check: download the files and `SHA256SUMS.txt` from
<https://github.com/Kha-d06/Project-A/releases/latest> and verify them
(README, "Verify a download"). The builds are unsigned previews: expect
SmartScreen on Windows ("More info" → "Run anyway") and Gatekeeper on macOS
(right-click → Open, or System Settings → Privacy & Security → "Open Anyway").

## 1. Physical hardware

**Environment:** at least one real computer per system: Windows 10 or 11
(x64), macOS 12+ on Apple silicon, Ubuntu 24.04 or Debian 12 (x64), with a
normal (non-administrator) user account and internet access.

**Steps and expected results:** run items 5 and 6 on each machine, then:
- Sign out and back in. Expected: the background service and the tray icon
  start by themselves; the tray tooltip shows the Home state.
- Open Qalaa from the menu. Expected: the window opens and shows Home with a
  score; no console window on Windows.
- Leave it idle for 10 minutes, then note the background service's CPU and
  memory (Task Manager, Activity Monitor, `top`). For reference, CI-container
  measurements were 4.75 % CPU and 141 MB for the service and about 4.5 MB for
  the tray (docs/desktop-lifecycle.md).

## 2. Windows live notifications

**Environment:** Windows 10/11 machine from item 1, Focus Assist / Do Not
Disturb off, notifications allowed for "Qalaa" in Settings → System →
Notifications.

**Steps:** save the EICAR test file (from eicar.org) into Downloads, or scan a
folder containing it from the Scan page. (The default notification level,
"important", shows threats; the native window has no control for the level
yet, only the `notifications.set` IPC method.)

**Expected:** a toast titled "Threat moved to quarantine", "Possible threat
found" or "Scan finished" (with a threat count) appears, attributed to **Qalaa** with its icon (AppUserModelID
`app.qalaa.desktop`), and lists no file path. Then turn notifications off for
Qalaa in Windows settings and repeat: no toast, and Qalaa reports the delivery
as denied or failed, not delivered.

## 3. macOS live notifications

**Environment:** the Mac from item 1, Focus off.

**Steps:** as for Windows. The first notification may make macOS ask whether
Qalaa may send notifications: allow it.

**Expected:** a banner from **Qalaa** in Notification Center with the same
words and no file path. With notifications disallowed for Qalaa in System
Settings → Notifications, no banner appears.

## 4. Upgrade from an Electron-based installation

**Environment:** a machine (or VM snapshot) with an earlier **Electron** build
of Qalaa Desktop installed and used: a linked mailbox password and a backup
password saved in it, some scan history and a quarantined file. Keep a copy of
the data folder first: `%APPDATA%\Qalaa Desktop` (Windows),
`~/Library/Application Support/Qalaa Desktop` (macOS),
`~/.config/Qalaa Desktop` (Linux).

**Steps:**
1. Quit the Electron app. Install the native release (item 5) over it.
2. Sign in again (or start the service).
3. Read `legacy-migration.json` in the data folder.

**Expected:**
- Scan history, quarantine and settings are all still there.
- `legacy-migration.json` shows `migrated` for `mail-password` and
  `backup-password`; the old `mail-key.bin` and `backup-key.bin` are gone.
- The passwords are in the system keychain (Windows: the service's DPAPI file;
  macOS Keychain Access, item "qalaa"; Linux `secret-tool lookup service qalaa
  account mail-password`), and mail checks and backups work without asking
  for them again.
- macOS asks once whether Qalaa may read "Qalaa Desktop Safe Storage": allow.
- If a state is `unreadable`, the old file must still be there, and the reason
  says why. Record it: the Secret Service attribute and Keychain item names are
  taken from Chromium's and Electron's conventions and were never checked
  against a real Electron install of Qalaa (docs/desktop-lifecycle.md).

## 5. First tagged release

**Environment:** the GitHub release made by `.github/workflows/release.yml`
from a `v*` tag (the tag must equal `apps/desktop/package.json`'s version;
the workflow checks this).

**Steps:** on the release page, check that every file in the README's table
is attached, plus `SHA256SUMS.txt` and the `.cdx.json` SBOMs; download
everything and run `sha256sum -c SHA256SUMS.txt`.

**Expected:** every line `OK`; the release title says "unsigned preview"; the
notes start with the Unsigned Preview notice.

## 6. Installers on physical systems

**Windows:** run `Qalaa-Setup-<version>-x64.exe` as a normal user. Expected:
no administrator prompt; installs to `%LOCALAPPDATA%\Programs\Qalaa`; Start
menu entry; tray icon; Task Scheduler → `\Qalaa\Background service` exists;
opening `qalaa://safepay?url=https%3A%2F%2Fexample.com%2F` in the browser
starts a SafePay window. Run the installer again (upgrade): still one task,
data kept. Uninstall from Settings → Apps: task, tray, `qalaa://` handler and
program folder gone; data folder kept unless the box was ticked.

**macOS:** open the `.dmg`, drag Qalaa to Applications, open it (right-click →
Open). Expected: a menu-bar icon (no Dock icon); the service runs (Activity
Monitor: `qalaa-daemon`); the `qalaa://` link above opens SafePay. Remove:
`/Applications/Qalaa.app/Contents/MacOS/qalaa-daemon --integration remove`,
`… --startup remove`, then delete the app; `~/Library/LaunchAgents/app.qalaa.*`
gone.

**Linux:** `sudo apt install ./qalaa_<version>_amd64.deb`, sign out and in.
Expected: tray icon (on GNOME only with the AppIndicator extension), `systemctl
--user status qalaa-daemon` active, the `qalaa://` link opens SafePay;
`sudo apt remove qalaa` removes the program and the leftover user unit no
longer starts. The portable `.tar.gz`: follow its README.txt.
