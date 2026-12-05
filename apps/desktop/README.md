# Qalaa Desktop

The scanning engine and background service of Qalaa's desktop suite for
Windows, macOS and Linux. It checks files against known malware and common
attack techniques, watches your Downloads folder, keeps dangerous files in an
encrypted quarantine, and runs the protection features. It has no window of
its own: the native apps in `apps/desktop-native` (qalaa-command, qalaa-tray,
qalaa-guardian-pet) talk to it over qalaa-ipc. No Electron or browser engine.

## What it checks

| Engine | What it does | Needs |
| --- | --- | --- |
| Fingerprints | SHA-256 of every file (and every file inside ZIP archives) against recent malware from MalwareBazaar and ThreatFox. The list is downloaded from your Qalaa server every six hours (`GET /api/v1/intelligence/hash-list`); nothing about your files is sent. | A Qalaa server, for the list |
| Heuristics | Programs disguised as documents (content vs. name, double extensions, hidden text-direction characters), encoded PowerShell and download-and-run droppers, Defender tampering, PDFs that launch programs or auto-run JavaScript, Office macros, path traversal, zip bombs, password-protected archives, the EICAR test file. | Nothing |
| Containers | Looks inside ISO/IMG disk images (files fingerprinted and checked like everything else), flags Windows shortcuts (.lnk) that start PowerShell, cmd, mshta and similar, and lists 7z and RAR archives with 7-Zip when it is installed. | 7-Zip (optional, for 7z/RAR) |
| ClamAV | Used automatically when `clamdscan` or `clamscan` is installed. | ClamAV (optional) |
| Cloud lookup | Sends each file's SHA-256 (never the file) to the server, to catch samples reported since the last list update. **Off by default.** | Opt-in in Settings |
| Full server scan | Uploads one file to the Qalaa server for YARA, Office and PE analysis, and opens the report. Only when you click it, after a confirmation. | A Qalaa server |

Verdicts use the same words as the website: **Known malicious**, **Suspicious**, **No known threat** (never "safe") and **Could not scan**.

## Protection features

- **Downloads watcher.** New files in the watched folders are scanned once they stop changing. Partial downloads (`.crdownload`, `.part`, …) are skipped until the browser finishes them.
- **Automatic quarantine** of known-malicious files (on by default). Suspicious files are reported, and you can quarantine them yourself.
- **Quarantine.** Files are encrypted with AES-256-GCM (a random key per file) into the app's private folder, and the original is deleted. Restore puts the file back where it was, or next to it if the name is taken.
- **Ransomware watch** (detection only, on by default for Documents, Desktop and Pictures). Alerts when many files are renamed with extensions that ransomware uses, when many documents are rewritten with random-looking contents within a minute, or when ransom notes appear. It cannot stop encryption, so keep backups.
- **Wi-Fi check.** Warns when the current network is open or uses WEP. It reads `nmcli`, `netsh` or `system_profiler`.
- **Software updates.** Lists pending updates from `winget`, `softwareupdate` or `apt`. Installing them is left to the system's own tools.
- **Tray icon.** Watching continues after the window closes. Quit from the tray menu.
- **Appearance.** Light, dark, or the same as the system (Settings → Appearance).
- **Deeper file analysis.** Windows programs are parsed (packers, encrypted code, imports that inject into other programs, hollow them out or hook the keyboard). Programs, scripts and web files are searched for ransom notes, recovery-copy deletion, crypto miners, information stealers, reverse shells and security tampering. Office macros are decompressed and read (auto-run macros that start programs or download files). Also checked: RTF Equation Editor exploits, remote templates, Follina-style links, DDE, Excel 4.0 macro sheets, HTML smuggling, phishing attachments, scripted SVGs, OneNote droppers, and shortcuts to remote programs. Weak signals only count when several appear together.
- **More protection** (Protection screen):
  - USB drives and memory cards are scanned when connected, including `autorun.inf` files that start programs.
  - Hidden **decoy files** in protected folders raise the ransomware alarm the moment one is touched, and are checked again at start in case something changed them while the app was closed.
  - **Silent mode** (1–24 hours): no pop-ups and no scheduled scans or backups. Threats are still quarantined.
  - **Exclusions**: trusted files and folders, chosen in a system dialog, are never scanned.
- **Terminal protection** (Linux and macOS; Protection screen → Terminal protection, or `qalaa terminal on`). Commands typed in bash and zsh are checked before they run:
  - scripts piped from the internet (`curl … | sh`, `bash <(curl …)`, `eval "$(wget -qO- …)"`) are downloaded and scanned first; HTTPS scripts from named sites without warning signs run with a one-line note;
  - local scripts and programs about to run are scanned;
  - pasted commands with hidden or look-alike characters, decoded hidden commands, reverse shells, disk wipes, and SSH keys or cron jobs fed from the internet are stopped (type "yes" to run anyway);
  - switching off the firewall or SELinux/AppArmor, wiping history, and pip/npm package names one letter away from popular ones get a warning;
  - files saved with `curl -o`/`-O` or `wget` are scanned when the command finishes.

  It also adds `qalaa scan <path>` and `qalaa check "<command>"`. The command runs on the app's own runtime, so there is nothing else to install.
- **System watch** (Linux and macOS): programs that appear in `/tmp`, `/var/tmp`, `/dev/shm`, `~/.local/bin` and `~/bin` are scanned at once (known threats are quarantined), and new autostart entries, systemd user units and launch agents are reported as they appear.
- **Linux hardening**: the security posture includes kernel settings (ptrace restriction, pointer hiding, address randomisation, protected links, `dmesg` and BPF restrictions, each with the line to fix it). The deep check compares core programs (`ls`, `ps`, `ss`, `ssh`, `sudo`, `login`…) with their packages' checksums, using `dpkg --verify` or `rpm -V`.
- **Tools** screen:
  - **Startup manager**: switch programs off at startup and back on. It uses Windows' own StartupApproved switch (as Task Manager does), a user override of the Linux autostart entry, `systemctl --user disable`, or parks a macOS launch agent. Entries that need administrator rights are left to the system's tools.
  - **Deep check**: scheduled tasks and cron jobs, WMI event subscriptions, debugger hijacks of accessibility tools, Winlogon shell changes, macOS login hooks, `/etc/ld.so.preload`, and processes or kernel modules hidden from the system's own lists (Linux).
  - **Browser extensions**: Chrome, Edge, Brave, Chromium and Firefox extensions, with their permissions in plain words. Sideloaded ones and ones that can read every site are marked for review. Read-only.
  - **Junk cleanup**: temporary files, browser and application caches, thumbnails, crash reports and the trash, measured first. Recent files are left alone and links are never followed.
  - **File shredder**: overwrites, renames and deletes files chosen in a system dialog. It refuses system folders, Qalaa's own data and the home folder itself. On SSDs, copies can survive inside the drive.
  - **Block a program from the internet** (Windows firewall rules, or the macOS application firewall; the system asks for administrator approval). Not available on Linux.
- **Security centre.** One screen that checks:
  - **Firewall**: whether it is on (`netsh`, `socketfilterfw`, `firewall-cmd` or `ufw`), and how to turn it on if not. Reports "could not be read" rather than guessing when the tool needs administrator rights.
  - **Programs accepting connections**: which ports are reachable from the network and by which program. Services that are often attacked when exposed (SMB, Remote Desktop, VNC, Telnet, FTP, databases, the Docker API) are flagged. On Linux it reads `/proc/net/tcp` directly; on Windows `netstat` and `tasklist`; on macOS `lsof`.
  - **Programs that start automatically**: registry Run keys and Startup folders, launch agents and daemons, autostart entries and systemd user services. It flags common malware tricks (encoded PowerShell, scripts from temp or Downloads folders, `curl … | sh`, `mshta`/`rundll32` running scripts) and points out entries that are new since you last reviewed the list. Any listed program can be scanned in one click.
  - **Camera and microphone**: optional notifications when an app starts using them (Windows: the system's own usage record; Linux: `/dev/video*` and PipeWire/PulseAudio). macOS does not let other apps see this; it shows its own indicator dots.
  - **Security posture score** (0–100): hardening checks in the spirit of the CIS benchmarks, each with how to fix it. Every system: firewall, disk encryption, pending updates, risky open ports, suspicious startup entries. Windows: Defender real-time protection and signatures, UAC, unquoted service paths, the Guest account, Remote Desktop. macOS: Gatekeeper, System Integrity Protection, automatic updates. Linux: AppArmor/SELinux, SSH root and password sign-in, automatic updates, world-writable folders in `PATH`. Checks that cannot be read count as unknown and do not lower the score.
  - **File integrity monitoring**: SHA-256 baselines of files attackers like to change (hosts file, SSH `authorized_keys` and config, shell start-up files, `sudoers`, `/etc/passwd`, `ld.so.preload`, crontab, PowerShell profiles), watched in real time and re-checked every 10 minutes. A change raises a notification until you accept it; you can add or remove files.
  - **Reports**: hardware inventory, security audit and performance snapshot as JSON, CSV, HTML or PDF, made on the computer. CSV cells that start with a formula character are neutralised; the HTML has no scripts.
- **Monitor.** Besides live CPU, memory, graphics, disk and network:
  - **Processes**: every program as a tree of which started which, with memory, threads and open handles. Inspect shows the file path (open its folder), command line, SHA-256 and who signed it (Authenticode, `codesign`, or the Linux package that installed it). Suspend, resume or end a program after confirming (not system processes or Qalaa itself; suspending is not offered on Windows).
  - **Storage**: each disk's type (SSD/HDD/NVMe), model and SMART health where the system reports it (`Get-PhysicalDisk`, `diskutil`, `smartctl` on Linux when installed), and space per volume.
  - **Network tools**: DNS lookup (A, AAAA, MX, TXT, reverse) that also says what kind of address it is (this computer, local network, carrier, public…), and per-interface traffic and error counters.
  - **Services**: details (account, command, dependencies) and start-up type, which you can switch on or off with the system's administrator prompt.
  - **System and security logs**: filter by level, switch to sign-in and privilege events (Linux auth log, macOS unified log, the Windows Security log when run as administrator), and export to CSV or JSON.
  - **History**: a sample every minute is kept for 7 days in a local SQLite database (Node's built-in `node:sqlite`), charted over 1 hour, 24 hours or 7 days, with a log of security activity (file changes, posture checks, programs ended, services changed) kept 90 days.
- **Scheduled scans**, daily or weekly, quick (watched folders) or full (home folder). A computer that was off at the time catches up once when it starts. The schedule counts from the first run, so there is no scan straight after installation.
- **Encrypted backup** of chosen folders into one `.sbk` file, saved on a USB drive or in a folder that OneDrive, iCloud Drive, Google Drive or Dropbox syncs. It can run on a schedule and keeps the newest N backups.
  - Every 1 MiB record is encrypted with AES-256-GCM. The key comes from your password through scrypt (N=2¹⁵), and each record's sequence number is authenticated, so records cannot be reordered, removed or swapped. A closing record detects a cut-off file. File names are encrypted too.
  - The password is kept in the system keychain (Secret Service, Keychain, DPAPI), or only in memory where there is none. Without it nobody can open the backup, including Qalaa.
  - **Check** reads and authenticates the whole file. **Restore** writes only into a new or empty folder, rejects unsafe paths, and does not follow symbolic links when backing up.
- **Qalaa account and remote scans.** In Settings, type the code from the website's Dashboard → Devices page to link this computer. The website then shows its protection status. If you also turn on **Allow scans from my Qalaa account** (off by default), you can start a quick scan (watched folders), a full scan (your home folder) or a scan of one offered folder from another device, quarantine what a scan found, and update the fingerprint list. The app offers folders by name only, refuses any folder it did not offer, checks a file's fingerprint again before quarantining it, and reports names, verdicts and fingerprints, never contents or full paths. Removing the device on the website signs the app out.

## What it does not do

It is not a replacement for Microsoft Defender, XProtect or your distribution's security tools:

- it shows and controls running programs but does not block them in real time or scan their memory;
- it cannot stop a browser from writing a file (it scans right after);
- it has no kernel driver;
- its fingerprint list covers recently reported samples, not all malware ever seen.

Keep your operating system's built-in protection on.

## Security of the app itself

- **Window.** The window loads only the bundled local page, with context isolation, the Chromium sandbox and no Node.js. Navigation, new windows and all permission requests are refused, and a strict CSP is set.
- **Main process.** The page reaches it only through the functions in `src/preload.ts`, and every argument is validated there (settings through an allow-list).
- **Files.** Files are only read: never opened with their own program, never executed, never extracted to disk. ZIP members are inflated in memory with size limits.
- **ClamAV** runs through `execFile`, with no shell.
- **Device token.** The account link stores a device token (`sdv_…`) in `account.json` in the app's data folder, readable only by you. The server keeps only a digest of it. It can heartbeat, fetch commands for this device and report their results; it cannot reach the rest of the account.

## Develop

```bash
npm install
npm run typecheck && npm test            # engine and service tests
npm run build && node dist/daemon.js     # run the background service
node dist/daemon.js --cli scan <file>    # the qalaa terminal command
```

Point it at a server in Settings (native app) or with `SENTINEL_SERVER`. Data lives in the OS app-data folder; set `QALAA_DATA_DIR` to use another.

## Packages and updates

`scripts/package-native.mjs` (docs/desktop-lifecycle.md): the service as a Node
single executable plus the Rust programs, packaged as a `.deb` and a portable
`.tar.gz` (Linux), a per-user installer (Windows) and `Qalaa.app` in a `.dmg`
(macOS). The **Release** workflow builds them on the matching systems when a
`v*` tag is pushed.

**Linux:** the AppImage runs on any 64-bit distribution and updates itself. The
.deb (Debian, Ubuntu, Mint) and .rpm (Fedora, openSUSE, RHEL) install a menu entry
and icon and recommend ClamAV and 7-Zip. Their updates come through the package
manager, so the app only says when a new version exists. All Linux-specific checks
work: ufw/firewalld firewall state, listening ports from `/proc/net/tcp`, autostart
entries and systemd user services, camera use from `/dev/video*` and microphone use
through PipeWire/PulseAudio, Wi-Fi via NetworkManager, and updates via `apt`.

**Updates** come only from your own Qalaa server (`<server>/downloads/desktop/`):
a signed release manifest (ed25519, a key pinned in the build), then the file's
size and SHA-512 (`src/core/native-updater.ts`). Without a pinned key nothing is
installed automatically.

## Signing

Distributing the packages without security warnings needs the operator's own
certificates (Windows Authenticode, Apple Developer ID with notarisation); the
release workflow uses them when they are configured (docs/code-signing.md).
None are configured in this repository yet.
