# Native lifecycle verification matrix

What was checked for each system, and how. "CI (real OS)" means the step ran
on a GitHub-hosted virtual machine of that system with its real services
(systemd, launchd, Task Scheduler, D-Bus, LaunchServices, the registry), not a
mock. No row here was run on physical hardware; "hardware" stays pending
until someone runs `test/package-*.{sh,ps1}` on a real machine.

Legend: **CI** = verified on that OS in CI (job named); **unit** = unit or
integration tests with fakes only; **local** = run in the development
container (Linux, no systemd user manager); **—** = not applicable;
**pending** = not verified.

| # | Scenario | Linux | Windows | macOS |
| --- | --- | --- | --- | --- |
| 1 | Fresh installation | CI `desktop-package`: `.deb` via apt | CI `desktop-package`: per-user installer, silent | CI `desktop-package`: `.dmg` → `~/Applications/Qalaa.app` |
| 2 | First login, service starts by itself | CI: the tray's first start registers and starts the systemd user unit; `desktop-lifecycle-os`: registration through the real systemd user manager | CI `desktop-lifecycle-os` and `desktop-package`: Task Scheduler logon task running the windowless launcher; the packaged service answers | CI `desktop-lifecycle-os`, `desktop-package`: LaunchAgent |
| 3 | Restart after unexpected termination | CI: SIGKILL → systemd restarts (development build and packaged service) | the tray restarts the service (unit tests of the limits); Task Scheduler itself doesn't — not verified on Windows | CI `desktop-lifecycle-os`: SIGKILL → launchd restarts |
| 4 | Duplicate start prevented | CI `desktop-lifecycle-os`, unit (12 simultaneous starts) | CI `desktop-lifecycle-os` | CI `desktop-lifecycle-os` |
| 5 | Notification delivered | CI `desktop-tray-linux`: a real scan's notice shown by dunst over D-Bus and reported "delivered" | compiles (CI); delivery not verified | compiles (CI); delivery not verified |
| 6 | Tray starts and stops | CI `desktop-tray-linux`: StatusNotifierItem on the session bus, second tray refused | CI `desktop-package`: tray running after install | compiles; the tray runs as the bundle's program in `desktop-package` (link handled) |
| 7 | Window closed, service keeps running | the service is a separate process started by systemd/launchd/Task Scheduler, never by the window (all lifecycle jobs ran with no window) | same | same |
| 8 | Valid SafePay link, app running | CI `desktop-tray-linux`: SafePay session opened in the runner's browser, host only | CI `desktop-package`: registry command and notification identity registered; a link opened through it: not checked | CI `desktop-package`: `open qalaa://…` → Apple Event → SafePay session |
| 9 | Valid SafePay link, app not running | CI `desktop-tray-linux`: `xdg-open` started the handler, which reached the running service; starting a stopped service from the handler: unit only | not checked | CI `desktop-package` (tray running from its LaunchAgent; a cold start of the bundle by LaunchServices: not separately verified) |
| 10 | Invalid and unauthorised links | CI `desktop-tray-linux` + unit (20 refused forms); the service checks again | unit | unit |
| 11 | Legacy keychain migration | CI `desktop-tray-linux`: real gnome-keyring, real service | CI `desktop-windows-gate`: real DPAPI | unit only (Keychain prompt can't be answered in CI) |
| 12 | Upgrade over an existing installation | CI `desktop-package`: reinstall over the running copy | CI `desktop-package`: installer over the running copy, one task afterwards | not checked (a new copy replaces the app) |
| 13 | Valid signed update accepted | unit (throwaway key) | unit | unit |
| 14 | Modified or wrongly signed update rejected | unit (wrong key, tampered, oversized, expired, downgrade, changed before install) | unit | unit |
| 15 | Clean uninstall | CI `desktop-package`: `apt remove`, data kept | CI `desktop-package`: silent uninstall, processes stopped, data kept | CI `desktop-package`: `--startup/--integration remove`, app deleted |
| 16 | Login and link registration gone after uninstall | CI: leftover user unit doesn't start (ConditionPathExists) | CI: task and registry keys gone | CI: LaunchAgents unloaded and deleted |

Not verified anywhere yet:

- Physical hardware on any system.
- Windows and macOS notification delivery (the API calls compile and run;
  that a toast or banner was actually shown is not observed in CI).
- An upgrade from an install made by an earlier **Electron** build of Qalaa.
- Signed releases: there is no pinned release key and no Authenticode or
  Developer ID certificate yet, so update installation from a real release
  and Gatekeeper/SmartScreen behaviour can't be checked.
- macOS automatic replacement of the app by the updater (not implemented: the
  verified file is downloaded and the person installs it).
