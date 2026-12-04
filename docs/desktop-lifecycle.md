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
