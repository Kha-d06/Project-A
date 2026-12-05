# Electron `ipcMain` audit (Phase 3)

> **Electron was removed on 5 Dec 2026** after this audit and the native
> lifecycle (docs/desktop-lifecycle.md, docs/native-lifecycle-matrix.md). This
> file stays as the record of how each classic channel was replaced.

Every channel the classic window's main process (`apps/desktop/src/main.ts`)
handles, and what serves the same need over qalaa-ipc in the background
service (`apps/desktop/src/core/handlers.ts`). Produced on 4 Dec 2026 from the
source: 104 channels. Every qalaa-ipc method named here exists in
`handlers.ts` (checked by the script that generated the table).

"Window-only" rows are things a WebView window needs that a native window
does differently: system file dialogs (the native app takes a typed path and
checks it in the service), and revealing a file in the file manager.

The audit found four needs with no qalaa-ipc method. They were added in the
same change, with tests and native views:

- `home.silent`: silent mode (starting it needs a verified caller; ending it doesn't).
- `protection.watch_add` / `protection.watch_remove`: watched folders (verified
  caller: they are also offered to a linked account for remote scans).
- `tools.storage`: disks, their health and volumes.
- `tools.dns_lookup`, `tools.interfaces`: the network tools.

The classic `settings` channel takes many keys at once. Checked key by key
against the core services, three protection features turned out to run only
in the classic window. They now run in the background service too
(`core/protection-service.ts`, same engine watchers):

| Setting | Classic behaviour | Background service |
| --- | --- | --- |
| `scanRemovable` | Scans a drive when it is connected | `protection.removable`; drives always noted in the log, scanned through the shared scan service when on; `alert` `removable` |
| `watchSystemChanges` | Linux/macOS: watches program drop folders and startup locations, logs and alerts on new entries | `protection.system_watch`; dropped programs scanned and listed only when not clean; new startup entries logged and announced (`alert` `startup`) |
| `autoQuarantine` | Moves malicious files found by automatic scans to quarantine | `protection.auto_quarantine` (already honoured by `scan-service.ts`) |

Turning any of the three off needs a verified caller (`authorize.ts` toggles).

`clipboardTtl` has no control in the classic window either, so it is not a
parity gap.

Known differences that remain, by design:

- PDF reports: the classic window prints them from HTML. The native app saves
  HTML, CSV or JSON; there is no WebView to print with.
- Backups to verify or restore: the native app lists backups in the
  destination folder; the classic file dialog could open one from anywhere.
- The VPN tunnel file isn't revealed natively.
- Revealing a file in the file manager: the native app shows the full path.

## Outside the channels (all done before the removal)

Checked on 4 Dec 2026 against `main.ts`, `daemon.ts`, the native app and the
release workflows. These block removing Electron, because today the classic
app is the only thing that does them:

| Need | Classic app (`main.ts`) | Background service and native app today |
| --- | --- | --- |
| Starting the service | The classic app *is* the service; it starts at login | `daemon.js` needs a Node runtime and is started by hand (`node dist/daemon.js`); no installer, login item, systemd unit or LaunchAgent starts it |
| Installers | electron-builder: AppImage, deb, rpm, NSIS, dmg, zip (`release.yml`, `reproducible.yml`) | none for the service plus the native app |
| Updates | electron-updater with the signed manifest feed | `update-service.ts` checks and downloads; nothing installs a native package |
| Desktop notifications | `Notification` for detections, alerts, silent-mode-aware | native app shows alerts only while its window is open |
| Tray / staying in the background | `Tray` menu | none |
| `qalaa://safepay` links from the extension | registered protocol handler, `open-url` / `second-instance` | `safepay.launch` exists over qalaa-ipc; no handler is registered |
| Moving secrets saved by older versions | `safeStorage` → system keychain on start | not needed by fresh installs; upgrades from a classic install still need it once |
| PDF reports | prints HTML in a hidden window | HTML, CSV, JSON (by design, above) |

| Classic channel | qalaa-ipc / native equivalent |
| --- | --- |
| `status` | home.get, scan.get |
| `history` | scan.get (results), reports.history |
| `choose` | window-only: native uses path fields (scan.custom path) |
| `scan` | scan.custom |
| `quick-scan` | scan.quick |
| `quarantine-list` | quarantine.list |
| `quarantine-add` | quarantine.add |
| `quarantine-restore` | quarantine.restore |
| `quarantine-delete` | quarantine.delete |
| `update-signatures` | signatures.update |
| `full-scan` | sandbox.submit (same server upload; also runs the file in the server sandbox) |
| `settings` | settings.update, protection.*, privacy.* (each setting through its own service) |
| `account-link` | account.link |
| `account-unlink` | account.unlink |
| `update-check` | updates.check |
| `update-install` | updates.install |
| `security-check` | posture.check, listeners.get, privacy.get, protection.system |
| `exclusion-add` | scan.exclude (path field instead of a dialog) |
| `silent` | home.silent (new) |
| `startup-list` | posture.get |
| `startup-off` | posture.startup_off |
| `startup-on` | posture.startup_on |
| `junk-measure` | tools.junk |
| `junk-clean` | tools.junk_clean |
| `pick-paths` | window-only: native path field + tools.shred_check |
| `shred` | tools.shred |
| `extensions` | browsing.extensions |
| `terminal-status` | protection.get |
| `terminal-set` | protection.terminal |
| `deep-check` | scan.deep |
| `firewall-blocked` | tools.firewall |
| `firewall-block` | tools.firewall_block |
| `firewall-unblock` | tools.firewall_unblock |
| `process-check` | tools.process_check |
| `history-check` | browsing.history |
| `history-last` | browsing.get |
| `explorer-list` | monitor.processes |
| `explorer-inspect` | monitor.inspect |
| `explorer-control` | monitor.process_control |
| `reveal-path` | window-only: native shows the full path (no file-manager reveal) |
| `storage` | tools.storage (new) |
| `net-lookup` | tools.dns_lookup (new) |
| `net-interfaces` | tools.interfaces (new) |
| `network-status` | network.get |
| `network-scan` | network.scan |
| `network-trust` | network.trust |
| `network-credential-check` | network.credentials |
| `onaccess-status` | protection.get |
| `onaccess-set` | protection.onaccess |
| `utilities-space` | tools.space |
| `utilities-duplicates` | tools.duplicates |
| `utilities-apps` | tools.apps |
| `privacy-block-status` | privacy.get |
| `mail-status` | mail.get |
| `mail-connect` | mail.connect |
| `mail-disconnect` | mail.disconnect |
| `mail-check` | mail.check |
| `mail-watch` | mail.watch |
| `privacy-block-set` | privacy.lock |
| `cfa-status` | protection.get |
| `cfa-apply` | protection.cfa |
| `cfa-pick-folder` | window-only: native path field + protection.cfa |
| `ransomware-halted` | protection.get |
| `ransomware-resolve` | protection.halted |
| `posture` | posture.get |
| `integrity-state` | posture.get |
| `integrity-check` | posture.integrity_check |
| `integrity-accept` | posture.integrity_accept |
| `integrity-remove` | posture.integrity_remove |
| `integrity-add` | posture.integrity_add |
| `integrity-reset` | posture.integrity_reset |
| `telemetry-history` | monitor.history |
| `security-log` | monitor.security_log |
| `report` | reports.export (PDF stays classic-only: no WebView to print with) |
| `monitor-start` | monitor.start |
| `monitor-stop` | monitor.stop |
| `monitor-connections` | monitor.connections |
| `monitor-services` | monitor.services |
| `monitor-events` | monitor.events |
| `monitor-service-details` | monitor.service_details |
| `monitor-service-startup` | monitor.service_startup |
| `monitor-security-events` | monitor.security_events |
| `monitor-events-export` | reports.export (system_events) |
| `monitor-service-control` | monitor.service_control |
| `vpn-status` | vpn.get |
| `vpn-setup` | vpn.setup |
| `vpn-connect` | vpn.connect |
| `vpn-disconnect` | vpn.disconnect |
| `vpn-show-file` | window-only: not offered natively (the tunnel file holds a private key; connecting doesn't need it opened) |
| `vpn-guard` | vpn.get |
| `vpn-guard-set` | vpn.guard |
| `vpn-killswitch-set` | vpn.killswitch |
| `startup-acknowledge` | posture.startup_ack |
| `scan-program` | scan.custom on the program path shown by posture.get |
| `backup-add-folder` | backup.add_folder |
| `backup-remove-folder` | backup.remove_folder |
| `backup-destination` | backup.set_destination |
| `backup-password` | backup.set_password |
| `backup-run` | backup.run |
| `backup-open` | backup.verify / backup.restore (native: backups in the destination folder; the classic file dialog could open one anywhere) |
| `wifi` | protection.system |
| `updates` | protection.system |
| `add-protected-folder` | protection.folder_add |
| `add-watch-folder` | protection.watch_add (new) |
