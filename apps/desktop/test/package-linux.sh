#!/bin/sh
# The Linux .deb on a real system (CI runner): install, first login, the
# service from its systemd user unit through qalaa-ipc-gate, qalaa:// links,
# upgrade, uninstall. Run from apps/desktop after `package-native.mjs deb`,
# inside `xvfb-run -a dbus-run-session --`, as a user with sudo.
set -eu
deb=$(ls release-native/qalaa_*.deb | head -n 1)
ok() { echo "ok - $*"; }
fail() { echo "FAILED: $*"; journalctl --user -u qalaa-daemon.service --no-pager -n 40 || true; exit 1; }
wait_for() { # seconds, description, command...
  t=$1; what=$2; shift 2
  i=0; while [ $i -lt $((t * 2)) ]; do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.5; i=$((i + 1)); done
  fail "timed out waiting for $what"
}

sudo apt-get install -y "./$deb" >/dev/null
test -x /opt/qalaa/qalaa-daemon && test -x /opt/qalaa/qalaa-ipc-gate && test -x /opt/qalaa/qalaa-tray || fail "files installed"
test -f /etc/xdg/autostart/qalaa-tray.desktop && test -f /usr/share/applications/qalaa-url-handler.desktop || fail "desktop entries installed"
ok "installed $deb into /opt/qalaa with the menu entry, tray autostart and link handler"

# First login: the session starts the tray (XDG autostart); its first start registers the service.
/opt/qalaa/qalaa-tray &
tray=$!
wait_for 60 "the service to run from its systemd user unit" systemctl --user is-active --quiet qalaa-daemon.service
status=$(/opt/qalaa/qalaa-daemon --startup status)
echo "$status" | grep -q '"mechanism": "systemd-user"' && echo "$status" | grep -q '"current": true' && echo "$status" | grep -q '"enabled": true' || fail "startup status: $status"
ok "first start of the tray registered and started the service (systemd user unit, enabled, current)"
wait_for 30 "the service to answer" node test/ipc-call.mjs home.get
node test/ipc-call.mjs updates.get | grep -q '"installs":false' || fail "a .deb install updates through the package manager"
ok "the packaged service (single executable behind qalaa-ipc-gate) answers over qalaa-ipc"
test "$(xdg-mime query default x-scheme-handler/qalaa)" = "qalaa-url-handler.desktop" || fail "qalaa:// handler"
ok "qalaa:// opens with qalaa-url-handler.desktop"
pid=$(systemctl --user show -p MainPID --value qalaa-daemon.service)
kill -9 "$pid"
wait_for 60 "systemd to restart the service" sh -c "test \"\$(systemctl --user show -p MainPID --value qalaa-daemon.service)\" != \"$pid\" && systemctl --user is-active --quiet qalaa-daemon.service"
ok "after SIGKILL systemd started the packaged service again"

# Upgrade: the same package again (files replaced while the service runs).
sudo apt-get install --reinstall -y "./$deb" >/dev/null
systemctl --user restart qalaa-daemon.service
wait_for 30 "the service after the upgrade" node test/ipc-call.mjs home.get
ok "reinstalled over the running copy; the service runs again after a restart"

kill "$tray" 2>/dev/null || true
sudo apt-get remove -y qalaa >/dev/null
test ! -e /opt/qalaa/qalaa-daemon || fail "program files removed"
systemctl --user stop qalaa-daemon.service || true
systemctl --user start qalaa-daemon.service || true
sleep 1
systemctl --user is-active --quiet qalaa-daemon.service && fail "a leftover unit still starts after uninstall"
systemctl --user show -p ConditionResult --value qalaa-daemon.service | grep -q no || fail "ConditionPathExists should stop the leftover unit"
test -d "${XDG_CONFIG_HOME:-$HOME/.config}/Qalaa Desktop" || fail "the person's data stays"
ok "uninstalled: program gone, the leftover user unit doesn't start (ConditionPathExists), data kept"
/bin/true
echo "All Linux package checks passed."
