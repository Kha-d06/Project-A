#!/bin/sh
# The macOS .dmg on a real system (CI runner): Qalaa.app copied to
# ~/Applications, the qalaa:// scheme declared by the bundle, the service from
# its LaunchAgent through qalaa-ipc-gate, a qalaa:// link opened with `open`
# reaching the tray's Apple Event handler, and removal.
# Run from apps/desktop after `package-native.mjs app`.
set -eu
dmg=$(ls release-native/Qalaa-*.dmg | head -n 1)
app="$HOME/Applications/Qalaa.app"
ok() { echo "ok - $*"; }
fail() { echo "FAILED: $*"; cat "$HOME/Library/Logs/Qalaa/daemon.log" 2>/dev/null | tail -40; exit 1; }
wait_for() {
  t=$1; what=$2; shift 2
  i=0; while [ $i -lt $((t * 2)) ]; do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 0.5; i=$((i + 1)); done
  fail "timed out waiting for $what"
}

# The README's and release notes' macOS checksum check, exactly as published.
(cd release-native && shasum -a 256 "$(basename "$dmg")" > SHA256SUMS.txt && grep "  $(basename "$dmg")$" SHA256SUMS.txt | shasum -a 256 -c) || fail "the documented checksum check"
ok "the documented macOS checksum check works"

mount=$(hdiutil attach -nobrowse -readonly "$dmg" | tail -n 1 | sed 's/.*\(\/Volumes\/.*\)$/\1/')
mkdir -p "$HOME/Applications"
rm -rf "$app"
cp -R "$mount/Qalaa.app" "$app"
hdiutil detach "$mount" >/dev/null
plutil -extract CFBundleURLTypes.0.CFBundleURLSchemes.0 raw "$app/Contents/Info.plist" | grep -qx qalaa || fail "qalaa:// declared in Info.plist"
codesign --verify --deep --strict "$app" || fail "bundle signature"
ok "Qalaa.app from the disk image: signed (ad-hoc), declares qalaa://"
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"

"$app/Contents/MacOS/qalaa-daemon" --startup enable-now >/dev/null
"$app/Contents/MacOS/qalaa-daemon" --integration install-now >/dev/null
wait_for 60 "the service to answer" node test/ipc-call.mjs home.get
ok "the packaged service (single executable behind qalaa-ipc-gate) runs from its LaunchAgent and answers"
launchctl print "gui/$(id -u)/app.qalaa.daemon" | grep -q "state = running" || fail "LaunchAgent running"

before=$(node test/ipc-call.mjs safepay.get)
open "qalaa://safepay?url=https%3A%2F%2Fexample.com%2F"
if echo "$before" | grep -q '"browsers":\[\]'; then
  ok "no supported browser here; link handoff not checked"
else
  wait_for 60 "a SafePay session from the link" sh -c "node test/ipc-call.mjs safepay.get | grep -q example.com"
  ok "open qalaa://… reached the tray's Apple Event handler, which opened SafePay"
fi

"$app/Contents/MacOS/qalaa-daemon" --integration remove >/dev/null
"$app/Contents/MacOS/qalaa-daemon" --startup remove >/dev/null
sleep 2
launchctl print "gui/$(id -u)/app.qalaa.daemon" >/dev/null 2>&1 && fail "LaunchAgent unloaded"
test ! -e "$HOME/Library/LaunchAgents/app.qalaa.daemon.plist" || fail "LaunchAgent removed"
rm -rf "$app"
ok "removed: LaunchAgents unloaded and deleted, app removed"
echo "All macOS package checks passed."
