#!/usr/bin/env bash
# Builds every part whose output should be byte-for-byte reproducible, from one
# checkout, into <out>. Run it twice from two separate checkouts of the same
# commit and compare the results with compare.py (docs/reproducible-builds.md).
#
#   build-all.sh <checkout> <out> [js|rust|linux-packages|all]
#
# Inputs that would otherwise vary are fixed:
#   SOURCE_DATE_EPOCH  the commit time, for archive timestamps
#   FILTER_LIST_DIR    the extension's EasyList/EasyPrivacy files (downloaded once, outside)
#   RUSTFLAGS          the checkout path and home folder remapped out of the binaries
# No signing key is used or needed: signatures are added after this, offline.
set -euo pipefail
src="$(cd "${1:?checkout}" && pwd)"
out="$(mkdir -p "${2:?out}" && cd "$2" && pwd)"
what="${3:-all}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git -C "$src" log -1 --format=%ct)}"
export TZ=UTC LC_ALL=C
# The bundles don't need the Electron runtime itself.
export ELECTRON_SKIP_BINARY_DOWNLOAD=1

# Runs a step quietly, but shows the end of its output if it fails.
step() {
  local name="$1"; shift
  local log; log="$(mktemp)"
  if ! "$@" >"$log" 2>&1; then
    echo "Step failed: $name" >&2
    tail -n 80 "$log" >&2
    rm -f "$log"
    return 1
  fi
  rm -f "$log"
}

if [ "$what" = js ] || [ "$what" = all ]; then
  : "${FILTER_LIST_DIR:?set FILTER_LIST_DIR to the downloaded filter lists}"
  (cd "$src/apps/extension" && npm ci --no-audit --no-fund >/dev/null && NODE_ENV=production npm run build >/dev/null && NODE_ENV=production npm run build:firefox >/dev/null)
  mkdir -p "$out/extension" && cp -r "$src/apps/extension/dist/." "$out/extension/"
  (cd "$src/apps/desktop" && npm ci --no-audit --no-fund >/dev/null && NODE_ENV=production npm run build >/dev/null)
  mkdir -p "$out/desktop-dist" && cp -r "$src/apps/desktop/dist/." "$out/desktop-dist/"
  (cd "$src/apps/thunderbird" && npm run pack >/dev/null)
  mkdir -p "$out/thunderbird" && cp "$src"/apps/thunderbird/dist/*.xpi "$out/thunderbird/"
fi

if [ "$what" = rust ] || [ "$what" = all ]; then
  export CARGO_INCREMENTAL=0
  export RUSTFLAGS="--remap-path-prefix=$src=/qalaa --remap-path-prefix=$out=/out --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo -C link-arg=-Wl,--build-id=none"
  (cd "$src/apps/desktop-native" && cargo build --release --locked -p qalaa-scan -p qalaa-dns -p qalaa-ipc-gate --target-dir "$out/.target" >/dev/null 2>&1)
  mkdir -p "$out/native"
  cp "$out/.target/release/qalaa-scan" "$out/.target/release/qalaa-dns" "$out/.target/release/qalaa-ipc-gate" "$out/native/"
  rm -rf "$out/.target"
fi

# The .deb and AppImage installers, with the gate bundled as in a release.
# electron-builder takes the archive timestamps from SOURCE_DATE_EPOCH, and
# scripts/after-pack.cjs fixes file modes and times. For the AppImage,
# scripts/appimage-toolset.sh swaps electron-builder's mksquashfs 4.3 for the
# system's squashfs-tools (4.4 or later) with fixed times. Not covered
# (docs/reproducible-builds.md): .rpm, and the Windows and macOS installers.
if [ "$what" = linux-packages ]; then
  export CARGO_INCREMENTAL=0
  export RUSTFLAGS="--remap-path-prefix=$src=/qalaa --remap-path-prefix=$out=/out --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo -C link-arg=-Wl,--build-id=none"
  step "build qalaa-ipc-gate" bash -c "cd '$src/apps/desktop-native' && cargo build --release --locked -p qalaa-ipc-gate --target-dir '$out/.target'"
  mkdir -p "$src/apps/desktop/native-bin" && cp "$out/.target/release/qalaa-ipc-gate" "$src/apps/desktop/native-bin/"
  rm -rf "$out/.target"
  unset ELECTRON_SKIP_BINARY_DOWNLOAD
  step "npm ci and build" bash -c "cd '$src/apps/desktop' && npm ci --no-audit --no-fund && NODE_ENV=production npm run build"
  step "fetch the AppImage toolset" bash -c "cd '$src/apps/desktop' && node scripts/appimage-toolset-source.cjs '$out/.toolset-path'"
  toolset_src="$(cat "$out/.toolset-path")" && rm -f "$out/.toolset-path"
  APPIMAGE_TOOLS_PATH="$(bash "$src/apps/desktop/scripts/appimage-toolset.sh" "$toolset_src" "$out/.appimage-tools")"
  export APPIMAGE_TOOLS_PATH
  step "electron-builder" bash -c "cd '$src/apps/desktop' && npx electron-builder --linux deb AppImage --publish never -c.directories.output='$out/.pkg'"
  mkdir -p "$out/linux-packages"
  cp "$out"/.pkg/*.deb "$out"/.pkg/*.AppImage "$out/linux-packages/"
  rm -rf "$out/.appimage-tools"
  rm -rf "$out/.pkg"
fi
echo "Built $what from $src into $out (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
