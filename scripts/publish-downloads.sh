#!/usr/bin/env bash
# Copy release files (from a GitHub release or local builds) into ./downloads,
# which Caddy serves at <site>/downloads/. The desktop app checks
# downloads/desktop/release-manifest.json (and its .sig) for updates; the
# website's Download page lists the packages that manifest names.
#
#   ./scripts/publish-downloads.sh ~/Downloads/sentinel-release
set -euo pipefail
cd "$(dirname "$0")/.."
src="${1:?Usage: $0 <folder with release files>}"
mkdir -p downloads/desktop downloads/android

shopt -s nullglob
copied=0
# release-manifest.json(.sig): the offline signature the desktop app checks before installing (docs/update-signing.md).
for file in "$src"/*.{deb,tar.gz,exe,dmg,zip} "$src"/release-manifest.json "$src"/release-manifest.json.sig "$src"/SHA256SUMS.txt; do
  [ -e "$file" ] || continue
  cp -f "$file" downloads/desktop/ && copied=$((copied + 1))
done

apk=""
for file in "$src"/*.apk; do apk="$file"; done
if [ -n "$apk" ]; then
  name="$(basename "$apk")"
  cp -f "$apk" "downloads/android/$name"
  sha="$(sha256sum "$apk" | cut -d' ' -f1)"
  version="$(echo "$name" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  printf '{"version": "%s", "file": "%s", "sha256": "%s"}\n' "${version:-unknown}" "$name" "$sha" > downloads/android/latest.json
  copied=$((copied + 1))
fi

echo "Published $copied file(s) to downloads/. They are live at <your site>/downloads/ (no restart needed)."
