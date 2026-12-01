/**
 * electron-builder afterPack hook: runs on the unpacked app before any
 * installer (.deb, .rpm, AppImage, NSIS, dmg) is made from it.
 *
 * 1. Permissions. electron-builder unpacks Electron ignoring the umask, which
 *    left Chromium's files and the main executable world-writable (0666/0777)
 *    in the .deb, .rpm and AppImage: any local user could have replaced a
 *    library or the program that others run. Here: directories 0755,
 *    executables 0755, everything else 0644. (The .deb's postinst still makes
 *    chrome-sandbox setuid where user namespaces are missing.)
 * 2. Timestamps. With SOURCE_DATE_EPOCH set, every file gets that time, so the
 *    AppImage's squashfs and the archives don't record when they were built.
 *
 * Symbolic links are left alone. Windows ignores the mode bits.
 */
const { lstatSync, readdirSync, chmodSync, lutimesSync } = require("node:fs");
const { join } = require("node:path");

function normalise(root, epoch) {
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name);
      const info = lstatSync(path);
      if (info.isSymbolicLink()) {
        if (epoch !== null) lutimesSync(path, epoch, epoch);
        continue;
      }
      if (info.isDirectory()) {
        chmodSync(path, 0o755);
        walk(path);
      } else if (info.isFile()) {
        chmodSync(path, info.mode & 0o111 ? 0o755 : 0o644);
      }
      if (epoch !== null) lutimesSync(path, epoch, epoch);
    }
  };
  walk(root);
  chmodSync(root, 0o755);
  if (epoch !== null) lutimesSync(root, epoch, epoch);
}

function epochFromEnv(env = process.env) {
  const value = env.SOURCE_DATE_EPOCH;
  return value && /^\d+$/.test(value) ? Number(value) : null;
}

module.exports = async function afterPack(context) {
  if (context.electronPlatformName === "win32") return;
  normalise(context.appOutDir, epochFromEnv());
};
module.exports.normalise = normalise;
module.exports.epochFromEnv = epochFromEnv;
