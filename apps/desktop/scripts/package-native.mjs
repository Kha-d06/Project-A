/**
 * Packages the native Qalaa desktop suite: no Electron, no browser engine.
 *
 *   node scripts/package-native.mjs stage    --cargo <target/release> [--out release-native]
 *   node scripts/package-native.mjs deb      (Linux, after stage)
 *   node scripts/package-native.mjs tar      (Linux portable, after stage)
 *   node scripts/package-native.mjs nsis     (Windows per-user installer, after stage; needs makensis)
 *   node scripts/package-native.mjs app      (macOS Qalaa.app and its .zip, after stage)
 *   node scripts/package-native.mjs dmg      (macOS .dmg, after app and, at release, notarisation)
 *
 * "stage" makes <out>/stage/qalaa: the background service as a Node single
 * executable (qalaa-daemon), the Rust programs from the cargo target folder
 * (qalaa-command, qalaa-tray, qalaa-guardian-pet, qalaa-scan, qalaa-ipc-gate,
 * qalaa-dns), the Linux helper scripts, and files.json with each file's
 * SHA-256. The packages are made only from that folder. Run `npm run build`
 * first.
 *
 * Signing, only when the release workflow provides a certificate (nothing here
 * holds a key; secrets come in through the environment and are never printed):
 *   QALAA_WIN_PFX, QALAA_WIN_PFX_PASSWORD   Authenticode: every .exe at stage, then the installer
 *   QALAA_MAC_IDENTITY                      Developer ID: every program at stage, then the app,
 *                                           with the hardened runtime and build/entitlements.mac.plist
 * Without them: ad-hoc signatures on macOS (needed to run), none on Windows.
 */
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const VERSION = pkg.version;
const args = process.argv.slice(2);
const command = args[0];
const option = (name, fallback) => {
  const at = args.indexOf(`--${name}`);
  return at >= 0 ? args[at + 1] : fallback;
};
const out = resolve(option("out", join(root, "release-native")));
const stage = join(out, "stage", "qalaa");
const exe = process.platform === "win32" ? ".exe" : "";
const arch = process.arch === "x64" ? "x86_64" : process.arch === "arm64" ? "aarch64" : process.arch;
const debArch = process.arch === "x64" ? "amd64" : process.arch === "arm64" ? "arm64" : process.arch;
export const RUST_PROGRAMS = ["qalaa-command", "qalaa-tray", "qalaa-guardian-pet", "qalaa-scan", "qalaa-ipc-gate", "qalaa-dns"];

const WIN_PFX = process.env.QALAA_WIN_PFX;
const MAC_IDENTITY = process.env.QALAA_MAC_IDENTITY;

/** Authenticode-signs a Windows file with the release certificate, when there is one. */
function signWindows(file) {
  if (!WIN_PFX) return;
  run(option("signtool", "signtool"), ["sign", "/f", WIN_PFX, "/p", process.env.QALAA_WIN_PFX_PASSWORD ?? "", "/fd", "sha256", "/tr", "http://timestamp.digicert.com", "/td", "sha256", file], { stdio: ["ignore", "inherit", "inherit"] });
}

/** Signs a macOS program or bundle: Developer ID with the hardened runtime, or ad hoc. */
function signMac(file) {
  if (MAC_IDENTITY) {
    run("codesign", ["--force", "--options", "runtime", "--timestamp", "--entitlements", join(root, "build", "entitlements.mac.plist"), "--sign", MAC_IDENTITY, file]);
  } else {
    run("codesign", ["--force", "--sign", "-", file]);
  }
}

function run(cmd, cmdArgs, options = {}) {
  execFileSync(cmd, cmdArgs, { stdio: "inherit", ...options });
}
const sha256 = (file) => createHash("sha256").update(readFileSync(file)).digest("hex");

function stageAll() {
  const cargo = resolve(option("cargo", join(root, "..", "desktop-native", "target", "release")));
  if (!existsSync(join(root, "dist", "daemon.js"))) throw new Error("Run `npm run build` first.");
  rmSync(join(out, "stage"), { recursive: true, force: true });
  mkdirSync(stage, { recursive: true });

  // The background service as a single executable: this Node with the bundle injected.
  const work = join(out, "sea");
  rmSync(work, { recursive: true, force: true });
  mkdirSync(work, { recursive: true });
  const config = join(work, "sea-config.json");
  // The blob records the main script's path as given: a fixed relative name, run from the work
  // folder, keeps the build folder out of the executable (two checkouts give the same bytes).
  copyFileSync(join(root, "dist", "daemon.js"), join(work, "daemon.js"));
  writeFileSync(config, JSON.stringify({ main: "daemon.js", output: "sea-prep.blob", disableExperimentalSEAWarning: true, useCodeCache: false }));
  run(process.execPath, ["--experimental-sea-config", "sea-config.json"], { cwd: work });
  const daemon = join(stage, `qalaa-daemon${exe}`);
  copyFileSync(process.execPath, daemon);
  chmodSync(daemon, 0o755);
  if (process.platform === "darwin") run("codesign", ["--remove-signature", daemon]);
  const postject = join(root, "node_modules", "postject", "dist", "cli.js");
  run(process.execPath, [
    postject,
    daemon,
    "NODE_SEA_BLOB",
    join(work, "sea-prep.blob"),
    "--sentinel-fuse",
    "NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2",
    ...(process.platform === "darwin" ? ["--macho-segment-name", "NODE_SEA"] : []),
  ]);

  for (const name of RUST_PROGRAMS) {
    const from = join(cargo, `${name}${exe}`);
    if (!existsSync(from)) throw new Error(`${from} is missing: build it with cargo build --release --locked -p ${name}`);
    copyFileSync(from, join(stage, `${name}${exe}`));
    chmodSync(join(stage, `${name}${exe}`), 0o755);
  }
  for (const helper of ["onaccessd.py", "procwatchd.py"]) copyFileSync(join(root, "dist", helper), join(stage, helper));
  // Signed before hashing, so files.json lists the signed programs.
  for (const name of ["qalaa-daemon", ...RUST_PROGRAMS]) {
    if (process.platform === "win32") signWindows(join(stage, `${name}.exe`));
    if (process.platform === "darwin") signMac(join(stage, name));
  }
  copyFileSync(join(root, "build", "icon.png"), join(stage, "qalaa.png"));

  const files = Object.fromEntries(
    readdirSync(stage)
      .filter((f) => f !== "files.json")
      .sort()
      .map((f) => [f, { sha256: sha256(join(stage, f)), size: statSync(join(stage, f)).size }]),
  );
  writeFileSync(join(stage, "files.json"), `${JSON.stringify({ product: "qalaa-desktop", version: VERSION, platform: process.platform, arch, files }, null, 2)}\n`);
  console.log(`Staged ${Object.keys(files).length} files in ${stage}`);
}

function needStage() {
  if (!existsSync(join(stage, "files.json"))) throw new Error("Run the stage step first.");
  // The staged files must still be the ones listed: packages are made only from them.
  const listed = JSON.parse(readFileSync(join(stage, "files.json"), "utf8")).files;
  for (const [name, { sha256: want }] of Object.entries(listed)) {
    if (sha256(join(stage, name)) !== want) throw new Error(`${name} changed after staging.`);
  }
  return listed;
}

/** Linux .deb: /opt/qalaa, menu entry, system-wide tray autostart and qalaa:// handler. */
function deb() {
  needStage();
  const tree = join(out, "deb");
  rmSync(tree, { recursive: true, force: true });
  const opt = join(tree, "opt", "qalaa");
  mkdirSync(opt, { recursive: true });
  for (const f of readdirSync(stage)) copyFileSync(join(stage, f), join(opt, f));
  for (const f of readdirSync(opt)) chmodSync(join(opt, f), f.endsWith(".py") || f.endsWith(".json") || f.endsWith(".png") ? 0o644 : 0o755);
  const apps = join(tree, "usr", "share", "applications");
  mkdirSync(apps, { recursive: true });
  writeFileSync(
    join(apps, "qalaa.desktop"),
    ["[Desktop Entry]", "Type=Application", "Name=Qalaa", "Name[ar]=قلعة", "Comment=Security suite", "Exec=/opt/qalaa/qalaa-command", "TryExec=/opt/qalaa/qalaa-command", "Icon=qalaa", "Categories=Security;System;", "Terminal=false", ""].join("\n"),
  );
  writeFileSync(
    join(apps, "qalaa-url-handler.desktop"),
    ["[Desktop Entry]", "Type=Application", "Name=Qalaa SafePay links", "Exec=/opt/qalaa/qalaa-tray --open-url %u", "TryExec=/opt/qalaa/qalaa-tray", "MimeType=x-scheme-handler/qalaa;", "NoDisplay=true", "Terminal=false", ""].join("\n"),
  );
  const autostart = join(tree, "etc", "xdg", "autostart");
  mkdirSync(autostart, { recursive: true });
  // The tray starts for every user at login; its first start registers that user's background
  // service (systemd user unit) and link handler, once (qalaa-tray first_run).
  writeFileSync(
    join(autostart, "qalaa-tray.desktop"),
    ["[Desktop Entry]", "Type=Application", "Name=Qalaa", "Comment=Qalaa tray icon and notifications", "Exec=/opt/qalaa/qalaa-tray", "TryExec=/opt/qalaa/qalaa-tray", "NoDisplay=true", "Terminal=false", ""].join("\n"),
  );
  const icons = join(tree, "usr", "share", "icons", "hicolor", "512x512", "apps");
  mkdirSync(icons, { recursive: true });
  copyFileSync(join(stage, "qalaa.png"), join(icons, "qalaa.png"));
  const bin = join(tree, "usr", "bin");
  mkdirSync(bin, { recursive: true });
  for (const name of ["qalaa-command", "qalaa-daemon", "qalaa-tray"]) symlinkSync(`/opt/qalaa/${name}`, join(bin, name));
  const control = join(tree, "DEBIAN");
  mkdirSync(control, { recursive: true });
  const size = Math.ceil(readdirSync(opt).reduce((n, f) => n + statSync(join(opt, f)).size, 0) / 1024);
  writeFileSync(
    join(control, "control"),
    [
      "Package: qalaa",
      `Version: ${VERSION}`,
      `Architecture: ${debArch}`,
      "Maintainer: Qalaa <security@qalaa.app>",
      `Installed-Size: ${size}`,
      "Depends: libc6, libfontconfig1, libxkbcommon0",
      "Recommends: libsecret-tools, xdg-utils",
      "Section: utils",
      "Priority: optional",
      "Description: Qalaa security suite (native desktop)",
      " Scanning, real-time protection and privacy tools with a native interface.",
      "",
    ].join("\n"),
  );
  const script = (name, body) => {
    writeFileSync(join(control, name), `#!/bin/sh\nset -e\n${body}\n`);
    chmodSync(join(control, name), 0o755);
  };
  script("postinst", "command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications || true\ncommand -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -q /usr/share/icons/hicolor || true");
  // Per-user entries left behind don't start once the program is gone (ConditionPathExists, TryExec).
  script("postrm", "command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications || true");
  // Every file and folder gets the commit's time, so two builds of one commit match.
  const epoch = process.env.SOURCE_DATE_EPOCH;
  if (epoch) {
    const when = new Date(Number(epoch) * 1000);
    const touch = (path) => {
      for (const entry of readdirSync(path, { withFileTypes: true })) {
        const full = join(path, entry.name);
        if (entry.isDirectory()) touch(full);
        if (!entry.isSymbolicLink()) utimesSync(full, when, when);
      }
      utimesSync(path, when, when);
    };
    touch(tree);
  }
  const file = join(out, `qalaa_${VERSION}_${debArch}.deb`);
  run("dpkg-deb", ["--root-owner-group", "-Zxz", "--build", tree, file]);
  console.log(file);
}

/** Linux portable: the staged folder as a .tar.gz, to run from anywhere. */
function tar() {
  needStage();
  const file = join(out, `qalaa-${VERSION}-linux-${arch}.tar.gz`);
  writeFileSync(
    join(out, "stage", "qalaa", "README.txt"),
    [
      "Qalaa (portable)",
      "",
      "  ./qalaa-daemon --startup enable-now    # start the background service now and at login",
      "  ./qalaa-daemon --integration install   # tray icon at login and qalaa:// links",
      "  ./qalaa-command                        # open Qalaa",
      "",
      "To remove: ./qalaa-daemon --startup remove && ./qalaa-daemon --integration remove, then delete this folder.",
      "Your data stays in ~/.config/Qalaa Desktop until you delete it.",
      "",
    ].join("\n"),
  );
  // Reproducible: sorted entries, fixed owner, the commit's time (SOURCE_DATE_EPOCH), no gzip timestamp.
  const epoch = process.env.SOURCE_DATE_EPOCH;
  const plain = file.replace(/\.gz$/, "");
  rmSync(plain, { force: true });
  run("tar", ["--sort=name", "--owner=0", "--group=0", "--numeric-owner", ...(epoch ? [`--mtime=@${epoch}`] : []), "-cf", plain, "-C", join(out, "stage"), "qalaa"]);
  run("gzip", ["-n", "-9", "-f", plain]);
  console.log(file);
}

/** Windows: a per-user NSIS installer (no administrator rights). */
function nsis() {
  needStage();
  const script = join(root, "..", "..", "packaging", "windows", "qalaa.nsi");
  const file = join(out, `Qalaa-Setup-${VERSION}-x64.exe`);
  const makensis = option("makensis", "makensis");
  run(makensis, ["/V2", `/DVERSION=${VERSION}`, `/DSTAGE=${stage}`, `/DOUTFILE=${file}`, script]);
  signWindows(file);
  console.log(file);
}

/** macOS: Qalaa.app (the tray is the bundle's program, so qalaa:// links reach it) and a .dmg. */
function app() {
  needStage();
  const bundle = join(out, "app", "Qalaa.app");
  rmSync(join(out, "app"), { recursive: true, force: true });
  const macos = join(bundle, "Contents", "MacOS");
  const resources = join(bundle, "Contents", "Resources");
  mkdirSync(macos, { recursive: true });
  mkdirSync(resources, { recursive: true });
  for (const f of readdirSync(stage)) {
    if (f === "qalaa.png") continue;
    copyFileSync(join(stage, f), join(f.endsWith(".py") || f.endsWith(".json") ? resources : macos, f));
    if (!f.includes(".")) chmodSync(join(macos, f), 0o755);
  }
  // The Linux helper scripts aren't used on macOS; files.json is kept for the record.
  writeFileSync(join(bundle, "Contents", "Info.plist"), infoPlist());
  const iconset = join(out, "app", "qalaa.iconset");
  mkdirSync(iconset, { recursive: true });
  for (const size of [16, 32, 128, 256, 512]) {
    run("sips", ["-z", String(size), String(size), join(stage, "qalaa.png"), "--out", join(iconset, `icon_${size}x${size}.png`)], { stdio: "ignore" });
    run("sips", ["-z", String(size * 2), String(size * 2), join(stage, "qalaa.png"), "--out", join(iconset, `icon_${size}x${size}@2x.png`)], { stdio: "ignore" });
  }
  run("iconutil", ["-c", "icns", iconset, "-o", join(resources, "qalaa.icns")]);
  rmSync(iconset, { recursive: true, force: true });
  // The bundle's own signature, over the already-signed programs inside.
  signMac(bundle);
  // The zip the updater downloads (and notarisation takes); made with ditto to keep the signature.
  const zip = join(out, `Qalaa-${VERSION}-mac-${arch}.zip`);
  rmSync(zip, { force: true });
  run("ditto", ["-c", "-k", "--keepParent", bundle, zip]);
  console.log(zip);
}

/** macOS: the .dmg, from the app as it is now (after notarisation and stapling, at release). */
function dmg() {
  needStage();
  const bundle = join(out, "app", "Qalaa.app");
  if (!existsSync(bundle)) throw new Error("Run the app step first.");
  const dmgRoot = join(out, "app", "dmg");
  rmSync(dmgRoot, { recursive: true, force: true });
  mkdirSync(dmgRoot, { recursive: true });
  run("cp", ["-R", bundle, dmgRoot]);
  symlinkSync("/Applications", join(dmgRoot, "Applications"));
  const file = join(out, `Qalaa-${VERSION}-mac-${arch}.dmg`);
  rmSync(file, { force: true });
  run("hdiutil", ["create", "-volname", "Qalaa", "-srcfolder", dmgRoot, "-format", "UDZO", "-ov", file]);
  if (MAC_IDENTITY) run("codesign", ["--force", "--timestamp", "--sign", MAC_IDENTITY, file]);
  console.log(file);
}

export function infoPlist(version = VERSION) {
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>CFBundleIdentifier</key>
\t<string>app.qalaa.desktop</string>
\t<key>CFBundleName</key>
\t<string>Qalaa</string>
\t<key>CFBundleDisplayName</key>
\t<string>Qalaa</string>
\t<key>CFBundleExecutable</key>
\t<string>qalaa-tray</string>
\t<key>CFBundleIconFile</key>
\t<string>qalaa</string>
\t<key>CFBundlePackageType</key>
\t<string>APPL</string>
\t<key>CFBundleShortVersionString</key>
\t<string>${version}</string>
\t<key>CFBundleVersion</key>
\t<string>${version}</string>
\t<key>LSMinimumSystemVersion</key>
\t<string>12.0</string>
\t<key>LSUIElement</key>
\t<true/>
\t<key>NSHighResolutionCapable</key>
\t<true/>
\t<key>CFBundleURLTypes</key>
\t<array>
\t\t<dict>
\t\t\t<key>CFBundleURLName</key>
\t\t\t<string>app.qalaa.safepay</string>
\t\t\t<key>CFBundleURLSchemes</key>
\t\t\t<array>
\t\t\t\t<string>qalaa</string>
\t\t\t</array>
\t\t</dict>
\t</array>
</dict>
</plist>
`;
}

if (fileURLToPath(import.meta.url) === resolve(process.argv[1] ?? "")) {
  const steps = { stage: stageAll, deb, tar, nsis, app, dmg };
  const step = steps[command];
  if (!step) {
    console.error("Use: stage | deb | tar | nsis | app | dmg");
    process.exit(2);
  }
  step();
}
