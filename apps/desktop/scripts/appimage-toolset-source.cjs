/**
 * Prints the directory of electron-builder's own AppImage toolset
 * (appimage-12.0.1), downloading and checksum-verifying it first if needed,
 * through electron-builder's own code. Used by appimage-toolset.sh.
 *
 *   node appimage-toolset-source.cjs <file to write the path to>
 *
 * The path goes to a file, not stdout: electron-builder prints download
 * progress on stdout when it has to fetch the toolset.
 */
const { writeFileSync } = require("node:fs");
const path = require("node:path");
const { getAppImageTools } = require("app-builder-lib/out/toolsets/linux");
const { Arch } = require("builder-util");

delete process.env.APPIMAGE_TOOLS_PATH;
getAppImageTools("0.0.0", Arch.x64)
  .then((tools) => {
    // FUSE2 layout: <toolset>/<host>/mksquashfs
    const target = process.argv[2];
    const dir = path.dirname(path.dirname(tools.mksquashfs));
    if (target) writeFileSync(target, dir);
    else process.stdout.write(dir);
  })
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
