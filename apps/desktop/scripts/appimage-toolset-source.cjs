/**
 * Prints the directory of electron-builder's own AppImage toolset
 * (appimage-12.0.1), downloading and checksum-verifying it first if needed,
 * through electron-builder's own code. Used by appimage-toolset.sh.
 */
const path = require("node:path");
const { getAppImageTools } = require("app-builder-lib/out/toolsets/linux");
const { Arch } = require("builder-util");

delete process.env.APPIMAGE_TOOLS_PATH;
getAppImageTools("0.0.0", Arch.x64)
  .then((tools) => {
    // FUSE2 layout: <toolset>/<host>/mksquashfs
    process.stdout.write(path.dirname(path.dirname(tools.mksquashfs)));
  })
  .catch((error) => {
    console.error(error);
    process.exit(1);
  });
