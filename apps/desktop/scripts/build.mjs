import { build } from "esbuild";
import { cp, mkdir, readFile, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const out = join(root, "dist");
await rm(out, { recursive: true, force: true });
await mkdir(out, { recursive: true });

const { version } = JSON.parse(await readFile(join(root, "package.json"), "utf8"));
const common = { bundle: true, logLevel: "warning", platform: "node", format: "cjs", target: "node22", sourcemap: false };
// The background service (served to the native apps over qalaa-ipc); scripts/package-native.mjs
// turns it into a single executable. It also runs the qalaa terminal command (--cli).
await build({ ...common, entryPoints: [join(root, "src/daemon.ts")], outfile: join(out, "daemon.js"), define: { __QALAA_VERSION__: JSON.stringify(version) } });
// The terminal command on its own, for development runs (`node dist/cli.js`).
await build({ ...common, entryPoints: [join(root, "src/cli.ts")], outfile: join(out, "cli.js") });
// The Linux on-access and process-watch helpers run under the system python as root: plain files.
await cp(join(root, "resources/qalaa-onaccessd.py"), join(out, "onaccessd.py"));
await cp(join(root, "resources/qalaa-procwatchd.py"), join(out, "procwatchd.py"));
console.log(`Built the Qalaa background service -> ${out}`);
