/**
 * One qalaa-ipc call to the running background service, for the packaging
 * tests: prints the result as JSON (exit 0) or the error (exit 1).
 *
 *   node test/ipc-call.mjs <method> [json params]
 *
 * Uses the same endpoint and token files as the native app, from the
 * default locations (or QALAA_DATA_DIR / QALAA_IPC_ENDPOINT).
 */
import { readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

const [method, params] = process.argv.slice(2);
const platform = process.platform;
const dataDir =
  process.env.QALAA_DATA_DIR ??
  (platform === "win32"
    ? join(process.env.APPDATA ?? join(homedir(), "AppData", "Roaming"), "Qalaa Desktop")
    : platform === "darwin"
      ? join(homedir(), "Library", "Application Support", "Qalaa Desktop")
      : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "Qalaa Desktop"));
const endpoint =
  process.env.QALAA_IPC_ENDPOINT ??
  (platform === "win32"
    ? readFileSync(join(dataDir, "ipc-endpoint"), "utf8").trim()
    : platform === "darwin"
      ? join(dataDir, "daemon.sock")
      : join(process.env.XDG_RUNTIME_DIR ?? `/tmp/qalaa-${process.getuid()}`, "qalaa", "daemon.sock"));
const token = readFileSync(join(dataDir, "ipc-token"), "utf8").trim();

const socket = createConnection(endpoint);
socket.setEncoding("utf8");
let buffer = "";
const timer = setTimeout(() => {
  console.error("No answer in 30 s.");
  process.exit(1);
}, 30_000);
socket.on("data", (chunk) => {
  buffer += chunk;
  for (const line of buffer.split("\n").slice(0, -1)) {
    const message = JSON.parse(line);
    if (message.id !== 2) continue;
    clearTimeout(timer);
    socket.end();
    if (message.error) {
      console.error(JSON.stringify(message.error));
      process.exit(1);
    }
    console.log(JSON.stringify(message.result));
    process.exit(0);
  }
  buffer = buffer.slice(buffer.lastIndexOf("\n") + 1);
});
socket.on("error", (error) => {
  console.error(error.message);
  process.exit(1);
});
socket.write(`${JSON.stringify({ id: 1, method: "hello", params: { token, client: "packaging-test" } })}\n`);
socket.write(`${JSON.stringify({ id: 2, method, params: params ? JSON.parse(params) : undefined })}\n`);
