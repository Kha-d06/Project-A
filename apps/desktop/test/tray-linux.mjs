/**
 * The native tray on a real Linux desktop session (Xvfb, a D-Bus session bus
 * and the dunst notification server), with the real background service:
 *
 *   tray icon     the tray registers a StatusNotifierItem on the session bus
 *   notifications a real scan finds EICAR; the service raises a notice; the
 *                 tray shows it through org.freedesktop.Notifications; dunst
 *                 has it; the service records "delivered"
 *   qalaa:// link a valid link reaches safepay.launch (a browser session, or the
 *                 service's own "no browser" answer shown as a notification);
 *                 invalid links are refused before anything is sent; the same
 *                 link twice opens one session
 *
 * Run: xvfb-run -a dbus-run-session -- node test/tray-linux.mjs <path to qalaa-tray>
 * (after `npm run build`, with dunst installed). One line per check.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const tray = resolve(process.argv[2] ?? "../desktop-native/target/debug/qalaa-tray");
const daemonScript = join(import.meta.dirname, "..", "dist", "daemon.js");
const EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
const dir = await mkdtemp(join(tmpdir(), "qalaa-tray-os-"));
// The native client refuses a socket whose folder others could change (like /tmp itself),
// so the socket lives one private folder down, as in a real runtime directory.
const env = { ...process.env, QALAA_DATA_DIR: join(dir, "data"), QALAA_IPC_ENDPOINT: join(dir, "run", "d.sock"), QALAA_LANG: "en" };
await (await import("node:fs/promises")).mkdir(join(dir, "run"), { mode: 0o700 });
const children = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ok = (line) => console.log(`ok - ${line}`);
function assert(cond, message) {
  if (!cond) throw new Error(message);
}
async function waitFor(what, test, seconds = 20) {
  for (let i = 0; i < seconds * 4; i++) {
    const value = await test();
    if (value) return value;
    await sleep(250);
  }
  throw new Error(`timed out waiting for ${what}`);
}

class Client {
  constructor(socket) {
    this.socket = socket;
    this.next = 1;
    this.waiting = new Map();
    let buffer = "";
    socket.on("data", (chunk) => {
      buffer += chunk;
      let nl;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl);
        buffer = buffer.slice(nl + 1);
        const msg = JSON.parse(line);
        if (msg.id && this.waiting.has(msg.id)) {
          this.waiting.get(msg.id)(msg);
          this.waiting.delete(msg.id);
        }
      }
    });
  }
  static connect(path) {
    return new Promise((res, rej) => {
      const s = createConnection(path);
      s.setEncoding("utf8");
      s.once("connect", () => res(new Client(s)));
      s.once("error", rej);
    });
  }
  call(method, params) {
    const id = this.next++;
    return new Promise((res) => {
      this.waiting.set(id, res);
      this.socket.write(`${JSON.stringify({ id, method, params })}\n`);
    });
  }
}

function dunstHistory() {
  spawnSync("dunstctl", ["close-all"]);
  const out = spawnSync("dunstctl", ["history"], { encoding: "utf8" }).stdout;
  try {
    return JSON.parse(out).data[0].map((n) => ({ summary: n.summary.data, body: n.body.data, app: n.appname.data }));
  } catch {
    return [];
  }
}

try {
  assert(existsSync(tray), `qalaa-tray not built at ${tray}`);
  children.push(spawn("dunst", [], { stdio: "ignore" }));
  await waitFor("dunst on the session bus", () => spawnSync("dunstctl", ["count"]).status === 0);

  const daemon = spawn(process.execPath, [daemonScript], { env, stdio: ["ignore", "pipe", "pipe"] });
  children.push(daemon);
  let log = "";
  daemon.stdout.on("data", (d) => (log += d));
  daemon.stderr.on("data", (d) => (log += d));
  await waitFor("the background service", () => log.includes("ready"), 60);
  const client = await Client.connect(env.QALAA_IPC_ENDPOINT);
  const token = (await readFile(join(env.QALAA_DATA_DIR, "ipc-token"), "utf8")).trim();
  assert((await client.call("hello", { token, client: "tray-os-test" })).result, "hello");
  assert((await client.call("notifications.set", { level: "all" })).result?.level === "all", "level all");

  const trayProcess = spawn(tray, [], { env, stdio: ["ignore", "pipe", "pipe"] });
  children.push(trayProcess);
  let trayLog = "";
  trayProcess.stdout.on("data", (d) => (trayLog += d));
  trayProcess.stderr.on("data", (d) => (trayLog += d));
  await waitFor("the tray's lock", () => existsSync(join(env.QALAA_DATA_DIR, "tray.lock")));
  const names = await waitFor("a StatusNotifierItem on the bus", () => {
    const out = spawnSync("dbus-send", ["--session", "--print-reply", "--dest=org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.ListNames"], { encoding: "utf8" }).stdout;
    return /StatusNotifierItem/.test(out) ? out : null;
  });
  ok(`tray icon registered on the session bus (${/org\.kde\.StatusNotifierItem[^"]*/.exec(names)?.[0] ?? "StatusNotifierItem"})`);

  const second = spawnSync(tray, [], { env, encoding: "utf8", timeout: 10_000 });
  assert(second.status === 0 && /already running/.test(second.stdout), `second tray: ${second.status} ${second.stdout} ${second.stderr}`);
  ok("a second tray exits at once");

  // Give the tray a moment to connect and subscribe before the event.
  await sleep(1500);
  const files = join(dir, "files");
  await (await import("node:fs/promises")).mkdir(files);
  await writeFile(join(files, "eicar.com"), EICAR);
  const totals = (await client.call("scan.custom", { paths: [files] })).result;
  assert(totals?.malicious >= 1, `the scan found EICAR: ${JSON.stringify(totals)}`);
  const status = await waitFor("a delivered notice", async () => {
    const s = (await client.call("notifications.get")).result;
    return s?.lastDelivery?.outcome === "delivered" && s.pending === 0 ? s : null;
  });
  ok(`the service recorded the tray's report: ${status.lastDelivery.outcome}`);
  const shown = dunstHistory();
  const scan = shown.find((n) => n.summary === "Scan finished");
  assert(scan && scan.app === "Qalaa" && /^Threats found: 1\. Files checked: \d+\.$/.test(scan.body), `dunst has the notice: ${JSON.stringify(shown)}`);
  assert(!shown.some((n) => n.body.includes(dir)), "no path in any notification");
  ok(`dunst received it from "Qalaa": "${scan.summary}: ${scan.body}"`);

  // qalaa:// links.
  const bad = spawnSync(tray, ["--open-url", "qalaa://safepay?url=file:///etc/passwd"], { env, encoding: "utf8", timeout: 20_000 });
  assert(bad.status === 2 && /https/.test(bad.stderr), `bad link: ${bad.status} ${bad.stderr}`);
  const extra = spawnSync(tray, ["--open-url", "qalaa://safepay?url=https://a.example/&cmd=x"], { env, encoding: "utf8", timeout: 20_000 });
  assert(extra.status === 2, "extra parameter refused");
  assert(((await client.call("safepay.get")).result?.sessions ?? []).length === 0, "nothing launched for refused links");
  ok("invalid qalaa:// links refused before reaching the service");

  const link = "qalaa://safepay?url=https%3A%2F%2Fexample.com%2F";
  const browsers = (await client.call("safepay.get")).result?.browsers ?? [];
  const first = spawnSync(tray, ["--open-url", link], { env, encoding: "utf8", timeout: 30_000 });
  if (browsers.length) {
    const again = spawnSync(tray, ["--open-url", link], { env, encoding: "utf8", timeout: 30_000 });
    assert(first.status === 0 && again.status === 0, `link: ${first.status} ${first.stderr} / ${again.status} ${again.stderr}`);
    const sessions = (await client.call("safepay.get")).result.sessions;
    assert(sessions.length === 1 && sessions[0].host === "example.com", `one SafePay session: ${JSON.stringify(sessions)}`);
    ok(`valid link opened SafePay in ${sessions[0].browser} (host only: ${sessions[0].host}); the same link again opened no second one`);
  } else {
    assert(first.status === 1 && /No supported browser/.test(first.stderr), `no browser: ${first.status} ${first.stderr}`);
    const said = dunstHistory().find((n) => n.summary === "SafePay didn't open");
    assert(said && /No supported browser/.test(said.body), "the refusal was shown");
    ok("valid link reached safepay.launch; the service's answer (no browser installed here) was shown as a notification");
  }
  // The desktop's own link handling: registered with xdg-mime, opened with xdg-open (what a
  // browser does when the extension opens a qalaa:// link).
  const home = join(dir, "home");
  const desktopEnv = { ...env, HOME: home, XDG_CONFIG_HOME: join(home, ".config"), XDG_DATA_HOME: join(home, ".local", "share"), QALAA_TRAY: tray };
  const installed = JSON.parse(spawnSync(process.execPath, [daemonScript, "--integration", "install"], { env: desktopEnv, encoding: "utf8" }).stdout);
  assert(installed.linkHandler && installed.trayAtLogin, `registered: ${JSON.stringify(installed)}`);
  const handler = spawnSync("xdg-mime", ["query", "default", "x-scheme-handler/qalaa"], { env: desktopEnv, encoding: "utf8" }).stdout.trim();
  assert(handler === "qalaa-url-handler.desktop", `xdg-mime default: ${handler}`);
  ok("qalaa:// registered with the desktop (xdg-mime default: qalaa-url-handler.desktop); tray autostart entry written");
  const before = ((await client.call("safepay.get")).result?.sessions ?? []).length;
  spawnSync("xdg-open", ["qalaa://safepay?url=https%3A%2F%2Fexample.org%2F"], { env: desktopEnv, timeout: 30_000 });
  if (browsers.length) {
    const session = await waitFor("a SafePay session from xdg-open", async () => ((await client.call("safepay.get")).result?.sessions ?? []).find((x) => x.host === "example.org"), 30);
    assert(((await client.call("safepay.get")).result.sessions.length) === before + 1, "one new session");
    ok(`xdg-open qalaa://… started the tray's handler, which opened SafePay (${session.host})`);
  } else {
    await waitFor("the refusal notice from xdg-open", () => dunstHistory().some((n) => n.summary === "SafePay didn't open"), 30);
    ok("xdg-open qalaa://… started the tray's handler, which reached safepay.launch");
  }
  const removed = JSON.parse(spawnSync(process.execPath, [daemonScript, "--integration", "remove"], { env: desktopEnv, encoding: "utf8" }).stdout);
  assert(!removed.linkHandler && !removed.trayAtLogin, "removed");
  assert(!existsSync(join(home, ".local", "share", "applications", "qalaa-url-handler.desktop")) && !existsSync(join(home, ".config", "autostart", "qalaa-tray.desktop")), "files gone");
  ok("uninstall removed the link handler and the tray autostart entry");
  console.log("All tray checks passed.");
} catch (error) {
  console.error(`FAILED: ${error.message}`);
  try {
    const c = await Client.connect(env.QALAA_IPC_ENDPOINT);
    await c.call("hello", { token: (await readFile(join(env.QALAA_DATA_DIR, "ipc-token"), "utf8")).trim(), client: "diag" });
    console.error("notifications:", JSON.stringify((await c.call("notifications.get")).result));
  } catch (e) {
    console.error("no diagnostics:", e.message);
  }
  process.exitCode = 1;
} finally {
  for (const c of children.reverse()) c.kill("SIGTERM");
  await sleep(500);
  await rm(dir, { recursive: true, force: true });
}
