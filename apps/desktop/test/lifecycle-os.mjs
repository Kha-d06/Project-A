/**
 * Start at login on a real operating system (CI runners: Ubuntu, macOS,
 * Windows), using the real systemd user manager, launchd or Task Scheduler:
 *
 *   register and start  ->  the service runs and answers on its endpoint
 *   a second start      ->  exits 0 at once, the first keeps running
 *   killed (SIGKILL)    ->  started again by the system (systemd, launchd)
 *   turned off          ->  still registered, not enabled
 *   removed             ->  no entry left, the service stopped
 *
 * Run after `npm run build`: node test/lifecycle-os.mjs
 * Prints one line per check; exits non-zero on the first failure. A check the
 * platform can't do is printed as "not checked" with the reason, never as passed.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";

const daemon = join(import.meta.dirname, "..", "dist", "daemon.js");
const platform = process.platform;
const dataDir =
  platform === "win32" ? join(process.env.APPDATA ?? join(homedir(), "AppData", "Roaming"), "Qalaa Desktop")
  : platform === "darwin" ? join(homedir(), "Library", "Application Support", "Qalaa Desktop")
  : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "Qalaa Desktop");
const lockFile = join(dataDir, "daemon.lock");

function startup(action) {
  const result = spawnSync(process.execPath, [daemon, "--startup", action], { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`--startup ${action} failed (${result.status}): ${result.stderr}`);
  return JSON.parse(result.stdout);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function lockPid() {
  try {
    const pid = Number.parseInt(readFileSync(lockFile, "utf8"), 10);
    process.kill(pid, 0);
    return pid;
  } catch {
    return null;
  }
}
async function waitFor(what, test, seconds) {
  for (let i = 0; i < seconds * 2; i++) {
    const value = await test();
    if (value) return value;
    await sleep(500);
  }
  throw new Error(`timed out after ${seconds}s waiting for ${what}`);
}
function endpoint() {
  if (platform === "win32") {
    try {
      return readFileSync(join(dataDir, "ipc-endpoint"), "utf8").trim();
    } catch {
      return null;
    }
  }
  if (platform === "darwin") return join(dataDir, "daemon.sock");
  return join(process.env.XDG_RUNTIME_DIR ?? `/tmp/qalaa-${process.getuid()}`, "qalaa", "daemon.sock");
}
const answers = (path) => new Promise((resolve) => {
  if (!path) return resolve(false);
  const s = createConnection(path);
  s.once("connect", () => (s.destroy(), resolve(true)));
  s.once("error", () => resolve(false));
});
const ok = (line) => console.log(`ok - ${line}`);
const notChecked = (line, why) => console.log(`not checked - ${line}: ${why}`);
function assert(cond, message) {
  if (!cond) throw new Error(message);
}

try {
  let status = startup("enable-now");
  console.log(`mechanism: ${status.mechanism}`);
  if (platform === "linux" && status.mechanism !== "systemd-user") notChecked("systemd user unit", "no systemd user manager on this machine; XDG autostart used, which only runs at a graphical login");
  assert(status.registered && status.enabled && status.current, `registered and enabled: ${JSON.stringify(status)}`);
  ok(`registered with ${status.mechanism} and enabled`);
  if (status.mechanism === "xdg-autostart" || status.mechanism === "run-key") {
    // Nothing starts these until the next login: start it the way the login would.
    spawn(process.execPath, [daemon, "--background"], { detached: true, stdio: "ignore" }).unref();
  }
  const pid = await waitFor("the service to start", lockPid, 60);
  ok(`the service started (pid ${pid})`);
  await waitFor("the service's endpoint", () => answers(endpoint()), 60);
  ok("the service answers on its endpoint");

  const second = spawnSync(process.execPath, [daemon], { encoding: "utf8", timeout: 60_000 });
  assert(second.status === 0 && /already running/.test(second.stdout), `second start: ${second.status} ${second.stdout} ${second.stderr}`);
  assert(lockPid() === pid, "the first service kept running");
  ok("a second start exits 0 and leaves the first running");

  status = startup("enable");
  assert(status.registered && status.enabled, "registering again keeps one entry");
  if (platform === "linux") assert(!existsSync(join(homedir(), ".config", "autostart", "qalaa-daemon.desktop")) || status.mechanism === "xdg-autostart", "no second (XDG) entry");
  ok("registering again is idempotent");

  if (status.restartsAfterCrash && status.mechanism !== "task-scheduler") {
    process.kill(pid, "SIGKILL");
    const next = await waitFor("the system to restart the service", () => {
      const p = lockPid();
      return p && p !== pid ? p : null;
    }, 90);
    ok(`after SIGKILL the system started it again (pid ${next})`);
  } else {
    notChecked("restart after a crash", status.mechanism === "task-scheduler" ? "Task Scheduler's restart applies to a task that fails to start, not to a process that crashes later" : `${status.mechanism} doesn't restart programs`);
  }

  status = startup("disable");
  assert(status.registered && !status.enabled, `disabled: ${JSON.stringify(status)}`);
  ok("turned off: still registered, not enabled");
  status = startup("enable");
  assert(status.enabled, "on again");

  const running = lockPid();
  status = startup("remove");
  assert(!status.registered && !status.enabled, `removed: ${JSON.stringify(status)}`);
  if (status.mechanism === "systemd-user" || platform === "darwin" || status.mechanism === "task-scheduler") {
    await waitFor("the service to stop", () => lockPid() === null, 30);
    ok("removed: no entry left and the service stopped");
  } else {
    if (running) process.kill(running);
    ok("removed: no entry left (the uninstaller stops a Run-key/autostart service itself)");
  }
  if (platform === "linux") assert(!existsSync(join(homedir(), ".config", "systemd", "user", "qalaa-daemon.service")), "unit file removed");
  if (platform === "darwin") assert(!existsSync(join(homedir(), "Library", "LaunchAgents", "app.qalaa.daemon.plist")), "agent removed");
  if (platform === "win32") {
    const q = spawnSync("schtasks", ["/Query", "/TN", "\\Qalaa\\Background service"]);
    assert(q.status !== 0, "task removed");
  }
  console.log("All lifecycle checks passed.");
} catch (error) {
  console.error(`FAILED: ${error.message}`);
  try {
    startup("remove");
  } catch {}
  if (platform === "linux") spawnSync("journalctl", ["--user", "-u", "qalaa-daemon.service", "--no-pager", "-n", "50"], { stdio: "inherit" });
  if (platform === "darwin") spawnSync("cat", [join(homedir(), "Library", "Logs", "Qalaa", "daemon.log")], { stdio: "inherit" });
  if (platform === "win32") spawnSync("cmd", ["/c", "type", join(dataDir, "logs", "daemon.log")], { stdio: "inherit" });
  process.exit(1);
}

