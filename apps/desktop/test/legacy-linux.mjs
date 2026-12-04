/**
 * The one-time move of old saved passwords on a real Linux keyring
 * (gnome-keyring's Secret Service on a D-Bus session), with the real
 * background service:
 *
 *   an "earlier version" left mail-key.bin (OSCrypt v11, its key in the
 *   keyring under the app's name) and backup-key.bin (v10, no keyring)
 *   -> at start the service moves both into the keyring, reads them back
 *      through secret-tool, removes the old files, and reports the states
 *   -> a second start changes nothing
 *
 * The fake passwords exist only for this run. Run:
 *   dbus-run-session -- sh -c 'echo -n pw | gnome-keyring-daemon --unlock --components=secrets; node test/legacy-linux.mjs'
 */
import { createCipheriv, pbkdf2Sync } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createConnection } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

const daemonScript = join(import.meta.dirname, "..", "dist", "daemon.js");
const FAKE_MAIL = `fake-mail-${process.pid}`;
const FAKE_BACKUP = `fake-backup-passphrase-${process.pid}`;
const KEY_PASSWORD = `fake-safe-storage-key-${process.pid}`;
const dir = await mkdtemp(join(tmpdir(), "qalaa-legacy-os-"));
await mkdir(join(dir, "run"), { mode: 0o700 });
const env = { ...process.env, QALAA_DATA_DIR: join(dir, "data"), QALAA_IPC_ENDPOINT: join(dir, "run", "d.sock") };
const ok = (line) => console.log(`ok - ${line}`);
function assert(cond, message) {
  if (!cond) throw new Error(message);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function oscrypt(prefix, secret, password) {
  const c = createCipheriv("aes-128-cbc", pbkdf2Sync(password, "saltysalt", 1, 16, "sha1"), Buffer.alloc(16, 0x20));
  return Buffer.concat([Buffer.from(prefix), c.update(secret, "utf8"), c.final()]);
}
function secretTool(args, input) {
  return spawnSync("secret-tool", args, { input, encoding: "utf8" });
}

async function startService() {
  const child = spawn(process.execPath, [daemonScript], { env, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  for (let i = 0; i < 240 && !log.includes("ready"); i++) await sleep(250);
  assert(log.includes("ready"), `service didn't start: ${log}`);
  return { child, log: () => log };
}
async function call(method) {
  const token = (await readFile(join(env.QALAA_DATA_DIR, "ipc-token"), "utf8")).trim();
  return new Promise((resolve, reject) => {
    const s = createConnection(env.QALAA_IPC_ENDPOINT);
    let buf = "";
    s.setEncoding("utf8");
    s.on("data", (d) => {
      buf += d;
      const lines = buf.split("\n");
      for (const line of lines.slice(0, -1)) {
        const msg = JSON.parse(line);
        if (msg.id === 2) {
          s.end();
          resolve(msg.result ?? msg.error);
        }
      }
      buf = lines.at(-1);
    });
    s.on("error", reject);
    s.write(`${JSON.stringify({ id: 1, method: "hello", params: { token, client: "legacy-test" } })}\n${JSON.stringify({ id: 2, method })}\n`);
  });
}

let service;
try {
  assert(secretTool(["store", "--label", "Qalaa Desktop Safe Storage", "application", "Qalaa Desktop"], KEY_PASSWORD).status === 0, "keyring available");
  await mkdir(env.QALAA_DATA_DIR, { recursive: true });
  await writeFile(join(env.QALAA_DATA_DIR, "mail-key.bin"), oscrypt("v11", FAKE_MAIL, KEY_PASSWORD));
  await writeFile(join(env.QALAA_DATA_DIR, "backup-key.bin"), oscrypt("v10", FAKE_BACKUP, "peanuts"));
  ok("an earlier version's mail-key.bin (v11, key in the keyring) and backup-key.bin (v10) are in place");

  service = await startService();
  const report = await call("migration.get");
  assert(report["mail-password"]?.state === "migrated" && report["backup-password"]?.state === "migrated", `report: ${JSON.stringify(report)}`);
  ok(`the service reported both migrated: ${JSON.stringify(Object.fromEntries(Object.entries(report).map(([k, v]) => [k, v.state])))}`);
  const mail = secretTool(["lookup", "service", "qalaa", "account", "mail-password"]).stdout;
  const backup = secretTool(["lookup", "service", "qalaa", "account", "backup-password"]).stdout;
  assert(mail === FAKE_MAIL && backup === FAKE_BACKUP, "the keyring returns the moved passwords");
  ok("secret-tool reads both passwords back from the real keyring");
  assert(!existsSync(join(env.QALAA_DATA_DIR, "mail-key.bin")) && !existsSync(join(env.QALAA_DATA_DIR, "backup-key.bin")), "old files removed");
  ok("the old files were removed after the check");
  const marker = await readFile(join(env.QALAA_DATA_DIR, "legacy-migration.json"), "utf8");
  assert(!marker.includes(FAKE_MAIL) && !marker.includes(FAKE_BACKUP) && !service.log().includes(FAKE_MAIL), "no password in the marker or the log");
  ok("no password in the marker file or the service's log");

  service.child.kill("SIGTERM");
  await new Promise((r) => service.child.once("exit", r));
  service = await startService();
  const again = await call("migration.get");
  assert(again["mail-password"].attempts === 1 && again["mail-password"].at === report["mail-password"].at, "unchanged on restart");
  ok("a second start changed nothing");
  console.log("All legacy migration checks passed.");
} catch (error) {
  console.error(`FAILED: ${error.message}`);
  process.exitCode = 1;
} finally {
  service?.child.kill("SIGTERM");
  for (const account of ["mail-password", "backup-password"]) secretTool(["clear", "service", "qalaa", "account", account]);
  secretTool(["clear", "application", "Qalaa Desktop"]);
  await sleep(300);
  await rm(dir, { recursive: true, force: true });
}
