/**
 * Start at login and the one-service-per-user lock: the files written for
 * systemd, XDG autostart, launchd and Task Scheduler read back to exactly the
 * command they were given (paths with spaces, quotes, %, $ and non-Latin
 * letters), each backend runs the expected commands without a shell, entries
 * are never duplicated, a moved installation is repaired, uninstall removes
 * everything, and only one service runs however many start at once.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { acquireInstanceLock } from "../src/core/instance-lock";
import { appendLog } from "../src/core/daemon-log";
import { type Run, StartupService } from "../src/core/startup-service";
import {
  type LaunchCommand,
  autostartEntry,
  launchAgent,
  parseAutostart,
  parseLaunchAgent,
  parseScheduledTask,
  parseSystemdExec,
  parseWindowsCommandLine,
  scheduledTask,
  systemdUnit,
  windowsArg,
  windowsCommandLine,
} from "../src/engine/startup";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});
async function temp() {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-startup-"));
  folders.push(dir);
  return dir;
}

const awkward: LaunchCommand = { program: "/opt/My Apps/Qalaa \"x\" 100% $HOME\\bin/قلعة/qalaa-daemon", args: ["--background", "a b", 'q"t', "end\\"] };
const simple: LaunchCommand = { program: "/opt/qalaa/qalaa-daemon", args: ["--background"] };

describe("login entries read back to the command they were given", () => {
  it("systemd user unit", () => {
    const unit = systemdUnit(awkward);
    expect(parseSystemdExec(unit)).toEqual([awkward.program, ...awkward.args]);
    expect(unit).toContain("Restart=on-failure");
    expect(unit).toContain("StartLimitBurst=5");
    expect(unit).toContain("RestartPreventExitStatus=78");
    expect(unit).toContain("WantedBy=default.target");
    expect(unit).toContain("100%%"); // a % would be a systemd specifier
    expect(unit).toContain("$$HOME"); // a $ would be a variable
  });

  it.skipIf(spawnSync("systemd-analyze", ["--version"]).status !== 0)("systemd accepts the unit (systemd-analyze verify)", async () => {
    const dir = await temp();
    await writeFile(join(dir, "qalaa-daemon.service"), systemdUnit({ program: process.execPath, args: ["--background", "a b", "100%"] }));
    const result = spawnSync("systemd-analyze", ["verify", join(dir, "qalaa-daemon.service")], { encoding: "utf8" });
    // The host's own units can draw warnings too (CI runners have some); only ours count.
    expect(result.stderr.split("\n").filter((l) => l.includes("qalaa-daemon"))).toEqual([]);
    expect(result.status).toBe(0);
  });

  it("XDG autostart entry", () => {
    const entry = autostartEntry(awkward);
    expect(parseAutostart(entry)).toEqual({ words: [awkward.program, ...awkward.args], enabled: true });
    expect(parseAutostart(`${entry}Hidden=true\n`).enabled).toBe(false);
  });

  it("launchd agent", () => {
    const plist = launchAgent({ program: "/Applications/Q & A <x>.app/Contents/MacOS/qalaa-daemon", args: ["--background"] }, "/Users/me");
    expect(parseLaunchAgent(plist)).toEqual(["/Applications/Q & A <x>.app/Contents/MacOS/qalaa-daemon", "--background"]);
    expect(plist).toContain("<key>SuccessfulExit</key>\n\t\t<false/>");
    expect(plist).toContain("<integer>30</integer>");
    expect(plist).toContain("/Users/me/Library/Logs/Qalaa/daemon.log");
  });

  it("Windows command lines follow CommandLineToArgvW", () => {
    for (const arg of ["plain", "with space", 'quote"inside', "trailing\\", "C:\\Program Files\\Qalaa\\", 'a\\"b', "", "\\\\server\\share x"]) {
      expect(parseWindowsCommandLine(windowsArg(arg))).toEqual([arg]);
    }
    const win: LaunchCommand = { program: "C:\\Program Files\\Qalaa\\qalaa-daemon.exe", args: ["--background", 'odd "arg"'] };
    expect(parseWindowsCommandLine(windowsCommandLine(win))).toEqual([win.program, ...win.args]);
    const task = scheduledTask(win, "PC\\me & you");
    expect(parseScheduledTask(task)).toEqual({ words: [win.program, ...win.args], enabled: true });
    expect(task).toContain("<UserId>PC\\me &amp; you</UserId>");
    expect(task).toContain("<RunLevel>LeastPrivilege</RunLevel>");
    expect(task).toContain("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
    expect(task).toContain("<Count>3</Count>");
    // Disabled in Settings (the IdleSettings block has its own unrelated flags).
    expect(parseScheduledTask(task.replace("<Enabled>true</Enabled>\n    <Hidden>", "<Enabled>false</Enabled>\n    <Hidden>")).enabled).toBe(false);
  });

  it("refuses a location that could add a line", () => {
    expect(() => systemdUnit({ program: "/opt/q\nExecStartPre=/bin/evil", args: [] })).toThrow(/can't be used/);
    expect(() => launchAgent({ program: "/a", args: ["b\rc"] }, "/Users/me")).toThrow(/can't be used/);
  });
});

/** A fake system: answers commands from a table and records every call. */
function fakeRun(answer: (program: string, args: string[]) => string | Error) {
  const calls: string[][] = [];
  const run: Run = async (program, args) => {
    calls.push([program, ...args]);
    const out = answer(program, args);
    if (out instanceof Error) throw out;
    return { stdout: out, stderr: "" };
  };
  return { run, calls };
}

describe("Linux", () => {
  it("systemd: registers once, reads its state back, turns off, and is removed on uninstall", async () => {
    const home = await temp();
    let enabled = false;
    const { run, calls } = fakeRun((program, args) => {
      if (args.includes("is-enabled")) return enabled ? "" : new Error("disabled");
      if (args[1] === "enable") enabled = true;
      if (args[1] === "disable") enabled = false;
      return "";
    });
    const service = new StartupService({ platform: "linux", command: simple, home, env: {}, run });
    expect(await service.status()).toMatchObject({ supported: true, mechanism: "systemd-user", registered: false, enabled: false });
    await writeFile(join(home, "stale"), "");
    await service.enable();
    await service.enable();
    const unitFile = join(home, ".config/systemd/user/qalaa-daemon.service");
    expect(parseSystemdExec(await readFile(unitFile, "utf8"))).toEqual(["/opt/qalaa/qalaa-daemon", "--background"]);
    expect(await service.status()).toMatchObject({ registered: true, enabled: true, current: true, restartsAfterCrash: true });
    expect(calls.filter((c) => c[2] === "enable")).toEqual([
      ["systemctl", "--user", "enable", "qalaa-daemon.service"],
      ["systemctl", "--user", "enable", "qalaa-daemon.service"],
    ]);
    expect(await service.disable()).toMatchObject({ registered: true, enabled: false });
    expect(await service.remove()).toMatchObject({ registered: false, enabled: false });
    expect(existsSync(unitFile)).toBe(false);
    // No call went through a shell.
    expect(calls.every((c) => c[0] === "systemctl")).toBe(true);
  });

  it("starts now only when asked (installers)", async () => {
    const home = await temp();
    const { run, calls } = fakeRun(() => "");
    await new StartupService({ platform: "linux", command: simple, home, env: {}, run }).enable({ startNow: true });
    expect(calls).toContainEqual(["systemctl", "--user", "enable", "--now", "qalaa-daemon.service"]);
  });

  it("without a systemd user manager, starts the service now only when asked", async () => {
    const started: LaunchCommand[] = [];
    const { run } = fakeRun(() => new Error("no bus"));
    const service = new StartupService({ platform: "linux", command: simple, home: await temp(), env: {}, run, start: (c) => void started.push(c) });
    await service.enable();
    expect(started).toEqual([]);
    await service.enable({ startNow: true });
    expect(started).toEqual([simple]);
  });

  it("without a systemd user manager, uses XDG autostart and says it won't restart after a crash", async () => {
    const home = await temp();
    const { run } = fakeRun(() => new Error("Failed to connect to bus"));
    const service = new StartupService({ platform: "linux", command: awkward, home, env: { XDG_CONFIG_HOME: join(home, "cfg") }, run });
    expect(await service.enable()).toMatchObject({ mechanism: "xdg-autostart", registered: true, enabled: true, current: true, restartsAfterCrash: false });
    expect(await service.disable()).toMatchObject({ registered: true, enabled: false });
    expect(await service.enable()).toMatchObject({ enabled: true });
    const entry = await readFile(join(home, "cfg/autostart/qalaa-daemon.desktop"), "utf8");
    expect(entry.match(/^Exec=/gm)).toHaveLength(1);
    expect(entry).not.toContain("Hidden=true");
    await service.remove();
    expect(existsSync(join(home, "cfg/autostart/qalaa-daemon.desktop"))).toBe(false);
  });

  it("after a move, points the entry at the new place and keeps it off if it was off", async () => {
    const home = await temp();
    let enabled = true;
    const { run } = fakeRun((_p, args) => {
      if (args.includes("is-enabled")) return enabled ? "" : new Error("disabled");
      if (args[1] === "enable") enabled = true;
      if (args[1] === "disable") enabled = false;
      return "";
    });
    const env = {};
    await new StartupService({ platform: "linux", command: { program: "/old/qalaa-daemon", args: ["--background"] }, home, env, run }).enable();
    await new StartupService({ platform: "linux", command: { program: "/old/qalaa-daemon", args: ["--background"] }, home, env, run }).disable();
    const moved = new StartupService({ platform: "linux", command: simple, home, env, run });
    expect(await moved.status()).toMatchObject({ registered: true, current: false });
    expect(await moved.repair()).toBe(true);
    expect(await moved.status()).toMatchObject({ registered: true, current: true, enabled: false });
    expect(await moved.repair()).toBe(false);
    // Never registers on its own.
    const fresh = new StartupService({ platform: "linux", command: simple, home: await temp(), env, run });
    expect(await fresh.repair()).toBe(false);
    expect(await fresh.status()).toMatchObject({ registered: false });
  });
});

describe("macOS", () => {
  it("writes the LaunchAgent, loads it only when asked, and reads enabled state from launchd", async () => {
    const home = await temp();
    const disabled = new Set<string>();
    const { run, calls } = fakeRun((_p, args) => {
      if (args[0] === "print-disabled") return [...disabled].map((l) => `\t"${l}" => disabled`).join("\n");
      if (args[0] === "disable") disabled.add(args[1]!.split("/").pop()!);
      if (args[0] === "enable") disabled.delete(args[1]!.split("/").pop()!);
      return "";
    });
    const service = new StartupService({ platform: "darwin", command: simple, home, run, uid: 501 });
    expect(await service.enable({ startNow: true })).toMatchObject({ mechanism: "launch-agent", registered: true, enabled: true, current: true });
    expect(calls).toContainEqual(["launchctl", "bootstrap", "gui/501", join(home, "Library/LaunchAgents/app.qalaa.daemon.plist")]);
    expect(await service.disable()).toMatchObject({ enabled: false });
    expect(await service.remove()).toMatchObject({ registered: false });
    expect(calls).toContainEqual(["launchctl", "bootout", "gui/501/app.qalaa.daemon"]);
  });
});

describe("Windows", () => {
  const win: LaunchCommand = { program: "C:\\Program Files\\Qalaa\\qalaa-daemon.exe", args: ["--background"] };

  it("registers a logon task from an XML file it then deletes, and removes the Run-key fallback", async () => {
    const tmp = await temp();
    let taskXml: string | null = null;
    let xmlFile = "";
    const { run, calls } = fakeRun((program, args) => {
      if (program === "reg" && args[0] === "query") return new Error("not found");
      if (program === "schtasks" && args[0] === "/Create") {
        xmlFile = args[args.indexOf("/XML") + 1]!;
        return "";
      }
      if (program === "schtasks" && args[0] === "/Query") return taskXml ?? new Error("not found");
      return "";
    });
    const service = new StartupService({ platform: "win32", command: win, run, windowsUser: "PC\\me", tmp });
    await service.enable();
    expect(existsSync(xmlFile)).toBe(false);
    taskXml = scheduledTask(win, "PC\\me");
    expect(await service.status()).toMatchObject({ mechanism: "task-scheduler", registered: true, enabled: true, current: true });
    expect(calls).toContainEqual(["schtasks", "/Create", "/TN", "\\Qalaa\\Background service", "/XML", xmlFile, "/F"]);
    expect(calls).toContainEqual(["reg", "delete", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "QalaaBackgroundService", "/f"]);
    await service.disable();
    expect(calls).toContainEqual(["schtasks", "/Change", "/TN", "\\Qalaa\\Background service", "/DISABLE"]);
  });

  it("falls back to the Run key when Windows refuses the task, quoting the path", async () => {
    let runValue: string | null = null;
    const { run } = fakeRun((program, args) => {
      if (program === "schtasks") return new Error("ERROR: Access is denied.");
      if (program === "reg" && args[0] === "add") runValue = args[args.indexOf("/d") + 1]!;
      if (program === "reg" && args[0] === "delete") runValue = null;
      if (program === "reg" && args[0] === "query") return runValue === null ? new Error("not found") : `\n    QalaaBackgroundService    REG_SZ    ${runValue}\n`;
      return "";
    });
    const service = new StartupService({ platform: "win32", command: win, run, windowsUser: "PC\\me", tmp: await temp() });
    expect(await service.enable()).toMatchObject({ mechanism: "run-key", registered: true, enabled: true, current: true, restartsAfterCrash: false });
    expect(runValue).toBe('"C:\\Program Files\\Qalaa\\qalaa-daemon.exe" --background');
    await service.enable();
    expect(await service.remove()).toMatchObject({ registered: false });
  });
});

describe("over qalaa-ipc", () => {
  it("turning it off needs a verified caller; turning it on doesn't", async () => {
    expect(needsVerifiedCaller("startup.set", { enabled: false })).toBe(true);
    expect(needsVerifiedCaller("startup.set", {})).toBe(true);
    expect(needsVerifiedCaller("startup.set", { enabled: true })).toBe(false);
    expect(needsVerifiedCaller("startup.get", {})).toBe(false);
  });

  it("checks its parameters and reports a missing service", async () => {
    const { run } = fakeRun(() => "");
    const startup = new StartupService({ platform: "linux", command: simple, home: await temp(), env: {}, run });
    const handlers = createHandlers({ version: "test", startup } as never, () => undefined);
    await expect(handlers["startup.set"]!({ enabled: "yes" })).rejects.toMatchObject({ code: "bad_params" });
    expect(await handlers["startup.set"]!({ enabled: true })).toMatchObject({ registered: true, enabled: true });
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["startup.get"]!(undefined)).rejects.toMatchObject({ code: "unavailable" });
  });

  it("an unsupported system says so", async () => {
    const service = new StartupService({ platform: "freebsd" as NodeJS.Platform, command: simple, home: await temp(), run: fakeRun(() => "").run });
    expect(await service.status()).toMatchObject({ supported: false, reason: "Starting at login isn't available on this system." });
    await expect(service.enable()).rejects.toMatchObject({ code: "failed" });
  });
});

describe("one service per user", () => {
  it("only one of many simultaneous starts gets the lock", async () => {
    const file = join(await temp(), "daemon.lock");
    const pids = Array.from({ length: 12 }, (_, i) => 100_000 + i);
    const alive = (pid: number) => pids.includes(pid);
    const locks = await Promise.all(pids.map((pid) => acquireInstanceLock(file, pid, alive)));
    expect(locks.filter(Boolean)).toHaveLength(1);
  });

  it("takes over a lock left by a crashed run, never a live one, and releases only its own", async () => {
    const file = join(await temp(), "daemon.lock");
    await writeFile(file, "424242 2026-12-01T00:00:00.000Z\n");
    expect(await acquireInstanceLock(file, 1, (pid) => pid !== 424242 && pid === 7)).not.toBeNull();
    // Now held by pid 1, which is alive.
    expect(await acquireInstanceLock(file, 2, (pid) => pid === 1)).toBeNull();
    const garbage = join(await temp(), "daemon.lock");
    await writeFile(garbage, "not a pid");
    const lock = await acquireInstanceLock(garbage, 3, () => false);
    expect(lock).not.toBeNull();
    await writeFile(garbage, "9 someone else\n");
    await lock!.release();
    expect(existsSync(garbage)).toBe(true);
  });

  it("the log file rolls over at its limit", async () => {
    const file = join(await temp(), "daemon.log");
    appendLog(file, "a".repeat(60), 100);
    appendLog(file, "b".repeat(60), 100);
    expect(await readFile(`${file}.1`, "utf8")).toBe("a".repeat(60));
    expect(await readFile(file, "utf8")).toBe("b".repeat(60));
  });
});

describe.skipIf(process.platform === "win32")("the real background service", () => {
  it("a second start exits at once with code 0, leaving the first running", async () => {
    const dir = await temp();
    const env = { ...process.env, QALAA_DATA_DIR: dir, QALAA_IPC_ENDPOINT: join(dir, "d.sock"), QALAA_OFFLINE: "1" };
    // Built here, so the test doesn't depend on an earlier `npm run build`.
    const script = join(dir, "daemon.js");
    const { build } = await import("esbuild");
    await build({ entryPoints: [join(__dirname, "../src/daemon.ts")], outfile: script, bundle: true, platform: "node", format: "cjs", target: "node22", logLevel: "warning", define: { __QALAA_VERSION__: '"test"' } });
    const first = spawn(process.execPath, [script], { env, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    first.stdout.on("data", (d) => (out += String(d)));
    first.stderr.on("data", (d) => (out += String(d)));
    try {
      for (let i = 0; i < 300 && !out.includes("ready"); i++) await new Promise((r) => setTimeout(r, 100));
      expect(out).toContain("Qalaa background service ready.");
      const second = spawn(process.execPath, [script], { env, stdio: ["ignore", "pipe", "pipe"] });
      let said = "";
      second.stdout.on("data", (d) => (said += String(d)));
      const code = await new Promise<number | null>((resolve) => second.once("exit", resolve));
      expect(code).toBe(0);
      expect(said).toContain("already running");
      expect(first.exitCode).toBeNull();
      expect(await readFile(join(dir, "daemon.lock"), "utf8")).toMatch(new RegExp(`^${first.pid} `));
    } finally {
      first.kill("SIGTERM");
      await new Promise((resolve) => first.once("exit", resolve));
    }
    // A clean stop takes the lock with it.
    expect(existsSync(join(dir, "daemon.lock"))).toBe(false);
  }, 60_000);
});

const FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/startup.json");

it("startup replies match the fixture the Rust client decodes", async () => {
  const home = await temp();
  let enabled = false;
  const systemd = fakeRun((_p, args) => {
    if (args.includes("is-enabled")) return enabled ? "" : new Error("disabled");
    if (args[1] === "enable") enabled = true;
    return "";
  });
  const fixture = {
    systemd: await new StartupService({ platform: "linux", command: simple, home, env: {}, run: systemd.run }).enable(),
    autostart: await new StartupService({ platform: "linux", command: simple, home: await temp(), env: {}, run: fakeRun(() => new Error("no bus")).run }).enable(),
    unsupported: await new StartupService({ platform: "aix", command: simple, home: await temp(), run: fakeRun(() => "").run }).status(),
  };
  if (process.env.UPDATE_FIXTURES) await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});

describe("what a login entry runs", () => {
  it("the single executable itself, Node and the script in development, and on Windows the windowless launcher", async () => {
    const { launchCommand } = await import("../src/daemon");
    expect(launchCommand("/opt/qalaa/qalaa-daemon", undefined, true, "linux", () => true)).toEqual({ program: "/opt/qalaa/qalaa-daemon", args: ["--background"] });
    expect(launchCommand("/usr/bin/node", "/src/dist/daemon.js", false, "linux", () => true)).toEqual({ program: "/usr/bin/node", args: ["/src/dist/daemon.js", "--background"] });
    expect(launchCommand("C:\\Qalaa\\qalaa-daemon.exe", undefined, true, "win32", () => true).args).toEqual(["--run-service"]);
    expect(launchCommand("C:\\Qalaa\\qalaa-daemon.exe", undefined, true, "win32", () => false)).toMatchObject({ args: ["--background"] });
  });
});
