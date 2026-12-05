/**
 * The tray at login and the qalaa:// link handler (engine/integration.ts,
 * core/integration-service.ts): what is written, that the link reaches the
 * tray as one argument, and that uninstall removes it all.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { IntegrationService } from "../src/core/integration-service";
import type { Run } from "../src/core/startup-service";
import { trayAgent, urlHandlerEntry, windowsRegistration, windowsUrlCommand } from "../src/engine/integration";
import { parseAutostart, parseLaunchAgent, parseWindowsCommandLine } from "../src/engine/startup";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});
async function temp() {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-integration-"));
  folders.push(dir);
  return dir;
}
function fakeRun(answer: (program: string, args: string[]) => string | Error = () => "") {
  const calls: string[][] = [];
  const run: Run = async (program, args) => {
    calls.push([program, ...args]);
    const out = answer(program, args);
    if (out instanceof Error) throw out;
    return { stdout: out, stderr: "" };
  };
  return { run, calls };
}

const tray = "/opt/Qalaa App/qalaa-tray";

describe("what is written", () => {
  it("Linux: the link reaches the tray as one argument after --open-url", () => {
    const entry = urlHandlerEntry(tray);
    expect(entry).toContain("MimeType=x-scheme-handler/qalaa;");
    expect(entry).toContain("NoDisplay=true");
    // %u is a field code the desktop replaces with the link, quoted as one word.
    const exec = entry.split("\n").find((l) => l.startsWith("Exec="))!;
    expect(exec).toBe('Exec="/opt/Qalaa App/qalaa-tray" --open-url %u');
    expect(parseAutostart(entry.replace(" --open-url %u", "")).words).toEqual([tray]);
  });

  it("Windows: a URL protocol whose command passes the link quoted, and the tray at login", () => {
    const win = "C:\\Program Files\\Qalaa\\qalaa-tray.exe";
    expect(windowsUrlCommand(win)).toBe('"C:\\Program Files\\Qalaa\\qalaa-tray.exe" --open-url "%1"');
    // What Windows runs once it put the link in place of %1.
    expect(parseWindowsCommandLine(windowsUrlCommand(win).replace("%1", "qalaa://safepay?url=https%3A%2F%2Fa.example%2F"))).toEqual([
      win,
      "--open-url",
      "qalaa://safepay?url=https%3A%2F%2Fa.example%2F",
    ]);
    // Quoted even without spaces.
    expect(windowsUrlCommand("C:\\Q\\qalaa-tray.exe")).toBe('"C:\\Q\\qalaa-tray.exe" --open-url "%1"');
    const reg = windowsRegistration(win, "HKCU\\Run");
    expect(reg[1]).toEqual(["add", "HKCU\\Software\\Classes\\qalaa", "/v", "URL Protocol", "/d", "", "/f"]);
    expect(reg[3]).toEqual(["add", "HKCU\\Run", "/v", "QalaaTray", "/t", "REG_SZ", "/d", `"${win}"`, "/f"]);
  });

  it("macOS: a LaunchAgent that starts the tray at login", () => {
    expect(parseLaunchAgent(trayAgent("/Applications/Qalaa & Co.app/Contents/MacOS/qalaa-tray"))).toEqual(["/Applications/Qalaa & Co.app/Contents/MacOS/qalaa-tray"]);
  });
});

describe("the integration service", () => {
  it("Linux: installs, reads back, and removes everything", async () => {
    const home = await temp();
    const { run, calls } = fakeRun((program, args) => (program === "xdg-mime" && args[0] === "query" ? "qalaa-url-handler.desktop\n" : ""));
    const service = new IntegrationService({ platform: "linux", tray, home, env: {}, run });
    expect(await service.status()).toMatchObject({ trayAtLogin: false, linkHandler: false });
    expect(await service.install()).toMatchObject({ tray, trayAtLogin: true, linkHandler: true });
    expect(await service.install()).toMatchObject({ trayAtLogin: true, linkHandler: true });
    expect(calls).toContainEqual(["xdg-mime", "default", "qalaa-url-handler.desktop", "x-scheme-handler/qalaa"]);
    expect(await readFile(join(home, ".local/share/applications/qalaa-url-handler.desktop"), "utf8")).toBe(urlHandlerEntry(tray));
    expect(await service.remove()).toMatchObject({ trayAtLogin: false, linkHandler: false });
    expect(existsSync(join(home, ".config/autostart/qalaa-tray.desktop"))).toBe(false);
  });

  it("says so when the tray isn't installed, and registers nothing", async () => {
    const { run, calls } = fakeRun();
    const service = new IntegrationService({ platform: "linux", tray: null, home: await temp(), env: {}, run });
    expect(await service.install()).toMatchObject({ tray: null, linkHandler: false, notes: [expect.stringContaining("isn't installed")] });
    expect(calls).toEqual([]);
  });

  it("Windows: writes the registry with reg.exe and removes the whole key", async () => {
    const win = "C:\\Program Files\\Qalaa\\qalaa-tray.exe";
    const { run, calls } = fakeRun();
    const service = new IntegrationService({ platform: "win32", tray: win, run });
    await service.install();
    expect(calls.filter((c) => c[0] === "reg" && c[1] === "add")).toHaveLength(6);
    expect(calls).toContainEqual(["reg", "add", "HKCU\\Software\\Classes\\AppUserModelId\\app.qalaa.desktop", "/v", "IconUri", "/t", "REG_EXPAND_SZ", "/d", "C:\\Program Files\\Qalaa\\qalaa.png", "/f"]);
    await service.remove();
    expect(calls).toContainEqual(["reg", "delete", "HKCU\\Software\\Classes\\qalaa", "/f"]);
    expect(calls).toContainEqual(["reg", "delete", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "/v", "QalaaTray", "/f"]);
    expect(calls).toContainEqual(["reg", "delete", "HKCU\\Software\\Classes\\AppUserModelId\\app.qalaa.desktop", "/f"]);
  });

  it.skipIf(spawnSync("xdg-mime", ["--version"]).status !== 0)("Linux, real xdg-mime: the desktop's default for qalaa:// is this handler, until removed", async () => {
    const home = await temp();
    const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: join(home, ".config"), XDG_DATA_HOME: join(home, ".local/share") };
    const service = new IntegrationService({ platform: "linux", tray, home, env });
    // The real xdg-mime reads HOME and XDG_* from the environment of the process that runs it.
    const realRun: Run = (program, args) =>
      new Promise((resolve, reject) => {
        const r = spawnSync(program, args, { env, encoding: "utf8" });
        if (r.status === 0) resolve({ stdout: r.stdout, stderr: r.stderr });
        else reject(new Error(r.stderr || `exit ${r.status}`));
      });
    const real = new IntegrationService({ platform: "linux", tray, home, env, run: realRun });
    expect(await real.install()).toMatchObject({ linkHandler: true });
    expect(spawnSync("xdg-mime", ["query", "default", "x-scheme-handler/qalaa"], { env, encoding: "utf8" }).stdout.trim()).toBe("qalaa-url-handler.desktop");
    await real.remove();
    expect((await service.status()).linkHandler).toBe(false);
  });
});
