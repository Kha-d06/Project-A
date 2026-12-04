/**
 * Start at login: registers, repairs, turns on or off, and removes the
 * per-user entry that starts the background service when this person signs in
 * (engine/startup.ts builds the files). Idempotent: registering twice writes
 * the same file and never adds a second entry.
 *
 * What's reported is read back from the system (systemctl, launchctl,
 * schtasks, reg), not assumed from what was written.
 */
import { execFile, spawn } from "node:child_process";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir, userInfo } from "node:os";
import { dirname, join } from "node:path";

import {
  AGENT_LABEL,
  type LaunchCommand,
  RUN_KEY,
  RUN_VALUE,
  type StartupMechanism,
  TASK_NAME,
  UNIT_NAME,
  autostartEntry,
  autostartPath,
  launchAgent,
  launchAgentLog,
  launchAgentPath,
  parseAutostart,
  parseLaunchAgent,
  parseLaunchctlPrint,
  parseRunKey,
  parseScheduledTask,
  parseSystemdExec,
  parseWindowsCommandLine,
  sameCommand,
  scheduledTask,
  systemdUnit,
  systemdUnitPath,
  windowsCommandLine,
} from "../engine/startup";
import { atomicWrite } from "./atomic-write";
import { IpcError } from "./protocol";

export interface StartupStatus {
  supported: boolean;
  /** How it's (or would be) started; null where nothing is available. */
  mechanism: StartupMechanism | null;
  /** An entry exists. */
  registered: boolean;
  /** The entry exists and will start the service at the next login. */
  enabled: boolean;
  /** The entry starts this installation (false after a move or an upgrade to a new folder). */
  current: boolean;
  /** The system restarts the service after a crash with this mechanism. */
  restartsAfterCrash: boolean;
  /** Plain-words reason when unsupported or when the last change failed. */
  reason: string | null;
}

/** Runs a program with arguments (never a shell); rejects on a non-zero exit with its output. */
export type Run = (program: string, args: string[]) => Promise<{ stdout: string; stderr: string }>;

export const run: Run = (program, args) =>
  new Promise((resolve, reject) =>
    execFile(program, args, { timeout: 20_000, windowsHide: true, maxBuffer: 1024 * 1024 }, (error, stdout, stderr) => {
      if (error) {
        const failure = new Error(String(stderr || error.message).trim().slice(0, 300)) as Error & { code?: unknown; stdout?: string };
        failure.code = (error as NodeJS.ErrnoException).code ?? (error as { code?: unknown }).code;
        failure.stdout = String(stdout);
        reject(failure);
      } else resolve({ stdout: String(stdout), stderr: String(stderr) });
    }),
  );

export interface StartupDeps {
  platform: NodeJS.Platform;
  command: LaunchCommand;
  home?: string;
  env?: NodeJS.ProcessEnv;
  run?: Run;
  /** Windows: DOMAIN\user for the task's logon trigger. */
  windowsUser?: string;
  uid?: number;
  tmp?: string;
  /** Starts the service now, detached (mechanisms with no "start" of their own); replaced in tests. */
  start?: (command: LaunchCommand) => void;
}

/** Starts a program detached from this process, with no window and no inherited input or output. */
export function startDetached(command: LaunchCommand): void {
  spawn(command.program, command.args, { detached: true, stdio: "ignore", windowsHide: true }).unref();
}

export class StartupService {
  private readonly home: string;
  private readonly env: NodeJS.ProcessEnv;
  private readonly run: Run;
  private lastError: string | null = null;

  constructor(private readonly deps: StartupDeps) {
    this.home = deps.home ?? homedir();
    this.env = deps.env ?? process.env;
    this.run = deps.run ?? run;
  }

  private ok(program: string, args: string[]): Promise<boolean> {
    return this.run(program, args).then(
      () => true,
      () => false,
    );
  }

  private async read(file: string): Promise<string | null> {
    return readFile(file, "utf8").catch(() => null);
  }

  /** Which mechanism this computer offers, checked each time (systemd may be absent in containers or WSL). */
  async mechanism(): Promise<StartupMechanism | null> {
    switch (this.deps.platform) {
      case "linux":
        // A systemd user manager answers here only when one runs for this login.
        return (await this.ok("systemctl", ["--user", "show-environment"])) ? "systemd-user" : "xdg-autostart";
      case "darwin":
        return "launch-agent";
      case "win32":
        // The Run key is used only when Windows refused the task; status() finds whichever exists.
        return (await this.ok("reg", ["query", RUN_KEY, "/v", RUN_VALUE])) ? "run-key" : "task-scheduler";
      default:
        return null;
    }
  }

  async status(): Promise<StartupStatus> {
    const mechanism = await this.mechanism();
    const base = { mechanism, reason: this.lastError, restartsAfterCrash: mechanism === "systemd-user" || mechanism === "launch-agent" || mechanism === "task-scheduler" };
    const { platform, command } = this.deps;
    switch (mechanism) {
      case "systemd-user": {
        const unit = await this.read(systemdUnitPath(this.home, this.env));
        const enabled = unit !== null && (await this.ok("systemctl", ["--user", "is-enabled", "--quiet", UNIT_NAME]));
        return { ...base, supported: true, registered: unit !== null, enabled, current: unit !== null && sameCommand(parseSystemdExec(unit), command, platform) };
      }
      case "xdg-autostart": {
        const entry = await this.read(autostartPath(this.home, this.env));
        const parsed = entry === null ? null : parseAutostart(entry);
        return { ...base, supported: true, registered: entry !== null, enabled: Boolean(parsed?.enabled), current: sameCommand(parsed?.words ?? null, command, platform) };
      }
      case "launch-agent": {
        const plist = await this.read(launchAgentPath(this.home));
        const disabled = await this.launchAgentDisabled();
        return { ...base, supported: true, registered: plist !== null, enabled: plist !== null && !disabled, current: plist !== null && sameCommand(parseLaunchAgent(plist), command, platform) };
      }
      case "task-scheduler": {
        const task = await this.run("schtasks", ["/Query", "/TN", TASK_NAME, "/XML"]).then(
          (r) => r.stdout,
          () => null,
        );
        const parsed = task === null ? null : parseScheduledTask(task);
        return { ...base, supported: true, registered: task !== null, enabled: Boolean(task !== null && parsed?.enabled), current: sameCommand(parsed?.words ?? null, command, platform) };
      }
      case "run-key": {
        const line = await this.run("reg", ["query", RUN_KEY, "/v", RUN_VALUE]).then(
          (r) => parseRunKey(r.stdout),
          () => null,
        );
        return { ...base, supported: true, registered: line !== null, enabled: line !== null, current: line !== null && sameCommand(parseWindowsCommandLine(line), command, platform) };
      }
      default:
        return { ...base, supported: false, registered: false, enabled: false, current: false, reason: "Starting at login isn't available on this system." };
    }
  }

  private domain(): string {
    return `gui/${this.deps.uid ?? process.getuid?.() ?? userInfo().uid}`;
  }

  private async launchAgentDisabled(): Promise<boolean> {
    const out = await this.run("launchctl", ["print-disabled", this.domain()]).then(
      (r) => r.stdout,
      () => "",
    );
    return new RegExp(`"${AGENT_LABEL.replace(/\./g, "\\.")}"\\s*=>\\s*(true|disabled)`).test(out);
  }

  /**
   * Registers (or repairs) the entry for this installation and turns it on.
   * `startNow` also starts the service, for installers; the running service
   * itself never asks for that.
   */
  async enable(options: { startNow?: boolean } = {}): Promise<StartupStatus> {
    this.lastError = null;
    try {
      await this.register(options.startNow ?? false);
    } catch (error) {
      this.lastError = error instanceof Error ? error.message : String(error);
      throw new IpcError("failed", `Couldn't turn on starting at login: ${this.lastError}`);
    }
    return this.status();
  }

  private async register(startNow: boolean): Promise<void> {
    const { command } = this.deps;
    switch (await this.mechanism()) {
      case "systemd-user": {
        const file = systemdUnitPath(this.home, this.env);
        await mkdir(dirname(file), { recursive: true });
        await atomicWrite(file, systemdUnit(command));
        await this.run("systemctl", ["--user", "daemon-reload"]);
        await this.run("systemctl", ["--user", "enable", ...(startNow ? ["--now"] : []), UNIT_NAME]);
        // An old XDG entry from a fallback would start a second copy.
        await rm(autostartPath(this.home, this.env), { force: true });
        return;
      }
      case "xdg-autostart": {
        const file = autostartPath(this.home, this.env);
        await mkdir(dirname(file), { recursive: true });
        await atomicWrite(file, autostartEntry(command));
        // Autostart runs only at the next login; start it now when asked. A second copy just exits.
        if (startNow) (this.deps.start ?? startDetached)(command);
        return;
      }
      case "launch-agent": {
        const file = launchAgentPath(this.home);
        await mkdir(dirname(file), { recursive: true });
        await mkdir(dirname(launchAgentLog(this.home)), { recursive: true });
        await atomicWrite(file, launchAgent(command, this.home));
        await this.run("launchctl", ["enable", `${this.domain()}/${AGENT_LABEL}`]).catch(() => undefined);
        if (startNow) {
          // bootstrap fails when it's already loaded: unload first, so a changed path takes effect.
          await this.run("launchctl", ["bootout", `${this.domain()}/${AGENT_LABEL}`]).catch(() => undefined);
          await this.run("launchctl", ["bootstrap", this.domain(), file]);
        }
        return;
      }
      case "task-scheduler":
      case "run-key": {
        const user = this.deps.windowsUser ?? `${this.env.USERDOMAIN ?? ""}${this.env.USERDOMAIN ? "\\" : ""}${this.env.USERNAME ?? userInfo().username}`;
        // schtasks reads the task's XML from a file; it holds no secret.
        const file = join(this.deps.tmp ?? tmpdir(), `qalaa-task-${process.pid}-${Date.now()}.xml`);
        await writeFile(file, `﻿${scheduledTask(command, user)}`, "utf16le");
        try {
          await this.run("schtasks", ["/Create", "/TN", TASK_NAME, "/XML", file, "/F"]);
          // The task replaces a Run-key fallback, so it doesn't start twice.
          await this.run("reg", ["delete", RUN_KEY, "/v", RUN_VALUE, "/f"]).catch(() => undefined);
          if (startNow) await this.run("schtasks", ["/Run", "/TN", TASK_NAME]).catch(() => undefined);
        } catch {
          // Some Windows setups refuse logon tasks without administrator rights: the Run key needs none.
          await this.run("reg", ["add", RUN_KEY, "/v", RUN_VALUE, "/t", "REG_SZ", "/d", windowsCommandLine(command), "/f"]);
          if (startNow) (this.deps.start ?? startDetached)(command);
        } finally {
          await rm(file, { force: true });
        }
        return;
      }
      default:
        throw new Error("Starting at login isn't available on this system.");
    }
  }

  /** Keeps the entry but stops it starting at login. */
  async disable(): Promise<StartupStatus> {
    this.lastError = null;
    try {
      switch (await this.mechanism()) {
        case "systemd-user":
          await this.run("systemctl", ["--user", "disable", UNIT_NAME]);
          break;
        case "xdg-autostart": {
          const file = autostartPath(this.home, this.env);
          const entry = await this.read(file);
          if (entry !== null) await atomicWrite(file, entry.replace(/^X-GNOME-Autostart-enabled=.*$/m, "X-GNOME-Autostart-enabled=false").replace(/^Hidden=.*\n?/m, "") + "Hidden=true\n");
          break;
        }
        case "launch-agent":
          await this.run("launchctl", ["disable", `${this.domain()}/${AGENT_LABEL}`]);
          break;
        case "task-scheduler":
          await this.run("schtasks", ["/Change", "/TN", TASK_NAME, "/DISABLE"]);
          break;
        case "run-key":
          // The Run key has no "off": the value goes, and enable() writes it again.
          await this.run("reg", ["delete", RUN_KEY, "/v", RUN_VALUE, "/f"]);
          break;
        default:
          throw new Error("Starting at login isn't available on this system.");
      }
    } catch (error) {
      this.lastError = error instanceof Error ? error.message : String(error);
      throw new IpcError("failed", `Couldn't turn off starting at login: ${this.lastError}`);
    }
    return this.status();
  }

  /**
   * Removes every entry this service could have made, and stops the service
   * those entries started (uninstall). Missing entries are fine. A service
   * started from the Run key or XDG autostart isn't tracked by the system, so
   * the uninstaller stops that one itself.
   */
  async remove(): Promise<StartupStatus> {
    const ignore = () => undefined;
    switch (this.deps.platform) {
      case "linux":
        if (await this.ok("systemctl", ["--user", "show-environment"])) {
          await this.run("systemctl", ["--user", "disable", "--now", UNIT_NAME]).catch(ignore);
        }
        await rm(systemdUnitPath(this.home, this.env), { force: true });
        await rm(autostartPath(this.home, this.env), { force: true });
        await this.run("systemctl", ["--user", "daemon-reload"]).catch(ignore);
        break;
      case "darwin":
        await this.run("launchctl", ["bootout", `${this.domain()}/${AGENT_LABEL}`]).catch(ignore);
        await rm(launchAgentPath(this.home), { force: true });
        break;
      case "win32":
        await this.run("schtasks", ["/End", "/TN", TASK_NAME]).catch(ignore);
        await this.run("schtasks", ["/Delete", "/TN", TASK_NAME, "/F"]).catch(ignore);
        await this.run("reg", ["delete", RUN_KEY, "/v", RUN_VALUE, "/f"]).catch(ignore);
        break;
      default:
        break;
    }
    return this.status();
  }

  /**
   * At service start: an entry left by an earlier installation in another
   * folder is pointed at this one, keeping whether it was on. Nothing is
   * registered here that the person (or the installer) didn't ask for.
   */
  async repair(): Promise<boolean> {
    const status = await this.status();
    if (!status.registered || status.current) return false;
    const wasOn = status.enabled;
    await this.register(false);
    if (!wasOn) await this.disable();
    return true;
  }
}
