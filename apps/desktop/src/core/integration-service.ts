/**
 * Installs and removes the tray icon's login entry and the qalaa:// link
 * handler (engine/integration.ts), and reads back what's registered. Run by
 * installers through `qalaa-daemon --startup enable-now|remove`, never by
 * the running service on its own.
 */
import { mkdir, readFile, rm } from "node:fs/promises";
import { homedir, userInfo } from "node:os";
import { dirname, join } from "node:path";

import {
  AUMID_KEY,
  SCHEME_KEY,
  TRAY_AGENT_LABEL,
  TRAY_RUN_VALUE,
  URL_HANDLER_FILE,
  applicationsDir,
  trayAgent,
  trayAgentPath,
  trayAutostartEntry,
  trayAutostartPath,
  urlHandlerEntry,
  windowsRegistration,
  windowsUrlCommand,
} from "../engine/integration";
import { RUN_KEY } from "../engine/startup";
import { atomicWrite } from "./atomic-write";
import { type Run, run as realRun } from "./startup-service";

export interface IntegrationStatus {
  /** The tray program this installation ships, or null when it isn't installed. */
  tray: string | null;
  trayAtLogin: boolean;
  /** qalaa:// links open this installation's tray program. */
  linkHandler: boolean;
  /** Why something isn't registered, in plain words. */
  notes: string[];
}

export interface IntegrationDeps {
  platform: NodeJS.Platform;
  /** Path of qalaa-tray, or null. */
  tray: string | null;
  home?: string;
  env?: NodeJS.ProcessEnv;
  run?: Run;
  uid?: number;
}

export class IntegrationService {
  private readonly home: string;
  private readonly env: NodeJS.ProcessEnv;
  private readonly run: Run;

  constructor(private readonly deps: IntegrationDeps) {
    this.home = deps.home ?? homedir();
    this.env = deps.env ?? process.env;
    this.run = deps.run ?? realRun;
  }

  private read(file: string): Promise<string | null> {
    return readFile(file, "utf8").catch(() => null);
  }

  private out(program: string, args: string[]): Promise<string | null> {
    return this.run(program, args).then(
      (r) => r.stdout,
      () => null,
    );
  }

  async status(): Promise<IntegrationStatus> {
    const { tray, platform } = this.deps;
    const notes: string[] = [];
    if (!tray) return { tray: null, trayAtLogin: false, linkHandler: false, notes: ["The tray program isn't installed next to the background service."] };
    switch (platform) {
      case "linux": {
        const autostart = await this.read(trayAutostartPath(this.home, this.env));
        const handler = await this.read(join(applicationsDir(this.home, this.env), URL_HANDLER_FILE));
        const fileOk = handler !== null && handler === urlHandlerEntry(tray);
        const chosen = (await this.out("xdg-mime", ["query", "default", "x-scheme-handler/qalaa"]))?.trim();
        if (fileOk && chosen === undefined) notes.push("xdg-mime isn't installed, so the desktop may not know Qalaa opens qalaa:// links.");
        return { tray, trayAtLogin: autostart === trayAutostartEntry(tray), linkHandler: fileOk && (chosen === undefined || chosen === URL_HANDLER_FILE), notes };
      }
      case "win32": {
        const command = await this.out("reg", ["query", `${SCHEME_KEY}\\shell\\open\\command`, "/ve"]);
        const runValue = await this.out("reg", ["query", RUN_KEY, "/v", TRAY_RUN_VALUE]);
        return { tray, trayAtLogin: runValue?.includes(tray) ?? false, linkHandler: command?.includes(windowsUrlCommand(tray)) ?? false, notes };
      }
      case "darwin": {
        const agent = await this.read(trayAgentPath(this.home));
        notes.push("qalaa:// links are declared by the app bundle (Info.plist), not registered here.");
        return { tray, trayAtLogin: agent === trayAgent(tray), linkHandler: false, notes };
      }
      default:
        return { tray, trayAtLogin: false, linkHandler: false, notes: ["Not available on this system."] };
    }
  }

  /** Registers the tray at login and the link handler; starts the tray when `startNow`. */
  async install(options: { startNow?: boolean } = {}): Promise<IntegrationStatus> {
    const { tray, platform } = this.deps;
    if (!tray) return this.status();
    switch (platform) {
      case "linux": {
        const autostart = trayAutostartPath(this.home, this.env);
        await mkdir(dirname(autostart), { recursive: true });
        await atomicWrite(autostart, trayAutostartEntry(tray));
        const apps = applicationsDir(this.home, this.env);
        await mkdir(apps, { recursive: true });
        await atomicWrite(join(apps, URL_HANDLER_FILE), urlHandlerEntry(tray));
        await this.run("xdg-mime", ["default", URL_HANDLER_FILE, "x-scheme-handler/qalaa"]).catch(() => undefined);
        await this.run("update-desktop-database", [apps]).catch(() => undefined);
        break;
      }
      case "win32":
        for (const args of windowsRegistration(tray, RUN_KEY)) await this.run("reg", args);
        break;
      case "darwin": {
        const file = trayAgentPath(this.home);
        await mkdir(dirname(file), { recursive: true });
        await atomicWrite(file, trayAgent(tray));
        if (options.startNow) {
          const domain = `gui/${this.deps.uid ?? process.getuid?.() ?? userInfo().uid}`;
          await this.run("launchctl", ["bootout", `${domain}/${TRAY_AGENT_LABEL}`]).catch(() => undefined);
          await this.run("launchctl", ["bootstrap", domain, file]).catch(() => undefined);
        }
        break;
      }
      default:
        break;
    }
    return this.status();
  }

  /** Removes the tray's login entry and the link handler (uninstall). Missing entries are fine. */
  async remove(): Promise<IntegrationStatus> {
    const ignore = () => undefined;
    switch (this.deps.platform) {
      case "linux":
        await rm(trayAutostartPath(this.home, this.env), { force: true });
        await rm(join(applicationsDir(this.home, this.env), URL_HANDLER_FILE), { force: true });
        await this.run("update-desktop-database", [applicationsDir(this.home, this.env)]).catch(ignore);
        break;
      case "win32":
        await this.run("reg", ["delete", SCHEME_KEY, "/f"]).catch(ignore);
        await this.run("reg", ["delete", RUN_KEY, "/v", TRAY_RUN_VALUE, "/f"]).catch(ignore);
        await this.run("reg", ["delete", AUMID_KEY, "/f"]).catch(ignore);
        break;
      case "darwin": {
        const domain = `gui/${this.deps.uid ?? process.getuid?.() ?? userInfo().uid}`;
        await this.run("launchctl", ["bootout", `${domain}/${TRAY_AGENT_LABEL}`]).catch(ignore);
        await rm(trayAgentPath(this.home), { force: true });
        break;
      }
      default:
        break;
    }
    return this.status();
  }
}
