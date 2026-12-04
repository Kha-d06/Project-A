/**
 * Starting the background service at login, per operating system, without
 * administrator rights:
 *
 * - Linux: a systemd user unit (restarts after a crash, with limits). Where
 *   there's no systemd user instance, an XDG autostart entry (no restart).
 * - macOS: a LaunchAgent in ~/Library/LaunchAgents (restarts after a crash,
 *   throttled).
 * - Windows: a Task Scheduler task for this user at logon (restarts after a
 *   failure, at most three times). Where Windows refuses the task, the
 *   current user's Run key (no restart).
 *
 * This file only builds the files and commands and reads their output; the
 * service in core/startup-service.ts runs them. Nothing here goes through a
 * shell: commands are argument lists.
 */
import { join } from "node:path";

export type StartupMechanism = "systemd-user" | "xdg-autostart" | "launch-agent" | "task-scheduler" | "run-key";

/** The program that starts the background service, and its arguments. */
export interface LaunchCommand {
  program: string;
  args: string[];
}

export const UNIT_NAME = "qalaa-daemon.service";
export const AUTOSTART_FILE = "qalaa-daemon.desktop";
export const AGENT_LABEL = "app.qalaa.daemon";
export const TASK_NAME = "\\Qalaa\\Background service";
export const RUN_KEY = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
export const RUN_VALUE = "QalaaBackgroundService";

/** Exit code for a problem a restart can't fix (sysexits EX_CONFIG): no restart loop. */
export const EXIT_CONFIG = 78;

/** Paths and arguments end up in service files: refuse anything that could break out of a line. */
export function checkCommand(command: LaunchCommand): LaunchCommand {
  const parts = [command.program, ...command.args];
  if (!command.program || parts.some((p) => /[\0\r\n]/.test(p) || p.length > 1024)) {
    throw new Error("The background service's location can't be used for starting at login.");
  }
  return command;
}

// ---- Linux: systemd user unit -------------------------------------------

/** One ExecStart word: quoted, with systemd's specifiers (%) and variables ($) escaped. */
export function systemdWord(word: string): string {
  const escaped = word.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/%/g, "%%").replace(/\$/g, "$$$$");
  return `"${escaped}"`;
}

export function systemdUnit(command: LaunchCommand): string {
  checkCommand(command);
  return [
    "[Unit]",
    "Description=Qalaa background service",
    "Documentation=https://github.com/Kha-d06/Project-A",
    // At most five starts in five minutes; then systemd stops trying until the next login or a manual start.
    "StartLimitIntervalSec=300",
    "StartLimitBurst=5",
    // After Qalaa is uninstalled, a user's leftover unit just doesn't start.
    `ConditionPathExists=${command.program.replace(/%/g, "%%")}`,
    "",
    "[Service]",
    "Type=simple",
    `ExecStart=${[command.program, ...command.args].map(systemdWord).join(" ")}`,
    "Restart=on-failure",
    "RestartSec=5",
    // A missing or broken install won't get better by restarting.
    `RestartPreventExitStatus=${EXIT_CONFIG}`,
    "TimeoutStopSec=15",
    "NoNewPrivileges=yes",
    "",
    "[Install]",
    "WantedBy=default.target",
    "",
  ].join("\n");
}

export function systemdUnitPath(home: string, env: NodeJS.ProcessEnv): string {
  return join(env.XDG_CONFIG_HOME || join(home, ".config"), "systemd", "user", UNIT_NAME);
}

/** The ExecStart line of a unit file, unquoted back into words (only what systemdWord writes). */
export function parseSystemdExec(unit: string): string[] | null {
  const line = unit.split("\n").find((l) => l.startsWith("ExecStart="));
  if (!line) return null;
  const words: string[] = [];
  const re = /"((?:[^"\\]|\\.)*)"/g;
  for (const m of line.slice("ExecStart=".length).matchAll(re)) {
    words.push(m[1]!.replace(/\\(.)/g, "$1").replace(/%%/g, "%").replace(/\$\$/g, "$"));
  }
  return words.length ? words : null;
}

// ---- Linux: XDG autostart ---------------------------------------------------

/**
 * One Exec word in a .desktop file. Plain words are written as they are: the
 * spec allows quoting, but some launchers (xdg-open's generic mode) fail on a
 * quoted program. Words with reserved characters are quoted, with " ` $ \
 * escaped, and each backslash escaped again for the key file; % is doubled.
 */
export function desktopWord(word: string): string {
  if (/^[A-Za-z0-9_/.+:@,=-]+$/.test(word)) return word;
  const quoted = word.replace(/[\\"`$]/g, (c) => `\\${c}`).replace(/%/g, "%%");
  return `"${quoted.replace(/\\/g, "\\\\")}"`;
}

export function autostartEntry(command: LaunchCommand): string {
  checkCommand(command);
  return [
    "[Desktop Entry]",
    "Type=Application",
    "Name=Qalaa background service",
    "Name[ar]=خدمة قلعة في الخلفية",
    `Exec=${[command.program, ...command.args].map(desktopWord).join(" ")}`,
    // Ignored once the program is gone (uninstalled).
    `TryExec=${command.program}`,
    "Terminal=false",
    "NoDisplay=true",
    "X-GNOME-Autostart-enabled=true",
    "",
  ].join("\n");
}

export function autostartPath(home: string, env: NodeJS.ProcessEnv): string {
  return join(env.XDG_CONFIG_HOME || join(home, ".config"), "autostart", AUTOSTART_FILE);
}

/** Exec words of an autostart entry written by autostartEntry(), and whether it's turned off. */
export function parseAutostart(entry: string): { words: string[] | null; enabled: boolean } {
  const lines = entry.split("\n");
  const exec = lines.find((l) => l.startsWith("Exec="));
  const enabled = !lines.some((l) => /^Hidden\s*=\s*true/i.test(l) || /^X-GNOME-Autostart-enabled\s*=\s*false/i.test(l));
  if (!exec) return { words: null, enabled };
  const words: string[] = [];
  // First the string-level escapes of the key file, then the quoting rules of Exec.
  const value = exec.slice("Exec=".length).replace(/\\(.)/g, (_m, c: string) => ({ s: " ", n: "\n", t: "\t", r: "\r" })[c] ?? (c === "\\" ? "\\" : `\\${c}`));
  for (const m of value.matchAll(/"((?:[^"\\]|\\.)*)"|([^\s"]+)/g)) {
    words.push(m[1] !== undefined ? m[1].replace(/\\([\\"`$])/g, "$1").replace(/%%/g, "%") : m[2]!.replace(/%%/g, "%"));
  }
  return { words: words.length ? words : null, enabled };
}

// ---- macOS: LaunchAgent ---------------------------------------------------

export function xml(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}

export function launchAgentPath(home: string): string {
  return join(home, "Library", "LaunchAgents", `${AGENT_LABEL}.plist`);
}

export function launchAgentLog(home: string): string {
  return join(home, "Library", "Logs", "Qalaa", "daemon.log");
}

export function launchAgent(command: LaunchCommand, home: string): string {
  checkCommand(command);
  const args = [command.program, ...command.args].map((a) => `\t\t<string>${xml(a)}</string>`).join("\n");
  const log = xml(launchAgentLog(home));
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>${AGENT_LABEL}</string>
\t<key>ProgramArguments</key>
\t<array>
${args}
\t</array>
\t<key>RunAtLoad</key>
\t<true/>
\t<key>KeepAlive</key>
\t<dict>
\t\t<key>SuccessfulExit</key>
\t\t<false/>
\t</dict>
\t<key>ThrottleInterval</key>
\t<integer>30</integer>
\t<key>ProcessType</key>
\t<string>Background</string>
\t<key>LimitLoadToSessionType</key>
\t<string>Aqua</string>
\t<key>StandardOutPath</key>
\t<string>${log}</string>
\t<key>StandardErrorPath</key>
\t<string>${log}</string>
</dict>
</plist>
`;
}

/** ProgramArguments of a LaunchAgent written by launchAgent(). */
export function parseLaunchAgent(plist: string): string[] | null {
  const block = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(plist)?.[1];
  if (!block) return null;
  const unxml = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
  const words = [...block.matchAll(/<string>([\s\S]*?)<\/string>/g)].map((m) => unxml(m[1]!));
  return words.length ? words : null;
}

/** `launchctl print` output: loaded, and the pid when running. */
export function parseLaunchctlPrint(output: string): { loaded: boolean; running: boolean } {
  const state = /^\s*state = (\S+)/m.exec(output)?.[1];
  return { loaded: output.trim().length > 0, running: state === "running" || /^\s*pid = \d+/m.test(output) };
}

// ---- Windows: Task Scheduler and the Run key ----------------------------

/** One argument quoted for CreateProcess / CommandLineToArgvW. */
export function windowsArg(arg: string): string {
  if (arg && !/[\s"]/.test(arg)) return arg;
  let out = '"';
  let slashes = 0;
  for (const c of arg) {
    if (c === "\\") {
      slashes += 1;
    } else if (c === '"') {
      out += "\\".repeat(slashes * 2 + 1) + '"';
      slashes = 0;
    } else {
      out += "\\".repeat(slashes) + c;
      slashes = 0;
    }
  }
  return `${out}${"\\".repeat(slashes * 2)}"`;
}

/** CommandLineToArgvW's rules, for reading back what windowsArg() wrote. */
export function parseWindowsCommandLine(line: string): string[] {
  const words: string[] = [];
  let i = 0;
  while (i < line.length) {
    while (line[i] === " " || line[i] === "\t") i += 1;
    if (i >= line.length) break;
    let word = "";
    let quoted = false;
    while (i < line.length && (quoted || (line[i] !== " " && line[i] !== "\t"))) {
      let slashes = 0;
      while (line[i] === "\\") {
        slashes += 1;
        i += 1;
      }
      if (line[i] === '"') {
        word += "\\".repeat(Math.floor(slashes / 2));
        if (slashes % 2) word += '"';
        else quoted = !quoted;
        i += 1;
      } else {
        word += "\\".repeat(slashes);
        if (i < line.length && (quoted || (line[i] !== " " && line[i] !== "\t"))) {
          word += line[i];
          i += 1;
        }
      }
    }
    words.push(word);
  }
  return words;
}

export function windowsCommandLine(command: LaunchCommand): string {
  checkCommand(command);
  return [command.program, ...command.args].map(windowsArg).join(" ");
}

/** A Task Scheduler task: at this user's logon, least privilege, one instance, restarts after a failure. */
export function scheduledTask(command: LaunchCommand, userId: string): string {
  checkCommand(command);
  const args = command.args.map(windowsArg).join(" ");
  return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.3" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Starts the Qalaa background service when you sign in.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>${xml(userId)}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>${xml(userId)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>${xml(windowsArg(command.program))}</Command>${args ? `\n      <Arguments>${xml(args)}</Arguments>` : ""}
    </Exec>
  </Actions>
</Task>
`;
}

/** `schtasks /Query /XML` output: the command it runs and whether it's enabled. */
export function parseScheduledTask(text: string): { words: string[] | null; enabled: boolean } {
  const unxml = (s: string) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
  const program = /<Command>([\s\S]*?)<\/Command>/.exec(text)?.[1];
  const args = /<Arguments>([\s\S]*?)<\/Arguments>/.exec(text)?.[1];
  const settings = /<Settings>([\s\S]*?)<\/Settings>/.exec(text)?.[1] ?? "";
  const enabled = !/<Enabled>false<\/Enabled>/.test(settings.replace(/<IdleSettings>[\s\S]*?<\/IdleSettings>/, ""));
  if (!program) return { words: null, enabled };
  return { words: [...parseWindowsCommandLine(unxml(program)), ...parseWindowsCommandLine(unxml(args ?? ""))], enabled };
}

/** `reg query` output for the Run value: the command line, or null. */
export function parseRunKey(output: string): string | null {
  const m = new RegExp(`^\\s*${RUN_VALUE}\\s+REG_(?:EXPAND_)?SZ\\s+(.*)$`, "m").exec(output);
  return m ? m[1]!.trim() : null;
}

/** The same program and arguments (Windows paths compare without case). */
export function sameCommand(words: string[] | null, command: LaunchCommand, platform: NodeJS.Platform): boolean {
  if (!words) return false;
  const want = [command.program, ...command.args];
  if (words.length !== want.length) return false;
  return words.every((w, i) => (platform === "win32" ? w.toLowerCase() === want[i]!.toLowerCase() : w === want[i]));
}
