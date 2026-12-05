/**
 * The tray icon at login and the `qalaa://` link handler (SafePay links from
 * the browser extension), per user and without administrator rights. Like
 * engine/startup.ts, this only builds files and argument lists.
 *
 * - Linux: an XDG autostart entry for the tray, and a hidden .desktop entry
 *   claiming x-scheme-handler/qalaa, made the default with xdg-mime.
 * - Windows: HKCU\Software\Classes\qalaa (a URL protocol) and a Run value
 *   for the tray.
 * - macOS: a LaunchAgent for the tray. The qalaa:// scheme is declared in
 *   the app bundle's Info.plist (CFBundleURLTypes) at packaging, so there is
 *   nothing to register here.
 */
import { join } from "node:path";

import { checkCommand, desktopWord, windowsArg, xml } from "./startup";

export const URL_HANDLER_FILE = "qalaa-url-handler.desktop";
export const TRAY_AUTOSTART_FILE = "qalaa-tray.desktop";
export const TRAY_AGENT_LABEL = "app.qalaa.tray";
export const SCHEME_KEY = "HKCU\\Software\\Classes\\qalaa";
export const TRAY_RUN_VALUE = "QalaaTray";
/** Windows shows toasts from an unpackaged program once its AppUserModelID is registered. */
export const AUMID = "app.qalaa.desktop";
export const AUMID_KEY = `HKCU\\Software\\Classes\\AppUserModelId\\${AUMID}`;

export function applicationsDir(home: string, env: NodeJS.ProcessEnv): string {
  return join(env.XDG_DATA_HOME || join(home, ".local", "share"), "applications");
}

export function trayAutostartPath(home: string, env: NodeJS.ProcessEnv): string {
  return join(env.XDG_CONFIG_HOME || join(home, ".config"), "autostart", TRAY_AUTOSTART_FILE);
}

/** The hidden entry that opens qalaa:// links: `%u` is the link, as one argument. */
export function urlHandlerEntry(tray: string): string {
  checkCommand({ program: tray, args: [] });
  return [
    "[Desktop Entry]",
    "Type=Application",
    "Name=Qalaa SafePay links",
    "Name[ar]=روابط الدفع الآمن في قلعة",
    `Exec=${desktopWord(tray)} --open-url %u`,
    `TryExec=${tray}`,
    "MimeType=x-scheme-handler/qalaa;",
    "NoDisplay=true",
    "Terminal=false",
    "",
  ].join("\n");
}

export function trayAutostartEntry(tray: string): string {
  checkCommand({ program: tray, args: [] });
  return [
    "[Desktop Entry]",
    "Type=Application",
    "Name=Qalaa",
    "Name[ar]=قلعة",
    "Comment=Qalaa tray icon and notifications",
    `Exec=${desktopWord(tray)}`,
    `TryExec=${tray}`,
    "Terminal=false",
    "NoDisplay=true",
    "X-GNOME-Autostart-enabled=true",
    "",
  ].join("\n");
}

/** The registry command that opens qalaa:// links: the link is passed quoted as one argument. */
export function windowsUrlCommand(tray: string): string {
  checkCommand({ program: tray, args: [] });
  // Always quoted (Windows paths can't contain a quote), as Windows recommends for protocol handlers.
  if (tray.includes('"')) throw new Error("The tray's location can't be used for qalaa:// links.");
  return `"${tray}" --open-url "%1"`;
}

/** reg.exe argument lists that register the scheme and the tray at login. */
export function windowsRegistration(tray: string, runKey: string): string[][] {
  return [
    ["add", SCHEME_KEY, "/ve", "/d", "URL:Qalaa SafePay", "/f"],
    ["add", SCHEME_KEY, "/v", "URL Protocol", "/d", "", "/f"],
    ["add", `${SCHEME_KEY}\\shell\\open\\command`, "/ve", "/d", windowsUrlCommand(tray), "/f"],
    ["add", runKey, "/v", TRAY_RUN_VALUE, "/t", "REG_SZ", "/d", windowsArg(tray), "/f"],
    // The name and icon Windows shows on Qalaa's notifications (qalaa-tray uses this AUMID).
    ["add", AUMID_KEY, "/v", "DisplayName", "/t", "REG_SZ", "/d", "Qalaa", "/f"],
    ["add", AUMID_KEY, "/v", "IconUri", "/t", "REG_EXPAND_SZ", "/d", tray.replace(/[^\\]+$/, "qalaa.png"), "/f"],
  ];
}

export function trayAgentPath(home: string): string {
  return join(home, "Library", "LaunchAgents", `${TRAY_AGENT_LABEL}.plist`);
}

export function trayAgent(tray: string): string {
  checkCommand({ program: tray, args: [] });
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>${TRAY_AGENT_LABEL}</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>${xml(tray)}</string>
\t</array>
\t<key>RunAtLoad</key>
\t<true/>
\t<key>LimitLoadToSessionType</key>
\t<string>Aqua</string>
\t<key>ProcessType</key>
\t<string>Interactive</string>
</dict>
</plist>
`;
}
