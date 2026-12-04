/**
 * Where the background service writes its log when a login entry started it.
 * Linux (systemd keeps stdout in the journal) and macOS (the LaunchAgent sends
 * it to ~/Library/Logs/Qalaa) need nothing; Windows gives a program started by
 * Task Scheduler or the Run key no console, so the log goes to a file in the
 * data folder: one megabyte, then the previous file is kept as daemon.log.1.
 *
 * The service never logs passwords, tokens or file contents; this file only
 * receives what console.* already prints.
 */
import { appendFileSync, mkdirSync, renameSync, statSync } from "node:fs";
import { join } from "node:path";
import { format } from "node:util";

export const LOG_LIMIT = 1024 * 1024;

/** Appends one line to `file`, moving it to `file.1` first when it's over the limit. */
export function appendLog(file: string, line: string, limit = LOG_LIMIT): void {
  try {
    if (statSync(file).size + line.length > limit) renameSync(file, `${file}.1`);
  } catch {
    /* no file yet */
  }
  appendFileSync(file, line, { mode: 0o600 });
}

export function startBackgroundLog(dataDir: string, platform: NodeJS.Platform = process.platform): string | null {
  if (platform !== "win32") return null;
  const dir = join(dataDir, "logs");
  mkdirSync(dir, { recursive: true });
  const file = join(dir, "daemon.log");
  for (const level of ["log", "info", "warn", "error"] as const) {
    console[level] = (...args: unknown[]) => {
      try {
        appendLog(file, `${new Date().toISOString()} ${level} ${format(...args)}\n`);
      } catch {
        /* a full disk mustn't stop the service */
      }
    };
  }
  return file;
}
