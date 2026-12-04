/**
 * Qalaa's own secret copies on a real Windows clipboard (CI job
 * desktop-windows-gate): the text arrives intact and carries the formats that
 * keep it out of Clipboard history and the cloud clipboard. Skipped, with the
 * reason, if this session has no clipboard at all.
 */
import { execFileSync } from "node:child_process";

import { describe, expect, it } from "vitest";

import { systemClipboard } from "../src/engine/clipboard";

const ps = (script: string) => execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-STA", "-Command", script], { encoding: "utf8" });

function clipboardWorks(): boolean {
  if (process.platform !== "win32") return false;
  try {
    ps("Set-Clipboard -Value 'qalaa-probe'");
    return ps("Get-Clipboard -Raw").trim() === "qalaa-probe";
  } catch {
    console.warn("This Windows session has no usable clipboard; the history-exclusion check didn't run.");
    return false;
  }
}

describe.runIf(clipboardWorks())("Windows clipboard history exclusion", () => {
  // Two cold PowerShell starts that each load Windows Forms: 1.5 s on one CI run, over 5 s on
  // others. The copy itself keeps its own 5 s limit (engine/clipboard.ts), so a slow copy still
  // fails here with that error rather than passing.
  it("a secret copied by Qalaa is on the clipboard, intact, with the exclusion formats", { timeout: 30_000 }, async () => {
    const secret = "pässwörd-سر-482913";
    await systemClipboard("win32")!.writeSecret!(secret);
    const out = ps(
      "Add-Type -AssemblyName System.Windows.Forms; $o=[System.Windows.Forms.Clipboard]::GetDataObject(); " +
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; ($o.GetFormats() -join '|'); $o.GetData([System.Windows.Forms.DataFormats]::UnicodeText)",
    ).split(/\r?\n/);
    const formats = out[0]!.split("|");
    for (const f of ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"]) expect(formats).toContain(f);
    expect(out[1]).toBe(secret);
  });
});
