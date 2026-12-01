import { chmodSync, lstatSync, mkdirSync, mkdtempSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

const require = createRequire(import.meta.url);
const { normalise, epochFromEnv } = require("../scripts/after-pack.cjs") as {
  normalise: (root: string, epoch: number | null) => void;
  epochFromEnv: (env: Record<string, string | undefined>) => number | null;
};

describe.skipIf(process.platform === "win32")("packaged files are never world-writable", () => {
  it("sets directories and executables to 0755, other files to 0644, and fixes times", () => {
    const root = mkdtempSync(join(tmpdir(), "qalaa-pack-"));
    mkdirSync(join(root, "locales"));
    writeFileSync(join(root, "qalaa-desktop"), "elf");
    writeFileSync(join(root, "libffmpeg.so"), "so");
    writeFileSync(join(root, "locales", "ar.pak"), "pak");
    chmodSync(join(root, "qalaa-desktop"), 0o777);
    chmodSync(join(root, "libffmpeg.so"), 0o777);
    chmodSync(join(root, "locales", "ar.pak"), 0o666);
    chmodSync(join(root, "locales"), 0o777);
    symlinkSync("qalaa-desktop", join(root, "link"));
    normalise(root, 1_700_000_000);
    const mode = (p: string) => statSync(join(root, p)).mode & 0o7777;
    expect(mode("qalaa-desktop")).toBe(0o755);
    expect(mode("libffmpeg.so")).toBe(0o755);
    expect(mode("locales/ar.pak")).toBe(0o644);
    expect(mode("locales")).toBe(0o755);
    expect(mode(".")).toBe(0o755);
    expect(lstatSync(join(root, "link")).isSymbolicLink()).toBe(true);
    for (const p of ["qalaa-desktop", "locales/ar.pak", "locales", "."]) expect(statSync(join(root, p)).mtimeMs).toBe(1_700_000_000_000);
  });

  it("only takes a plain number of seconds from SOURCE_DATE_EPOCH", () => {
    expect(epochFromEnv({ SOURCE_DATE_EPOCH: "1700000000" })).toBe(1_700_000_000);
    expect(epochFromEnv({})).toBeNull();
    expect(epochFromEnv({ SOURCE_DATE_EPOCH: "1e9" })).toBeNull();
  });
});
