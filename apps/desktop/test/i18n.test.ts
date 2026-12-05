import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

// The native window's Arabic words for each finding (qalaa-command shows them in Arabic).
const FINDINGS_AR = JSON.parse(readFileSync(new URL("../../desktop-native/crates/qalaa-command/data/findings-ar.json", import.meta.url), "utf8")) as Record<string, { title: string; detail: string }>;

describe("Arabic findings", () => {
  it("cover every rule the engine can emit", () => {
    const source = ["scanner.ts", "rules.ts", "formats.ts", "analysis.ts", "protection.ts"].map((f) => readFileSync(new URL(`../src/engine/${f}`, import.meta.url), "utf8")).join("\n");
    const rules = new Set([...source.matchAll(/rule: "([a-z0-9_]+)"|finding\(\s*"\w+",\s*"([a-z0-9_]+)"/g)].map((m) => (m[1] ?? m[2])!));
    expect(rules.size).toBeGreaterThan(60);
    for (const rule of rules) expect(FINDINGS_AR, rule).toHaveProperty(rule);
  });
});
