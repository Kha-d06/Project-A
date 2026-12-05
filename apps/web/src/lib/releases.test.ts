import { execFileSync } from "node:child_process";

import { describe, expect, it } from "vitest";

import { extraAr, extraEn } from "./i18n/extra";
import { LATEST_CHECKSUMS_URL, LATEST_RELEASE_URL, RELEASES_REPOSITORY } from "./releases";

describe("where downloads come from", () => {
  it("points at this repository's latest GitHub release, never a version that may not exist", () => {
    expect(LATEST_RELEASE_URL).toBe(`https://github.com/${RELEASES_REPOSITORY}/releases/latest`);
    expect(LATEST_CHECKSUMS_URL).toBe(`https://github.com/${RELEASES_REPOSITORY}/releases/latest/download/SHA256SUMS.txt`);
    expect(RELEASES_REPOSITORY).not.toMatch(/OWNER|REPOSITORY|example/i);
  });

  it("is the repository this code comes from (when the checkout has a GitHub remote)", () => {
    let remote = "";
    try {
      remote = execFileSync("git", ["remote", "get-url", "origin"], { encoding: "utf8" }).trim();
    } catch {
      return; // not a git checkout (e.g. a container build)
    }
    const match = /github\.com[/:]([^/]+\/[^/.]+?)(?:\.git)?$/i.exec(remote);
    if (match) expect(match[1]!.toLowerCase()).toBe(RELEASES_REPOSITORY.toLowerCase());
  });

  it("states the unsigned-preview limits in both languages, and never claims safety", () => {
    for (const d of [extraEn.download, extraAr.download]) {
      expect(d.unsignedTitle.length).toBeGreaterThan(5);
      expect(d.unsignedBody).toContain("SHA-256");
    }
    expect(extraEn.download.unsignedBody).toMatch(/not yet signed with Windows or Apple/);
    expect(extraEn.download.unsignedBody).toMatch(/update-signing key ceremony is also pending/);
    expect(extraEn.download.unsignedBody).toMatch(/not interpret checksum verification as proof of publisher identity/);
    expect(`${extraEn.download.unsignedBody} ${extraEn.download.checksumsHint}`.toLowerCase()).not.toMatch(/\bsafe\b|guarantee|100%/);
  });
});
