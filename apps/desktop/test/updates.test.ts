import { describe, expect, it } from "vitest";

import { feedUrl, isNewer } from "../src/engine/updates";

describe("updates", () => {
  it("comes from the person's own server", () => {
    expect(feedUrl("https://qalaa.example.org/")).toBe("https://qalaa.example.org/downloads/desktop");
  });


  it("compares versions numerically", () => {
    expect(isNewer("0.10.0", "0.9.3")).toBe(true);
    expect(isNewer("v0.2.1", "0.2.0")).toBe(true);
    expect(isNewer("0.2.0", "0.2.0")).toBe(false);
    expect(isNewer("0.1.9", "0.2.0")).toBe(false);
  });

});
