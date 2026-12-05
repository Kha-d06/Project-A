import { describe, expect, it } from "vitest";

import { parseAndroid, parseReleaseManifest } from "./downloads";

const manifest = (files: { name: string; sha512: string }[]) => ({ format: 1, product: "qalaa-desktop", version: "0.3.0", expires: "2027-01-01T00:00:00Z", files: files.map((f) => ({ ...f, size: 1 })) });

describe("download manifests", () => {
  it("reads each package from the signed release manifest", () => {
    const m = parseReleaseManifest(
      manifest([
        { name: "Qalaa-Setup-0.3.0-x64.exe", sha512: "w==" },
        { name: "Qalaa-0.3.0-mac-aarch64.dmg", sha512: "m==" },
        { name: "Qalaa-0.3.0-mac-aarch64.zip", sha512: "z==" },
        { name: "qalaa_0.3.0_amd64.deb", sha512: "d==" },
        { name: "qalaa-0.3.0-linux-x86_64.tar.gz", sha512: "t==" },
      ]),
    );
    expect(m).toEqual({
      version: "0.3.0",
      windows: { file: "Qalaa-Setup-0.3.0-x64.exe", sha512: "w==" },
      mac: { file: "Qalaa-0.3.0-mac-aarch64.dmg", sha512: "m==" },
      deb: { file: "qalaa_0.3.0_amd64.deb", sha512: "d==" },
      portable: { file: "qalaa-0.3.0-linux-x86_64.tar.gz", sha512: "t==" },
    });
  });

  it("refuses links that leave the downloads folder, and other products", () => {
    expect(parseReleaseManifest(manifest([{ name: "https://evil.example/Qalaa-Setup-1-x64.exe", sha512: "x" }]))?.windows).toBeNull();
    expect(parseReleaseManifest(manifest([{ name: "../../etc/Qalaa-Setup-1-x64.exe", sha512: "x" }]))?.windows).toBeNull();
    expect(parseReleaseManifest({ ...manifest([]), product: "other" })).toBeNull();
    expect(parseReleaseManifest("nothing here")).toBeNull();
  });

  it("validates the Android manifest", () => {
    expect(parseAndroid({ version: "0.2.0", file: "Qalaa-0.2.0.apk", sha256: "a".repeat(64) })?.file).toBe("Qalaa-0.2.0.apk");
    expect(parseAndroid({ version: "0.2.0", file: "x.exe", sha256: "a".repeat(64) })).toBeNull();
    expect(parseAndroid(null)).toBeNull();
  });
});
