/**
 * History & reports (core/reports-service.ts): the scan history, exports with
 * secrets removed and the "ordinary export" label in every format, and saving
 * into Qalaa's own export folder without overwriting anything.
 */
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { exportFolder } from "../src/core/feature-services";
import { createHandlers } from "../src/core/handlers";
import { EXPORT_NOTICE, type ReportsDeps, ReportsService, stripSecrets } from "../src/core/reports-service";
import type { ScanResult } from "../src/engine/types";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

async function temp(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-reports-"));
  folders.push(dir);
  return dir;
}

const DEVICE_TOKEN = "dev_4f9c2a7b1e8d3f60";

const scans: ScanResult[] = [
  {
    path: "/home/me/Downloads/invoice.exe",
    name: "invoice.exe",
    size: 4096,
    sha256: "a".repeat(64),
    verdict: "malicious",
    findings: [
      { severity: "medium", rule: "r2", title: "Packed program", detail: "" },
      { severity: "critical", rule: "r1", title: "Known ransomware", detail: "" },
    ],
    engines: ["signatures"],
    scannedAt: "2026-12-04T09:00:00.000Z",
  },
  { path: "/home/me/notes.txt", name: "notes.txt", size: 12, sha256: "b".repeat(64), verdict: "no_known_threat", findings: [], engines: ["signatures"], scannedAt: "2026-12-04T08:00:00.000Z" },
];

async function setup(overrides: Partial<ReportsDeps> = {}) {
  const dir = await temp();
  const logged: string[] = [];
  const service = new ReportsService({
    now: () => Date.parse("2026-12-04T10:00:00.000Z"),
    exportDir: () => join(dir, "Qalaa"),
    scanHistory: () => scans,
    buildReport: async (kind) => ({
      kind,
      title: "Security audit",
      generatedAt: "2026-12-04T10:00:00.000Z",
      computer: "desk",
      sections: [
        { title: "Summary", facts: [["Server", "https://admin:hunter2@qalaa.example/api?token=abc123&x=1"]] },
        { title: "Start-up", table: { columns: ["Name", "Command"], rows: [["sync", `sync --api-key=sk-${"x".repeat(24)} --device ${DEVICE_TOKEN}`]] } },
      ],
    }),
    activityLog: () => [{ at: "2026-12-04T09:30:00.000Z", kind: "account", level: "info", message: `Linked with Authorization: Bearer ${DEVICE_TOKEN}` }],
    systemEvents: async () => [{ at: "2026-12-04T09:00:00.000Z", level: "warning", source: "sshd", message: "Failed password for root", security: true }],
    secrets: async () => [DEVICE_TOKEN],
    computer: () => "desk",
    log: (kind, _level, message) => logged.push(`${kind}: ${message}`),
    ...overrides,
  });
  return { service, dir, logged };
}

describe("removing secrets", () => {
  it("replaces passwords, tokens and keys, and leaves file hashes and paths alone", () => {
    const cases: [string, string][] = [
      ["https://user:pa55@host.example/x", "https://[removed]@host.example/x"],
      ["GET /api?token=abc&page=2", "GET /api?token=[removed]&page=2"],
      ['{"password": "hunter2", "user": "me"}', '{"password": [removed], "user": "me"}'],
      ["Authorization: Bearer abc.def", "Authorization: [removed]"],
      ["curl -H x Bearer abcdef123", "curl -H x Bearer [removed]"],
      [`key ghp_${"a".repeat(36)} end`, "key [removed] end"],
      ["AKIAABCDEFGHIJKLMNOP", "[removed]"],
      ["-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----", "[removed]"],
      ["jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJlX2hlcmU", "jwt [removed]"],
      [`sha256 ${"f".repeat(64)} /home/me/file.txt`, `sha256 ${"f".repeat(64)} /home/me/file.txt`],
    ];
    for (const [input, output] of cases) expect(stripSecrets(input), input).toBe(output);
    expect(stripSecrets(`device ${DEVICE_TOKEN} linked`, [DEVICE_TOKEN])).toBe("device [removed] linked");
    expect(stripSecrets("short abc", ["abc"])).toBe("short abc");
  });
});

describe("the scan history", () => {
  it("lists newest first with the worst finding, and filters to threats", async () => {
    const { service } = await setup();
    const all = service.history();
    expect(all).toMatchObject({ total: 2, threats: 1 });
    expect(all.entries[0]).toMatchObject({ name: "invoice.exe", verdict: "malicious", title: "Known ransomware" });
    expect(service.history({ threats: true }).entries.map((e) => e.name)).toEqual(["invoice.exe"]);
    expect(service.history({ limit: 1 }).entries).toHaveLength(1);
  });
});

describe("exports", () => {
  it("say they are ordinary exports and carry no secrets, in every format", async () => {
    const { service } = await setup();
    for (const format of ["json", "csv", "html"] as const) {
      const file = await service.render({ kind: "security", format });
      expect(file.name).toBe("qalaa-security-2026-12-04");
      expect(file.content, format).not.toContain("hunter2");
      expect(file.content, format).not.toContain("abc123");
      expect(file.content, format).not.toContain(DEVICE_TOKEN);
      expect(file.content, format).not.toContain("sk-xxxx");
      expect(file.content, format).toContain("[removed]");
      expect(file.content, format).toContain("not signed");
      expect(file.content, format).toContain("verified evidence");
    }
    expect(JSON.parse((await service.render({ kind: "security", format: "json" })).content).notice).toBe(EXPORT_NOTICE);
    const log = await service.render({ kind: "activity_log", format: "csv" });
    expect(log.content).toContain("Linked with Authorization: [removed]");
    const history = await service.render({ kind: "scan_history", format: "csv" });
    expect(history.name).toBe("qalaa-scan-history-2026-12-04");
    expect(history.content).toContain("/home/me/Downloads/invoice.exe");
    expect(history.content).toContain("a".repeat(64));
  });

  it("export the classic window's filtered event lines through the same code", async () => {
    const { service } = await setup();
    const file = await service.renderEvents([{ at: "t", level: "error", source: "app", message: "login password=hunter2", security: false }], "csv");
    expect(file.content).toContain("password=[removed]");
    expect(file.content).toContain("not signed");
  });

  it("refuse what they can't produce", async () => {
    const { service } = await setup({ activityLog: () => null, systemEvents: async () => null });
    await expect(service.render({ kind: "activity_log", format: "csv" })).rejects.toMatchObject({ code: "unavailable" });
    await expect(service.render({ kind: "system_events", format: "csv" })).rejects.toMatchObject({ code: "unavailable" });
    await expect(service.render({ kind: "system_events", format: "pdf" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.render({ kind: "../../etc/passwd", format: "csv" })).rejects.toMatchObject({ code: "bad_params" });
    await expect(service.render({ kind: "security", format: "exe" })).rejects.toMatchObject({ code: "bad_params" });
  });

  it("are saved in Qalaa's own folder, never over an existing file, readable only by this user", async () => {
    const { service, dir, logged } = await setup();
    const first = await service.export({ kind: "scan_history", format: "html", path: "/etc/passwd" });
    expect(first).toMatchObject({ folder: join(dir, "Qalaa"), name: "qalaa-scan-history-2026-12-04.html", format: "html", signed: false });
    const second = await service.export({ kind: "scan_history", format: "html" });
    expect(second.name).toBe("qalaa-scan-history-2026-12-04-2.html");
    const content = await readFile(first.path);
    expect(first.sha256).toBe(createHash("sha256").update(content).digest("hex"));
    expect(first.bytes).toBe(content.length);
    if (process.platform !== "win32") {
      expect((await stat(first.path)).mode & 0o777).toBe(0o600);
      expect((await stat(first.folder)).mode & 0o777).toBe(0o700);
    }
    expect(logged).toEqual(["report: Saved qalaa-scan-history-2026-12-04.html", "report: Saved qalaa-scan-history-2026-12-04-2.html"]);
  });

  it("go to Documents/Qalaa when there is a Documents folder", async () => {
    const home = await temp();
    expect(exportFolder(home, {})).toBe(join(home, "Qalaa exports"));
    await writeFile(join(home, "x"), "");
    await (await import("node:fs/promises")).mkdir(join(home, "Documents"));
    expect(exportFolder(home, {})).toBe(join(home, "Documents", "Qalaa"));
    expect(exportFolder(home, { QALAA_EXPORT_DIR: "/tmp/e2e" })).toBe("/tmp/e2e");
  });
});

describe("over qalaa-ipc", () => {
  it("needs no verified caller: exports go only into Qalaa's own folder", () => {
    for (const method of ["reports.history", "reports.export"]) expect(needsVerifiedCaller(method, {})).toBe(false);
  });

  it("says when the service isn't there", async () => {
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["reports.history"]!(undefined)).rejects.toMatchObject({ code: "unavailable" });
  });
});

const FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/reports.json");

it("reports replies match the fixture the Rust client decodes", async () => {
  const { service, dir } = await setup();
  const saved = await service.export({ kind: "security", format: "html" });
  const fixture = {
    history: service.history(),
    threats: service.history({ threats: true }),
    export: { ...saved, path: saved.path.replace(dir, "/home/me/Documents"), folder: saved.folder.replace(dir, "/home/me/Documents"), sha256: "0".repeat(64), bytes: 2048 },
  };
  if (process.env.UPDATE_FIXTURES) await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
