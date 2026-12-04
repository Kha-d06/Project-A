/**
 * The desktop notification policy (core/notification-service.ts): which
 * events become notices, what they may carry, and how often.
 */
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { needsVerifiedCaller } from "../src/core/authorize";
import { createHandlers } from "../src/core/handlers";
import { BURST, DEDUPE_MS, MAX_PENDING, type Notice, NotificationService, noticeFor } from "../src/core/notification-service";

const folders: string[] = [];
afterAll(async () => {
  for (const f of folders) await rm(f, { recursive: true, force: true });
});

async function service(options: { silent?: boolean; level?: string } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "qalaa-notify-"));
  folders.push(dir);
  const file = join(dir, "notifications.json");
  if (options.level) await writeFile(file, JSON.stringify({ level: options.level }));
  let now = Date.parse("2026-12-04T10:00:00.000Z");
  const sent: Notice[] = [];
  const svc = new NotificationService({ file, silent: () => options.silent ?? false, emit: (_e, n) => sent.push(n), now: () => now });
  await svc.load();
  return { svc, sent, file, advance: (ms: number) => (now += ms) };
}

describe("what becomes a notice", () => {
  it("carries counts and titles only, never paths, names or contents", () => {
    const events: [string, unknown][] = [
      ["threat.blocked", { kind: "scan", name: "invoice-from-ahmed.exe", path: "/home/me/Downloads/invoice-from-ahmed.exe", verdict: "malicious" }],
      ["alert", { kind: "scan", name: "secret-plans.docx", verdict: "suspicious" }],
      ["alert", { kind: "ransomware", halted: 4242, reason: "renamed 200 files in /home/me/Documents" }],
      ["alert", { kind: "integrity", path: "/etc/passwd" }],
      ["alert", { kind: "mail", from: "friend@example.com", subject: "Your password" }],
      ["alert", { kind: "listener", port: 4444, process: "/tmp/x/backdoor", risk: "high", key: "k" }],
      ["alert", { kind: "removable", drive: "/media/me/USB", threats: 1 }],
      ["scan.finished", { scanned: 120, malicious: 1, suspicious: 1, finishedAt: "t" }],
      ["alert", { kind: "history", matches: 3 }],
    ];
    for (const [event, payload] of events) {
      const notice = noticeFor(event, payload);
      expect(notice, event).not.toBeNull();
      const values = JSON.stringify(notice!.values);
      expect(values).not.toMatch(/\/home|\/etc|\/tmp|\/media|ahmed|secret|example\.com|password|backdoor/);
    }
    expect(noticeFor("threat.blocked", { verdict: "malicious" })).toMatchObject({ kind: "threat_quarantined", severity: "critical" });
    expect(noticeFor("alert", { kind: "ransomware", halted: 1 })).toMatchObject({ kind: "ransomware_halted", severity: "critical" });
    expect(noticeFor("scan.finished", { scanned: 3, malicious: 0, suspicious: 0 })).toMatchObject({ kind: "scan_clean", severity: "info", values: { scanned: 3 } });
    expect(noticeFor("schedule.ran", { kind: "backup", ok: false, error: "disk full at /mnt/x" })).toMatchObject({ kind: "backup_failed", values: {} });
    expect(noticeFor("schedule.ran", { kind: "scan", ok: true })).toBeNull();
    expect(noticeFor("home.changed", {})).toBeNull();
    expect(noticeFor("alert", { kind: "unknown-kind" })).toBeNull();
  });
});

describe("the notification service", () => {
  it("shows important notices by default, everything on all, nothing on off", async () => {
    const { svc, sent } = await service();
    expect(svc.status().level).toBe("important");
    svc.observe("scan.finished", { scanned: 1, malicious: 0, suspicious: 0, finishedAt: "a" });
    svc.observe("threat.blocked", { name: "x", verdict: "malicious" });
    expect(sent.map((n) => n.kind)).toEqual(["threat_quarantined"]);
    await svc.set({ level: "all" });
    svc.observe("scan.finished", { scanned: 1, malicious: 0, suspicious: 0, finishedAt: "b" });
    expect(sent.map((n) => n.kind)).toEqual(["threat_quarantined", "scan_clean"]);
    await svc.set({ level: "off" });
    expect(svc.status().pending).toBe(0);
    svc.observe("threat.blocked", { name: "y", verdict: "malicious" });
    expect(sent).toHaveLength(2);
  });

  it("keeps the choice across restarts", async () => {
    const { svc, file } = await service();
    await svc.set({ level: "all" });
    expect(JSON.parse(await readFile(file, "utf8"))).toEqual({ level: "all" });
    const again = await service({ level: "off" });
    expect(again.svc.status().level).toBe("off");
    await expect(svc.set({ level: "loud" })).rejects.toMatchObject({ code: "bad_params" });
  });

  it("holds all but critical notices in silent mode", async () => {
    const { svc, sent } = await service({ silent: true });
    svc.observe("alert", { kind: "keyboard", key: "k1" });
    svc.observe("alert", { kind: "ransomware", reasons: ["mass rename"] });
    expect(sent.map((n) => n.kind)).toEqual(["ransomware"]);
  });

  it("shows the same thing once in ten minutes", async () => {
    const { svc, sent, advance } = await service();
    svc.observe("alert", { kind: "keyboard", key: "k1" });
    svc.observe("alert", { kind: "keyboard", key: "k1" });
    svc.observe("alert", { kind: "keyboard", key: "k2" });
    expect(sent).toHaveLength(2);
    advance(DEDUPE_MS + 1);
    svc.observe("alert", { kind: "keyboard", key: "k1" });
    expect(sent).toHaveLength(3);
    expect(svc.status().suppressed).toBe(1);
  });

  it("folds a burst into one 'more alerts' notice, but never holds back a critical one", async () => {
    const { svc, sent } = await service();
    for (let i = 0; i < BURST + 4; i++) svc.observe("alert", { kind: "keyboard", key: `k${i}` });
    expect(sent).toHaveLength(BURST);
    svc.observe("alert", { kind: "ransomware", halted: 9 });
    expect(sent.at(-1)!.kind).toBe("ransomware_halted");
    expect(svc.flushFolded()).toMatchObject({ kind: "more_alerts", values: { count: 4 } });
    expect(svc.flushFolded()).toBeNull();
  });

  it("keeps notices until a deliverer reports what the system said", async () => {
    const { svc } = await service();
    const a = svc.observe("threat.blocked", { name: "a", verdict: "malicious" })!;
    const b = svc.observe("threat.blocked", { name: "b", verdict: "malicious" })!;
    expect(svc.take().map((n) => n.id)).toEqual([a.id, b.id]);
    expect(svc.status().lastDelivery).toBeNull();
    expect(svc.report({ id: a.id, outcome: "delivered" })).toMatchObject({ pending: 1, lastDelivery: { outcome: "delivered", detail: null } });
    expect(svc.report({ id: b.id, outcome: "denied", detail: "Notifications are off for Qalaa in System Settings" })).toMatchObject({
      pending: 0,
      lastDelivery: { outcome: "denied" },
    });
    expect(() => svc.report({ id: a.id, outcome: "delivered" })).toThrow(/No such notice/);
    expect(() => svc.report({ id: "x", outcome: "shown" })).toThrow(/Expected/);
  });

  it("keeps at most the newest 20 waiting", async () => {
    const { svc, advance } = await service();
    await svc.set({ level: "all" });
    for (let i = 0; i < MAX_PENDING + 5; i++) {
      advance(BURST_WINDOW);
      svc.observe("alert", { kind: "keyboard", key: `k${i}` });
    }
    expect(svc.take()).toHaveLength(MAX_PENDING);
    expect(svc.take()[0]!.at).not.toBe("2026-12-04T10:00:00.000Z");
  });
});
const BURST_WINDOW = 61_000;

describe("over qalaa-ipc", () => {
  it("fewer notifications needs a verified caller; more doesn't", () => {
    expect(needsVerifiedCaller("notifications.set", { level: "off" })).toBe(true);
    expect(needsVerifiedCaller("notifications.set", { level: "important" })).toBe(true);
    expect(needsVerifiedCaller("notifications.set", {})).toBe(true);
    expect(needsVerifiedCaller("notifications.set", { level: "all" })).toBe(false);
    expect(needsVerifiedCaller("notifications.take", undefined)).toBe(false);
    expect(needsVerifiedCaller("notifications.report", {})).toBe(false);
  });

  it("is served by the handlers", async () => {
    const { svc } = await service();
    const handlers = createHandlers({ version: "test", notifications: svc } as never, () => undefined);
    expect(await handlers["notifications.get"]!(undefined)).toMatchObject({ level: "important", pending: 0 });
    svc.observe("threat.blocked", { name: "a", verdict: "malicious" });
    const [notice] = (await handlers["notifications.take"]!(undefined)) as Notice[];
    expect(await handlers["notifications.report"]!({ id: notice!.id, outcome: "delivered" })).toMatchObject({ pending: 0 });
    const bare = createHandlers({ version: "test" } as never, () => undefined);
    await expect(bare["notifications.get"]!(undefined)).rejects.toMatchObject({ code: "unavailable" });
  });
});

const FIXTURE = join(__dirname, "../../desktop-native/crates/qalaa-ipc/tests/fixtures/notifications.json");

it("notification replies match the fixture the Rust client decodes", async () => {
  const { svc } = await service();
  const notices = [
    svc.observe("threat.blocked", { name: "a", verdict: "malicious" }),
    svc.observe("alert", { kind: "listener", port: 4444, risk: "high", key: "k" }),
    svc.observe("scan.finished", { scanned: 120, malicious: 2, suspicious: 0, finishedAt: "x" }),
  ];
  const fixture = { notices, status: svc.report({ id: notices[0]!.id, outcome: "delivered" }) };
  if (process.env.UPDATE_FIXTURES) await writeFile(FIXTURE, `${JSON.stringify(fixture, null, 2)}\n`);
  expect(JSON.parse(await readFile(FIXTURE, "utf8"))).toEqual(JSON.parse(JSON.stringify(fixture)));
});
