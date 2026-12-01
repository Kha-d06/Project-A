import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { ToastProvider } from "@/components/ui/toast";
import type { VaultDoc } from "@/lib/vault";
import { type SharingKeyPair, generateSharingKeys, keyFingerprint, sealOlderFormatForTests, sealTo } from "@/lib/vault-sharing";

import { SharingPanel } from "./password-vault";

/**
 * Accepting a share: a format-3 share is taken only when the sender's key is
 * the one this device knows for them; older shares open with a warning.
 */
async function setup(opts: { sealedBy: SharingKeyPair; serverSaysKey: SharingKeyPair; format?: 1 | 3; pinned?: Record<string, string> }) {
  const me = await generateSharingKeys();
  const sealed =
    opts.format === 1
      ? await sealOlderFormatForTests(1, me.publicKey, JSON.stringify({ title: "Bank", password: "pw" }), { purpose: "item", recipientId: "me" })
      : await sealTo(me.publicKey, JSON.stringify({ title: "Bank", password: "pw" }), { purpose: "item", recipientId: "me", senderId: "u1" }, opts.sealedBy);
  const deleted: string[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init?: RequestInit) => {
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
      if (init?.method === "DELETE") deleted.push(url);
      if (url.endsWith("/vault/recipients")) return json([{ user_id: "u1", email: "sara@example.com", public_key: opts.serverSaysKey.publicKey }]);
      if (url.endsWith("/vault/shares"))
        return json([{ id: "s1", sender_email: "sara@example.com", sender_id: "u1", sender_public_key: opts.serverSaysKey.publicKey, ciphertext: sealed.ciphertext, sender_ephemeral: sealed.ephemeral, created_at: "now" }]);
      if (url.endsWith("/vault/emergency")) return json([]);
      return json({ ok: true });
    }),
  );
  const doc: VaultDoc = { format: 1, items: [], sharing: { ...me, pinned: opts.pinned } };
  const persist = vi.fn<(next: VaultDoc) => Promise<boolean>>(async () => true);
  render(
    <ToastProvider>
      <SharingPanel doc={doc} persist={persist} userId="me" />
    </ToastProvider>,
  );
  await userEvent.click(screen.getByText("Sharing and emergency access"));
  await screen.findByText("A login shared by sara@example.com");
  await waitFor(() => expect(screen.getAllByText(/[0-9a-f]{4}( [0-9a-f]{4}){7}/).length).toBeGreaterThan(1));
  await userEvent.click(screen.getByRole("button", { name: "Accept" }));
  return { persist, deleted };
}

afterEach(() => vi.unstubAllGlobals());

describe("accepting a shared login", () => {
  it("takes a share made with the sender's known key, and remembers that key", async () => {
    const sara = await generateSharingKeys();
    const { persist, deleted } = await setup({ sealedBy: sara, serverSaysKey: sara });
    await waitFor(() => expect(persist).toHaveBeenCalled());
    const saved = persist.mock.calls.at(-1)![0];
    expect(persist.mock.calls.some(([d]) => d.items.some((i) => i.title === "Bank (sara@example.com)"))).toBe(true);
    expect(saved.sharing?.pinned).toEqual({ u1: await keyFingerprint(sara.publicKey) });
    expect(deleted.some((u) => u.endsWith("/vault/shares/s1"))).toBe(true);
  });

  it("refuses a share whose sender key differs from the one remembered, until it is confirmed", async () => {
    const sara = await generateSharingKeys();
    const swapped = await generateSharingKeys();
    // The server now hands out a different key for Sara and a share sealed with it.
    const { persist, deleted } = await setup({ sealedBy: swapped, serverSaysKey: swapped, pinned: { u1: await keyFingerprint(sara.publicKey) } });
    expect(await screen.findByText(/couldn't be accepted/)).toBeInTheDocument();
    expect(persist).not.toHaveBeenCalled();
    expect(deleted).toEqual([]);
  });

  it("refuses a share that wasn't made with the key the server names for the sender", async () => {
    const sara = await generateSharingKeys();
    const mallory = await generateSharingKeys();
    const { persist } = await setup({ sealedBy: mallory, serverSaysKey: sara });
    await waitFor(() => expect(screen.getAllByRole("alert").length).toBeGreaterThan(0));
    expect(persist).not.toHaveBeenCalled();
  });

  it("opens an older share with a warning that the sender isn't verified, and doesn't pin anything", async () => {
    const sara = await generateSharingKeys();
    const { persist } = await setup({ sealedBy: sara, serverSaysKey: sara, format: 1 });
    expect(await screen.findByText(/can't prove it came from sara@example.com/)).toBeInTheDocument();
    expect(persist.mock.calls.at(-1)![0].sharing?.pinned).toBeUndefined();
  });
});
