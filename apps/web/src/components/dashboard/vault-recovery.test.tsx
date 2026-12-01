import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { ToastProvider } from "@/components/ui/toast";
import { formatRecoveryKit } from "@/lib/recovery-kit";
import { type StoredVault, createRecovery, createVault, unlockVault } from "@/lib/vault";

import { RecoveryKitPanel, UnlockVault } from "./password-vault";

const FAST = { name: "Argon2id" as const, memory_kib: 19456, passes: 2, parallelism: 1 as const, salt: btoa("s".repeat(16)) };
const MASTER = "the old master passphrase";

async function vault(): Promise<StoredVault> {
  const { stored } = await createVault(MASTER, "me", { format: 1, items: [] }, FAST);
  return { ...stored, version: 7 };
}

function server() {
  const saved: Record<string, unknown>[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === "PUT") saved.push(JSON.parse(String(init.body)));
      return new Response(JSON.stringify({ version: 8, updated_at: "now" }), { status: 200, headers: { "Content-Type": "application/json" } });
    }),
  );
  return saved;
}

afterEach(() => vi.unstubAllGlobals());

describe("making a recovery kit", () => {
  it("asks for the master password, shows the kit once, and turns it on only after the last group is typed back", async () => {
    const saved = server();
    const stored = await vault();
    const onStored = vi.fn();
    render(
      <ToastProvider>
        <RecoveryKitPanel stored={stored} userId="me" email="me@example.com" onStored={onStored} />
      </ToastProvider>,
    );
    await userEvent.type(screen.getByLabelText(/Your master password/), MASTER);
    await userEvent.click(screen.getByRole("button", { name: "Make a recovery kit" }));
    const kit = (await screen.findByTestId("recovery-kit-text", {}, { timeout: 10_000 })).textContent!;
    expect(kit).toMatch(/^QALAA-RK1(-[0-9A-Z]{4}){14}$/);
    expect(screen.getByRole("img", { name: "Recovery kit as a QR code" })).toBeInTheDocument();
    const turnOn = screen.getByRole("button", { name: "I've stored it, turn the kit on" });
    expect(turnOn).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/last 4 characters/), "ZZZZ");
    expect(turnOn).toBeDisabled();
    expect(saved).toHaveLength(0);
    await userEvent.clear(screen.getByLabelText(/last 4 characters/));
    await userEvent.type(screen.getByLabelText(/last 4 characters/), kit.slice(-4).toLowerCase());
    await userEvent.click(turnOn);
    await waitFor(() => expect(saved).toHaveLength(1));
    // Only the wrapping and its id go to the server; the kit itself never does.
    expect(saved[0]).toMatchObject({ expected_version: 7, data: stored.data, wrapped_key: stored.wrapped_key });
    expect(JSON.stringify(saved[0])).not.toContain(kit.slice(10, 30));
    expect(onStored.mock.calls[0]![0].recovery.kit_id).toBe((saved[0]!.recovery as { kit_id: string }).kit_id);
    expect(screen.queryByTestId("recovery-kit-text")).toBeNull();
  }, 30_000);

  it("refuses a wrong master password and saves nothing", async () => {
    const saved = server();
    render(
      <ToastProvider>
        <RecoveryKitPanel stored={await vault()} userId="me" email="me@example.com" onStored={vi.fn()} />
      </ToastProvider>,
    );
    await userEvent.type(screen.getByLabelText(/Your master password/), "not it at all");
    await userEvent.click(screen.getByRole("button", { name: "Make a recovery kit" }));
    expect(await screen.findByText(/does not open this vault/, {}, { timeout: 10_000 })).toBeInTheDocument();
    expect(saved).toHaveLength(0);
  }, 30_000);
});

describe("forgot the master password", () => {
  async function lockedWithKit() {
    const stored = await vault();
    const { recoveryKey, recovery } = await createRecovery(stored, MASTER, "me");
    const onUnlocked = vi.fn();
    render(
      <ToastProvider>
        <UnlockVault stored={{ ...stored, recovery }} userId="me" notice={null} onUnlocked={onUnlocked} />
      </ToastProvider>,
    );
    await userEvent.click(screen.getByRole("button", { name: /Forgot your master password/ }));
    return { kit: formatRecoveryKit(recoveryKey), onUnlocked };
  }

  it("catches a typo before decrypting anything", async () => {
    const saved = server();
    const { kit } = await lockedWithKit();
    const typo = kit.slice(0, 12) + (kit[12] === "A" ? "B" : "A") + kit.slice(13);
    await userEvent.type(screen.getByLabelText(/Recovery kit/), typo);
    await userEvent.type(screen.getByLabelText("New master password"), "a completely new passphrase here");
    await userEvent.type(screen.getByLabelText("Type it again"), "a completely new passphrase here");
    await userEvent.click(screen.getByRole("button", { name: "Open and set the new password" }));
    expect(await screen.findByText(/typo in the kit/)).toBeInTheDocument();
    expect(saved).toHaveLength(0);
  }, 30_000);

  it("opens with the kit, sets the new master password and removes the used kit in one save", async () => {
    const saved = server();
    const { kit, onUnlocked } = await lockedWithKit();
    await userEvent.type(screen.getByLabelText(/Recovery kit/), kit);
    await userEvent.type(screen.getByLabelText("New master password"), "a completely new passphrase here");
    await userEvent.type(screen.getByLabelText("Type it again"), "a completely new passphrase here");
    await userEvent.click(screen.getByRole("button", { name: "Open and set the new password" }));
    await waitFor(() => expect(onUnlocked).toHaveBeenCalled(), { timeout: 20_000 });
    expect(saved).toHaveLength(1);
    expect(saved[0]).toMatchObject({ recovery: null, expected_version: 7 });
    const next = onUnlocked.mock.calls[0]![2] as StoredVault;
    expect((await unlockVault(next, "a completely new passphrase here", "me")).doc).toEqual({ format: 1, items: [] });
  }, 40_000);
});
