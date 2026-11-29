import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { vi } from "vitest";

import { ToastProvider } from "@/components/ui/toast";
import { MIN_PBKDF2_ITERATIONS, type StoredVault, createVault, fromBase64, unlockVault } from "@/lib/vault";

import { UnlockVault } from "./password-vault";

const MASTER = "a long master passphrase";

async function legacyVault(extra: Partial<StoredVault> = {}): Promise<StoredVault> {
  const salt = new Uint8Array(16).fill(7);
  const { stored } = await createVault(MASTER, "me", { format: 1, items: [] }, { name: "PBKDF2-SHA256", iterations: MIN_PBKDF2_ITERATIONS, salt: btoa(String.fromCharCode(...salt)) });
  return { ...stored, version: 4, ...extra };
}

/** A server whose PUT /vault answers with `status`; records what was saved. */
function server(status: number) {
  const saved: Record<string, unknown>[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.method === "PUT") saved.push(JSON.parse(String(init.body)));
      const body = status === 200 ? { version: 5, updated_at: "now" } : { error: { code: "server_error", message: "x" } };
      return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    }),
  );
  return saved;
}

async function unlock(stored: StoredVault) {
  const onUnlocked = vi.fn();
  render(
    <ToastProvider>
      <UnlockVault stored={stored} userId="me" notice={null} onUnlocked={onUnlocked} />
    </ToastProvider>,
  );
  await userEvent.type(screen.getByLabelText("Master password"), MASTER);
  await userEvent.click(screen.getByRole("button", { name: /unlock/i }));
  await waitFor(() => expect(onUnlocked).toHaveBeenCalled(), { timeout: 20_000 });
  return onUnlocked.mock.calls[0] as [CryptoKey, unknown, StoredVault, string | null];
}

describe("vault migration at unlock", () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => vi.unstubAllGlobals());

  it("moves a PBKDF2 vault to Argon2id, saving with the expected version, contents unchanged", async () => {
    const saved = server(200);
    const stored = await legacyVault();
    const [, , current] = await unlock(stored);
    expect(saved).toHaveLength(1);
    expect(saved[0]!.expected_version).toBe(4);
    expect((saved[0]!.kdf as { name: string }).name).toBe("Argon2id");
    expect(saved[0]!.data).toBe(stored.data);
    expect(current.kdf.name).toBe("Argon2id");
    expect(current.version).toBe(5);
    // The saved copy opens with the same master password.
    expect((await unlockVault(current, MASTER, "me")).needsMigration).toBe(false);
    expect(fromBase64(current.wrapped_key)).not.toEqual(fromBase64(stored.wrapped_key));
  }, 30_000);

  it("keeps the original vault when the save fails (interrupted migration)", async () => {
    const saved = server(500);
    const stored = await legacyVault();
    const [, , current] = await unlock(stored);
    expect(saved).toHaveLength(1);
    expect(current).toEqual(stored);
  }, 30_000);

  it("doesn't migrate when the server's kill switch is off", async () => {
    const saved = server(200);
    const stored = await legacyVault({ kdf_migration: false });
    const [, , current] = await unlock(stored);
    expect(saved).toHaveLength(0);
    expect(current.kdf.name).toBe("PBKDF2-SHA256");
  }, 30_000);
});
