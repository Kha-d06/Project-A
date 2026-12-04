/**
 * Linking this computer to a Qalaa account, for any interface over qalaa-ipc.
 * Engine unchanged (engine/account.ts): a one-time code from the website is
 * exchanged for a device token, kept in the data folder with owner-only
 * permissions. The token never leaves this service: status shows the account's
 * e-mail and server only.
 *
 * Unlinking tells the server (best effort: a server that can't be reached
 * doesn't keep the computer linked here), turns remote scans off, and lets the
 * host forget what belonged to the account (the VPN tunnel).
 */
import type { LinkedAccount } from "../engine/account";
import { AccountLinkError } from "../engine/account";
import { IpcError } from "./protocol";

export interface AccountStatus {
  linked: boolean;
  email: string | null;
  server: string | null;
  /** Whether this host runs the remote-scan agent (core/remote-service.ts; both the background service and the classic app do). */
  remoteAgent: boolean;
  allowRemote: boolean;
  lastContact: string | null;
  lastError: string | null;
}

export interface AccountDeps {
  load: () => Promise<LinkedAccount | null>;
  save: (account: LinkedAccount | null) => Promise<void>;
  register: (code: string) => Promise<LinkedAccount>;
  unlinkRemote: (account: LinkedAccount) => Promise<void>;
  allowRemote: () => boolean;
  /** Remote scans off (a setting). */
  disallowRemote: () => Promise<void>;
  /** Host hooks: start or stop the remote agent, forget the VPN tunnel. */
  linked?: (account: LinkedAccount) => void;
  unlinked?: () => Promise<void>;
  agent?: () => { lastContact: string | null; lastError: string | null } | null;
}

export const LINK_CODE = /^[A-Za-z0-9-]{4,32}$/;

export class AccountService {
  private account: LinkedAccount | null = null;
  private busy = false;

  constructor(private readonly deps: AccountDeps) {}

  async load(): Promise<void> {
    this.account = await this.deps.load().catch(() => null);
  }

  current(): LinkedAccount | null {
    return this.account;
  }

  status(): AccountStatus {
    const agent = this.deps.agent?.() ?? null;
    return {
      linked: this.account !== null,
      email: this.account?.email ?? null,
      server: this.account?.server ?? null,
      remoteAgent: Boolean(this.deps.agent),
      allowRemote: this.deps.allowRemote(),
      lastContact: agent?.lastContact ?? null,
      lastError: agent?.lastError ?? null,
    };
  }

  async link(params: unknown): Promise<AccountStatus> {
    const code = (params as { code?: unknown } | undefined)?.code;
    if (typeof code !== "string" || !LINK_CODE.test(code.trim())) throw new IpcError("bad_params", "Enter the code shown on the website.");
    if (this.account) throw new IpcError("already_linked", "This computer is already linked. Unlink it first.");
    if (this.busy) throw new IpcError("busy", "Linking is already under way.");
    this.busy = true;
    try {
      const account = await this.deps.register(code.trim()).catch((error: unknown) => {
        if (error instanceof AccountLinkError) throw new IpcError(error.status === 404 || error.status === 400 ? "bad_code" : "failed", error.message);
        throw new IpcError("unreachable", `The Qalaa server couldn't be reached: ${error instanceof Error ? error.message : String(error)}`.slice(0, 300));
      });
      await this.deps.save(account);
      this.account = account;
      this.deps.linked?.(account);
      return this.status();
    } finally {
      this.busy = false;
    }
  }

  /** The server already removed this computer (the remote agent was told so): forget it here too. */
  async forgetLocal(): Promise<AccountStatus> {
    if (!this.account) return this.status();
    this.account = null;
    await this.deps.save(null);
    await this.deps.disallowRemote();
    await this.deps.unlinked?.();
    return this.status();
  }

  async unlink(): Promise<AccountStatus> {
    const account = this.account;
    if (!account) return this.status();
    // Tell the server; a failure there doesn't keep the computer linked here.
    await this.deps.unlinkRemote(account).catch(() => undefined);
    this.account = null;
    await this.deps.save(null);
    await this.deps.disallowRemote();
    await this.deps.unlinked?.();
    return this.status();
  }
}
