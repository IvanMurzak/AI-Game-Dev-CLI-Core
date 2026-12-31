import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  CREDENTIALS_FILE_NAME,
  CREDENTIALS_LOCK_FILE_NAME,
  CredentialLockBusyError,
  MachineCredentialLock,
  MachineCredentialStore,
  MachineCredentialStoreUnwritableError,
  commitAgentLogin,
  commitToolsOnlyLogin,
  derivePluginFamily,
  EXCHANGE_SUBJECT_MISMATCH,
  evaluateAccountSwitch,
  identityCredentialCodec,
  revocationUrl,
  revokeTokenBestEffort,
  runAccountSwitchGuard,
  signOutMachineWide,
  type CommitAgentLoginOptions,
  type MachineCredentials,
  type TokenExchangeClient,
  type TokenExchangeRequest,
  type TokenExchangeResult,
} from "../src/index.js";

const createdDirs: string[] = [];

function freshStore(seed?: MachineCredentials): MachineCredentialStore {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-login-"));
  createdDirs.push(dir);
  const store = new MachineCredentialStore(dir, identityCredentialCodec);
  if (seed) store.write(seed);
  return store;
}

afterEach(() => {
  while (createdDirs.length > 0) {
    fs.rmSync(createdDirs.pop()!, { recursive: true, force: true });
  }
});

function scriptedExchange(
  result: TokenExchangeResult | ((request: TokenExchangeRequest) => TokenExchangeResult),
): TokenExchangeClient & { calls: TokenExchangeRequest[] } {
  const calls: TokenExchangeRequest[] = [];
  return {
    calls,
    exchange: async (request) => {
      calls.push(request);
      return typeof result === "function" ? result(request) : result;
    },
  };
}

const AGENT_CREDS: MachineCredentials = {
  accessToken: "agent-a",
  refreshToken: "agent-r",
  expiresAt: "2030-01-01T00:00:00.000Z",
  serverTarget: "https://ai-game.dev",
  subject: "usr_A",
};

const EXCHANGE_OK: TokenExchangeResult = {
  ok: true,
  accessToken: "plug-a",
  refreshToken: "plug-r",
  expiresAt: "2030-01-01T01:00:00.000Z",
  scope: "mcp:plugin",
  sub: "usr_A",
};

describe("evaluateAccountSwitch (D6/F7 guard primitive)", () => {
  it("proceeds on same subject, missing stored subject, or missing new subject (F7.3)", () => {
    expect(evaluateAccountSwitch(null, "usr_A")).toEqual({ kind: "proceed" });
    expect(evaluateAccountSwitch({ subject: "usr_A" }, "usr_A")).toEqual({ kind: "proceed" });
    expect(evaluateAccountSwitch({}, "usr_A")).toEqual({ kind: "proceed" });
    expect(evaluateAccountSwitch({ subject: "usr_A" }, undefined)).toEqual({ kind: "proceed" });
  });

  it("requires confirmation on a genuine subject mismatch", () => {
    expect(evaluateAccountSwitch({ subject: "usr_A" }, "usr_B")).toEqual({
      kind: "confirm-required",
      storedSubject: "usr_A",
      newSubject: "usr_B",
    });
  });

  it("compares the fallback stored subject only when the store names no account", () => {
    const asked = { kind: "confirm-required", storedSubject: "usr_APP", newSubject: "usr_B" };
    expect(evaluateAccountSwitch(null, "usr_B", "usr_APP")).toEqual(asked);
    expect(evaluateAccountSwitch({}, "usr_B", "usr_APP")).toEqual(asked);
    expect(evaluateAccountSwitch({ subject: "" }, "usr_B", "usr_APP")).toEqual(asked);
    expect(evaluateAccountSwitch(null, "usr_APP", "usr_APP")).toEqual({ kind: "proceed" });
    expect(evaluateAccountSwitch(null, undefined, "usr_APP")).toEqual({ kind: "proceed" });
    expect(evaluateAccountSwitch(null, "usr_B", "")).toEqual({ kind: "proceed" });
    // The store's own account always wins over the fallback.
    expect(evaluateAccountSwitch({ subject: "usr_B" }, "usr_B", "usr_APP")).toEqual({ kind: "proceed" });
    expect(evaluateAccountSwitch({ subject: "usr_C" }, "usr_B", "usr_APP")).toEqual({
      kind: "confirm-required",
      storedSubject: "usr_C",
      newSubject: "usr_B",
    });
  });
});

describe("commitAgentLogin — the F1/F2 two-lock-hold sequence (04 §4)", () => {
  it("commits agent family (hold 1) → exchanges → commits plugin family + v1 mirror (hold 2)", async () => {
    const store = freshStore();
    const lock = new MachineCredentialLock(store.baseDirectory, { onWarning: () => {} });
    const acquisitions: Array<MachineCredentials | null> = [];
    const originalWithLock = lock.withLock.bind(lock);
    vi.spyOn(lock, "withLock").mockImplementation((fn) =>
      originalWithLock(async () => {
        acquisitions.push(store.read()); // store state AT EACH acquisition
        return (await fn()) as never;
      }),
    );
    let storeAtExchange: MachineCredentials | null = null;
    let lockHeldAtExchange = true;
    const exchange = scriptedExchange(() => {
      storeAtExchange = store.read();
      lockHeldAtExchange = fs.existsSync(path.join(store.baseDirectory, CREDENTIALS_LOCK_FILE_NAME));
      return EXCHANGE_OK;
    });

    const result = await commitAgentLogin({
      store,
      lock,
      exchangeClient: exchange,
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
    });

    expect(result.status).toBe("committed");
    // TWO separate lock holds, by design (F1: a failed exchange must leave hold 1's write).
    expect(acquisitions).toHaveLength(2);
    // The agent family was already COMMITTED when the exchange ran — and the lock was RELEASED.
    expect(storeAtExchange!.families?.agent).toMatchObject({
      accessToken: "agent-a",
      refreshToken: "agent-r",
      clientId: "unity-mcp-plugin",
      scope: "mcp:agent",
    });
    expect(lockHeldAtExchange).toBe(false);
    // The exchange presented the agent access token and the surface's own client id.
    expect(exchange.calls[0]).toMatchObject({
      subjectToken: "agent-a",
      clientId: "unity-mcp-plugin",
      serverTarget: "https://ai-game.dev",
    });

    // Final document: both families, subject from `sub`, v1 mirror = the PLUGIN family (04 §1).
    const stored = store.read()!;
    expect(stored.version).toBe(2);
    expect(stored.subject).toBe("usr_A");
    expect(stored.serverTarget).toBe("https://ai-game.dev");
    expect(stored.families?.agent?.scope).toBe("mcp:agent");
    expect(stored.families?.plugin).toMatchObject({
      accessToken: "plug-a",
      refreshToken: "plug-r",
      clientId: "unity-mcp-plugin", // the exchanging client's OWN id (O2/D8)
      scope: "mcp:plugin",
    });
    expect(stored.accessToken).toBe("plug-a"); // v1 compat mirror follows the plugin family
    expect(stored.refreshToken).toBe("plug-r");
  });

  it("failed exchange → status 'partial': the agent family STAYS committed (F1 failure path)", async () => {
    const store = freshStore();
    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange({ ok: false, reason: "server unavailable" }),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
    });

    expect(result).toMatchObject({ status: "partial", exchangeFailure: "server unavailable" });
    const stored = store.read()!;
    expect(stored.families?.agent?.accessToken).toBe("agent-a"); // committed by hold 1
    expect(stored.families?.plugin).toBeUndefined();
    // No plugin-plane credential exists → no v1 mirror for old readers (an honest absence).
    expect(stored.accessToken).toBeUndefined();
  });

  it("derivePluginFamily alone retries the failed leg (the 'partially authorized, retrying' state)", async () => {
    const store = freshStore();
    await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange({ ok: false, reason: "down" }),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
    });

    const retried = await derivePluginFamily({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "unity-mcp-plugin",
      agentAccessToken: "agent-a",
      serverTarget: "https://ai-game.dev",
    });
    expect(retried.status).toBe("derived");
    const stored = store.read()!;
    expect(stored.families?.plugin?.accessToken).toBe("plug-a");
    expect(stored.families?.agent?.accessToken).toBe("agent-a"); // untouched
    expect(stored.accessToken).toBe("plug-a"); // mirror now present
  });

  it("preserves an existing plugin/legacy family on a same-subject re-login until the exchange lands", async () => {
    const store = freshStore({
      version: 2,
      subject: "usr_A",
      serverTarget: "https://ai-game.dev",
      families: { plugin: { accessToken: "old-plug", refreshToken: "old-plug-r", clientId: "godot-cli", scope: "mcp:plugin" } },
    });
    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange({ ok: false, reason: "down" }),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
    });
    expect(result.status).toBe("partial");
    // The pre-existing plugin family (and its mirror) still serves old readers.
    const stored = store.read()!;
    expect(stored.families?.plugin?.accessToken).toBe("old-plug");
    expect(stored.accessToken).toBe("old-plug");
  });
});

describe("commitAgentLogin — the D6/F7 account-switch guard", () => {
  const STORED_B: MachineCredentials = {
    version: 2,
    subject: "usr_B",
    serverTarget: "https://ai-game.dev",
    families: {
      agent: { accessToken: "b-agent-a", refreshToken: "b-agent-r", clientId: "app-dcr", scope: "mcp:agent" },
      plugin: { accessToken: "b-plug-a", refreshToken: "b-plug-r", clientId: "app-dcr", scope: "mcp:plugin" },
    },
  };

  it("mismatch + decline: revokes the JUST-MINTED family, aborts, store byte-identical (F7.2)", async () => {
    const store = freshStore(STORED_B);
    const filePath = path.join(store.baseDirectory, CREDENTIALS_FILE_NAME);
    const before = fs.readFileSync(filePath);
    const revoked: Array<{ token: string; clientId: string; hint: string; server: string | undefined }> = [];
    const confirm = vi.fn(async () => false);

    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS, // usr_A minting onto a usr_B machine
      confirmAccountSwitch: confirm,
      revokeToken: (token, clientId, hint, server) => {
        revoked.push({ token, clientId, hint, server });
        return true;
      },
    });

    expect(confirm).toHaveBeenCalledWith({ storedSubject: "usr_B", newSubject: "usr_A" });
    expect(result).toEqual({ status: "switch-declined", storedSubject: "usr_B", newSubject: "usr_A" });
    // The just-minted (declined) family was revoked best-effort — no orphan device row.
    expect(revoked).toEqual([{ token: "agent-r", clientId: "unity-mcp-plugin", hint: "refresh_token", server: AGENT_CREDS.serverTarget }]);
    // F untouched — byte-identical.
    expect(fs.readFileSync(filePath).equals(before)).toBe(true);
  });

  it("mismatch with NO confirm callback declines (fail closed — CLI `--yes`-gated)", async () => {
    const store = freshStore(STORED_B);
    const filePath = path.join(store.baseDirectory, CREDENTIALS_FILE_NAME);
    const before = fs.readFileSync(filePath);

    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
      revokeToken: () => true,
    });
    expect(result.status).toBe("switch-declined");
    expect(fs.readFileSync(filePath).equals(before)).toBe(true);
  });

  it("mismatch + confirm: revokes the OLD account's families and REPLACES the store (D6 single-account)", async () => {
    const store = freshStore(STORED_B);
    const revoked: Array<{ token: string; clientId: string }> = [];

    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
      confirmAccountSwitch: async () => true,
      revokeToken: (token, clientId) => {
        revoked.push({ token, clientId });
        return true;
      },
    });

    expect(result.status).toBe("committed");
    // Old families revoked best-effort with THEIR stored client ids …
    expect(revoked).toEqual(
      expect.arrayContaining([
        { token: "b-agent-r", clientId: "app-dcr" },
        { token: "b-plug-r", clientId: "app-dcr" },
      ]),
    );
    // … and the store now holds ONLY usr_A's families — no usr_B remnant.
    const stored = store.read()!;
    expect(stored.subject).toBe("usr_A");
    expect(stored.families?.agent?.accessToken).toBe("agent-a");
    expect(stored.families?.plugin?.accessToken).toBe("plug-a");
    expect(JSON.stringify(stored)).not.toContain("b-agent");
    expect(JSON.stringify(stored)).not.toContain("b-plug");
  });

  const SWITCHES = {
    commitAgentLogin: (options: Pick<CommitAgentLoginOptions, "store" | "revokeToken">) =>
      commitAgentLogin({ ...options, exchangeClient: scriptedExchange(EXCHANGE_OK), clientId: "c", credentials: AGENT_CREDS, confirmAccountSwitch: () => true }),
    commitToolsOnlyLogin: (options: Pick<CommitAgentLoginOptions, "store" | "revokeToken">) =>
      commitToolsOnlyLogin({ ...options, clientId: "c", credentials: AGENT_CREDS, confirmAccountSwitch: () => true }),
  };
  it.each(Object.entries(SWITCHES))("%s: the old account's families are revoked only once the new sign-in is on disk", async (_name, commit) => {
    const store = freshStore(STORED_B);
    const onDisk: Array<string | undefined> = [];
    const revokeToken = vi.fn(() => { onDisk.push(store.read()?.subject); return true; });
    const write = vi.spyOn(store, "write").mockImplementationOnce(() => { throw new Error("rename EPERM"); });
    await expect(commit({ store, revokeToken })).rejects.toThrow("rename EPERM");
    expect(revokeToken).not.toHaveBeenCalled();
    expect(store.read()?.subject).toBe("usr_B");
    write.mockRestore();
    expect((await commit({ store, revokeToken })).status).toBe("committed");
    expect(onDisk).toEqual(["usr_A", "usr_A"]);
  });

  it("runAccountSwitchGuard without revokeReplacedAfterWrite still revokes itself (surfaces with their own commit)", async () => {
    const options = { store: freshStore(STORED_B), clientId: "c", credentials: AGENT_CREDS, confirmAccountSwitch: () => true };
    const revokeToken = vi.fn(() => true);
    await runAccountSwitchGuard({ ...options, revokeToken, revokeReplacedAfterWrite: true });
    expect(revokeToken).not.toHaveBeenCalled();
    await runAccountSwitchGuard({ ...options, revokeToken });
    expect(revokeToken).toHaveBeenCalledTimes(2);
  });
});

describe("commitAgentLogin — fallbackStoredSubject (the surface's own account, the store naming none)", () => {
  /** A store with families of no known account (a subject-less v1 credential). */
  const SUBJECTLESS: MachineCredentials = { accessToken: "v1-a", refreshToken: "v1-r", serverTarget: "https://ai-game.dev" };

  for (const [label, seed] of [["no store", undefined], ["a subject-less store", SUBJECTLESS]] as const) {
    it(`${label} + decline: asks about the fallback account, revokes the mint, writes nothing`, async () => {
      const store = freshStore(seed);
      const filePath = path.join(store.baseDirectory, CREDENTIALS_FILE_NAME);
      const before = fs.existsSync(filePath) ? fs.readFileSync(filePath) : undefined;
      const revoked: string[] = [];
      const confirm = vi.fn(async () => false);

      const result = await commitAgentLogin({
        store,
        exchangeClient: scriptedExchange(EXCHANGE_OK),
        clientId: "app-dcr",
        credentials: AGENT_CREDS, // usr_A, while the App is signed in as usr_APP
        fallbackStoredSubject: "usr_APP",
        confirmAccountSwitch: confirm,
        revokeToken: (token) => {
          revoked.push(token);
          return true;
        },
      });

      expect(confirm).toHaveBeenCalledTimes(1);
      expect(confirm).toHaveBeenCalledWith({ storedSubject: "usr_APP", newSubject: "usr_A" });
      expect(result).toEqual({ status: "switch-declined", storedSubject: "usr_APP", newSubject: "usr_A" });
      expect(revoked).toEqual(["agent-r"]);
      expect(fs.existsSync(filePath) ? fs.readFileSync(filePath) : undefined).toEqual(before);
    });
  }

  it("confirm: asked once, the login is written as to an account-less store (merged, no store family revoked)", async () => {
    const store = freshStore(SUBJECTLESS);
    const revoked: string[] = [];
    const confirm = vi.fn(async () => true);

    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: confirm,
      revokeToken: (token) => {
        revoked.push(token);
        return true;
      },
    });

    expect(result.status).toBe("committed");
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(revoked).toEqual([]);
    const stored = store.read()!;
    expect(stored.subject).toBe("usr_A");
    expect(stored.families?.agent?.accessToken).toBe("agent-a");
    expect(stored.families?.plugin?.accessToken).toBe("plug-a");
    // The unknown account's v1 family is kept as it was, not revoked (as without the fallback).
    expect(stored.families?.legacy?.refreshToken).toBe("v1-r");
  });

  it("no confirm callback declines (fail closed), as for a store-named account", async () => {
    const store = freshStore();
    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      revokeToken: () => true,
    });
    expect(result.status).toBe("switch-declined");
    expect(store.read()).toBeNull();
  });

  it("is not asked when the store names an account: the store's account is the one compared", async () => {
    const sameAsMint = freshStore({ subject: "usr_A", accessToken: "x", refreshToken: "y" });
    const confirm = vi.fn(async () => false);
    const proceeded = await commitAgentLogin({
      store: sameAsMint,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: confirm,
      revokeToken: () => true,
    });
    expect(proceeded.status).toBe("committed");
    expect(confirm).not.toHaveBeenCalled();

    const other = freshStore({ subject: "usr_C", accessToken: "x", refreshToken: "y" });
    const declined = await commitAgentLogin({
      store: other,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: confirm,
      revokeToken: () => true,
    });
    expect(declined).toEqual({ status: "switch-declined", storedSubject: "usr_C", newSubject: "usr_A" });
    expect(confirm).toHaveBeenCalledWith({ storedSubject: "usr_C", newSubject: "usr_A" });
  });

  // A store written while the question waited: another account, or the fallback account itself (an engine
  // plugin's derivation stamping the App's account on a subject-less store), aborts; nothing is replaced.
  for (const intruderSubject of ["usr_C", "usr_APP"]) {
    it(`a store naming ${intruderSubject} written while the fallback question waited aborts; nothing replaced`, async () => {
      const store = freshStore();
      const intruder: MachineCredentials = { subject: intruderSubject, accessToken: "c-a", refreshToken: "c-r" };

      const result = await commitAgentLogin({
        store,
        exchangeClient: scriptedExchange(EXCHANGE_OK),
        clientId: "app-dcr",
        credentials: AGENT_CREDS,
        fallbackStoredSubject: "usr_APP",
        confirmAccountSwitch: async () => {
          store.write(intruder);
          return true;
        },
        revokeToken: () => true,
        onWarning: () => {},
      });

      expect(result).toEqual({ status: "aborted", reason: "guard-premise-changed" });
      expect(store.read()?.subject).toBe(intruderSubject);
      expect(store.read()?.accessToken).toBe("c-a");
    });
  }

  it("a store naming the new account written while the fallback question waited commits", async () => {
    const store = freshStore();
    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: async () => {
        store.write({ subject: "usr_A", accessToken: "a-old", refreshToken: "a-old-r" });
        return true;
      },
      revokeToken: () => true,
    });
    expect(result.status).toBe("committed");
    expect(store.read()?.families?.agent?.accessToken).toBe("agent-a");
  });

  it("an unreadable store: asked about the fallback; a decline leaves its bytes, a confirm overwrites it", async () => {
    const declinedStore = freshStore();
    fs.writeFileSync(declinedStore.credentialsPath, "not json");
    const confirm = vi.fn(async () => false);
    const declined = await commitAgentLogin({
      store: declinedStore,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: confirm,
      revokeToken: () => true,
    });
    expect(confirm).toHaveBeenCalledWith({ storedSubject: "usr_APP", newSubject: "usr_A" });
    expect(declined.status).toBe("switch-declined");
    expect(fs.readFileSync(declinedStore.credentialsPath).toString()).toBe("not json");

    const confirmedStore = freshStore();
    fs.writeFileSync(confirmedStore.credentialsPath, "not json");
    const confirmed = await commitAgentLogin({
      store: confirmedStore,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: async () => true,
      revokeToken: () => true,
    });
    expect(confirmed.status).toBe("committed");
    expect(confirmedStore.read()?.subject).toBe("usr_A");
  });

  it("runAccountSwitchGuard: a confirmed fallback switch proceeds on the plain path (no store premise, no replace)", async () => {
    const store = freshStore(SUBJECTLESS);
    const revoked: string[] = [];
    const outcome = await runAccountSwitchGuard({
      store,
      clientId: "app-dcr",
      credentials: AGENT_CREDS,
      fallbackStoredSubject: "usr_APP",
      confirmAccountSwitch: async () => true,
      revokeToken: (token) => {
        revoked.push(token);
        return true;
      },
    });
    expect(outcome).toEqual({ kind: "proceed", confirmedSwitch: false, premiseSubject: undefined });
    expect(revoked).toEqual([]);
  });
});

describe("fix round 1 — B2: re-verification under the lock", () => {
  it("hold 2 aborts 'subject-changed' when a confirmed switch lands between holds — A's plugin family never enters B's store", async () => {
    const store = freshStore();
    const revoked: string[] = [];
    // Between hold 1 and hold 2 (during the exchange), another surface switches the machine to usr_B.
    const exchange = scriptedExchange(() => {
      store.write({
        version: 2,
        subject: "usr_B",
        serverTarget: "https://ai-game.dev",
        families: { agent: { accessToken: "b-a", refreshToken: "b-r", clientId: "x", scope: "mcp:agent" } },
      });
      return EXCHANGE_OK;
    });

    const result = await commitAgentLogin({
      store,
      exchangeClient: exchange,
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS, // usr_A
      revokeToken: (token) => {
        revoked.push(token);
        return true;
      },
    });

    expect(result).toMatchObject({ status: "aborted", reason: "subject-changed" });
    const stored = store.read()!;
    expect(stored.subject).toBe("usr_B"); // B's store intact
    expect(stored.families?.plugin).toBeUndefined(); // A's derived family NOT written
    expect(revoked).toContain("plug-r"); // the orphaned just-derived family revoked best-effort
  });

  it("hold 2 aborts 'store-missing' after a machine-wide sign-out between holds — the store is NEVER recreated", async () => {
    const store = freshStore();
    const exchange = scriptedExchange(() => {
      store.delete(); // signOutMachineWide ran between the holds
      return EXCHANGE_OK;
    });

    const result = await commitAgentLogin({
      store,
      exchangeClient: exchange,
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
      revokeToken: () => true,
    });

    expect(result).toMatchObject({ status: "aborted", reason: "store-missing" });
    expect(store.exists).toBe(false); // a signed-out machine stays signed out
  });

  it("hold 2 surfaces an unreadable store as a RESULT ('store-unreadable'), never an escaping throw", async () => {
    const store = freshStore();
    const exchange = scriptedExchange(() => {
      fs.writeFileSync(store.credentialsPath, "corrupted mid-commit");
      return EXCHANGE_OK;
    });

    const result = await commitAgentLogin({
      store,
      exchangeClient: exchange,
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS,
      revokeToken: () => true,
    });

    expect(result).toMatchObject({ status: "aborted", reason: "store-unreadable" });
    expect(fs.readFileSync(store.credentialsPath).toString()).toBe("corrupted mid-commit"); // untouched
  });

  it("derivePluginFamily (the partial-retry leg) re-verifies expectedSubject under its hold", async () => {
    // The machine was switched to usr_B while the surface still holds usr_A's agent token.
    const store = freshStore({
      version: 2,
      subject: "usr_B",
      serverTarget: "https://ai-game.dev",
      families: { agent: { accessToken: "b-a", refreshToken: "b-r", clientId: "x", scope: "mcp:agent" } },
    });

    const result = await derivePluginFamily({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "unity-mcp-plugin",
      agentAccessToken: "agent-a",
      serverTarget: "https://ai-game.dev",
      expectedSubject: "usr_A",
      revokeToken: () => true,
    });

    expect(result).toMatchObject({ status: "aborted", reason: "subject-changed" });
    expect(store.read()?.families?.plugin).toBeUndefined();
  });

  it("hold 1 re-verifies the guard premise: a store mutated during the confirm dialog aborts, nothing replaced", async () => {
    const store = freshStore({
      version: 2,
      subject: "usr_B",
      serverTarget: "https://ai-game.dev",
      families: { agent: { accessToken: "b-agent-a", refreshToken: "b-agent-r", clientId: "app-dcr", scope: "mcp:agent" } },
    });

    const result = await commitAgentLogin({
      store,
      exchangeClient: scriptedExchange(EXCHANGE_OK),
      clientId: "unity-mcp-plugin",
      credentials: AGENT_CREDS, // usr_A
      confirmAccountSwitch: async () => {
        // While the dialog is open, a concurrent login switches the machine to usr_C.
        store.write({
          version: 2,
          subject: "usr_C",
          serverTarget: "https://ai-game.dev",
          families: { agent: { accessToken: "c-a", refreshToken: "c-r", clientId: "c", scope: "mcp:agent" } },
        });
        return true; // the user confirms replacing usr_B — a premise that no longer holds
      },
      revokeToken: () => true,
    });

    expect(result).toMatchObject({ status: "aborted", reason: "guard-premise-changed" });
    const stored = store.read()!;
    expect(stored.subject).toBe("usr_C"); // usr_C's store intact — never replaced on a stale confirmation
    expect(stored.families?.agent?.accessToken).toBe("c-a");
  });

  it("hold 1 premise re-check on the plain path: a mismatch appearing before the hold aborts (tools-only)", async () => {
    const store = freshStore(); // empty at guard evaluation
    const lock = new MachineCredentialLock(store.baseDirectory, { onWarning: () => {} });
    let injected = false;
    const originalWithLock = lock.withLock.bind(lock);
    vi.spyOn(lock, "withLock").mockImplementation((fn) =>
      originalWithLock(async () => {
        if (!injected) {
          injected = true; // usr_C signs in between the lock-free guard read and hold 1
          store.write({
            version: 2,
            subject: "usr_C",
            families: { agent: { accessToken: "c-a", refreshToken: "c-r", clientId: "c", scope: "mcp:agent" } },
          });
        }
        return (await fn()) as never;
      }),
    );

    const result = await commitToolsOnlyLogin({
      store,
      lock,
      clientId: "godot-cli",
      credentials: { accessToken: "a", refreshToken: "r", subject: "usr_A", serverTarget: "https://ai-game.dev" },
      revokeToken: () => true,
    });

    expect(result).toMatchObject({ status: "aborted", reason: "guard-premise-changed" });
    expect(store.read()?.subject).toBe("usr_C");
    expect(store.read()?.families?.plugin).toBeUndefined();
  });
});

describe("derivePluginFamily — conditional write (expectedPluginRefreshToken, DEV-277)", () => {
  const DEAD_STORE: MachineCredentials = {
    version: 2,
    subject: "usr_A",
    serverTarget: "https://ai-game.dev/mcp",
    families: {
      agent: { accessToken: "agent-a", refreshToken: "agent-r", clientId: "app", scope: "mcp:agent" },
      plugin: { accessToken: "dead-a", refreshToken: "dead-r", clientId: "app", scope: "mcp:plugin" },
    },
  };

  function heal(store: MachineCredentialStore, exchange: TokenExchangeClient, extra: Partial<Parameters<typeof derivePluginFamily>[0]> = {}) {
    const revoked: string[] = [];
    const result = derivePluginFamily({
      store,
      exchangeClient: exchange,
      clientId: "app",
      agentAccessToken: "agent-a",
      expectedSubject: "usr_A",
      serverTarget: "https://ai-game.dev",
      expectedPluginRefreshToken: "dead-r",
      revokeToken: (token) => {
        revoked.push(token);
        return true;
      },
      onWarning: () => {},
      ...extra,
    });
    return { result, revoked };
  }

  it("match: the store still holds the expected (revoked) plugin family → the derived one replaces it", async () => {
    const store = freshStore(DEAD_STORE);
    const { result, revoked } = heal(store, scriptedExchange(EXCHANGE_OK));
    expect(await result).toMatchObject({ status: "derived" });
    expect(store.read()?.families?.plugin?.refreshToken).toBe("plug-r");
    expect(store.read()?.families?.agent?.refreshToken).toBe("agent-r");
    expect(revoked).toEqual([]);
  });

  it("match on `null`: a store with no plugin family gets one", async () => {
    const { plugin: _drop, ...families } = DEAD_STORE.families!;
    const store = freshStore({ ...DEAD_STORE, families });
    const { result } = heal(store, scriptedExchange(EXCHANGE_OK), { expectedPluginRefreshToken: null });
    expect(await result).toMatchObject({ status: "derived" });
    expect(store.read()?.families?.plugin?.refreshToken).toBe("plug-r");
  });

  it("mismatch: another tool committed a fresh plugin sign-in during the exchange → it survives, the minted family is revoked", async () => {
    const store = freshStore(DEAD_STORE);
    const exchange = scriptedExchange(() => {
      store.writeFamily("plugin", { accessToken: "fresh-a", refreshToken: "fresh-r", clientId: "cli", scope: "mcp:plugin" });
      return EXCHANGE_OK;
    });
    const { result, revoked } = heal(store, exchange);
    expect(await result).toMatchObject({ status: "aborted", reason: "plugin-changed" });
    expect(store.read()?.families?.plugin?.refreshToken).toBe("fresh-r");
    expect(revoked).toEqual(["plug-r"]);
  });

  it.each<[string, (doc: MachineCredentials) => MachineCredentials, Partial<Parameters<typeof derivePluginFamily>[0]>]>([
    ["a plugin family appeared where none was expected", (d) => d, { expectedPluginRefreshToken: null }],
    ["the store names no account any more", ({ subject: _s, ...d }) => d, {}],
    ["the store names another server", (d) => ({ ...d, serverTarget: "https://other.example" }), {}],
    ["a legacy credential serves the plugin plane", (d) => ({ ...d, families: { ...d.families, legacy: { accessToken: "l-a", refreshToken: "dead-r" } } }), {}],
  ])("mismatch: %s → aborted, store untouched", async (_name, mutate, extra) => {
    const seeded = mutate(DEAD_STORE);
    const store = freshStore(seeded);
    const before = fs.readFileSync(store.credentialsPath, "utf-8");
    const { result, revoked } = heal(store, scriptedExchange(EXCHANGE_OK), extra);
    expect(await result).toMatchObject({ status: "aborted", reason: "plugin-changed" });
    expect(fs.readFileSync(store.credentialsPath, "utf-8")).toBe(before);
    expect(revoked).toEqual(["plug-r"]);
  });

  it("without the option the write stays unconditional (the login commit's behavior)", async () => {
    const store = freshStore(DEAD_STORE);
    const { result } = heal(store, scriptedExchange(() => {
      store.writeFamily("plugin", { accessToken: "fresh-a", refreshToken: "fresh-r", clientId: "cli", scope: "mcp:plugin" });
      return EXCHANGE_OK;
    }), { expectedPluginRefreshToken: undefined });
    expect(await result).toMatchObject({ status: "derived" });
    expect(store.read()?.families?.plugin?.refreshToken).toBe("plug-r");
  });

  it.each([
    ["another account", { ...EXCHANGE_OK, sub: "usr_B" }],
    ["no account", { ...EXCHANGE_OK, sub: undefined }],
  ])("requireExchangeSubject: a family minted for %s is revoked and never written", async (_name, minted) => {
    const store = freshStore(DEAD_STORE);
    const { result, revoked } = heal(store, scriptedExchange(minted as TokenExchangeResult), { requireExchangeSubject: true });
    expect(await result).toEqual({ status: "exchange-failed", reason: EXCHANGE_SUBJECT_MISMATCH });
    expect(store.read()?.families?.plugin?.refreshToken).toBe("dead-r");
    expect(revoked).toEqual(["plug-r"]);
  });

  it("requireExchangeSubject without expectedSubject is a caller error: thrown before any exchange", async () => {
    const store = freshStore(DEAD_STORE);
    const exchange = scriptedExchange(EXCHANGE_OK);
    await expect(heal(store, exchange, { requireExchangeSubject: true, expectedSubject: undefined }).result).rejects.toThrow(/expectedSubject/);
    expect(exchange.calls).toHaveLength(0);
  });

  it("requireExchangeSubject: the expected account's family is written", async () => {
    const store = freshStore(DEAD_STORE);
    const { result } = heal(store, scriptedExchange(EXCHANGE_OK), { requireExchangeSubject: true });
    expect(await result).toMatchObject({ status: "derived" });
  });

  it("a write hold that throws before writing (lock busy, store unwritable) revokes the minted family and rethrows", async () => {
    const busy = freshStore(DEAD_STORE);
    const busyLock = { withLock: async () => { throw new CredentialLockBusyError(busy.credentialsPath, 1); } } as unknown as MachineCredentialLock;
    const lockBusy = heal(busy, scriptedExchange(EXCHANGE_OK), { lock: busyLock });
    await expect(lockBusy.result).rejects.toBeInstanceOf(CredentialLockBusyError);
    expect(lockBusy.revoked).toEqual(["plug-r"]);

    const unwritable = freshStore(DEAD_STORE);
    vi.spyOn(unwritable, "writeFamily").mockImplementation(() => {
      throw new MachineCredentialStoreUnwritableError("encrypt failed");
    });
    const failed = heal(unwritable, scriptedExchange(EXCHANGE_OK));
    await expect(failed.result).rejects.toBeInstanceOf(MachineCredentialStoreUnwritableError);
    expect(failed.revoked).toEqual(["plug-r"]);
    expect(unwritable.read()?.families?.plugin?.refreshToken).toBe("dead-r");
  });
});

describe("commitToolsOnlyLogin (O10 --tools-only / F10)", () => {
  it("writes a plugin family ONLY — no agent family, so App pickup is impossible by design", async () => {
    const store = freshStore();
    const result = await commitToolsOnlyLogin({
      store,
      clientId: "godot-cli",
      credentials: {
        accessToken: "ci-plug-a",
        refreshToken: "ci-plug-r",
        expiresAt: "2030-01-01T00:00:00.000Z",
        serverTarget: "https://ai-game.dev",
        subject: "usr_CI",
      },
    });

    expect(result.status).toBe("committed");
    const stored = store.read()!;
    expect(stored.version).toBe(2);
    expect(stored.subject).toBe("usr_CI");
    expect(stored.families?.plugin).toMatchObject({
      accessToken: "ci-plug-a",
      refreshToken: "ci-plug-r",
      clientId: "godot-cli",
      scope: "mcp:plugin",
    });
    expect(stored.families?.agent).toBeUndefined(); // F10: the store holds JUST a plugin family
    expect(stored.accessToken).toBe("ci-plug-a"); // v1 mirror for old readers
  });

  it("applies the same D6 guard: mismatch + decline leaves the store untouched", async () => {
    const store = freshStore({ version: 2, subject: "usr_B", families: { plugin: { accessToken: "b", refreshToken: "br", clientId: "c", scope: "mcp:plugin" } } });
    const filePath = path.join(store.baseDirectory, CREDENTIALS_FILE_NAME);
    const before = fs.readFileSync(filePath);

    const result = await commitToolsOnlyLogin({
      store,
      clientId: "godot-cli",
      credentials: { accessToken: "a", refreshToken: "r", subject: "usr_A", serverTarget: "https://ai-game.dev" },
      revokeToken: () => true,
    });
    expect(result.status).toBe("switch-declined");
    expect(fs.readFileSync(filePath).equals(before)).toBe(true);
  });
});

describe("signOutMachineWide (F6/D5)", () => {
  it("revokes every family's refresh token (stored clientId; legacy → component default) then deletes under lock", async () => {
    const store = freshStore({
      version: 2,
      serverTarget: "https://ai-game.dev",
      families: {
        agent: { accessToken: "aa", refreshToken: "agent-r", clientId: "app-dcr", scope: "mcp:agent" },
        plugin: { accessToken: "pa", refreshToken: "plug-r", clientId: "unity-mcp-plugin", scope: "mcp:plugin" },
        legacy: { accessToken: "la", refreshToken: "legacy-r" }, // clientId unknown by definition
      },
    });
    const revoked: Array<{ token: string; clientId: string; hint: string }> = [];

    const result = await signOutMachineWide({
      store,
      defaultClientId: "unity-mcp-cli",
      revokeToken: (token, clientId, hint) => {
        revoked.push({ token, clientId, hint });
        return true;
      },
    });

    expect(result.deleted).toBe(true);
    expect(revoked).toEqual(
      expect.arrayContaining([
        { token: "agent-r", clientId: "app-dcr", hint: "refresh_token" },
        { token: "plug-r", clientId: "unity-mcp-plugin", hint: "refresh_token" },
        { token: "legacy-r", clientId: "unity-mcp-cli", hint: "refresh_token" }, // F6.2
      ]),
    );
    expect(store.exists).toBe(false);
    // The F6 delete path also released + removed the lock file.
    expect(fs.existsSync(path.join(store.baseDirectory, CREDENTIALS_LOCK_FILE_NAME))).toBe(false);
  });

  it("tells the revoker which server each token is of; nothing when the sign-in names none (DEV-1337)", async () => {
    const revokedAt = async (serverTarget: string | undefined): Promise<Array<[string, string | undefined]>> => {
      const revoked: Array<[string, string | undefined]> = [];
      const store = freshStore({
        version: 2,
        ...(serverTarget !== undefined ? { serverTarget } : {}),
        families: {
          agent: { accessToken: "aa", refreshToken: "agent-r", clientId: "app-dcr", scope: "mcp:agent" },
          plugin: { accessToken: "pa", refreshToken: "plug-r", clientId: "unity-mcp-plugin", scope: "mcp:plugin" },
        },
      });
      await signOutMachineWide({ store, revokeToken: (token, _id, _hint, server) => { revoked.push([token, server]); return true; } });
      return revoked;
    };
    expect(await revokedAt("https://self-hosted.example")).toEqual([
      ["agent-r", "https://self-hosted.example"],
      ["plug-r", "https://self-hosted.example"],
    ]);
    expect(await revokedAt(undefined)).toEqual([["agent-r", undefined], ["plug-r", undefined]]);
  });

  it("offline sign-out: failed revokes never block the local delete (F6.4)", async () => {
    const store = freshStore({ accessToken: "a", refreshToken: "r", serverTarget: "https://ai-game.dev" });
    const result = await signOutMachineWide({
      store,
      defaultClientId: "unity-mcp-cli",
      revokeToken: () => {
        throw new Error("offline");
      },
    });
    expect(result.deleted).toBe(true);
    expect(store.exists).toBe(false);
  });

  it("an unreadable store is still deleted on EXPLICIT sign-out (revocation impossible, warned)", async () => {
    const store = freshStore();
    fs.mkdirSync(store.baseDirectory, { recursive: true });
    fs.writeFileSync(path.join(store.baseDirectory, CREDENTIALS_FILE_NAME), "corrupted");
    const warnings: string[] = [];

    const result = await signOutMachineWide({ store, onWarning: (m) => warnings.push(m) });
    expect(result.deleted).toBe(true);
    expect(result.revoked).toEqual([]);
    expect(store.exists).toBe(false);
    expect(warnings.join(" ")).toMatch(/unreadable/);
  });
});

describe("revokeTokenBestEffort (RFC 7009)", () => {
  it("POSTs token + hint + client_id to {AS root}/oauth/revoke and reports 2xx as success", async () => {
    const calls: Array<{ url: string; body: string }> = [];
    const fetchImpl = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), body: String(init!.body) });
      return new Response(null, { status: 200 });
    }) as unknown as typeof fetch;

    const ok = await revokeTokenBestEffort({
      serverTarget: "https://ai-game.dev/mcp", // hub URL → normalized
      token: "refresh-1",
      clientId: "unity-mcp-plugin",
      fetchImpl,
    });
    expect(ok).toBe(true);
    expect(calls[0]!.url).toBe(revocationUrl("https://ai-game.dev"));
    const form = new URLSearchParams(calls[0]!.body);
    expect(form.get("token")).toBe("refresh-1");
    expect(form.get("token_type_hint")).toBe("refresh_token");
    expect(form.get("client_id")).toBe("unity-mcp-plugin");
  });

  it("never throws: network failure and missing inputs report false", async () => {
    expect(
      await revokeTokenBestEffort({
        serverTarget: "https://ai-game.dev",
        token: "t",
        clientId: "c",
        fetchImpl: (async () => {
          throw new Error("offline");
        }) as typeof fetch,
      }),
    ).toBe(false);
    expect(await revokeTokenBestEffort({ serverTarget: "", token: "t", clientId: "c" })).toBe(false);
    expect(await revokeTokenBestEffort({ serverTarget: "https://x", token: "", clientId: "c" })).toBe(false);
  });
});

describe("a sign-in on another server (DEV-1336)", () => {
  const OTHER = "https://mcp.example.com";
  const seed = (serverTarget?: string): MachineCredentials => ({
    version: 2,
    subject: "usr_A",
    ...(serverTarget !== undefined ? { serverTarget } : {}),
    families: { agent: { accessToken: "old-a", refreshToken: "old-r", clientId: "app-dcr", scope: "mcp:agent" } },
  });
  const plugin = { accessToken: "new-a", refreshToken: "new-r" };

  it.each([
    ["https://ai-game.dev", OTHER],
    [undefined, OTHER], // no server: the hosted one
    ["http://localhost:5000", "http://localhost:5001"],
    ["https://auth.example.com/a", "https://auth.example.com/b"],
  ])("writeFamily replaces a document of %s with one of %s", (from, to) => {
    const store = freshStore(seed(from));
    store.writeFamily("plugin", plugin, { serverTarget: to });
    expect(store.read()).toMatchObject({ serverTarget: to, families: { plugin } });
    expect(JSON.stringify(store.read())).not.toMatch(/old-|usr_A/);
  });

  it.each([
    ["https://ai-game.dev/mcp", "https://ai-game.dev"],
    ["https://ai-game.dev/mcp/p/0123abcd", "https://ai-game.dev"],
    [undefined, "https://ai-game.dev"],
    ["https://AI-Game.dev:443/", "https://ai-game.dev"],
    [OTHER, undefined],
  ])("writeFamily merges into a document of %s with one of %s: the same server", (from, to) => {
    const store = freshStore(seed(from));
    store.writeFamily("plugin", plugin, to !== undefined ? { serverTarget: to } : {});
    expect(store.read()).toMatchObject({ subject: "usr_A", families: { plugin, agent: { accessToken: "old-a" } } });
  });

  it.each([
    ["https://ai-game.dev", ["https://ai-game.dev/oauth/revoke old-r"], "https://ai-game.dev"],
    [undefined, [], "another server"], // it may not be the hosted one: its token goes nowhere
  ])("a confirmed switch from %s: the old token is revoked there, never by the injected revoker", async (from, posts, named) => {
    const posted: string[] = [];
    const injected: string[] = [];
    const warnings: string[] = [];
    const result = await commitToolsOnlyLogin({
      store: freshStore(seed(from)),
      clientId: "cli",
      credentials: { ...plugin, serverTarget: OTHER, subject: "usr_B" },
      confirmAccountSwitch: () => true,
      revokeToken: (token) => {
        injected.push(token);
        return true;
      },
      fetchImpl: (async (url: string | URL | Request, init?: RequestInit) => {
        posted.push(`${String(url)} ${new URLSearchParams(String(init?.body)).get("token")}`);
        return new Response(null, { status: 200 });
      }) as typeof fetch,
      onWarning: (message) => warnings.push(message),
    });
    expect(result.status).toBe("committed");
    expect(posted).toEqual(posts);
    expect(injected).toEqual([]);
    expect(warnings[0]).toBe(`The saved sign-in on ${named} was replaced by this one.`);
  });

  it("the same account id on another server replaces too, without a question", async () => {
    const store = freshStore(seed("https://ai-game.dev"));
    const revokedAt: string[] = [];
    const result = await commitToolsOnlyLogin({
      store,
      clientId: "cli",
      credentials: { ...plugin, serverTarget: OTHER, subject: "usr_A" },
      fetchImpl: (async (url: string | URL | Request) => {
        revokedAt.push(String(url));
        return new Response(null, { status: 200 });
      }) as typeof fetch,
    });
    expect(result.status).toBe("committed");
    expect(store.read()?.families?.agent).toBeUndefined();
    expect(revokedAt).toEqual(["https://ai-game.dev/oauth/revoke"]);
  });

  it("a sign-in there during the exchange: the derived family is not written as that server's", async () => {
    const store = freshStore();
    const revoked: string[] = [];
    const result = await commitAgentLogin({
      store,
      clientId: "cli",
      credentials: { ...AGENT_CREDS, subject: undefined },
      exchangeClient: scriptedExchange(() => {
        store.writeFamily("plugin", plugin, { serverTarget: OTHER });
        return EXCHANGE_OK;
      }),
      revokeToken: (token) => {
        revoked.push(token);
        return true;
      },
    });
    expect(result).toMatchObject({ status: "aborted", reason: "subject-changed" });
    expect(store.read()).toMatchObject({ serverTarget: OTHER, families: { plugin } });
    expect(revoked).toEqual(["plug-r"]);
  });
});
