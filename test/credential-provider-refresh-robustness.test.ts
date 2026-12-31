import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, describe, expect, it, vi } from "vitest";

import {
  DEAD_FAMILY_MEMO_FILE_NAME,
  FIRST_PARTY_REFRESH_CLIENT_IDS,
  LoginRequiredError,
  MachineCredentialLock,
  MachineCredentialProvider,
  MachineCredentialStore,
  TRANSIENT_REFRESH_COOLDOWN_MS,
  hashRefreshToken,
  identityCredentialCodec,
  type CredentialTelemetryEvent,
  type MachineCredentials,
  type TokenRefreshRequest,
  type TokenRefreshResult,
  type TokenRefresher,
} from "../src/index.js";

// Production regressions covered here (AI-Game-Dev-Server logs, 2026-10-21):
//  - `invalid_grant: client_id does not match the refresh token` for unity-mcp-cli / godot-cli —
//    a store collapsed to pure v1 by an old engine plugin (or an enroll credential from a server
//    that predates `client_id` in the redeem response) reads as a family with NO clientId, which
//    the CLI refreshed with its OWN id while the token was minted under the plugin's.
//  - the same dead token re-presented on every CLI process start (in-memory-only dead memo).
//  - a transient failure held back for the whole 60 s skew window, so the retry of a token whose
//    rotation response was lost landed after the server's grace window ⇒ "reuse detected".

const createdDirs: string[] = [];

afterEach(() => {
  while (createdDirs.length > 0) {
    fs.rmSync(createdDirs.pop()!, { recursive: true, force: true });
  }
});

function freshStore(seed?: MachineCredentials): MachineCredentialStore {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-robust-"));
  createdDirs.push(dir);
  const store = new MachineCredentialStore(dir, identityCredentialCodec);
  if (seed) store.write(seed);
  return store;
}

function scriptedRefresher(
  respond: (request: TokenRefreshRequest, callIndex: number) => TokenRefreshResult,
): TokenRefresher & { calls: TokenRefreshRequest[] } {
  const calls: TokenRefreshRequest[] = [];
  return {
    calls,
    refresh: async (request) => {
      calls.push(request);
      return respond(request, calls.length - 1);
    },
  };
}

const NOW = 1_700_000_000_000;
const iso = (offsetMs: number) => new Date(NOW + offsetMs).toISOString();

function provider(
  store: MachineCredentialStore,
  refresher: TokenRefresher,
  extra: ConstructorParameters<typeof MachineCredentialProvider>[2] = {},
): MachineCredentialProvider {
  return new MachineCredentialProvider(store, refresher, {
    clock: () => NOW,
    lock: new MachineCredentialLock(store.baseDirectory, { acquireBudgetMs: 300, maxBackoffMs: 25, onWarning: () => {} }),
    defaultClientId: "unity-mcp-cli",
    transientRetryDelayMs: 0,
    ...extra,
  });
}

const MISMATCH: TokenRefreshResult = {
  ok: false,
  reason: "invalid_grant",
  description: "client_id does not match the refresh token",
};
const EXPIRED: TokenRefreshResult = { ok: false, reason: "invalid_grant", description: "refresh token has expired" };
const ROTATED: TokenRefreshResult = { ok: true, accessToken: "fresh-a", refreshToken: "fresh-r", expiresAt: iso(3_600_000) };

/** The pure-v1 shape an old engine plugin's Rotate() leaves behind (families dropped). */
const collapsedV1 = (): MachineCredentials => ({
  accessToken: "old-a",
  refreshToken: "old-r",
  expiresAt: iso(-1_000),
  serverTarget: "https://ai-game.dev",
});

const memoPath = (store: MachineCredentialStore) => path.join(store.baseDirectory, DEAD_FAMILY_MEMO_FILE_NAME);

describe("client-id fallback for a family that stores no clientId (rule 7)", () => {
  it("a collapsed v1 store minted under the sibling plugin refreshes on the 2nd presentation and records the id", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher((r) => (r.clientId === "unity-mcp-plugin" ? ROTATED : MISMATCH));

    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");

    // Own default first, then the sibling plugin — and the SAME refresh token both times (the
    // server writes nothing on a client-id mismatch, so the token is still live).
    expect(refresher.calls.map((c) => [c.clientId, c.refreshToken])).toEqual([
      ["unity-mcp-cli", "old-r"],
      ["unity-mcp-plugin", "old-r"],
    ]);
    const legacy = store.read()?.families?.legacy;
    expect(legacy).toMatchObject({ accessToken: "fresh-a", refreshToken: "fresh-r", clientId: "unity-mcp-plugin" });
    expect(fs.existsSync(memoPath(store))).toBe(false);

    // The next process presents the recorded mint client directly — one request, no probing.
    store.writeFamily("legacy", { ...legacy!, expiresAt: iso(-1_000) });
    const next = scriptedRefresher((r) => (r.clientId === "unity-mcp-plugin" ? { ...ROTATED, accessToken: "a2" } : MISMATCH));
    expect(await provider(store, next).getAccessToken()).toBe("a2");
    expect(next.calls.map((c) => c.clientId)).toEqual(["unity-mcp-plugin"]);
  });

  it("an enroll-minted plugin family without a stored clientId falls back to agd_enroll", async () => {
    const store = freshStore({
      version: 2,
      serverTarget: "https://ai-game.dev",
      families: { plugin: { accessToken: "a", refreshToken: "r", expiresAt: iso(-1_000) } },
    });
    const refresher = scriptedRefresher((r) => (r.clientId === "agd_enroll" ? ROTATED : MISMATCH));

    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");
    // Own default, the sibling plugin, then the enroll redeem's synthetic id.
    expect(refresher.calls.map((c) => c.clientId)).toEqual(["unity-mcp-cli", "unity-mcp-plugin", "agd_enroll"]);
    expect(store.read()?.families?.plugin?.clientId).toBe("agd_enroll");
  });

  it("NEVER re-presents a family with a STORED clientId under another id (rule 2)", async () => {
    const store = freshStore({
      version: 2,
      families: { plugin: { accessToken: "a", refreshToken: "r", expiresAt: iso(-1_000), clientId: "unity-mcp-plugin" } },
    });
    const refresher = scriptedRefresher(() => MISMATCH);

    await expect(provider(store, refresher).getAccessToken({ family: "hub" })).rejects.toBeInstanceOf(LoginRequiredError);
    expect(refresher.calls.map((c) => c.clientId)).toEqual(["unity-mcp-plugin"]);
  });

  it("stops probing at the first non-mismatch answer and reports THAT verdict", async () => {
    const store = freshStore(collapsedV1());
    const events: CredentialTelemetryEvent[] = [];
    const refresher = scriptedRefresher((r) => (r.clientId === "unity-mcp-plugin" ? EXPIRED : MISMATCH));

    await expect(provider(store, refresher, { onTelemetry: (e) => events.push(e) }).getAccessToken()).rejects.toThrow(
      /no longer valid \(invalid_grant: refresh token has expired\); sign in again/,
    );
    expect(refresher.calls.map((c) => c.clientId)).toEqual(["unity-mcp-cli", "unity-mcp-plugin"]);
    expect(events).toEqual([
      { type: "family-dead", family: "legacy", reason: "invalid_grant", description: "refresh token has expired" },
    ]);
  });

  it("all candidates mismatching is a sign-in-required for THIS process only — never persisted", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => MISMATCH);
    const p = provider(store, refresher);

    await expect(p.getAccessToken()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(refresher.calls).toHaveLength(FIRST_PARTY_REFRESH_CLIENT_IDS.length); // the default + every other first-party id
    expect(new Set(refresher.calls.map((c) => c.clientId)).size).toBe(refresher.calls.length);
    // The token is alive for its (unknown) mint client: no sidecar verdict that would silence it.
    expect(fs.existsSync(memoPath(store))).toBe(false);
    // ...and this process does not loop either.
    await expect(p.getAccessToken()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(refresher.calls).toHaveLength(FIRST_PARTY_REFRESH_CLIENT_IDS.length);
  });

  it("fallbackClientIds: [] restores the single-presentation behaviour", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => MISMATCH);
    await expect(provider(store, refresher, { fallbackClientIds: [] }).getAccessToken()).rejects.toBeInstanceOf(
      LoginRequiredError,
    );
    expect(refresher.calls).toHaveLength(1);
  });
});

describe("persisted dead-family memo (rule 5 across processes; shared with MCP-Plugin-dotnet)", () => {
  it("a dead verdict is persisted hash-only and stops the NEXT process from re-presenting the token", async () => {
    const store = freshStore(collapsedV1());
    const first = scriptedRefresher(() => EXPIRED);
    await expect(provider(store, first, { fallbackClientIds: [] }).getAccessToken()).rejects.toBeInstanceOf(
      LoginRequiredError,
    );

    const raw = fs.readFileSync(memoPath(store), "utf-8");
    expect(raw).not.toContain("old-r");
    expect(JSON.parse(raw)).toEqual({
      version: 1,
      refreshTokenSha256: hashRefreshToken("old-r"),
      reason: "invalid_grant: refresh token has expired",
      declaredDeadAt: new Date(NOW).toISOString(),
    });

    // A new CLI process: no network call, no second telemetry event, a clear sign-in message.
    const events: CredentialTelemetryEvent[] = [];
    const second = scriptedRefresher(() => ROTATED);
    await expect(
      provider(store, second, { onTelemetry: (e) => events.push(e) }).getAccessToken(),
    ).rejects.toThrow(/refresh token has expired.*sign in again/);
    expect(second.calls).toHaveLength(0);
    expect(events).toHaveLength(0);
  });

  it("a fresh sign-in (a different refresh token) re-arms refresh despite the sidecar", async () => {
    const store = freshStore(collapsedV1());
    fs.writeFileSync(
      memoPath(store),
      JSON.stringify({ version: 1, refreshTokenSha256: hashRefreshToken("some-older-token"), reason: "invalid_grant" }),
    );
    const refresher = scriptedRefresher(() => ROTATED);
    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");
    expect(refresher.calls).toHaveLength(1);
  });

  it("ignores a sidecar verdict that was only a client-id mismatch (alive for its mint client)", async () => {
    const store = freshStore(collapsedV1());
    fs.writeFileSync(
      memoPath(store),
      JSON.stringify({
        version: 1,
        refreshTokenSha256: hashRefreshToken("old-r"),
        reason: "invalid_grant: client_id does not match the refresh token",
      }),
    );
    const refresher = scriptedRefresher(() => ROTATED);
    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");
  });

  it("persistDeadFamilyMemo: false keeps the verdict in memory only", async () => {
    const store = freshStore(collapsedV1());
    await expect(
      provider(store, scriptedRefresher(() => EXPIRED), { persistDeadFamilyMemo: false }).getAccessToken(),
    ).rejects.toBeInstanceOf(LoginRequiredError);
    expect(fs.existsSync(memoPath(store))).toBe(false);
  });
});

describe("transient refresh failures (rule 6: retry inside the server grace window)", () => {
  const NETWORK: TokenRefreshResult = { ok: false, reason: "fetch failed (ECONNRESET)", transient: true };

  it("retries a transient failure once, promptly, presenting the SAME refresh token", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher((_r, i) => (i === 0 ? NETWORK : ROTATED));

    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");
    expect(refresher.calls.map((c) => c.refreshToken)).toEqual(["old-r", "old-r"]);
  });

  it("the retry re-presents the token under the fallback id that failed transiently FIRST (same-client grace)", async () => {
    const store = freshStore(collapsedV1());
    // The sibling plugin is the mint client; its first presentation rotated server-side but the
    // response was lost. Presenting the now-rotated token under unity-mcp-cli first would miss the
    // server's same-client grace window and revoke the family.
    let pluginCalls = 0;
    const refresher = scriptedRefresher((r) => {
      if (r.clientId !== "unity-mcp-plugin") return MISMATCH;
      pluginCalls += 1;
      return pluginCalls === 1 ? NETWORK : ROTATED;
    });

    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");
    expect(refresher.calls.map((c) => c.clientId)).toEqual(["unity-mcp-cli", "unity-mcp-plugin", "unity-mcp-plugin"]);
  });

  it("the in-call retry adopts a peer's rotation instead of re-presenting the old token", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => {
      // While "our response was lost", a peer rotated and persisted.
      store.writeFamily("legacy", { accessToken: "peer-a", refreshToken: "peer-r", expiresAt: iso(3_600_000) });
      return NETWORK;
    });

    expect(await provider(store, refresher).getAccessToken()).toBe("peer-a");
    expect(refresher.calls).toHaveLength(1);
  });

  it("holds a transiently-failing family back only for the short cooldown, not the 60 s skew window", async () => {
    let now = NOW;
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => NETWORK);
    const p = provider(store, refresher, { clock: () => now });

    // Expired token + transient failure: retry-shortly, NOT a dead-family verdict.
    await expect(p.getAccessToken()).rejects.toThrow(/failed temporarily .*retry shortly/);
    expect(refresher.calls).toHaveLength(2); // the attempt + its one prompt retry
    expect(fs.existsSync(memoPath(store))).toBe(false);

    now += TRANSIENT_REFRESH_COOLDOWN_MS - 1;
    await expect(p.getAccessToken()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(refresher.calls).toHaveLength(2);

    now += 1;
    await expect(p.getAccessToken()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(refresher.calls).toHaveLength(4);
  });

  it("a definitive non-transient failure keeps the full skew-window rate discipline", async () => {
    let now = NOW;
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => ({ ok: false, reason: "invalid_request" }));
    const p = provider(store, refresher, { clock: () => now });

    await expect(p.getAccessToken()).rejects.toBeInstanceOf(LoginRequiredError);
    now += TRANSIENT_REFRESH_COOLDOWN_MS + 1;
    await expect(p.getAccessToken()).rejects.toBeInstanceOf(LoginRequiredError);
    expect(refresher.calls).toHaveLength(1);
  });

  it("a still-valid token is returned at once — no in-call retry blocking the proactive path", async () => {
    const store = freshStore({ ...collapsedV1(), expiresAt: iso(30_000) }); // inside the skew, not expired
    const refresher = scriptedRefresher(() => NETWORK);

    expect(await provider(store, refresher).getAccessToken()).toBe("old-a");
    expect(refresher.calls).toHaveLength(1);
  });

  it("a 5xx that carries invalid_grant stays transient — never a dead verdict, never persisted", async () => {
    const store = freshStore(collapsedV1());
    const events: CredentialTelemetryEvent[] = [];
    const refresher = scriptedRefresher(() => ({ ok: false, reason: "invalid_grant", transient: true }));

    await expect(provider(store, refresher, { onTelemetry: (e) => events.push(e) }).getAccessToken()).rejects.toThrow(
      /retry shortly/,
    );
    expect(events).toHaveLength(0);
    expect(fs.existsSync(memoPath(store))).toBe(false);
  });

  it("a THROWING refresher is treated as transient (prompt retry), not as a 60 s lock-out", async () => {
    const store = freshStore(collapsedV1());
    let calls = 0;
    const refresher: TokenRefresher = {
      refresh: async () => {
        calls += 1;
        if (calls === 1) throw new Error("ECONNRESET");
        return ROTATED;
      },
    };
    expect(await provider(store, refresher).getAccessToken()).toBe("fresh-a");
    expect(calls).toBe(2);
  });
});

describe("client-id mismatch exhaustion is not a family death (rule 7)", () => {
  it("no family-dead telemetry and a message that names the real problem", async () => {
    const store = freshStore(collapsedV1());
    const events: CredentialTelemetryEvent[] = [];
    await expect(
      provider(store, scriptedRefresher(() => MISMATCH), { onTelemetry: (e) => events.push(e) }).getAccessToken(),
    ).rejects.toThrow(/issued to another application \(invalid_grant: client_id does not match the refresh token\)/);
    expect(events).toHaveLength(0);
  });
});

/** A refresher whose answers the test gives by hand; it ends like `fetch` when the caller aborts. */
function manualRefresher() {
  const calls: Array<TokenRefreshRequest & { answer: (result: TokenRefreshResult) => void }> = [];
  const refresher: TokenRefresher = {
    refresh: (request) =>
      new Promise((resolve) => {
        calls.push({ ...request, answer: resolve });
        const aborted = () => resolve({ ok: false, reason: "This operation was aborted", transient: true });
        if (request.signal?.aborted) aborted();
        else request.signal?.addEventListener("abort", aborted, { once: true });
      }),
  };
  const sent = (count: number) => vi.waitFor(() => expect(calls).toHaveLength(count));
  return { calls, refresher, sent };
}

const NETWORK_DOWN: TokenRefreshResult = { ok: false, reason: "fetch failed (ECONNRESET)", transient: true };
const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

describe("overlapping calls on one provider run one after another (DEV-1327)", () => {
  it.each([
    ["an expired", -1_000],
    ["a still-valid", 30_000],
  ])("%s token is renewed with one request, and every call gets the new one", async (_name, expiresIn) => {
    const store = freshStore({ ...collapsedV1(), expiresAt: iso(expiresIn) });
    const refresher = scriptedRefresher(() => ROTATED);
    const p = provider(store, refresher);

    const [a, b, c] = await Promise.all([p.getAccessToken(), p.getAccessToken(), p.refresh()]);

    expect([a, b, c.accessToken, c.refreshToken]).toEqual(["fresh-a", "fresh-a", "fresh-a", "fresh-r"]);
    expect(refresher.calls).toHaveLength(1);
  });

  it("a call that comes at any moment of a running refresh gets the new token", async () => {
    const callAfter = async (ticks: number) => {
      const store = freshStore(collapsedV1());
      const { calls, refresher, sent } = manualRefresher();
      const p = provider(store, refresher);
      const first = p.getAccessToken();
      await sent(1);
      calls[0]!.answer(ROTATED);
      for (let i = 0; i < ticks; i++) await Promise.resolve();
      expect(await Promise.all([first, p.getAccessToken()]), `after ${ticks} microtasks`).toEqual(["fresh-a", "fresh-a"]);
      expect(calls).toHaveLength(1);
    };
    await Promise.all(Array.from({ length: 40 }, (_, ticks) => callAfter(ticks)));
  }, 30_000); // 40 stores, each written to disk with fsync: seconds on a busy machine

  it("a renewed token that is itself about to expire is served, not refused by the rate discipline", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => ({ ...ROTATED, expiresAt: iso(30_000) }) as TokenRefreshResult);
    const p = provider(store, refresher);
    const [a, b] = await Promise.all([p.refresh(), p.refresh()]);
    expect([a.accessToken, b.accessToken]).toEqual(["fresh-a", "fresh-a"]);
    expect(refresher.calls).toHaveLength(1);
  });

  it("different families queue too, each with its own request", async () => {
    const family = (name: string) => ({ accessToken: `${name}-a`, refreshToken: `${name}-r`, expiresAt: iso(-1_000), clientId: name });
    const store = freshStore({ version: 2, families: { agent: family("agent"), plugin: family("plugin") } });
    let running = 0;
    const refresher: TokenRefresher = {
      refresh: async ({ refreshToken }) => {
        expect(++running).toBe(1);
        await settle();
        running--;
        return { ok: true, accessToken: `new-${refreshToken}`, refreshToken: "next", expiresAt: iso(3_600_000) };
      },
    };
    const p = provider(store, refresher);
    expect(await Promise.all([p.getAccessToken({ family: "agent" }), p.getAccessToken({ family: "hub" })])).toEqual([
      "new-agent-r",
      "new-plugin-r",
    ]);
  });

  it("two providers that share one lock object queue as well", async () => {
    const store = freshStore(collapsedV1());
    const lock = new MachineCredentialLock(store.baseDirectory);
    const refresher = scriptedRefresher(() => ROTATED);
    const [p, q] = [provider(store, refresher, { lock }), provider(store, refresher, { lock })];
    expect(await Promise.all([p.getAccessToken(), q.getAccessToken()])).toEqual(["fresh-a", "fresh-a"]);
    expect(refresher.calls).toHaveLength(1);
  });

  it("nor does the other provider on that lock send again when the first one failed", async () => {
    const store = freshStore(collapsedV1());
    const lock = new MachineCredentialLock(store.baseDirectory);
    const refresher = scriptedRefresher(() => NETWORK_DOWN);
    const [p, q] = [provider(store, refresher, { lock }), provider(store, refresher, { lock })];
    const results = await Promise.allSettled([p.getAccessToken(), q.getAccessToken()]);
    expect(results.map((r) => r.status)).toEqual(["rejected", "rejected"]);
    expect(refresher.calls).toHaveLength(2); // the attempt of the first and its prompt retry
  });

  it("the failure of a sign-in that was replaced meanwhile is not that of the new one", async () => {
    const store = freshStore(collapsedV1());
    const lock = new MachineCredentialLock(store.baseDirectory);
    const { calls, refresher, sent } = manualRefresher();
    const first = provider(store, refresher, { lock }).getAccessToken().catch((err: unknown) => err);
    await sent(1);
    const second = provider(store, refresher, { lock }).getAccessToken();
    await settle();
    store.write({ ...collapsedV1(), accessToken: "other-a", refreshToken: "other-r" }); // expired as well
    calls[0]!.answer({ ok: false, reason: "invalid_request" });
    await sent(2);
    expect(calls[1]!.refreshToken).toBe("other-r");
    calls[1]!.answer(ROTATED);
    expect(await second).toBe("fresh-a");
    expect(await first).toBeInstanceOf(LoginRequiredError);
  });

  it("a call that waited for a failure fails the same way and sends nothing, even when the cooldown has passed", async () => {
    let now = NOW;
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => {
      now += TRANSIENT_REFRESH_COOLDOWN_MS * 3; // a request that ran into its timeout
      return NETWORK_DOWN;
    });
    const p = provider(store, refresher, { clock: () => now });

    const results = await Promise.allSettled([p.getAccessToken(), p.getAccessToken(), p.refresh()]);
    for (const result of results) {
      expect(result).toMatchObject({ status: "rejected", reason: { message: expect.stringMatching(/temporarily .*retry shortly/) } });
    }
    expect(refresher.calls).toHaveLength(2); // the first call and its prompt retry

    await expect(p.getAccessToken()).rejects.toThrow(/retry shortly/); // a later call sends again
    expect(refresher.calls).toHaveLength(4);
  });

  it("a dead family is one request and one telemetry event for all waiting calls; a still-valid token is served", async () => {
    for (const [expiresIn, status] of [[-1_000, "rejected"], [30_000, "fulfilled"]] as const) {
      const store = freshStore({ ...collapsedV1(), expiresAt: iso(expiresIn) });
      const events: CredentialTelemetryEvent[] = [];
      const refresher = scriptedRefresher(() => EXPIRED);
      const p = provider(store, refresher, { fallbackClientIds: [], onTelemetry: (e) => events.push(e) });
      const results = await Promise.allSettled([p.getAccessToken(), p.getAccessToken(), p.getAccessToken()]);
      expect(results.map((r) => r.status)).toEqual([status, status, status]);
      if (results[1]!.status === "rejected") expect(results[1]!.reason).toMatchObject({ message: expect.stringMatching(/no longer valid/) });
      expect(refresher.calls).toHaveLength(1);
      expect(events).toHaveLength(1);
    }
  });

  it("a lock another process holds is waited for once, not once per call", async () => {
    const store = freshStore(collapsedV1());
    const other = new MachineCredentialLock(store.baseDirectory);
    await other.acquire();
    const p = provider(store, scriptedRefresher(() => ROTATED)); // waits 300 ms for the lock
    const startedAt = Date.now();
    const results = await Promise.allSettled(Array.from({ length: 5 }, () => p.getAccessToken()));
    other.release();
    for (const result of results) expect(result).toMatchObject({ reason: { name: "CredentialLockBusyError" } });
    expect(Date.now() - startedAt).toBeLessThan(900);
    expect(await p.getAccessToken()).toBe("fresh-a");
  });

  it("the signal of a waiting call ends its wait at once, and neither the running call nor the queue", async () => {
    const store = freshStore(collapsedV1());
    const { calls, refresher, sent } = manualRefresher();
    const p = provider(store, refresher);
    const first = p.getAccessToken();
    await sent(1);
    const controller = new AbortController();
    const waiting = p.getAccessToken({ signal: controller.signal });
    const last = p.getAccessToken();
    await settle();
    controller.abort(new Error("the user left"));
    await expect(waiting).rejects.toThrow("the user left"); // the first request has no answer yet
    expect(calls[0]!.signal).toBeUndefined();

    calls[0]!.answer(ROTATED);
    expect(await Promise.all([first, last])).toEqual(["fresh-a", "fresh-a"]);
    expect(calls).toHaveLength(1);
  });

  it("the wait does not count in readTimeoutMs", async () => {
    const store = freshStore(collapsedV1());
    const limits: Array<number | undefined> = [];
    const read = store.readStateAsync.bind(store);
    store.readStateAsync = (options, known) => (limits.push(options?.timeoutMs), read(options, known));
    const { calls, refresher, sent } = manualRefresher();
    const p = provider(store, refresher);
    const first = p.getAccessToken();
    await sent(1);
    limits.length = 0;
    const second = p.getAccessToken({ readTimeoutMs: 5_000 });
    await new Promise((resolve) => setTimeout(resolve, 300));
    calls[0]!.answer(ROTATED);
    expect(await Promise.all([first, second])).toEqual(["fresh-a", "fresh-a"]);
    expect(limits).toHaveLength(2);
    expect(limits[1]).toBeGreaterThan(4_800);
  });

  it("a call made from inside a refresh fails, it does not deadlock", async () => {
    const store = freshStore(collapsedV1());
    let nested: unknown;
    const refresher: TokenRefresher = {
      refresh: async () => {
        nested ??= await p.getAccessToken().catch((err: unknown) => err);
        return ROTATED;
      },
    };
    const p = provider(store, refresher);
    expect(await p.getAccessToken()).toBe("fresh-a");
    expect(nested).toBeInstanceOf(LoginRequiredError); // rule 6: this refresh is the attempt
  });

  it("a telemetry handler that asks for the token of the dead family gets the verdict", async () => {
    const store = freshStore(collapsedV1());
    let nested: Promise<unknown> | undefined;
    const p = provider(store, scriptedRefresher(() => EXPIRED), {
      fallbackClientIds: [],
      onTelemetry: () => (nested = p.getAccessToken().catch((err: unknown) => err)),
    });
    await expect(p.getAccessToken()).rejects.toThrow(/no longer valid/);
    expect(await nested).toMatchObject({ message: expect.stringMatching(/no longer valid/) });
  });
});

describe("a refresh the caller aborted (DEV-1327)", () => {
  /** The server's side of it: the abort comes when the token has been rotated already, under the sibling plugin's id. */
  async function abortedAfterRotation(seed: MachineCredentials, answerToAbort?: TokenRefreshResult | Error) {
    const clock = { now: NOW };
    const store = freshStore(seed);
    const controller = new AbortController();
    const refresher = scriptedRefresher((r) => {
      if (r.clientId !== "unity-mcp-plugin") return MISMATCH;
      if (controller.signal.aborted) return ROTATED;
      controller.abort(new Error("the user left"));
      if (answerToAbort instanceof Error) throw answerToAbort;
      return answerToAbort ?? { ok: false, reason: "This operation was aborted", transient: true };
    });
    const p = provider(store, refresher, { clock: () => clock.now });
    const outcome = await p.getAccessToken({ signal: controller.signal }).catch((err: unknown) => err);
    return { clock, store, refresher, p, outcome };
  }

  it.each([
    ["answers transient", undefined],
    ["answers transient: false", { ok: false, reason: "This operation was aborted", transient: false }],
    ["throws", new Error("This operation was aborted")],
  ] as Array<[string, TokenRefreshResult | Error | undefined]>)(
    "rejects with the signal's reason, and after 5 s the same token goes out under the same client id (refresher %s)",
    async (_name, answer) => {
      const { clock, refresher, p, outcome } = await abortedAfterRotation(collapsedV1(), answer);
      expect(outcome).toMatchObject({ message: "the user left" });
      expect(refresher.calls).toHaveLength(2); // the mismatch and the aborted one: no retry behind the caller's back

      clock.now += TRANSIENT_REFRESH_COOLDOWN_MS - 1;
      await expect(p.getAccessToken()).rejects.toThrow(/failed temporarily .*retry shortly/);
      expect(refresher.calls).toHaveLength(2);

      clock.now += 1;
      expect(await p.getAccessToken()).toBe("fresh-a");
      expect(refresher.calls.slice(2).map((c) => [c.clientId, c.refreshToken])).toEqual([["unity-mcp-plugin", "old-r"]]);
    },
  );

  it("returns the current token while it is valid; refresh() rejects with the reason", async () => {
    const { outcome } = await abortedAfterRotation({ ...collapsedV1(), expiresAt: iso(30_000) });
    expect(outcome).toBe("old-a");

    const { calls, refresher, sent } = manualRefresher();
    const p = provider(freshStore(collapsedV1()), refresher);
    const controller = new AbortController();
    const refreshing = p.refresh({ signal: controller.signal });
    await sent(1);
    controller.abort(new Error("the user left"));
    await expect(refreshing).rejects.toThrow("the user left");
    expect(calls).toHaveLength(1);
  });

  it("an abort after the server refused the token does not undo the verdict", async () => {
    const store = freshStore(collapsedV1());
    const controller = new AbortController();
    const refresher = scriptedRefresher(() => {
      controller.abort();
      return EXPIRED;
    });
    const p = provider(store, refresher);
    await expect(p.getAccessToken({ signal: controller.signal })).rejects.toThrow(/no longer valid/);
    expect(fs.existsSync(memoPath(store))).toBe(true);
    await expect(p.getAccessToken()).rejects.toThrow(/no longer valid/);
    expect(refresher.calls).toHaveLength(1);
  });

  it("aborted before anything was sent, it sends nothing and holds the next call back for nothing", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => ROTATED);
    const p = provider(store, refresher);
    await expect(p.getAccessToken({ signal: AbortSignal.abort(new Error("the user left")) })).rejects.toThrow("the user left");
    expect(refresher.calls).toHaveLength(0);
    expect(await p.getAccessToken()).toBe("fresh-a");
  });

  it("aborted while another process holds the lock, it rejects with the reason, not with busy", async () => {
    const store = freshStore(collapsedV1());
    const other = new MachineCredentialLock(store.baseDirectory);
    await other.acquire();
    const refresher = scriptedRefresher(() => ROTATED);
    const controller = new AbortController();
    const call = provider(store, refresher).getAccessToken({ signal: controller.signal });
    setTimeout(() => controller.abort(new Error("the user left")), 30);
    await expect(call).rejects.toThrow("the user left");
    other.release();
    expect(refresher.calls).toHaveLength(0);
  });

  it("a call that waited for an aborted one does the retry, one request for all that waited", async () => {
    const { calls, refresher, sent } = manualRefresher();
    const p = provider(freshStore(collapsedV1()), refresher);
    const controller = new AbortController();
    const first = p.getAccessToken({ signal: controller.signal }).catch((err: unknown) => err);
    await sent(1);
    const waiting = Promise.all([p.getAccessToken(), p.refresh()]);
    controller.abort();
    await sent(2);
    calls[1]!.answer(ROTATED);
    const [second, third] = await waiting;
    expect([second, third.accessToken]).toEqual(["fresh-a", "fresh-a"]);
    expect(await first).toBe(controller.signal.reason);
    expect(calls.map((c) => [c.clientId, c.refreshToken])).toEqual([["unity-mcp-cli", "old-r"], ["unity-mcp-cli", "old-r"]]);
  });

  it("aborted in the pause before its own retry, it leaves that retry to the call that waited", async () => {
    const { calls, refresher, sent } = manualRefresher();
    const p = provider(freshStore(collapsedV1()), refresher, { transientRetryDelayMs: 50 });
    const controller = new AbortController();
    const first = p.getAccessToken({ signal: controller.signal }).catch((err: unknown) => err);
    await sent(1);
    const second = p.getAccessToken();
    calls[0]!.answer(NETWORK_DOWN);
    await settle();
    controller.abort();
    await sent(2);
    calls[1]!.answer(ROTATED);
    expect(await second).toBe("fresh-a");
    expect(await first).toBe(controller.signal.reason);
  });

  it("a waiting call that needs no new token does not pass the abort on to the next one", async () => {
    const { calls, refresher, sent } = manualRefresher();
    const p = provider(freshStore({ ...collapsedV1(), expiresAt: iso(30_000) }), refresher);
    const controller = new AbortController();
    const first = p.getAccessToken({ signal: controller.signal });
    await sent(1);
    const second = p.getAccessToken();
    const third = p.refresh();
    controller.abort();
    await sent(2);
    calls[1]!.answer(ROTATED);
    expect([await first, await second, (await third).accessToken]).toEqual(["old-a", "old-a", "fresh-a"]);
  });

  it("a call that waited for an aborted one with a still-valid token returns it without a request", async () => {
    const { calls, refresher, sent } = manualRefresher();
    const p = provider(freshStore({ ...collapsedV1(), expiresAt: iso(30_000) }), refresher);
    const controller = new AbortController();
    const first = p.getAccessToken({ signal: controller.signal });
    await sent(1);
    const second = p.getAccessToken();
    controller.abort();
    expect(await Promise.all([first, second])).toEqual(["old-a", "old-a"]);
    expect(calls).toHaveLength(1);
  });
});

describe("refresh() told which token the server rejected (DEV-1331)", () => {
  const RATE_LIMITED = /refresh already attempted for this family within the current skew window/;
  const REJECTED = { rejectedAccessToken: "old-a" };
  /** The sign-in after another call or process renewed `old-a`. */
  const renewed = (expiresIn: number): MachineCredentials => ({
    ...collapsedV1(),
    accessToken: "new-a",
    refreshToken: "new-r",
    expiresAt: iso(expiresIn),
  });

  it("two calls one after the other with the same rejected token: one request, both get the new token", async () => {
    const store = freshStore({ ...collapsedV1(), expiresAt: iso(3_600_000) });
    const refresher = scriptedRefresher(() => ROTATED);
    const p = provider(store, refresher);

    expect((await p.refresh(REJECTED)).accessToken).toBe("fresh-a");
    expect(await p.refresh(REJECTED)).toMatchObject({ accessToken: "fresh-a", refreshToken: "fresh-r" });
    expect(refresher.calls).toHaveLength(1);
  });

  it("the new token rejected too still meets the limit of one refresh per skew window", async () => {
    const refresher = scriptedRefresher(() => ROTATED);
    const p = provider(freshStore(collapsedV1()), refresher);

    await p.refresh(REJECTED);
    await expect(p.refresh({ rejectedAccessToken: "fresh-a" })).rejects.toThrow(RATE_LIMITED);
    expect(refresher.calls).toHaveLength(1);
  });

  it.each([
    ["no option", {}],
    ["an empty token", { rejectedAccessToken: "" }],
  ])("%s: the second call fails as before", async (_name, options) => {
    const refresher = scriptedRefresher(() => ROTATED);
    const p = provider(freshStore(collapsedV1()), refresher);

    await p.refresh(options);
    await expect(p.refresh(options)).rejects.toThrow(RATE_LIMITED);
    expect(refresher.calls).toHaveLength(1);
  });

  it.each([
    ["with a known expiry", iso(3_600_000)],
    ["with an unknown expiry", undefined],
  ])("a token another process renewed, %s, is returned without a request", async (_name, expiresAt) => {
    const store = freshStore({ ...collapsedV1(), expiresAt: iso(3_600_000) });
    const refresher = scriptedRefresher(() => ROTATED);
    const p = provider(store, refresher);
    expect(await p.getAccessToken()).toBe("old-a");
    new MachineCredentialStore(store.baseDirectory, identityCredentialCodec).writeFamily("legacy", {
      accessToken: "peer-a",
      refreshToken: "peer-r",
      ...(expiresAt && { expiresAt }),
    });

    expect((await p.refresh(REJECTED)).accessToken).toBe("peer-a");
    expect(refresher.calls).toHaveLength(0);
  });

  it("serves the family of the plane, not the plugin-plane mirror", async () => {
    const family = (name: string) => ({ accessToken: `${name}-a`, refreshToken: `${name}-r`, expiresAt: iso(3_600_000), clientId: name });
    const store = freshStore({ version: 2, families: { agent: family("agent"), plugin: family("plugin") } });
    const p = provider(store, scriptedRefresher(() => ROTATED));

    expect(await p.refresh({ ...REJECTED, family: "agent" })).toMatchObject({ accessToken: "agent-a", refreshToken: "agent-r" });
    expect(await p.refresh({ ...REJECTED, family: "hub" })).toMatchObject({ accessToken: "plugin-a", refreshToken: "plugin-r" });
  });

  it.each([
    ["fresh", 3_600_000],
    ["about to expire", 30_000],
  ])("no refresh token: another saved token that is %s is returned", async (_name, expiresIn) => {
    const { refreshToken: _none, ...doc } = renewed(expiresIn);
    const p = provider(freshStore(doc), scriptedRefresher(() => ROTATED));

    const served = await p.refresh(REJECTED);
    expect(served.accessToken).toBe("new-a");
    expect(served.refreshToken).toBeUndefined();
    await expect(p.refresh({ rejectedAccessToken: "new-a" })).rejects.toThrow(/no refresh token/);
    await expect(p.refresh()).rejects.toThrow(/no refresh token/);
  });

  it("another saved token about to expire is renewed; when that fails it is returned, without the in-call retry", async () => {
    const works = scriptedRefresher(() => ROTATED);
    expect((await provider(freshStore(renewed(30_000)), works).refresh(REJECTED)).accessToken).toBe("fresh-a");
    expect(works.calls.map((c) => c.refreshToken)).toEqual(["new-r"]);

    const fails = scriptedRefresher(() => NETWORK_DOWN);
    const p = provider(freshStore(renewed(30_000)), fails);
    expect((await p.refresh(REJECTED)).accessToken).toBe("new-a");
    expect((await p.refresh(REJECTED)).accessToken).toBe("new-a"); // held back by the cooldown, still served
    expect(fails.calls).toHaveLength(1);
    await expect(p.refresh({ rejectedAccessToken: "new-a" })).rejects.toBeInstanceOf(LoginRequiredError);
  });

  it("a dead family: the other saved token is returned while it is valid, then the verdict", async () => {
    const refresher = scriptedRefresher(() => EXPIRED);
    const p = provider(freshStore(renewed(30_000)), refresher, { fallbackClientIds: [] });
    expect((await p.refresh(REJECTED)).accessToken).toBe("new-a");
    await expect(p.refresh({ rejectedAccessToken: "new-a" })).rejects.toThrow(/no longer valid/);
    expect(refresher.calls).toHaveLength(1);
  });

  it("a sign-out or another sign-in while the refresh fails is respected", async () => {
    const during = (change: (store: MachineCredentialStore) => void) => {
      const store = freshStore(renewed(30_000));
      return provider(store, scriptedRefresher(() => {
        change(store);
        return NETWORK_DOWN;
      })).refresh(REJECTED);
    };
    await expect(during((store) => fs.rmSync(store.credentialsPath))).rejects.toBeInstanceOf(LoginRequiredError);
    const other = { ...renewed(3_600_000), accessToken: "other-a", refreshToken: "other-r" };
    expect(await during((store) => store.write(other))).toMatchObject({ accessToken: "other-a", refreshToken: "other-r" });
  });

  it("a token another process saves while the refresh of the rejected one fails is returned", async () => {
    const store = freshStore(collapsedV1());
    const refresher = scriptedRefresher(() => {
      store.write(renewed(3_600_000));
      return { ok: false, reason: "invalid_client" };
    });
    expect((await provider(store, refresher).refresh(REJECTED)).accessToken).toBe("new-a");
    expect(refresher.calls).toHaveLength(1);
  });

  it("a store that becomes unreadable while the refresh fails: the other token read first is returned, never the rejected one", async () => {
    const breaking = (doc: MachineCredentials) => {
      const store = freshStore(doc);
      return provider(store, scriptedRefresher(() => {
        fs.writeFileSync(store.credentialsPath, "not a credential file");
        return NETWORK_DOWN;
      })).refresh(REJECTED);
    };
    expect((await breaking(renewed(30_000))).accessToken).toBe("new-a");
    await expect(breaking(collapsedV1())).rejects.toThrow();
  });

  it("a token that expires while its refresh fails is not returned", async () => {
    let now = NOW;
    const refresher = scriptedRefresher(() => {
      now += 31_000;
      return NETWORK_DOWN;
    });
    const p = provider(freshStore(renewed(30_000)), refresher, { clock: () => now });
    await expect(p.refresh(REJECTED)).rejects.toBeInstanceOf(LoginRequiredError);
  });

  it("another saved token that has expired is never returned", async () => {
    const works = scriptedRefresher(() => ROTATED);
    expect((await provider(freshStore(renewed(-1_000)), works).refresh(REJECTED)).accessToken).toBe("fresh-a");

    const fails = scriptedRefresher(() => NETWORK_DOWN);
    await expect(provider(freshStore(renewed(-1_000)), fails).refresh(REJECTED)).rejects.toThrow(/retry shortly/);
    expect(fails.calls).toHaveLength(2); // the attempt and its prompt retry
  });

  it("an aborted signal rejects with its reason, also when another token is saved", async () => {
    const p = provider(freshStore(renewed(3_600_000)), scriptedRefresher(() => ROTATED));
    const signal = AbortSignal.abort(new Error("the user left"));
    await expect(p.refresh({ ...REJECTED, signal })).rejects.toThrow("the user left");

    const { calls, refresher, sent } = manualRefresher();
    const controller = new AbortController();
    const refreshing = provider(freshStore(renewed(30_000)), refresher).refresh({ ...REJECTED, signal: controller.signal });
    await sent(1);
    controller.abort(new Error("the user left"));
    await expect(refreshing).rejects.toThrow("the user left");
    expect(calls).toHaveLength(1);
  });
});
