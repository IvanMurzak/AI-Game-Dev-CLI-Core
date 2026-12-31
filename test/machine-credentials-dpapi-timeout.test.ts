import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  DPAPI_POWERSHELL_HOST_ENV,
  STORED_SIGN_IN_READ_TIMEOUT_REASON,
  MachineCredentialLock,
  MachineCredentialStore,
  MachineCredentialProvider,
  MachineCredentialStoreUnreadableError,
  MachineCredentialStoreUnwritableError,
  LoginRequiredError,
  commitAgentLogin,
  createProjectKeyResolver,
  getOrMintProjectKey,
  identityCredentialCodec,
  dpapiCredentialCodec,
  resetPowerShellHostCache,
  unityAdapter,
  type MachineCredentials,
  type TokenExchangeClient,
  type TokenRefresher,
} from "../src/index.js";
// Internal test hook — deliberately not part of the package's public API.
import { setDpapiTimeoutsForTests } from "../src/machine-credentials.js";

/**
 * GlitchTip desktop #1260: a sign-in the user had just APPROVED failed with
 * `MachineCredentialStoreUnwritableError` ← `spawnSync …\powershell.exe ETIMEDOUT` — the DPAPI
 * codec's cold PowerShell start overran its 20 s budget on an old laptop, inside the login commit.
 *
 * The fix pays the cold start in an ASYNC, LOCK-FREE warm-up before the commit takes the lock, so
 * the synchronous in-lock calls keep their single budget (a sync retry would stall the event loop
 * and break the lock's stale-ordering contract). The spawns here are REAL (`execFile` /
 * `execFileSync` with real timeout kills) — only the host is a stand-in, selected through the
 * documented `AIGD_DPAPI_POWERSHELL` override: a shell script that is SLOW on its first run (a cold
 * start) and fast afterwards, echoing its input so the "encryption" is the identity. POSIX-only
 * because the stand-in is a shell script; budgets are shrunk through the internal test hook.
 */

const isWindows = process.platform === "win32";
const dirs: string[] = [];

function freshDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-dpapi-timeout-"));
  dirs.push(dir);
  return dir;
}

/**
 * A stand-in PowerShell host. `coldRuns` invocations, the first ones unless `firstCold` says otherwise,
 * sleep `coldSeconds` before answering (a cold start); the others answer at once. Every invocation appends a line to `<dir>/calls` FIRST,
 * so a run that is killed mid-sleep is still counted.
 */
function fakeHost(dir: string, coldRuns: number, coldSeconds: number, firstCold = 1): string {
  const host = path.join(dir, "fake-powershell.sh");
  fs.writeFileSync(
    host,
    [
      "#!/bin/sh",
      `echo run >> "${dir}/calls"`,
      `n=$(wc -l < "${dir}/calls")`,
      // sleep's stdio goes to /dev/null so a timeout kill of the shell closes the pipe at once.
      `if [ "$n" -ge ${firstCold} ] && [ "$n" -lt ${firstCold + coldRuns} ]; then sleep ${coldSeconds} >/dev/null 2>&1; fi`,
      'printf "%s" "$AIGD_DPAPI_IN"',
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  return host;
}

function calls(dir: string): number {
  const file = path.join(dir, "calls");
  return fs.existsSync(file) ? fs.readFileSync(file, "utf-8").trim().split("\n").length : 0;
}

const AGENT_CREDS: MachineCredentials = {
  accessToken: "agent-a",
  refreshToken: "agent-r",
  expiresAt: "2030-01-01T00:00:00.000Z",
  serverTarget: "https://ai-game.dev",
  subject: "usr_A",
};

/** Hold 1 (the agent family) is what #1260 failed on; a failing exchange stops right after it. */
const exchangeDown: TokenExchangeClient = { exchange: async () => ({ ok: false, reason: "down" }) };

let savedOverride: string | undefined;

beforeEach(() => {
  savedOverride = process.env[DPAPI_POWERSHELL_HOST_ENV];
  resetPowerShellHostCache();
  // The in-lock budget must comfortably cover a WARM shell start under a loaded full-suite run;
  // the cold run (3 s) is what overruns it.
  setDpapiTimeoutsForTests({ call: 1500, warmUp: 15_000 });
});

afterEach(() => {
  if (savedOverride === undefined) delete process.env[DPAPI_POWERSHELL_HOST_ENV];
  else process.env[DPAPI_POWERSHELL_HOST_ENV] = savedOverride;
  setDpapiTimeoutsForTests(undefined);
  resetPowerShellHostCache();
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe.skipIf(isWindows)("DPAPI codec cold start (GlitchTip #1260)", { timeout: 30_000 }, () => {
  it("a login commit after a COLD start succeeds: the warm-up pays it before the lock", async () => {
    const dir = freshDir();
    process.env[DPAPI_POWERSHELL_HOST_ENV] = fakeHost(dir, 1, 3);
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);

    const result = await commitAgentLogin({
      store,
      exchangeClient: exchangeDown,
      clientId: "agd_client_x",
      credentials: AGENT_CREDS,
    });

    expect(result.status).toBe("partial"); // hold 1 committed; only the (scripted) exchange failed
    expect(store.read()?.families?.agent?.accessToken).toBe("agent-a");
  });

  it("the warm-up never blocks the event loop and is a no-op once warm", async () => {
    const dir = freshDir();
    process.env[DPAPI_POWERSHELL_HOST_ENV] = fakeHost(dir, 1, 1);
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);

    let ticked = false;
    const tick = new Promise<void>((resolve) =>
      setTimeout(() => {
        ticked = true;
        resolve();
      }, 50),
    );
    const warm = store.warmUpCodec().then(() => ticked);
    await tick;
    expect(await warm).toBe(true); // a timer fired DURING the 1 s cold run
    expect(calls(dir)).toBe(1);

    await store.warmUpCodec();
    expect(calls(dir)).toBe(1); // already warm: no second spawn
  });

  it("an in-lock write NEVER retries: one budget, then fail CLOSED with nothing written", () => {
    const dir = freshDir();
    process.env[DPAPI_POWERSHELL_HOST_ENV] = fakeHost(dir, 99, 30);
    const baseDir = freshDir();
    const store = new MachineCredentialStore(baseDir, dpapiCredentialCodec);

    let thrown: unknown;
    try {
      store.write({ accessToken: "at" });
    } catch (err) {
      thrown = err;
    }

    expect(thrown).toBeInstanceOf(MachineCredentialStoreUnwritableError);
    expect(((thrown as Error).cause as NodeJS.ErrnoException).code).toBe("ETIMEDOUT");
    expect(calls(dir)).toBe(1);
    expect(fs.readdirSync(baseDir)).toEqual([]);
  });

  it("a READ never retries either: one budget, then the structured `unreadable` state", () => {
    const dir = freshDir();
    process.env[DPAPI_POWERSHELL_HOST_ENV] = fakeHost(dir, 99, 30);
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    fs.writeFileSync(store.credentialsPath, Buffer.from("not-really-a-dpapi-blob"));

    const state = store.readState();
    expect(state.status).toBe("unreadable");
    // A timeout is transient: the reason says retry, not login.
    if (state.status === "unreadable") expect(state.reason).toBe(STORED_SIGN_IN_READ_TIMEOUT_REASON);
    expect(calls(dir)).toBe(1);
  });
});

/**
 * DEV-1240: a signed-in user looked signed out when PowerShell needed more than 20 s to decrypt the
 * saved sign-in. The stand-in host echoes its input, so the file is the plain document.
 */
describe.skipIf(isWindows)("a saved sign-in whose read times out (DEV-1240)", { timeout: 30_000 }, () => {
  const noRefresh: TokenRefresher = { refresh: async () => { throw new Error("no refresh expected"); } };
  const DOCUMENT = JSON.stringify({
    version: 2,
    serverTarget: "https://ai-game.dev",
    subject: "usr_A",
    families: { agent: { accessToken: "saved-a", refreshToken: "saved-r" }, plugin: { accessToken: "saved-p", refreshToken: "saved-pr" } },
  });

  function savedSignIn(host: string): MachineCredentialStore {
    process.env[DPAPI_POWERSHELL_HOST_ENV] = host;
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    fs.writeFileSync(store.credentialsPath, DOCUMENT);
    return store;
  }
  const thrownBy = async (run: () => unknown): Promise<unknown> => {
    try {
      await run();
    } catch (err) {
      return err;
    }
    throw new Error("expected a failure");
  };

  it("a start slower than the synchronous budget is waited for, without blocking the event loop", async () => {
    setDpapiTimeoutsForTests({ call: 300, warmUp: 15_000 });
    const dir = freshDir();
    const store = savedSignIn(fakeHost(dir, 1, 1)); // 1 s: over `call`, under `warmUp`
    let ticks = 0;
    const timer = setInterval(() => { ticks++; }, 50);
    try {
      expect(await new MachineCredentialProvider(store, noRefresh).getAccessToken({ family: "agent" })).toBe("saved-a");
    } finally {
      clearInterval(timer);
    }
    expect(ticks).toBeGreaterThan(5);
    expect(calls(dir)).toBe(1);
  });

  it("a first start that overruns even that is tried once more", async () => {
    setDpapiTimeoutsForTests({ call: 300, warmUp: 1500 });
    const dir = freshDir();
    const state = await savedSignIn(fakeHost(dir, 1, 20)).readStateAsync();
    expect(state.status).toBe("ok");
    expect(calls(dir)).toBe(2);
  });

  it("a PowerShell that never answers is `timeout`, never `login required`, and the file stays", async () => {
    setDpapiTimeoutsForTests({ call: 300, warmUp: 300 });
    const store = savedSignIn(fakeHost(freshDir(), 99, 30));
    expect(store.readState()).toMatchObject({ status: "unreadable", codecFailure: "timeout" });
    const provider = new MachineCredentialProvider(store, noRefresh);
    for (const call of [() => provider.getAccessToken(), () => provider.refresh()]) {
      const error = await thrownBy(call);
      expect(error).toBeInstanceOf(MachineCredentialStoreUnreadableError);
      expect(error).not.toBeInstanceOf(LoginRequiredError);
      expect((error as MachineCredentialStoreUnreadableError).codecFailure).toBe("timeout");
    }
    expect(await getOrMintProjectKey({ credentials: provider, issuer: "https://ai-game.dev", pin: "a".repeat(8), engine: "unity" }))
      .toEqual({ kind: "no-login", reason: STORED_SIGN_IN_READ_TIMEOUT_REASON, codecFailure: "timeout" });
    expect(fs.readFileSync(store.credentialsPath, "utf-8")).toBe(DOCUMENT);
  });

  it("an aborted wait rejects with the signal's reason: it says nothing about the sign-in", async () => {
    const store = savedSignIn(fakeHost(freshDir(), 99, 30));
    const reason = new Error("cancelled");
    const controller = new AbortController();
    setTimeout(() => controller.abort(reason), 100);
    expect(await thrownBy(() => new MachineCredentialProvider(store, noRefresh).getAccessToken({ signal: controller.signal }))).toBe(reason);
  });

  it("the caller's own limit ends the read as a timeout, without a second try", async () => {
    const dir = freshDir();
    const store = savedSignIn(fakeHost(dir, 99, 30));
    const started = Date.now();
    const error = await thrownBy(() => new MachineCredentialProvider(store, noRefresh).getAccessToken({ readTimeoutMs: 500 }));
    expect(error).toMatchObject({ name: "MachineCredentialStoreUnreadableError", codecFailure: "timeout" });
    expect(Date.now() - started).toBeLessThan(10_000); // `warmUp` alone is 15 s
    expect(calls(dir)).toBe(1);
  });

  it("concurrent reads share one PowerShell, and one caller's abort does not end the others' wait", async () => {
    const dir = freshDir();
    const store = savedSignIn(fakeHost(dir, 1, 1));
    const controller = new AbortController();
    const aborted = thrownBy(() => store.readStateAsync({ signal: controller.signal }));
    const others = Promise.all([store.readStateAsync(), store.readStateAsync()]);
    controller.abort(new Error("cancelled"));
    expect(await aborted).toMatchObject({ message: "cancelled" });
    expect((await others).map((state) => state.status)).toEqual(["ok", "ok"]);
    expect(calls(dir)).toBe(1);
  });

  it("a sign-in removed or replaced while PowerShell runs is not returned", async () => {
    const signedOut = savedSignIn(fakeHost(freshDir(), 1, 1));
    const removed = signedOut.readStateAsync();
    fs.rmSync(signedOut.credentialsPath);
    expect(await removed).toEqual({ status: "missing" });

    // Locked for a moment: what was read stands.
    resetPowerShellHostCache();
    const locked = savedSignIn(fakeHost(freshDir(), 1, 1));
    const read = locked.readStateAsync();
    fs.rmSync(locked.credentialsPath);
    fs.mkdirSync(locked.credentialsPath); // reading it fails, for root too
    expect((await read).status).toBe("ok");

    resetPowerShellHostCache();
    const switched = savedSignIn(fakeHost(freshDir(), 1, 1));
    const replaced = switched.readStateAsync();
    fs.writeFileSync(switched.credentialsPath, JSON.stringify({ subject: "usr_B" }));
    expect(await replaced).toEqual({ status: "ok", credentials: { subject: "usr_B" } });
  });

  it("a new sign-in never replaces a saved one whose read timed out", async () => {
    setDpapiTimeoutsForTests({ call: 1000, warmUp: 5000 });
    // The commit's calls: 1 warm-up, 2 guard read, 3 read under the lock, 4 the merge's own read.
    const dir = freshDir();
    const store = savedSignIn(fakeHost(dir, 1, 20, 4));
    const commit = () => commitAgentLogin({ store, exchangeClient: exchangeDown, clientId: "agd_client_x", credentials: AGENT_CREDS });

    const error = await thrownBy(commit);
    expect(calls(dir)).toBe(4); // it was the merge's read that timed out, and nothing was encrypted after it
    expect(error).toBeInstanceOf(MachineCredentialStoreUnwritableError);
    expect((error as MachineCredentialStoreUnwritableError).codecFailure).toBe("timeout");
    expect(fs.readFileSync(store.credentialsPath, "utf-8")).toBe(DOCUMENT);

    // The same sign-in, saved again, keeps the other family.
    expect((await commit()).status).toBe("partial");
    expect(store.read()?.families).toMatchObject({ agent: { accessToken: "agent-a" }, plugin: { accessToken: "saved-p" } });
  });

  describe("a refresh reads it again under the lock (DEV-1325)", () => {
    const expired = new Date(Date.now() - 1000).toISOString();
    const EXPIRED = JSON.stringify({
      version: 2,
      serverTarget: "https://ai-game.dev",
      subject: "usr_A",
      families: { agent: { accessToken: "old-a", refreshToken: "old-r", expiresAt: expired, clientId: "c" } },
    });
    /** An expired sign-in; PowerShell answers its first `answers` calls, then stalls. `replaceFile` is a peer's new sign-in. */
    function stalling(answers: number) {
      const dir = freshDir();
      const store = savedSignIn(fakeHost(dir, 99, 30, answers + 1));
      fs.writeFileSync(store.credentialsPath, EXPIRED);
      return { dir, store, replaceFile: () => fs.writeFileSync(store.credentialsPath, DOCUMENT) };
    }
    /** The lock, held by a peer that replaces the file just before this process gets it. */
    function lockAfter(store: MachineCredentialStore, change: () => void): MachineCredentialLock {
      const lock = new MachineCredentialLock(store.baseDirectory);
      const withLock = lock.withLock.bind(lock);
      lock.withLock = async (fn) => withLock(async () => { change(); return fn(); });
      return lock;
    }

    it("a file that has not changed needs no PowerShell", async () => {
      setDpapiTimeoutsForTests({ call: 300, warmUp: 15_000 });
      const { dir, store } = stalling(1);
      const sent: string[] = [];
      const refresher: TokenRefresher = { refresh: async ({ refreshToken }) => { sent.push(refreshToken); return { ok: false, reason: "refused" }; } };
      const error = await thrownBy(() => new MachineCredentialProvider(store, refresher).getAccessToken());
      expect(error).toBeInstanceOf(LoginRequiredError);
      expect(sent).toEqual(["old-r"]);
      expect(calls(dir)).toBe(1);
    });

    for (const method of ["getAccessToken", "refresh"] as const) {
      it(`${method}: a changed file that PowerShell does not decrypt ends at the caller's limit, says retry, and sends nothing`, async () => {
        setDpapiTimeoutsForTests({ call: 12_000, warmUp: 15_000 });
        const { dir, store, replaceFile } = stalling(1);
        const provider = new MachineCredentialProvider(store, noRefresh, { lock: lockAfter(store, replaceFile) });
        let ticks = 0;
        const timer = setInterval(() => { ticks++; }, 50);
        const started = Date.now();
        const error = await thrownBy(() => provider[method]({ readTimeoutMs: 2000 }));
        clearInterval(timer);
        expect(error).toMatchObject({ name: "MachineCredentialStoreUnreadableError", codecFailure: "timeout" });
        expect(Date.now() - started).toBeLessThan(8000);
        expect(ticks).toBeGreaterThan(5);
        expect(calls(dir)).toBe(2);
        expect(fs.existsSync(provider.lock.lockPath)).toBe(false);
      });
    }

    it("without a limit of the caller the lock is held for one codec budget only", async () => {
      setDpapiTimeoutsForTests({ call: 1000, warmUp: 15_000 });
      const { store, replaceFile } = stalling(1);
      const started = Date.now();
      const error = await thrownBy(() => new MachineCredentialProvider(store, noRefresh, { lock: lockAfter(store, replaceFile) }).getAccessToken());
      expect(error).toMatchObject({ codecFailure: "timeout" });
      expect(Date.now() - started).toBeLessThan(8000);
    });

    it("the signal ends that read with its reason", async () => {
      const { store, replaceFile } = stalling(1);
      const reason = new Error("cancelled");
      const controller = new AbortController();
      const lock = lockAfter(store, () => { replaceFile(); setTimeout(() => controller.abort(reason), 100); });
      expect(await thrownBy(() => new MachineCredentialProvider(store, noRefresh, { lock }).getAccessToken({ signal: controller.signal }))).toBe(reason);
    });

    it("a peer's sign-in that cannot be read after the server refused the old token means retry", async () => {
      setDpapiTimeoutsForTests({ call: 500, warmUp: 15_000 });
      const { store, replaceFile } = stalling(1);
      const refresher: TokenRefresher = { refresh: async () => { replaceFile(); return { ok: false, reason: "invalid_grant" }; } };
      const events: unknown[] = [];
      const provider = new MachineCredentialProvider(store, refresher, { onTelemetry: (event) => events.push(event) });
      expect(await thrownBy(() => provider.getAccessToken())).toMatchObject({ codecFailure: "timeout" });
      expect(events).toEqual([]);
    });

    it("a project key: the refresh after a refused mint keeps to the limit and says retry", async () => {
      setDpapiTimeoutsForTests({ call: 12_000, warmUp: 15_000 });
      const dir = freshDir();
      const store = savedSignIn(fakeHost(dir, 99, 30, 3)); // 1 whose sign-in it is, 2 its token
      const started = Date.now();
      const resolver = createProjectKeyResolver(unityAdapter, new MachineCredentialProvider(store, noRefresh), { readTimeoutMs: 2000 });
      const fetchBefore = globalThis.fetch;
      globalThis.fetch = async () => new Response("{}", { status: 401 });
      try {
        expect(await resolver({ issuer: "https://ai-game.dev", pin: "a".repeat(8), engine: "unity", regenerate: false }))
          .toMatchObject({ kind: "no-login", codecFailure: "timeout" });
      } finally {
        globalThis.fetch = fetchBefore;
      }
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(calls(dir)).toBe(3);
    });
  });

  it("a PowerShell that ends without output is unreadable, not a machine that never signed in", async () => {
    const host = path.join(freshDir(), "silent-powershell.sh");
    fs.writeFileSync(host, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    const store = savedSignIn(host);
    expect(store.readState()).toMatchObject({ status: "unreadable", codecFailure: "other" });
    expect(await store.readStateAsync()).toMatchObject({ status: "unreadable", codecFailure: "other" });
    const error = await thrownBy(() => new MachineCredentialProvider(store, noRefresh).getAccessToken());
    expect(error).toBeInstanceOf(LoginRequiredError);
    expect((error as LoginRequiredError).codecFailure).toBe("other");
  });
});

it("a credential file holding `null` is no sign-in for a project key, not an internal error", async () => {
  const store = new MachineCredentialStore(freshDir(), identityCredentialCodec);
  fs.writeFileSync(store.credentialsPath, "null");
  const credentials = new MachineCredentialProvider(store, { refresh: async () => ({ ok: false, reason: "unused" }) });
  expect(await getOrMintProjectKey({ credentials, issuer: "https://ai-game.dev", pin: "a".repeat(8), engine: "unity" }))
    .toEqual({ kind: "no-login", reason: "not signed in" });
});

describe.runIf(isWindows)("the real DPAPI, read without blocking (DEV-1240)", { timeout: 180_000 }, () => {
  it("reads back what the synchronous codec wrote", async () => {
    setDpapiTimeoutsForTests(undefined);
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    await store.prepareCodec(); // a cold CI runner
    store.write(AGENT_CREDS);
    expect(fs.readFileSync(store.credentialsPath, "utf-8")).not.toContain("agent-a");
    expect(await store.readStateAsync()).toMatchObject({ status: "ok", credentials: AGENT_CREDS });
  });
});
