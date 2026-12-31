import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  CODEC_ENCRYPT_FAILURE_REASON,
  DPAPI_POWERSHELL_HOST_ENV,
  MachineCredentialLock,
  MachineCredentialStore,
  MachineCredentialStoreUnwritableError,
  commitAgentLogin,
  commitToolsOnlyLogin,
  dpapiCredentialCodec,
  resetPowerShellHostCache,
  type CredentialCodecFailure,
  type TokenExchangeClient,
} from "../src/index.js";
// Internal test hook — deliberately not part of the package's public API.
import { credentialCodecFailure, setDpapiTimeoutsForTests } from "../src/machine-credentials.js";

/**
 * DESKTOP-2595: an approved Windows sign-in failed because the credential document could not be
 * encrypted, and nothing said why. The spawns are REAL; the host is a shell stand-in selected through
 * `AIGD_DPAPI_POWERSHELL` (POSIX-only, as in `machine-credentials-dpapi-timeout.test.ts`).
 */
const SECRET_PATH = "C:\\Users\\someone\\secret";
/** What Windows PowerShell 5.1 prints for `Add-Type` under Constrained Language Mode (captured live). */
const CLM_STDERR = "Add-Type : Cannot add type. + FullyQualifiedErrorId : CannotDefineNewType,Microsoft.PowerShell.Commands.AddTypeCommand";

const HOSTS: Record<Exclude<CredentialCodecFailure, "no_host"> | "empty", string> = {
  timeout: "sleep 30 >/dev/null 2>&1",
  refused: `echo "${CLM_STDERR} ${SECRET_PATH}" >&2; exit 1`,
  other: `echo "Exception calling Protect ${SECRET_PATH}" >&2; exit 1`,
  empty: "exit 0",
};

const dirs: string[] = [];
const freshDir = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-codec-failure-"));
  dirs.push(dir);
  return dir;
};
let hostDir: string;
const useHost = (kind: keyof typeof HOSTS): void => {
  const host = path.join(hostDir, "fake-powershell.sh");
  fs.writeFileSync(host, `#!/bin/sh\necho run >> "${hostDir}/calls"\n${HOSTS[kind]}\n`, { mode: 0o755 });
  process.env[DPAPI_POWERSHELL_HOST_ENV] = host;
};
const calls = (): number => fs.readFileSync(path.join(hostDir, "calls"), "utf-8").trim().split("\n").length;

const exchangeDown: TokenExchangeClient = { exchange: async () => ({ ok: false, reason: "down" }) };
const credentials = { accessToken: "agent-a", refreshToken: "agent-r", serverTarget: "https://ai-game.dev", subject: "usr_A" };
const failureOf = async (run: () => unknown): Promise<MachineCredentialStoreUnwritableError> => {
  try {
    await run();
  } catch (err) {
    expect(err).toBeInstanceOf(MachineCredentialStoreUnwritableError);
    return err as MachineCredentialStoreUnwritableError;
  }
  throw new Error("the codec was expected to fail");
};

let savedOverride: string | undefined, savedPath: string | undefined;
beforeEach(() => {
  savedOverride = process.env[DPAPI_POWERSHELL_HOST_ENV];
  savedPath = process.env.PATH;
  hostDir = freshDir();
  resetPowerShellHostCache();
  setDpapiTimeoutsForTests({ call: 700, warmUp: 900 });
});
afterEach(() => {
  if (savedOverride === undefined) delete process.env[DPAPI_POWERSHELL_HOST_ENV];
  else process.env[DPAPI_POWERSHELL_HOST_ENV] = savedOverride;
  process.env.PATH = savedPath;
  setDpapiTimeoutsForTests(undefined);
  resetPowerShellHostCache();
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

describe("credentialCodecFailure", () => {
  it("classifies spawn errors, and never trusts an unknown shape", () => {
    expect(credentialCodecFailure({ code: "EPERM" })).toBe("refused");
    expect(credentialCodecFailure({ code: "UNKNOWN" })).toBe("refused"); // blocked by policy or antivirus
    expect(credentialCodecFailure({ stderr: "MethodInvocationNotSupportedInConstrainedLanguage" })).toBe("refused");
    // PowerShell 7's whole output under Constrained Language Mode (captured live): no error id.
    expect(credentialCodecFailure({ code: 1, stderr: "Add-Type: Cannot add type. Definition of new types is not supported in this language mode." })).toBe("refused");
    expect(credentialCodecFailure({ code: 1, stderr: "" })).toBe("other");
    expect(credentialCodecFailure(undefined)).toBe("other");
    expect(new MachineCredentialStoreUnwritableError("reason").codecFailure).toBe("other");
  });
});

describe.skipIf(process.platform === "win32")("a codec that cannot run", { timeout: 20_000 }, () => {
  it.each([
    ["timeout", "timeout"],
    ["refused", "refused"],
    ["other", "other"],
    ["empty", "other"],
  ] as const)("a host that answers %s is reported as %s by a write and by a login commit", async (host, reason) => {
    useHost(host);
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    const write = await failureOf(() => store.write(credentials));
    const commit = await failureOf(() => commitAgentLogin({ store, exchangeClient: exchangeDown, clientId: "c", credentials }));
    for (const error of [write, commit]) {
      expect(error.codecFailure).toBe(reason);
      // PowerShell's own words stay on `cause`.
      expect(error.message).toBe(`machine credential store unwritable: ${CODEC_ENCRYPT_FAILURE_REASON}`);
    }
    expect(fs.readdirSync(store.baseDirectory)).toEqual([]);
  });

  it("no host at all is reported as no_host", async () => {
    delete process.env[DPAPI_POWERSHELL_HOST_ENV];
    process.env.PATH = hostDir;
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    expect((await failureOf(() => store.write(credentials))).codecFailure).toBe("no_host");
    expect((await failureOf(() => store.prepareCodec())).codecFailure).toBe("no_host");
  });

  it("a login commit fails before it takes the lock, asks about the account or revokes anything", async () => {
    useHost("timeout");
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    const lock = new MachineCredentialLock(store.baseDirectory);
    const withLock = vi.spyOn(lock, "withLock");
    const confirmAccountSwitch = vi.fn(() => true), revokeToken = vi.fn(() => true);
    let ticks = 0;
    const timer = setInterval(() => { ticks++; }, 50);
    try {
      const error = await failureOf(() => commitAgentLogin({ store, lock, exchangeClient: exchangeDown, clientId: "c", credentials,
        fallbackStoredSubject: "usr_B", confirmAccountSwitch, revokeToken }));
      expect(error.codecFailure).toBe("timeout");
    } finally { clearInterval(timer); }
    expect(calls()).toBe(2); // the long first try, then one short one
    expect(ticks).toBeGreaterThan(10); // the event loop was never blocked
    expect(withLock).not.toHaveBeenCalled();
    expect(confirmAccountSwitch).not.toHaveBeenCalled();
    expect(revokeToken).not.toHaveBeenCalled();
    expect((await failureOf(() => commitToolsOnlyLogin({ store, lock, clientId: "c", credentials }))).codecFailure).toBe("timeout");
    expect(withLock).not.toHaveBeenCalled();
  });

  /** A host that works (identity) while the mode is `work`; a number N: it answers N more calls, then hangs. */
  const useSwitchableHost = (): ((mode: "work" | "hang" | number) => void) => {
    const host = path.join(hostDir, "switchable-powershell.sh"), mode = path.join(hostDir, "mode");
    fs.writeFileSync(host, `#!/bin/sh
echo run >> "${hostDir}/calls"
left=$(cat "${mode}")
if [ "$left" != work ]; then
  if [ "$left" -le 0 ]; then sleep 30 >/dev/null 2>&1; exit 1; fi
  echo $((left - 1)) > "${mode}"
fi
printf "%s" "$AIGD_DPAPI_IN"
`, { mode: 0o755 });
    process.env[DPAPI_POWERSHELL_HOST_ENV] = host;
    return (next) => {
      fs.writeFileSync(mode, next === "hang" ? "0" : String(next));
      fs.writeFileSync(path.join(hostDir, "calls"), "");
    };
  };
  const STORED_B = { version: 2, subject: "usr_B", families: { agent: { accessToken: "b-a", refreshToken: "b-r", clientId: "b-client" } } };

  it("a host that hangs after it worked: one blocking call, never under the lock, then an asynchronous wait", async () => {
    const mode = useSwitchableHost();
    mode("work");
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    store.write(STORED_B); // the codec is warm now
    mode("hang");
    const lock = new MachineCredentialLock(store.baseDirectory);
    const withLock = vi.spyOn(lock, "withLock");
    const commit = () => commitAgentLogin({ store, lock, exchangeClient: exchangeDown, clientId: "c", credentials, confirmAccountSwitch: () => true, revokeToken: () => true });
    expect((await failureOf(commit)).codecFailure).toBe("timeout");
    expect(calls()).toBe(3); // the guard's read, then the asynchronous check's two tries
    // The next try starts with that check: nothing blocks the event loop.
    let longest = 0, last = performance.now();
    const timer = setInterval(() => { longest = Math.max(longest, performance.now() - last); last = performance.now(); }, 20);
    try { expect((await failureOf(commit)).codecFailure).toBe("timeout"); } finally { clearInterval(timer); }
    expect(longest).toBeLessThan(500); // a synchronous call that times out takes 700
    expect(withLock).not.toHaveBeenCalled();
    mode("work");
    expect((await commit()).status).toBe("partial");
    expect(store.read()?.subject).toBe("usr_A");
  });

  it("a host that hangs under the lock: a confirmed switch says the store was unreadable, and nobody is revoked", async () => {
    const mode = useSwitchableHost();
    mode("work");
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    store.write(STORED_B);
    mode(1); // the guard's read works, the read under the lock does not
    const revokeToken = vi.fn(() => true);
    const commit = () => commitAgentLogin({ store, exchangeClient: exchangeDown, clientId: "c", credentials, confirmAccountSwitch: () => true, revokeToken });
    expect(await commit()).toEqual({ status: "aborted", reason: "guard-premise-changed", storeUnreadable: "timeout" });
    expect(calls()).toBe(2);
    expect(revokeToken).not.toHaveBeenCalled();
    mode("work");
    expect(store.read()?.families?.agent?.refreshToken).toBe("b-r");
    expect((await commit()).status).toBe("partial");
    expect(revokeToken.mock.calls).toEqual([["b-r", "b-client", "refresh_token", undefined]]);
  });

  it("a plain login whose read under the lock times out writes nothing and gives the lock up after that one call", async () => {
    const mode = useSwitchableHost();
    mode("work");
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    store.write({ ...STORED_B, subject: "usr_A" });
    mode(1);
    const error = await failureOf(() => commitAgentLogin({ store, exchangeClient: exchangeDown, clientId: "c", credentials }));
    expect(error.codecFailure).toBe("timeout");
    expect(calls()).toBe(2);
    mode("work");
    expect(store.read()?.families?.agent?.refreshToken).toBe("b-r");
  });

  it("a spawn error that Node throws instead of reporting is this error too", async () => {
    useHost("other");
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    // A file open for writing cannot be executed (ETXTBSY), which Node throws like Windows' EPERM and UNKNOWN.
    const open = fs.openSync(process.env[DPAPI_POWERSHELL_HOST_ENV]!, "r+");
    try {
      const error = await failureOf(() => commitAgentLogin({ store, exchangeClient: exchangeDown, clientId: "c", credentials }));
      expect(error.codecFailure).toBe("other");
      await store.warmUpCodec(); // never throws
    } finally { fs.closeSync(open); }
  });

  it("a passing error of the first start does not lose the login", async () => {
    const host = path.join(hostDir, "flaky-powershell.sh");
    fs.writeFileSync(host, `#!/bin/sh\nif [ ! -e "${hostDir}/ran" ]; then touch "${hostDir}/ran"; exit 1; fi\necho AAAA\n`, { mode: 0o755 });
    process.env[DPAPI_POWERSHELL_HOST_ENV] = host;
    await new MachineCredentialStore(freshDir(), dpapiCredentialCodec).prepareCodec();
  });

  it("an aborted commit stops waiting for the host at once, without a second try", async () => {
    useHost("timeout");
    setDpapiTimeoutsForTests({ call: 700, warmUp: 15_000 });
    const store = new MachineCredentialStore(freshDir(), dpapiCredentialCodec);
    const abort = new AbortController();
    setTimeout(() => abort.abort(), 200);
    const started = performance.now();
    await failureOf(() => commitAgentLogin({ store, exchangeClient: exchangeDown, clientId: "c", credentials, signal: abort.signal }));
    expect(performance.now() - started).toBeLessThan(5_000);
    expect(calls()).toBe(1);
  });
});
