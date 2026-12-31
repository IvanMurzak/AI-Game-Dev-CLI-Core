import { execFile } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { promisify } from "node:util";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  DPAPI_POWERSHELL_HOST_ENV,
  MachineCredentialLock,
  MachineCredentialProvider,
  MachineCredentialStore,
  dpapiCredentialCodec,
  identityCredentialCodec,
  resetPowerShellHostCache,
  signOutMachineWide,
  type CredentialCodec,
  type MachineCredentials,
  type TokenRefresher,
} from "../src/index.js";
import { setDpapiTimeoutsForTests } from "../src/machine-credentials.js";
import { isProcessAlive } from "../src/process.js";
import { fixtures } from "./dist-build.js";

/**
 * DEV-1243: the server renewed the token, PowerShell hung before it was saved, and the file kept the
 * spent refresh token. The next process sent it, and the server revoked the whole sign-in.
 */

const MINUTE = 60_000;
const dirs: string[] = [];
const freshDir = (): string => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-unsaved-"));
  dirs.push(dir);
  return dir;
};
afterEach(() => {
  vi.useRealTimers();
  while (dirs.length > 0) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});

const signIn = (): MachineCredentials => ({
  version: 2,
  serverTarget: "https://ai-game.dev",
  subject: "usr_A",
  families: {
    agent: { accessToken: "a0", refreshToken: "r0", expiresAt: new Date(Date.now() - 1000).toISOString(), clientId: "c" },
    plugin: { accessToken: "p0", refreshToken: "pr0", clientId: "c" },
  },
});

/** One CLI run of the fixture; rejects when the time limit had to end it. */
const renewOnce = (dir: string, ...mode: string[]) =>
  promisify(execFile)(process.execPath, [path.join(fixtures, "renew-once.mjs"), dir, ...mode], { timeout: 30_000 });

/** Renews rN to rN+1; the tokens live for an hour. */
function rotatingServer(): TokenRefresher & { sent: string[] } {
  const sent: string[] = [];
  return {
    sent,
    refresh: async ({ refreshToken }) => {
      sent.push(refreshToken);
      const next = Number(refreshToken.slice(1)) + 1;
      return { ok: true, accessToken: `a${next}`, refreshToken: `r${next}`, expiresAt: new Date(Date.now() + 60 * MINUTE).toISOString() };
    },
  };
}

describe("a renewed token that could not be saved (DEV-1243)", () => {
  /** Providers whose codec cannot encrypt while `codec.down`. The file is plain, and read and changed directly, as by another process. */
  function setup() {
    vi.useFakeTimers();
    const dir = freshDir();
    const codec = { down: true, encrypts: 0 };
    const atRest: CredentialCodec = {
      decrypt: (bytes) => bytes,
      encrypt: (bytes) => {
        codec.encrypts++;
        if (codec.down) throw new Error(`cannot encrypt ${bytes.toString("utf-8")}`);
        return bytes;
      },
    };
    const file = path.join(dir, "credentials.json");
    const onDisk = () => JSON.parse(fs.readFileSync(file, "utf-8")) as MachineCredentials;
    const change = (edit: (document: MachineCredentials) => void) => {
      const document = onDisk();
      edit(document);
      fs.writeFileSync(file, JSON.stringify(document));
    };
    fs.writeFileSync(file, JSON.stringify(signIn()));
    const server = rotatingServer();
    const warnings: string[] = [];
    const newStore = () => new MachineCredentialStore(dir, atRest);
    const newProvider = () => new MachineCredentialProvider(newStore(), server, { onWarning: (message) => warnings.push(message) });
    return { dir, atRest, codec, file, onDisk, change, server, warnings, newStore, newProvider };
  }

  it("is saved by a later try, and the other family in the file stays", async () => {
    const { codec, onDisk, newProvider } = setup();
    expect(await newProvider().getAccessToken()).toBe("a1");
    expect(onDisk().families?.agent?.refreshToken).toBe("r0");

    codec.down = false;
    await vi.advanceTimersByTimeAsync(MINUTE);
    expect(onDisk().families).toMatchObject({ agent: { accessToken: "a1", refreshToken: "r1" }, plugin: { refreshToken: "pr0" } });
    expect(vi.getTimerCount()).toBe(0);
  });

  it("meanwhile no provider of the process sends the spent token again, and the newest token is saved last", async () => {
    const { codec, onDisk, server, newProvider } = setup();
    const first = newProvider();
    await first.getAccessToken();
    const second = newProvider();
    expect(await second.getAccessToken()).toBe("a1");
    expect(second.isSignedIn()).toBe(true);
    expect(server.sent).toEqual(["r0"]);

    expect((await second.refresh()).refreshToken).toBe("r2"); // renewed again before the save
    expect(await first.getAccessToken()).toBe("a2");
    expect(server.sent).toEqual(["r0", "r1"]);
    expect(onDisk().families?.agent?.refreshToken).toBe("r0");

    codec.down = false;
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    expect(onDisk().families?.agent?.refreshToken).toBe("r2");
  });

  it("goes into the file next to a family another process saved meanwhile", async () => {
    const { codec, onDisk, change, server, newProvider } = setup();
    const provider = newProvider();
    await provider.getAccessToken();
    await newProvider().refresh(); // twice: the file still holds the first spent token
    change((document) => { document.families!.plugin = { accessToken: "p1", refreshToken: "pr1" }; });
    expect(await provider.getAccessToken()).toBe("a2"); // read from the changed file, which has the spent token
    expect(server.sent).toEqual(["r0", "r1"]);

    codec.down = false;
    await vi.advanceTimersByTimeAsync(MINUTE);
    expect(onDisk().families).toMatchObject({ agent: { refreshToken: "r2" }, plugin: { refreshToken: "pr1" } });
  });

  it.each([
    ["a newer token", (document: MachineCredentials) => { document.families!.agent = { accessToken: "peer-a", refreshToken: "peer-r" }; }],
    ["another account", (document: MachineCredentials) => {
      Object.assign(document, { subject: "usr_B", families: { agent: { accessToken: "b", refreshToken: "br" } } });
    }],
  ])("never replaces %s that another process saved", async (_, edit) => {
    const { codec, file, change, newProvider } = setup();
    const provider = newProvider();
    await provider.getAccessToken();
    change(edit);
    const theirs = fs.readFileSync(file, "utf-8");
    codec.down = false;
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    expect(fs.readFileSync(file, "utf-8")).toBe(theirs);
    expect(vi.getTimerCount()).toBe(0);
    expect(await provider.getAccessToken()).toBe(JSON.parse(theirs).families.agent.accessToken);
  });

  it("never brings back a sign-in that was signed out, and the sign-out revokes the renewed token", async () => {
    const { codec, file, newStore, newProvider } = setup();
    await newProvider().getAccessToken();
    const revoked: string[] = [];
    await signOutMachineWide({ store: newStore(), revokeToken: (token) => { revoked.push(token); return true; } });
    expect(revoked).toContain("r1");
    codec.down = false;
    await vi.advanceTimersByTimeAsync(30 * MINUTE);
    expect(fs.existsSync(file)).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("a peer that got the same successor may write it late: a token renewed again since is not sent twice", async () => {
    const { codec, onDisk, change, server, newProvider } = setup();
    await newProvider().getAccessToken();
    const provider = newProvider();
    await provider.refresh();
    change((document) => { document.families!.agent = { accessToken: "peer-a1", refreshToken: "r1" }; });
    expect(await provider.getAccessToken()).toBe("a2");
    expect(server.sent).toEqual(["r0", "r1"]);
    codec.down = false;
    await vi.advanceTimersByTimeAsync(MINUTE);
    expect(onDisk().families?.agent?.refreshToken).toBe("r2");
  });

  it("a file that is out of sight for a moment is not a sign-out", async () => {
    const { codec, file, onDisk, server, newProvider, newStore } = setup();
    await newProvider().getAccessToken();
    codec.down = false;
    fs.renameSync(file, `${file}.away`);
    const lock = new MachineCredentialLock(path.dirname(file));
    const withLock = lock.withLock.bind(lock);
    vi.spyOn(lock, "withLock").mockImplementationOnce((fn) => {
      fs.renameSync(`${file}.away`, file); // the peer that replaced it has released the lock
      return withLock(fn);
    });
    await newStore().saveRenewal(lock);
    expect(onDisk().families?.agent?.refreshToken).toBe("r1");
    expect(server.sent).toEqual(["r0"]);
  });

  it("a renewal that joins the last try of an earlier one gets its own tries", async () => {
    const { codec, file, onDisk, newProvider } = setup();
    await newProvider().getAccessToken();
    await vi.advanceTimersByTimeAsync(6 * MINUTE + 1000);
    // The last try waits for the lock another process holds, while the token is renewed again.
    const held = vi.spyOn(MachineCredentialStore.prototype, "saveRenewal").mockImplementationOnce(
      () => new Promise((_, reject) => setTimeout(() => reject(new Error("busy")), 10_000)),
    );
    await vi.advanceTimersByTimeAsync(15 * MINUTE);
    expect(held).toHaveBeenCalledTimes(1);
    const renewed = newProvider().refresh();
    await vi.advanceTimersByTimeAsync(20_000);
    expect((await renewed).refreshToken).toBe("r2");
    held.mockRestore();

    codec.down = false;
    await vi.advanceTimersByTimeAsync(MINUTE);
    expect(onDisk().families?.agent?.refreshToken).toBe("r2");
    expect(fs.existsSync(file)).toBe(true);
  });

  it("a file changed between the encryption and the lock is read again, not overwritten", async () => {
    const { codec, file, onDisk, change, newProvider, newStore } = setup();
    await newProvider().getAccessToken();
    codec.down = false;
    // Every hold of this lock finds what a peer wrote just before it.
    let holds = 0;
    const lock = new MachineCredentialLock(path.dirname(file));
    const withLock = lock.withLock.bind(lock);
    vi.spyOn(lock, "withLock").mockImplementation((fn) => {
      if (holds++ === 0) change((document) => { document.families!.plugin = { accessToken: "p1", refreshToken: "pr1" }; });
      return withLock(fn);
    });
    await newStore().saveRenewal(lock);
    expect(holds).toBe(2);
    expect(onDisk().families).toMatchObject({ agent: { refreshToken: "r1" }, plugin: { refreshToken: "pr1" } });
  });

  it("the tries are bounded, and no warning holds a token", async () => {
    const { codec, onDisk, server, warnings, newProvider } = setup();
    const provider = newProvider();
    await provider.getAccessToken();
    expect(codec.encrypts).toBe(2); // under the lock, and at once after it
    await vi.advanceTimersByTimeAsync(24 * 60 * MINUTE);
    expect(codec.encrypts).toBe(5);
    expect(vi.getTimerCount()).toBe(0);
    expect(warnings.at(-1)).toMatch(/kept in memory only/);
    expect(warnings.join("\n")).not.toMatch(/\b(a|r|p|pr)[01]\b/);

    // The next renewal sends the token kept in memory, and saves again.
    codec.down = false;
    expect(await provider.getAccessToken()).toBe("a2");
    expect(server.sent).toEqual(["r0", "r1"]);
    expect(onDisk().families?.agent?.refreshToken).toBe("r2");
  });

  it("a caller that changes the returned document does not change what is saved or read", async () => {
    const { codec, onDisk, change, newProvider, newStore } = setup();
    const returned = await newProvider().refresh();
    delete returned.families!.agent!.refreshToken;
    change((document) => { document.families!.plugin = { accessToken: "p1", refreshToken: "pr1" }; });
    const read = newStore().readState(); // from the changed file: the renewed family goes into it
    expect(read.status === "ok" && read.credentials?.families?.agent?.refreshToken).toBe("r1");
    if (read.status === "ok") delete read.credentials!.families!.agent!.refreshToken;
    codec.down = false;
    await vi.advanceTimersByTimeAsync(MINUTE);
    expect(onDisk().families?.agent?.refreshToken).toBe("r1");
  });

  it("a store that spells the same folder another way does not send the spent token", async () => {
    const { dir, atRest, server, newProvider } = setup();
    await newProvider().getAccessToken();
    const link = path.join(freshDir(), "link");
    fs.symlinkSync(dir, link, "junction");
    const spellings = [link, `${dir}${path.sep}.`, path.relative(process.cwd(), dir)];
    if (process.platform === "win32") spellings.push(dir.toUpperCase());
    for (const spelling of spellings) {
      const provider = new MachineCredentialProvider(new MachineCredentialStore(spelling, atRest), server);
      expect(await provider.getAccessToken()).toBe("a1");
    }
    expect(server.sent).toEqual(["r0"]);
  });

  it("a warning sink that throws after the last try is no unhandled rejection", async () => {
    const { server, newStore } = setup();
    let thrown = 0;
    const onWarning = (message: string) => {
      if (!message.includes("for good")) return;
      thrown++;
      throw new Error("sink closed");
    };
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      await new MachineCredentialProvider(newStore(), server, { onWarning }).getAccessToken();
      await vi.advanceTimersByTimeAsync(30 * MINUTE);
      vi.useRealTimers();
      await new Promise((resolve) => setTimeout(resolve, 10));
    } finally {
      process.off("unhandledRejection", unhandled);
    }
    expect(thrown).toBe(1);
    expect(unhandled).not.toHaveBeenCalled();
  });

  it("the timers of the later tries do not keep a finished process alive", { timeout: 40_000 }, async () => {
    const { dir } = setup();
    vi.useRealTimers();
    expect((await renewOnce(dir, "cannot-save")).stdout).toBe("r0-access");
  });

  it("writeFamily uses a state read before only while the file is unchanged", () => {
    const { codec, onDisk, change, newStore } = setup();
    codec.down = false;
    const store = newStore();
    const state = store.readState();
    change((document) => { document.families!.plugin = { accessToken: "p1", refreshToken: "pr1" }; });
    store.writeFamily("agent", { accessToken: "x", refreshToken: "y" }, { state });
    expect(onDisk().families).toMatchObject({ agent: { refreshToken: "y" }, plugin: { refreshToken: "pr1" } });
  });
});

/** Real spawns of a stand-in PowerShell: a shell script that echoes its input, so the file is plain JSON. */
describe.skipIf(process.platform === "win32")("PowerShell hangs while the renewed token is saved (DEV-1243)", { timeout: 30_000 }, () => {
  let savedHost: string | undefined;
  beforeEach(() => {
    savedHost = process.env[DPAPI_POWERSHELL_HOST_ENV];
    resetPowerShellHostCache();
    setDpapiTimeoutsForTests({ call: 1500, warmUp: 15_000 });
  });
  afterEach(() => {
    if (savedHost === undefined) delete process.env[DPAPI_POWERSHELL_HOST_ENV];
    else process.env[DPAPI_POWERSHELL_HOST_ENV] = savedHost;
    setDpapiTimeoutsForTests(undefined);
    resetPowerShellHostCache();
  });

  /** A store and a host whose calls `from`..`to` hang, and whose writes are slow by `writeSeconds`; `pids` has one line per call. */
  function setup(from: number, to: number, writeSeconds = 0) {
    const dir = freshDir();
    const pidFile = path.join(dir, "pids");
    const host = path.join(dir, "fake-powershell.sh");
    fs.writeFileSync(
      host,
      `#!/bin/sh\necho $$ >> "${pidFile}"\nn=$(wc -l < "${pidFile}")\n` +
        `if [ "$n" -ge ${from} ] && [ "$n" -le ${to} ]; then exec sleep 60 >/dev/null 2>&1; fi\n` +
        `case "$*" in *::Protect*) sleep ${writeSeconds} ;; esac\nprintf "%s" "$AIGD_DPAPI_IN"\n`,
      { mode: 0o755 },
    );
    process.env[DPAPI_POWERSHELL_HOST_ENV] = host;
    const file = path.join(dir, "credentials.json");
    fs.writeFileSync(file, JSON.stringify(signIn()));
    const provider = new MachineCredentialProvider(new MachineCredentialStore(dir, dpapiCredentialCodec), rotatingServer());
    const onDisk = () => JSON.parse(fs.readFileSync(file, "utf-8")) as MachineCredentials;
    return {
      dir,
      file,
      provider,
      onDisk,
      lockFile: path.join(dir, "credentials.lock"),
      pids: () => fs.readFileSync(pidFile, "utf-8").trim().split("\n").map(Number),
      refreshToken: () => onDisk().families?.agent?.refreshToken,
    };
  }

  it("a renewal starts PowerShell twice: one read and one write", async () => {
    const { provider, pids, refreshToken } = setup(0, 0);
    await provider.getAccessToken();
    expect(refreshToken()).toBe("r1");
    expect(pids()).toHaveLength(2);
  });

  it("the call returns with the token saved when the next PowerShell answers", async () => {
    const { provider, pids, refreshToken } = setup(2, 2);
    expect(await provider.getAccessToken()).toBe("a1");
    expect(refreshToken()).toBe("r1");
    expect(pids()).toHaveLength(3);
  });

  it("many stores waiting for PowerShell at once add one exit listener, and leave none that kills later", async () => {
    const { dir } = setup(0, 0);
    const before = process.listenerCount("exit");
    const reads = Array.from({ length: 11 }, () => new MachineCredentialStore(dir, dpapiCredentialCodec).readStateAsync());
    expect(process.listenerCount("exit")).toBeLessThanOrEqual(before + 1);
    expect((await Promise.all(reads)).every((state) => state.status === "ok")).toBe(true);
  });

  it("the wait for the save ends with the signal, and holds no lock", async () => {
    setDpapiTimeoutsForTests({ call: 1500, warmUp: 5000 });
    const { dir, lockFile, pids, refreshToken } = setup(2, 3);
    const controller = new AbortController();
    let heldWhileSaving: boolean | undefined;
    let abortedAt = 0;
    const server = rotatingServer();
    const refresher: TokenRefresher = {
      refresh: (request) => {
        // The third PowerShell is the save after the lock: the second one, under the lock, gave up.
        void vi.waitFor(() => expect(pids()).toHaveLength(3), { timeout: 10_000, interval: 10 }).then(() => {
          heldWhileSaving = fs.existsSync(lockFile);
          abortedAt = Date.now();
          controller.abort();
        });
        return server.refresh(request);
      },
    };
    const provider = new MachineCredentialProvider(new MachineCredentialStore(dir, dpapiCredentialCodec), refresher);
    expect(await provider.getAccessToken({ signal: controller.signal })).toBe("a1");
    expect(heldWhileSaving).toBe(false);
    expect(Date.now() - abortedAt).toBeLessThan(1000); // the wait alone is 1.5 s
    expect(refreshToken()).toBe("r0");
  });

  it("the event loop runs while PowerShell encrypts, inside the lock, and a second call sends no spent token", async () => {
    const slow = setup(0, 0, 0.5);
    const server = rotatingServer();
    const newProvider = () => new MachineCredentialProvider(new MachineCredentialStore(slow.dir, dpapiCredentialCodec), server);
    const first = newProvider().getAccessToken();
    await vi.waitFor(() => expect(server.sent).toEqual(["r0"]), { timeout: 10_000, interval: 5 });
    const second = newProvider().getAccessToken();
    let ticks = 0;
    let heldThroughout = true;
    const timer = setInterval(() => {
      if (slow.refreshToken() !== "r0") return;
      ticks++;
      heldThroughout &&= fs.existsSync(slow.lockFile);
    }, 10);
    expect(await first).toBe("a1");
    clearInterval(timer);
    expect(ticks).toBeGreaterThan(10);
    expect(heldThroughout).toBe(true);
    expect(slow.refreshToken()).toBe("r1");
    expect(await second).toBe("a1");
    expect(server.sent).toEqual(["r0"]);
    expect(fs.existsSync(slow.lockFile)).toBe(false);
  });

  it.each([
    ["another sign-in is not overwritten", { agent: { accessToken: "peer-a", refreshToken: "peer-r" } }, "peer-r", "pr0"],
    ["another family stays, next to the renewed one", { plugin: { accessToken: "p1", refreshToken: "pr1" } }, "r1", "pr1"],
  ])("saved without the lock while PowerShell encrypts: %s", async (_, theirs, agent, plugin) => {
    const slow = setup(0, 0, 0.5);
    const renewal = slow.provider.getAccessToken();
    await vi.waitFor(() => expect(slow.pids()).toHaveLength(2), { timeout: 10_000, interval: 10 });
    const document = slow.onDisk();
    Object.assign(document.families!, theirs);
    fs.writeFileSync(slow.file, JSON.stringify(document));
    expect(await renewal).toBe("a1");
    // On a slow machine the call returns before the save after the lock has ended.
    await vi.waitFor(
      () => expect(slow.onDisk().families).toMatchObject({ agent: { refreshToken: agent }, plugin: { refreshToken: plugin } }),
      { timeout: 10_000 },
    );
  });

  it("process.exit while the renewed token is written: it is saved first, and the lock is free", async () => {
    const saved = setup(2, 2);
    await renewOnce(saved.dir, "exit-while-saving");
    expect(saved.refreshToken()).toBe("r0-next");
    expect(fs.existsSync(saved.lockFile)).toBe(false);

    // Late in the write: the save has the time of a whole call, not what the write left.
    const late = setup(0, 0, 0.9);
    await renewOnce(late.dir, "exit-while-saving", "800");
    expect(late.pids()).toHaveLength(3); // the write was cut off
    expect(late.refreshToken()).toBe("r0-next");

    const hung = setup(2, 99);
    await renewOnce(hung.dir, "exit-while-saving");
    expect(hung.refreshToken()).toBe("r0");
    expect(fs.existsSync(hung.lockFile)).toBe(false);
    for (const pid of hung.pids().slice(1)) await vi.waitFor(() => expect(isProcessAlive(pid)).toBe(false), { timeout: 5000 });
  });

  it("no exit listener is left after the write", async () => {
    const { dir, provider, refreshToken } = setup(0, 0);
    await provider.getAccessToken(); // leaves the one that stops PowerShell
    const before = process.listenerCount("exit");
    await new MachineCredentialProvider(new MachineCredentialStore(dir, dpapiCredentialCodec), rotatingServer()).refresh();
    expect(refreshToken()).toBe("r2");
    expect(process.listenerCount("exit")).toBe(before);
  });

  it("a sign-out while the renewed token is written revokes that token, not the spent one, and stays signed out", async () => {
    const { dir, file, provider, pids } = setup(0, 0, 0.5);
    const renewal = provider.getAccessToken();
    await vi.waitFor(() => expect(pids()).toHaveLength(2), { timeout: 10_000, interval: 10 });
    const revoked: string[] = [];
    const store = new MachineCredentialStore(dir, dpapiCredentialCodec);
    await signOutMachineWide({ store, revokeToken: (token) => { revoked.push(token); return true; } });
    expect(await renewal).toBe("a1");
    expect(revoked).toContain("r1");
    expect(revoked).not.toContain("r0");
    expect(fs.existsSync(file)).toBe(false);
    expect(store.hasUnsavedRenewal).toBe(false);
  });

  it("a CLI that calls process.exit after its command has saved the token, or leaves no PowerShell behind", async () => {
    const recovered = setup(2, 2);
    expect((await renewOnce(recovered.dir)).stdout).toBe("r0-access");
    expect(recovered.refreshToken()).toBe("r0-next");

    const hung = setup(2, 99);
    await renewOnce(hung.dir);
    expect(hung.refreshToken()).toBe("r0"); // not covered: nothing could encrypt it
    const last = hung.pids().at(-1)!;
    expect(last).toBeGreaterThan(0);
    await vi.waitFor(() => expect(isProcessAlive(last)).toBe(false), { timeout: 5000 });
  });
});
