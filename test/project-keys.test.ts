import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, describe, expect, it } from "vitest";

import {
  HttpProjectKeyTransport,
  MachineCredentialProvider,
  MachineCredentialStore,
  PROJECT_KEYS_FILE_NAME,
  ProjectKeyStore,
  ProjectKeyStoreWriteError,
  defaultCredentialCodec,
  dpapiCredentialCodec,
  getOrMintProjectKey,
  identityCredentialCodec,
  projectKeyCacheKey,
  regenerateProjectKey,
  type CredentialCodec,
  type MachineCredentials,
  type ProjectKeyMintRequest,
  type ProjectKeyMintResult,
  type ProjectKeyRevokeResult,
  type ProjectKeyTransport,
  type ProjectKeyValidation,
  type TokenRefresher,
} from "../src/index.js";

const isWindows = process.platform === "win32";
const ISSUER = "https://ai-game.dev";
const PIN = "34ea75f2";
const created: string[] = [];

function freshDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-pk-"));
  created.push(dir);
  return dir;
}

afterEach(() => {
  while (created.length) fs.rmSync(created.pop()!, { recursive: true, force: true });
});

/** A fake JWT whose payload carries `sub` (never verified client-side). */
function jwt(sub: string, tag: string): string {
  const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  return `${b64({ alg: "none" })}.${b64({ sub, tag })}.sig`;
}

const AGENT_TOKEN = jwt("usr_alice", "agent");
const PLUGIN_TOKEN = jwt("usr_alice", "plugin");
const FAR = new Date(Date.now() + 3_600_000).toISOString();

function signedInDoc(overrides: Partial<MachineCredentials> = {}): MachineCredentials {
  return {
    version: 2,
    serverTarget: ISSUER,
    families: {
      agent: { accessToken: AGENT_TOKEN, refreshToken: "rt-agent", expiresAt: FAR, clientId: "agd-app", scope: "mcp:agent" },
      plugin: { accessToken: PLUGIN_TOKEN, refreshToken: "rt-plugin", expiresAt: FAR, clientId: "unity-mcp-cli", scope: "mcp:plugin" },
    },
    ...overrides,
  };
}

const noRefresh: TokenRefresher = { refresh: async () => ({ ok: false, reason: "unused" }) };

function provider(doc: MachineCredentials | null, refresher: TokenRefresher = noRefresh): MachineCredentialProvider {
  const store = new MachineCredentialStore(freshDir(), identityCredentialCodec);
  if (doc) store.write(doc);
  return new MachineCredentialProvider(store, refresher);
}

/** A scripted transport recording every call. */
function fakeTransport(opts: {
  validate?: ProjectKeyValidation;
  mint?: (req: ProjectKeyMintRequest, n: number) => ProjectKeyMintResult;
  revoke?: ProjectKeyRevokeResult;
} = {}): ProjectKeyTransport & {
  mints: ProjectKeyMintRequest[];
  validations: string[];
  revokes: Array<{ issuer: string; accessToken: string; keyId: string }>;
} {
  const mints: ProjectKeyMintRequest[] = [];
  const validations: string[] = [];
  const revokes: Array<{ issuer: string; accessToken: string; keyId: string }> = [];
  return {
    mints,
    validations,
    revokes,
    async revoke(issuer, accessToken, keyId) {
      revokes.push({ issuer, accessToken, keyId });
      return opts.revoke ?? { ok: true };
    },
    async mint(req) {
      mints.push(req);
      return opts.mint
        ? opts.mint(req, mints.length)
        : { ok: true, minted: { key: `agd_pk_minted${mints.length}`, keyId: `k${mints.length}`, pin: req.pin, createdAt: "2026-09-23T00:00:00Z" } };
    },
    async validate(_issuer, key) {
      validations.push(key);
      return opts.validate ?? "valid";
    },
  };
}

function seedCache(store: ProjectKeyStore, sub = "usr_alice"): void {
  store.put({ key: "agd_pk_cached", keyId: "k0", pin: PIN, issuer: ISSUER, sub, engine: "unity", createdAt: "2026-09-01T00:00:00Z" });
}

describe("ProjectKeyStore — ~/.ai-game-dev/project-keys.json (contract §6)", () => {
  it("keys entries by <issuerOrigin>#<pin> (origin + lowercase pin, trailing slash/path ignored)", () => {
    expect(projectKeyCacheKey("https://ai-game.dev", "34EA75F2")).toBe("https://ai-game.dev#34ea75f2");
    expect(projectKeyCacheKey("https://ai-game.dev/", PIN)).toBe(`https://ai-game.dev#${PIN}`);
    expect(projectKeyCacheKey("https://ai-game.dev/mcp", PIN)).toBe(`https://ai-game.dev#${PIN}`);
  });

  it("writes the contract §6 plain JSON shape and reads it back", () => {
    const dir = freshDir();
    const store = new ProjectKeyStore(dir, identityCredentialCodec);
    expect(store.filePath).toBe(path.join(dir, PROJECT_KEYS_FILE_NAME));
    seedCache(store);
    const doc = JSON.parse(fs.readFileSync(store.filePath, "utf-8"));
    expect(doc).toEqual({
      version: 1,
      keys: {
        [`${ISSUER}#${PIN}`]: {
          key: "agd_pk_cached",
          keyId: "k0",
          pin: PIN,
          issuer: ISSUER,
          sub: "usr_alice",
          engine: "unity",
          createdAt: "2026-09-01T00:00:00Z",
        },
      },
    });
    expect(store.get(ISSUER, PIN)?.key).toBe("agd_pk_cached");
    expect(store.get(ISSUER, "00000000")).toBeUndefined();
    expect(store.get("https://other.example", PIN)).toBeUndefined();
  });

  it("preserves unknown top-level fields, other entries, and their unknown fields", () => {
    const dir = freshDir();
    const other = { key: "agd_pk_other", keyId: "x", pin: "aaaaaaaa", issuer: ISSUER, futureField: { a: 1 } };
    fs.writeFileSync(
      path.join(dir, PROJECT_KEYS_FILE_NAME),
      JSON.stringify({ version: 1, writer: "csharp", keys: { [`${ISSUER}#aaaaaaaa`]: other } }),
    );
    const store = new ProjectKeyStore(dir, identityCredentialCodec);
    seedCache(store);
    const doc = JSON.parse(fs.readFileSync(store.filePath, "utf-8"));
    expect(doc.writer).toBe("csharp");
    expect(doc.keys[`${ISSUER}#aaaaaaaa`]).toEqual(other);
    expect(doc.keys[`${ISSUER}#${PIN}`].key).toBe("agd_pk_cached");
  });

  it("a replacing put never inherits a KNOWN field (sub/engine/createdAt) from the replaced entry", () => {
    const dir = freshDir();
    const store = new ProjectKeyStore(dir, identityCredentialCodec);
    seedCache(store, "usr_previous_account");
    store.put({ key: "agd_pk_new", keyId: "k1", pin: PIN, issuer: ISSUER });
    const doc = JSON.parse(fs.readFileSync(store.filePath, "utf-8"));
    expect(doc.keys[`${ISSUER}#${PIN}`]).toEqual({ key: "agd_pk_new", keyId: "k1", pin: PIN, issuer: ISSUER });
  });

  it("applies the at-rest codec to the whole document and leaves no temp litter", () => {
    const dir = freshDir();
    const xor: CredentialCodec = {
      encrypt: (b) => Buffer.from(b.map((x) => x ^ 0x5a)),
      decrypt: (b) => Buffer.from(b.map((x) => x ^ 0x5a)),
    };
    const store = new ProjectKeyStore(dir, xor);
    seedCache(store);
    const raw = fs.readFileSync(store.filePath);
    expect(raw.includes(Buffer.from("agd_pk_cached"))).toBe(false);
    expect(JSON.parse(xor.decrypt(raw).toString("utf-8")).keys[`${ISSUER}#${PIN}`].key).toBe("agd_pk_cached");
    expect(store.get(ISSUER, PIN)?.key).toBe("agd_pk_cached");
    expect(fs.readdirSync(dir)).toEqual([PROJECT_KEYS_FILE_NAME]);
  });

  it.skipIf(isWindows)("is owner-only on POSIX (0600 file)", () => {
    const store = new ProjectKeyStore(freshDir(), identityCredentialCodec);
    seedCache(store);
    expect(fs.statSync(store.filePath).mode & 0o777).toBe(0o600);
  });

  // On Windows every DPAPI transform is a PowerShell spawn (~1.5–2 s each, four here) — same budget
  // as the DPAPI cross-implementation suite.
  it("uses the credential store's platform codec by default (DPAPI on Windows, identity on POSIX)", { timeout: 30_000 }, () => {
    const store = new ProjectKeyStore(freshDir());
    seedCache(store);
    const raw = fs.readFileSync(store.filePath);
    const plain = defaultCredentialCodec.decrypt(raw).toString("utf-8");
    expect(JSON.parse(plain).keys[`${ISSUER}#${PIN}`].key).toBe("agd_pk_cached");
    if (isWindows) {
      // Same envelope as credentials.json: raw DPAPI bytes, not plaintext.
      expect(raw.includes(Buffer.from("agd_pk_cached"))).toBe(false);
      expect(JSON.parse(dpapiCredentialCodec.decrypt(raw).toString("utf-8")).version).toBe(1);
    } else {
      expect(raw.toString("utf-8")).toBe(plain);
    }
  });

  it("never overwrites an unreadable cache (put throws, bytes untouched)", () => {
    const dir = freshDir();
    const file = path.join(dir, PROJECT_KEYS_FILE_NAME);
    fs.writeFileSync(file, "{not json");
    const store = new ProjectKeyStore(dir, identityCredentialCodec);
    expect(store.readState().status).toBe("unreadable");
    expect(store.get(ISSUER, PIN)).toBeUndefined();
    expect(() => seedCache(store)).toThrow(/cannot be read \(.+\), so it was left untouched/);
    expect(fs.readFileSync(file, "utf-8")).toBe("{not json");
  });
});

describe("ProjectKeyStore.put — write failures are one actionable error, never the raw cause", () => {
  // What a failing DPAPI shell-out throws: a command line plus PowerShell's exception text.
  const RAW = "Command failed: powershell.exe -NoProfile -EncodedCommand SECRETBLOB\n   at System.Security.Cryptography";
  const failingEncrypt: CredentialCodec = {
    encrypt: () => {
      throw new Error(RAW);
    },
    decrypt: (data) => data,
  };

  function captured(fn: () => void): ProjectKeyStoreWriteError {
    try {
      fn();
    } catch (err) {
      expect(err).toBeInstanceOf(ProjectKeyStoreWriteError);
      return err as ProjectKeyStoreWriteError;
    }
    throw new Error("expected put to throw");
  }

  function expectClean(err: ProjectKeyStoreWriteError): void {
    expect(err.message).not.toContain("SECRETBLOB");
    expect(err.message).not.toContain("agd_pk_");
    expect(err.message).not.toMatch(/\n|\bat /);
  }

  it("unreadable: names the file and the remedy, keeps the read failure on cause", () => {
    const dir = freshDir();
    const store = new ProjectKeyStore(dir, identityCredentialCodec);
    fs.writeFileSync(store.filePath, "{not json");
    const err = captured(() => seedCache(store));
    expect(err.stage).toBe("unreadable");
    expect(err.filePath).toBe(store.filePath);
    expect(err.message).toContain(store.filePath);
    // The read path's own reason is kept, then what to do.
    expect(err.message).toContain("cannot be read (parsing the project-key cache failed (corrupted content))");
    expect(err.message).toMatch(/Fix the cause and retry, or delete that file/);
    expect(err.cause).toBeInstanceOf(SyntaxError);
    expectClean(err);
  });

  it("encrypt: names the file and the DPAPI remedy; the raw codec error is only the cause; nothing written", () => {
    const dir = freshDir();
    const store = new ProjectKeyStore(dir, failingEncrypt);
    const err = captured(() => seedCache(store));
    expect(err.stage).toBe("encrypt");
    expect(err.message).toContain(store.filePath);
    expect(err.message).toMatch(/AIGD_DPAPI_POWERSHELL/);
    expect(err.message).toContain("%SystemRoot%\\System32\\WindowsPowerShell\\v1.0");
    expect((err.cause as Error).message).toBe(RAW);
    expectClean(err);
    expect(fs.readdirSync(dir)).toEqual([]);
  });

  it("encrypt: an existing good cache stays byte-identical", () => {
    const dir = freshDir();
    seedCache(new ProjectKeyStore(dir, identityCredentialCodec));
    const file = path.join(dir, PROJECT_KEYS_FILE_NAME);
    const before = fs.readFileSync(file);
    captured(() => new ProjectKeyStore(dir, failingEncrypt).put({ key: "agd_pk_new", keyId: "k9", pin: PIN, issuer: ISSUER }));
    expect(fs.readFileSync(file).equals(before)).toBe(true);
    expect(fs.readdirSync(dir)).toEqual([PROJECT_KEYS_FILE_NAME]);
  });

  it("write: names the file and the errno code, keeps the file-system error on cause", () => {
    const dir = freshDir();
    const blocker = path.join(dir, "not-a-directory");
    fs.writeFileSync(blocker, "");
    const store = new ProjectKeyStore(path.join(blocker, "store"), identityCredentialCodec);
    const err = captured(() => seedCache(store));
    expect(err.stage).toBe("write");
    expect(err.message).toContain(store.filePath);
    expect(err.message).toMatch(/failed \(E[A-Z]+\)\. Check that the folder exists/);
    expect((err.cause as NodeJS.ErrnoException).code).toMatch(/^E[A-Z]+$/);
    expectClean(err);
  });

  it("getOrMint: an encrypt failure is a clean warning; the key is still returned", async () => {
    const credentials = provider(signedInDoc());
    const store = new ProjectKeyStore(freshDir(), failingEncrypt);
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport() });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_minted1", source: "minted" });
    if (res.kind !== "ok") return;
    expect(res.warnings).toHaveLength(1);
    const warning = res.warnings[0]!;
    expect(warning).toMatch(/^The project key was minted but could not be cached: encrypting the project-key cache /);
    expect(warning).toMatch(/every setup-mcp mints a new key\.$/);
    expect(warning).not.toContain("SECRETBLOB");
    expect(warning).not.toContain("agd_pk_");
  });
});

describe("getOrMintProjectKey — the §6 get-or-mint rule", () => {
  function setup(doc: MachineCredentials | null = signedInDoc(), refresher?: TokenRefresher) {
    const credentials = provider(doc, refresher);
    const store = new ProjectKeyStore(freshDir(), identityCredentialCodec);
    return { credentials, store };
  }

  it("mints with the machine access token, caches the entry, and returns it", async () => {
    const { credentials, store } = setup();
    const transport = fakeTransport();
    const res = await getOrMintProjectKey({
      pin: PIN, engine: "unity", issuer: ISSUER, machineName: "box", label: "/p/game", credentials, store, transport,
    });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_minted1", keyId: "k1", source: "minted" });
    expect(transport.mints).toHaveLength(1);
    // The agent family is presented first (agent → plugin → legacy).
    expect(transport.mints[0]).toEqual({
      issuer: ISSUER, accessToken: AGENT_TOKEN, pin: PIN, engine: "unity", machineName: "box", label: "/p/game",
    });
    expect(store.get(ISSUER, PIN)).toMatchObject({ key: "agd_pk_minted1", keyId: "k1", sub: "usr_alice", engine: "unity" });
  });

  it("falls back to the plugin family when there is no agent family", async () => {
    const doc = signedInDoc();
    delete doc.families!.agent;
    const { credentials, store } = setup(doc);
    const transport = fakeTransport();
    await getOrMintProjectKey({ pin: PIN, engine: "godot", issuer: ISSUER, credentials, store, transport });
    expect(transport.mints[0]!.accessToken).toBe(PLUGIN_TOKEN);
  });

  it("mints a key for a Brutal project with engine=brutal", async () => {
    const { credentials, store } = setup();
    const transport = fakeTransport();
    const res = await getOrMintProjectKey({ pin: PIN, engine: "brutal", issuer: ISSUER, credentials, store, transport });
    expect(transport.mints[0]!.engine).toBe("brutal");
    expect(res.kind).toBe("ok");
    expect(store.get(ISSUER, PIN)).toMatchObject({ engine: "brutal" });
  });

  it("reuses a cached key of the same account that the server still accepts — no mint", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const transport = fakeTransport({ validate: "valid" });
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_cached", source: "reused" });
    expect(transport.validations).toEqual(["agd_pk_cached"]);
    expect(transport.mints).toHaveLength(0);
  });

  it("reuses the cached key on a TRANSIENT validation failure", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const transport = fakeTransport({ validate: "transient" });
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_cached", source: "reused" });
    expect(transport.mints).toHaveLength(0);
  });

  it("re-mints and overwrites the entry when the server rejects the cached key (401)", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const transport = fakeTransport({ validate: "invalid" });
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_minted1", source: "minted" });
    expect(store.get(ISSUER, PIN)?.key).toBe("agd_pk_minted1");
  });

  it("re-mints (without validating) when the cached key belongs to another account", async () => {
    const { credentials, store } = setup();
    seedCache(store, "usr_bob");
    const transport = fakeTransport();
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_minted1" });
    expect(transport.validations).toHaveLength(0);
    expect(store.get(ISSUER, PIN)?.sub).toBe("usr_alice");
  });

  it.each([
    ["the token's sub claim over the stored `subject`", AGENT_TOKEN, "usr_alice"],
    ["the stored `subject` when the token has no sub", "opaque-token", "usr_stored"],
  ])("caches under %s", async (_what, accessToken, sub) => {
    const { credentials, store } = setup(signedInDoc({ subject: "usr_stored", families: { agent: { accessToken, expiresAt: FAR } } }));
    await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport() });
    expect(store.get(ISSUER, PIN)?.sub).toBe(sub);
  });

  it("no machine login ⇒ no-login, nothing minted", async () => {
    const { credentials, store } = setup(null);
    const transport = fakeTransport();
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res.kind).toBe("no-login");
    expect(transport.mints).toHaveLength(0);
  });

  it("never presents a credential issued by ANOTHER server (no token leak) ⇒ no-login", async () => {
    const { credentials, store } = setup(signedInDoc({ serverTarget: "https://staging.ai-game.dev" }));
    const transport = fakeTransport();
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res.kind).toBe("no-login");
    expect(transport.mints).toHaveLength(0);
  });

  it("a mint 401 refreshes the machine credential once and retries with the new token", async () => {
    const refresher: TokenRefresher = {
      refresh: async () => ({ ok: true, accessToken: "fresh-agent", refreshToken: "rt2", expiresAt: FAR }),
    };
    const { credentials, store } = setup(signedInDoc(), refresher);
    const transport = fakeTransport({
      mint: (req, n) =>
        n === 1
          ? { ok: false, status: 401, reason: "HTTP 401" }
          : { ok: true, minted: { key: "agd_pk_retry", keyId: "k2", pin: req.pin, createdAt: "t" } },
    });
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_retry" });
    expect(transport.mints.map((m) => m.accessToken)).toEqual([AGENT_TOKEN, "fresh-agent"]);
  });

  it("a mint 401 with a token that was renewed meanwhile retries with the saved one, without a refresh (DEV-1331)", async () => {
    let refreshes = 0;
    const refresher: TokenRefresher = {
      refresh: async () => {
        refreshes++;
        return { ok: true, accessToken: "fresh-agent", refreshToken: "rt2", expiresAt: FAR };
      },
    };
    const { credentials, store } = setup(signedInDoc(), refresher);
    const transport = fakeTransport({
      mint: (req, n) => {
        if (n > 1) return { ok: true, minted: { key: "agd_pk_retry", keyId: "k2", pin: req.pin, createdAt: "t" } };
        const agent = credentials.store.read()!.families!.agent!;
        credentials.store.writeFamily("agent", { ...agent, accessToken: "peer-agent", refreshToken: "rt-peer" });
        return { ok: false, status: 401, reason: "HTTP 401" };
      },
    });
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_retry" });
    expect(transport.mints.map((m) => m.accessToken)).toEqual([AGENT_TOKEN, "peer-agent"]);
    expect(refreshes).toBe(0);
  });

  it("a mint failure is an error result and leaves the cache untouched", async () => {
    const { credentials, store } = setup();
    const transport = fakeTransport({ mint: () => ({ ok: false, status: 503, reason: "HTTP 503" }) });
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res.kind).toBe("error");
    expect(store.readState().status).toBe("missing");
  });

  it("an uncacheable (unreadable) store still returns the minted key, with a warning", async () => {
    const { credentials, store } = setup();
    fs.mkdirSync(store.baseDirectory, { recursive: true });
    fs.writeFileSync(store.filePath, "garbage");
    const res = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport() });
    expect(res.kind).toBe("ok");
    if (res.kind === "ok") expect(res.warnings.join(" ")).toMatch(/could not be cached/);
    expect(fs.readFileSync(store.filePath, "utf-8")).toBe("garbage");
  });

  it("writes the cache entry while holding the machine credential lock", async () => {
    const { credentials, store } = setup();
    let heldDuringWrite = false;
    const originalPut = store.put.bind(store);
    store.put = (entry) => {
      heldDuringWrite = fs.existsSync(path.join(credentials.store.baseDirectory, "credentials.lock"));
      originalPut(entry);
    };
    await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport() });
    expect(heldDuringWrite).toBe(true);
  });

  it("rejects a malformed pin without any network call", async () => {
    const { credentials, store } = setup();
    const transport = fakeTransport();
    const res = await getOrMintProjectKey({ pin: "nothex!!", engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res.kind).toBe("error");
    expect(transport.mints).toHaveLength(0);
  });

  it("regenerate: revokePrevious revokes the OLD key id with the mint's access token, only when called", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const transport = fakeTransport();
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    if (res.kind !== "ok") throw new Error(res.reason);
    expect(transport.revokes).toHaveLength(0); // deferred until the caller rewrote the configs
    // The old raw key travels with it, so setup-mcp can move the other configs off it first.
    expect(res.previousKey).toBe("agd_pk_cached");
    expect(await res.revokePrevious!()).toBeUndefined();
    expect(transport.revokes).toEqual([{ issuer: ISSUER, accessToken: AGENT_TOKEN, keyId: "k0" }]);
  });

  it("regenerate: a revoke failure is a warning string, never a throw", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const transport = fakeTransport({ revoke: { ok: false, status: 500, reason: "HTTP 500" } });
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    if (res.kind !== "ok") throw new Error(res.reason);
    expect(await res.revokePrevious!()).toMatch(/k0.*HTTP 500/);
  });

  it("caches the new key also while a refresh of the same provider holds the lock (DEV-1327)", async () => {
    let refreshing: Promise<MachineCredentials> | undefined;
    const credentials = provider(signedInDoc(), {
      refresh: async () => {
        await new Promise((resolve) => setTimeout(resolve, 50));
        return { ok: true, accessToken: jwt("usr_alice", "new"), refreshToken: "rt2", expiresAt: FAR };
      },
    });
    const transport = fakeTransport();
    const mint = transport.mint.bind(transport);
    transport.mint = async (req) => {
      refreshing = credentials.refresh();
      while (!credentials.lock.isHeld) await new Promise((resolve) => setTimeout(resolve, 1));
      return mint(req);
    };
    const store = new ProjectKeyStore(credentials.store.baseDirectory, identityCredentialCodec);

    const result = await getOrMintProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });

    expect(result).toMatchObject({ kind: "ok", source: "minted", warnings: [] });
    expect(store.get(ISSUER, PIN)?.key).toBe("agd_pk_minted1");
    expect((await refreshing)?.refreshToken).toBe("rt2");
  });

  it("revoke uses the REFRESHED token when the mint needed a 401 retry", async () => {
    const fresh = jwt("usr_alice", "fresh");
    const refresher: TokenRefresher = {
      refresh: async () => ({ ok: true, accessToken: fresh, refreshToken: "rt2", expiresAt: FAR }),
    };
    const { credentials, store } = setup(signedInDoc(), refresher);
    seedCache(store);
    const transport = fakeTransport({
      mint: (req, n) =>
        n === 1 ? { ok: false, status: 401, reason: "HTTP 401" } : { ok: true, minted: { key: "agd_pk_r", keyId: "k9", pin: req.pin, createdAt: "t" } },
    });
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    if (res.kind !== "ok") throw new Error(res.reason);
    await res.revokePrevious!();
    expect(transport.revokes[0]!.accessToken).toBe(fresh);
  });

  it("get-or-mint NEVER revokes, even when it re-mints over a rejected cached key", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const res = await getOrMintProjectKey({
      pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport({ validate: "invalid" }),
    });
    expect(res.kind === "ok" && res.revokePrevious).toBeUndefined();
  });

  it("regenerate with nothing cached has nothing to revoke", async () => {
    const { credentials, store } = setup();
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport() });
    expect(res.kind === "ok" && res.revokePrevious).toBeUndefined();
  });

  it("regenerate never revokes a cached key minted for ANOTHER account", async () => {
    const { credentials, store } = setup();
    seedCache(store, "usr_bob");
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport: fakeTransport() });
    expect(res.kind).toBe("ok");
    expect(res.kind === "ok" && res.revokePrevious).toBeUndefined();
    expect(res.kind === "ok" && res.previousKey).toBeUndefined(); // never another account's key
  });

  it("regenerate does not revoke the previous key when the new key could not be cached", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const failingPut = Object.assign(Object.create(Object.getPrototypeOf(store) as object) as ProjectKeyStore, store, {
      put: () => {
        throw new Error("disk full");
      },
    });
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store: failingPut, transport: fakeTransport() });
    expect(res.kind).toBe("ok");
    if (res.kind === "ok") expect(res.warnings.join(" ")).toMatch(/could not be cached/);
    expect(res.kind === "ok" && res.revokePrevious).toBeUndefined();
  });

  it("regenerateProjectKey mints even over a valid cached key and overwrites the entry", async () => {
    const { credentials, store } = setup();
    seedCache(store);
    const transport = fakeTransport({ validate: "valid" });
    const res = await regenerateProjectKey({ pin: PIN, engine: "unity", issuer: ISSUER, credentials, store, transport });
    expect(res).toMatchObject({ kind: "ok", key: "agd_pk_minted1", source: "minted" });
    expect(transport.validations).toHaveLength(0);
    expect(store.get(ISSUER, PIN)?.key).toBe("agd_pk_minted1");
  });

  describe("another sign-in is saved while the call runs (DEV-1333)", () => {
    const BOB = signedInAs(jwt("usr_bob", "agent"));
    // The same account: only the server tells the two sign-ins apart.
    const STAGING = signedInAs(jwt("usr_alice", "staging"), "https://staging.ai-game.dev");
    const call = { pin: PIN, engine: "unity", issuer: ISSUER } as const;

    function signedInAs(accessToken: string, serverTarget = ISSUER) {
      return { accessToken, doc: signedInDoc({ serverTarget, families: { agent: { accessToken, refreshToken: "rt-new", expiresAt: FAR } } }) };
    }

    /** Accepts Bob's token only; `onRefused` runs before the 401 for any other one is returned. */
    const bobOnly = (onRefused: () => void = () => {}) =>
      fakeTransport({
        mint: (req) => {
          if (req.accessToken === BOB.accessToken) return { ok: true, minted: { key: "agd_pk_bob", keyId: "k-bob", pin: req.pin, createdAt: "t" } };
          onRefused();
          return { ok: false, status: 401, reason: "HTTP 401" };
        },
      });

    it("another account during a refused mint: the key is cached as the new account's", async () => {
      const { credentials, store } = setup();
      const transport = bobOnly(() => credentials.store.write(BOB.doc));
      const res = await getOrMintProjectKey({ ...call, credentials, store, transport });
      expect(res).toMatchObject({ kind: "ok", key: "agd_pk_bob", source: "minted" });
      expect(store.get(ISSUER, PIN)).toMatchObject({ key: "agd_pk_bob", sub: "usr_bob" });
      expect(transport.mints.map((m) => m.accessToken)).toEqual([AGENT_TOKEN, BOB.accessToken]);
    });

    it("regenerate: the old account's key is not revoked with the new account's token", async () => {
      const { credentials, store } = setup();
      seedCache(store);
      const res = await regenerateProjectKey({ ...call, credentials, store, transport: bobOnly(() => credentials.store.write(BOB.doc)) });
      expect(res).toMatchObject({ kind: "ok", key: "agd_pk_bob" });
      expect(res.kind === "ok" && res.revokePrevious).toBeUndefined();
      expect(res.kind === "ok" && res.previousKey).toBeUndefined();
    });

    it("another server during a refused mint: its token is not sent to this issuer", async () => {
      const { credentials, store } = setup();
      const transport = bobOnly(() => credentials.store.write(STAGING.doc));
      const res = await getOrMintProjectKey({ ...call, credentials, store, transport });
      expect(res).toMatchObject({ kind: "no-login", reason: expect.stringContaining("staging.ai-game.dev") });
      expect(transport.mints.map((m) => m.accessToken)).toEqual([AGENT_TOKEN]);
      expect(store.get(ISSUER, PIN)).toBeUndefined();
    });

    it.each([
      { what: "account", next: BOB, kind: "ok", minted: [BOB.accessToken], cachedAs: "usr_bob" },
      { what: "server", next: STAGING, kind: "no-login", minted: [], cachedAs: "usr_alice" },
    ])("another $what while the cached key is validated: the first mint uses the new sign-in or none", async ({ next, kind, minted, cachedAs }) => {
      const { credentials, store } = setup();
      seedCache(store);
      const transport = bobOnly();
      transport.validate = async () => {
        credentials.store.write(next.doc);
        return "invalid";
      };
      const res = await getOrMintProjectKey({ ...call, credentials, store, transport });
      expect(res.kind).toBe(kind);
      expect(transport.mints.map((m) => m.accessToken)).toEqual(minted);
      expect(store.get(ISSUER, PIN)?.sub).toBe(cachedAs);
    });

    /** Saves `doc` when the refresh of an expiring token asks for the store lock: after it read the sign-in. */
    function saveBeforeLock(credentials: MachineCredentialProvider, doc: MachineCredentials): void {
      const { lock } = credentials;
      const withLock = lock.withLock.bind(lock);
      lock.withLock = (action) => {
        lock.withLock = withLock;
        credentials.store.write(doc);
        return withLock(action);
      };
    }
    const EXPIRING = { accessToken: AGENT_TOKEN, refreshToken: "rt-old", expiresAt: new Date(Date.now() + 30_000).toISOString(), clientId: "agd-app" };

    it.each([
      { what: "account", next: BOB, kind: "ok", minted: [BOB.accessToken], cachedAs: "usr_bob" },
      { what: "server", next: STAGING, kind: "no-login", minted: [], cachedAs: undefined },
    ])("another $what while an expiring token waits to be renewed: the adopted token is checked", async ({ next, kind, minted, cachedAs }) => {
      const { credentials, store } = setup(signedInDoc({ families: { agent: EXPIRING } }));
      saveBeforeLock(credentials, next.doc);
      const transport = bobOnly();
      const res = await getOrMintProjectKey({ ...call, credentials, store, transport });
      expect(res.kind).toBe(kind);
      expect(transport.mints.map((m) => m.accessToken)).toEqual(minted);
      expect(store.get(ISSUER, PIN)?.sub).toBe(cachedAs);
    });

    it("the old account's token is renewed beside the new sign-in: the key is cached as the old account's", async () => {
      const renewed = jwt("usr_alice", "renewed");
      const { credentials, store } = setup({ serverTarget: ISSUER, ...EXPIRING }, {
        refresh: async () => ({ ok: true, accessToken: renewed, refreshToken: "rt2", expiresAt: FAR }),
      });
      // A login merges into a document that names no account (v1), so its token stays there.
      saveBeforeLock(credentials, { ...BOB.doc, subject: "usr_bob", families: { ...BOB.doc.families, legacy: EXPIRING } });
      const transport = fakeTransport();
      const res = await getOrMintProjectKey({ ...call, credentials, store, transport });
      expect(res.kind).toBe("ok");
      expect(transport.mints.map((m) => m.accessToken)).toEqual([renewed]);
      expect(store.get(ISSUER, PIN)?.sub).toBe("usr_alice");
    });
  });
});

describe("HttpProjectKeyTransport — the contract §2 wire shape", () => {
  type Call = { url: string; init: RequestInit };
  function fetchStub(status: number, body: unknown, calls: Call[]): typeof fetch {
    return (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), init: init ?? {} });
      return new Response(body === undefined ? null : JSON.stringify(body), { status });
    }) as typeof fetch;
  }
  const req: ProjectKeyMintRequest = {
    issuer: "https://ai-game.dev/", accessToken: "AT", pin: PIN, engine: "unreal", machineName: "box", label: "C:/game",
  };

  it("POSTs {project_pin, engine, machine_name, label} with the access token and parses a 201", async () => {
    const calls: Call[] = [];
    const t = new HttpProjectKeyTransport({
      fetchImpl: fetchStub(201, { key: "agd_pk_abc", key_id: "7", project_pin: PIN, created_at: "2026-09-23T01:02:03Z" }, calls),
    });
    const res = await t.mint(req);
    expect(res).toEqual({ ok: true, minted: { key: "agd_pk_abc", keyId: "7", pin: PIN, createdAt: "2026-09-23T01:02:03Z" } });
    expect(calls[0]!.url).toBe("https://ai-game.dev/api/mcp/project-keys");
    expect(calls[0]!.init.method).toBe("POST");
    expect((calls[0]!.init.headers as Record<string, string>)["Authorization"]).toBe("Bearer AT");
    expect(JSON.parse(String(calls[0]!.init.body))).toEqual({
      project_pin: PIN, engine: "unreal", machine_name: "box", label: "C:/game",
    });
  });

  it("maps 400/401 to failures carrying the status", async () => {
    const t400 = new HttpProjectKeyTransport({ fetchImpl: fetchStub(400, { error: "invalid_project_pin" }, []) });
    expect(await t400.mint(req)).toEqual({ ok: false, status: 400, reason: "HTTP 400 invalid_project_pin" });
    const t401 = new HttpProjectKeyTransport({ fetchImpl: fetchStub(401, {}, []) });
    expect(await t401.mint(req)).toMatchObject({ ok: false, status: 401 });
  });

  it("rejects a response that is not an agd_pk_ key or is bound to another pin", async () => {
    const bad = new HttpProjectKeyTransport({ fetchImpl: fetchStub(201, { key: "eyJhbGci", key_id: "1", project_pin: PIN }, []) });
    expect((await bad.mint(req)).ok).toBe(false);
    const other = new HttpProjectKeyTransport({ fetchImpl: fetchStub(201, { key: "agd_pk_x", key_id: "1", project_pin: "ffffffff" }, []) });
    expect((await other.mint(req)).ok).toBe(false);
  });

  it("an invalid pin or issuer is a status-0 failure — never a throw, never a request", async () => {
    const calls: Call[] = [];
    const t = new HttpProjectKeyTransport({ fetchImpl: fetchStub(201, {}, calls) });
    await expect(t.mint({ ...req, pin: "nothex!!" })).resolves.toMatchObject({ ok: false, status: 0 });
    await expect(t.mint({ ...req, issuer: "ai-game.dev" })).resolves.toMatchObject({ ok: false, status: 0, reason: expect.stringContaining("invalid issuer") });
    expect(calls).toHaveLength(0);
  });

  it("a network failure is status 0 (never throws)", async () => {
    const t = new HttpProjectKeyTransport({ fetchImpl: (async () => { throw new TypeError("fetch failed"); }) as typeof fetch });
    expect(await t.mint(req)).toMatchObject({ ok: false, status: 0 });
    expect(await t.validate(ISSUER, "agd_pk_x", PIN)).toBe("transient");
  });

  it("revokes with DELETE …/project-keys/{keyId} and the access token; 2xx/404 ⇒ ok, else a failure", async () => {
    const calls: Call[] = [];
    const t = new HttpProjectKeyTransport({ fetchImpl: fetchStub(204, undefined, calls) });
    expect(await t.revoke("https://ai-game.dev/mcp", "AT", "pk 7")).toEqual({ ok: true });
    expect(calls[0]!.url).toBe("https://ai-game.dev/api/mcp/project-keys/pk%207");
    expect(calls[0]!.init.method).toBe("DELETE");
    expect((calls[0]!.init.headers as Record<string, string>)["Authorization"]).toBe("Bearer AT");
    expect(await new HttpProjectKeyTransport({ fetchImpl: fetchStub(404, {}, []) }).revoke(ISSUER, "AT", "x")).toEqual({ ok: true });
    expect(await new HttpProjectKeyTransport({ fetchImpl: fetchStub(403, {}, []) }).revoke(ISSUER, "AT", "x")).toMatchObject({ ok: false, status: 403 });
  });

  it("validates with GET …/current authenticated by the key itself", async () => {
    const calls: Call[] = [];
    const t = new HttpProjectKeyTransport({ fetchImpl: fetchStub(200, { key_id: "7", project_pin: PIN, active: true }, calls) });
    expect(await t.validate(ISSUER, "agd_pk_x", PIN)).toBe("valid");
    expect(calls[0]!.url).toBe("https://ai-game.dev/api/mcp/project-keys/current");
    expect((calls[0]!.init.headers as Record<string, string>)["Authorization"]).toBe("Bearer agd_pk_x");
  });

  it("401 ⇒ invalid; 5xx/404 ⇒ transient; a pin mismatch or active:false ⇒ invalid", async () => {
    const v = (status: number, body: unknown) =>
      new HttpProjectKeyTransport({ fetchImpl: fetchStub(status, body, []) }).validate(ISSUER, "agd_pk_x", PIN);
    expect(await v(401, {})).toBe("invalid");
    expect(await v(503, {})).toBe("transient");
    expect(await v(404, {})).toBe("transient");
    expect(await v(200, { project_pin: "ffffffff", active: true })).toBe("invalid");
    expect(await v(200, { project_pin: PIN, active: false })).toBe("invalid");
  });
});
