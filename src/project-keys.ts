import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { writeFileAtomicSync } from "./atomic-file.js";
import type { LoginRequiredError, MachineCredentialProvider } from "./credential-provider.js";
import { DEFAULT_CLOUD_BASE_URL } from "./enroll.js";
import { inTurn } from "./lock-turns.js";
import {
  DPAPI_HOST_REMEDY,
  MACHINE_STORE_DIR_NAME,
  defaultCredentialCodec,
  effectiveFamilies,
  readTimedOut,
  type CredentialCodec,
  type CredentialCodecFailure,
  type MachineCredentials,
} from "./machine-credentials.js";
import { errorMessage } from "./network-error.js";
import { decodeJwtSubject } from "./oauth-device-flow.js";
import { isSignInReadTimeout } from "./sign-in-store.js";

/**
 * **Project keys** (project-keys contract §1/§2/§6) — a NON-expiring, revocable credential strictly
 * bound to ONE project pin, written into third-party AI-agent MCP configs (`Authorization: Bearer
 * agd_pk_…`) so an agent with no MCP OAuth of its own (or whose OAuth is unreliable) still reaches
 * that project's engine on the hosted hub.
 *
 * A key is minted by the server (`POST {issuer}/api/mcp/project-keys`) with the machine credential's
 * access token, and the raw value is returned exactly once — so it is cached locally in
 * `~/.ai-game-dev/project-keys.json`, a file SEPARATE from `credentials.json` (older writers of
 * `credentials.json` rewrite the whole document and would drop anything added to it). The cache has
 * the same at-rest protection as the credential store in each language — DPAPI (CurrentUser, the
 * identical {@link CredentialCodec} envelope the credential store uses, so the C# plugin and this
 * package read each other's files) on Windows, `0600` inside a `0700` directory on POSIX — and is
 * written atomically (temp sibling + rename), preserving every unknown field and entry.
 *
 * {@link getOrMintProjectKey} is the §6 get-or-mint rule: reuse the cached entry for
 * `<issuerOrigin>#<pin>` when it belongs to the signed-in account (`sub`) and the server still
 * accepts it (`GET …/project-keys/current` → 200; a TRANSIENT failure also reuses), otherwise mint,
 * cache, and return a fresh key. {@link regenerateProjectKey} always mints and overwrites the entry.
 * Neither ever throws past the boundary: the result is a discriminated union whose `no-login` arm
 * tells setup-mcp to fall back to the URL-only (native OAuth) config.
 */

/** File name of the project-key cache inside the machine store directory. */
export const PROJECT_KEYS_FILE_NAME = "project-keys.json";

/** Schema version of the project-key cache document. */
export const PROJECT_KEYS_SCHEMA_VERSION = 1;

/** The fixed prefix of every project key (`agd_pk_` + `token_urlsafe(32)`). */
export const PROJECT_KEY_PREFIX = "agd_pk_";

/** The mint endpoint path (POST), relative to the issuer (authorization-server root). */
export const PROJECT_KEYS_API_PATH = "/api/mcp/project-keys";

/** The validate endpoint path (GET, authenticated with the project key itself). */
export const PROJECT_KEYS_CURRENT_API_PATH = `${PROJECT_KEYS_API_PATH}/current`;

/** Network timeout for one mint / validate call (ms). */
export const DEFAULT_PROJECT_KEY_HTTP_TIMEOUT_MS = 15_000;

/** The engines a key may be minted for (contract §2 body `engine`). */
export type ProjectKeyEngine = "unity" | "godot" | "unreal" | "brutal" | "unknown";

const PIN_RE = /^[0-9a-f]{8}$/;

/** The {@link ProjectKeyEntry} fields this package owns; `put` replaces them wholesale. */
const KNOWN_ENTRY_FIELDS = ["key", "keyId", "pin", "issuer", "sub", "engine", "createdAt"] as const;

/** One cached key (contract §6). Unknown fields are preserved on read. */
export interface ProjectKeyEntry {
  /** The raw key (`agd_pk_…`). Secret. */
  key: string;
  /** The server-side key id. */
  keyId: string;
  /** The 8-lowercase-hex v2 pin the key is bound to. */
  pin: string;
  /** The issuer (authorization-server root) that minted the key, e.g. `https://ai-game.dev`. */
  issuer: string;
  /** The account (`sub`) the key was minted for. Reuse requires it to match the signed-in account. */
  sub?: string;
  /** The engine the key was minted for. */
  engine?: string;
  /** ISO-8601 mint instant (server-reported). */
  createdAt?: string;
  [key: string]: unknown;
}

/** The plaintext cache document (before at-rest protection). Unknown fields are preserved. */
export interface ProjectKeysDocument {
  version?: number;
  keys?: Record<string, ProjectKeyEntry>;
  [key: string]: unknown;
}

/** Structured read result — an unreadable cache is never treated as empty for WRITING. */
export type ProjectKeyStoreState =
  | { status: "ok"; document: ProjectKeysDocument }
  | { status: "missing" }
  | { status: "unreadable"; reason: string; cause?: unknown };

/** Which step of {@link ProjectKeyStore.put} failed (the {@link ProjectKeyStoreWriteError} `stage`). */
export type ProjectKeyStoreWriteStage = "unreadable" | "encrypt" | "write";

/**
 * Thrown by {@link ProjectKeyStore.put} instead of the raw codec or file-system error (a DPAPI
 * PowerShell failure, `EACCES`, …): one actionable message saying what failed, which file, and what
 * to do, the mirror of the read path's quiet "unreadable" state. The original error rides on `cause`
 * for debugging only.
 *
 * In every stage the existing cache file is left byte-identical: an unreadable cache is never
 * overwritten, encryption happens in memory before any file is touched, and the atomic write never
 * leaves a torn file behind.
 *
 * SECURITY: the message carries only static text, the cache path and (for `write`) the errno code,
 * never the codec's output or anything from the document, which holds raw project keys.
 */
export class ProjectKeyStoreWriteError extends Error {
  readonly stage: ProjectKeyStoreWriteStage;
  /** The cache file that could not be written. */
  readonly filePath: string;

  /** `readReason`: for `unreadable`, the read path's own (static) reason it could not be read. */
  constructor(stage: ProjectKeyStoreWriteStage, filePath: string, cause?: unknown, readReason?: string) {
    super(projectKeyStoreWriteMessage(stage, filePath, cause, readReason), cause === undefined ? undefined : { cause });
    this.name = "ProjectKeyStoreWriteError";
    this.stage = stage;
    this.filePath = filePath;
  }
}

function projectKeyStoreWriteMessage(
  stage: ProjectKeyStoreWriteStage,
  filePath: string,
  cause: unknown,
  readReason: string | undefined,
): string {
  switch (stage) {
    case "unreadable":
      return (
        `the project-key cache ${filePath} exists but cannot be read${readReason ? ` (${readReason})` : ""}, so it was ` +
        "left untouched. Fix the cause and retry, or delete that file to start a new cache (its project keys stay " +
        "valid in the configs that hold them; a new key is minted the next time one is needed)"
      );
    case "encrypt":
      return (
        `encrypting the project-key cache ${filePath} failed, so nothing was written. On Windows the DPAPI ` +
        "codec could not run (PowerShell could not be started, did not answer in time, or is in Constrained " +
        `Language Mode): ${DPAPI_HOST_REMEDY}, then retry`
      );
    case "write": {
      const code = (cause as NodeJS.ErrnoException | undefined)?.code;
      return (
        `writing the project-key cache ${filePath} failed${typeof code === "string" ? ` (${code})` : ""}. ` +
        "Check that the folder exists, is writable by you and the disk has free space, then retry"
      );
    }
  }
}

/** Lower-case a v2 pin; throws unless it is exactly 8 hex characters (golden `invalidPins`). */
function normalizePin(pin: string): string {
  const lower = pin.toLowerCase();
  if (!PIN_RE.test(lower)) throw new Error(`invalid project pin "${pin}"`);
  return lower;
}

/**
 * The WHATWG origin of an absolute http(s) issuer URL (`HTTPS://AI-Game.DEV:443/mcp` →
 * `https://ai-game.dev`). Throws for anything else — empty, relative, scheme-less or non-http(s)
 * (golden `invalidIssuers`).
 */
export function issuerOrigin(issuer: string): string {
  let url: URL;
  try {
    url = new URL(issuer.trim());
  } catch {
    throw new Error(`invalid issuer "${issuer}"`);
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error(`invalid issuer "${issuer}"`);
  return url.origin;
}

/** The cache entry name: `<issuerOrigin>#<pin>` (contract §6). Throws on an invalid issuer/pin. */
export function projectKeyCacheKey(issuer: string, pin: string): string {
  return `${issuerOrigin(issuer)}#${normalizePin(pin)}`;
}

/**
 * The local project-key cache at `<baseDirectory>/project-keys.json` (default `~/.ai-game-dev/`).
 * The at-rest codec defaults to the platform codec shared with the credential store.
 */
export class ProjectKeyStore {
  private readonly _baseDirectory: string;
  private readonly _codec: CredentialCodec;

  constructor(baseDirectory?: string, codec: CredentialCodec = defaultCredentialCodec) {
    this._baseDirectory = baseDirectory ?? path.join(os.homedir(), MACHINE_STORE_DIR_NAME);
    this._codec = codec;
  }

  /** Absolute path of the store directory. */
  get baseDirectory(): string {
    return this._baseDirectory;
  }

  /** Absolute path of the cache file. */
  get filePath(): string {
    return path.join(this._baseDirectory, PROJECT_KEYS_FILE_NAME);
  }

  /** Read + decrypt + parse the cache. Never throws; never deletes or rewrites the file. */
  readState(): ProjectKeyStoreState {
    let raw: Buffer;
    try {
      if (!fs.existsSync(this.filePath)) return { status: "missing" };
      raw = fs.readFileSync(this.filePath);
    } catch (err) {
      return { status: "unreadable", reason: "reading the project-key cache failed", cause: err };
    }
    if (raw.length === 0) return { status: "missing" };

    let plaintext: string;
    try {
      plaintext = this._codec.decrypt(raw).toString("utf-8");
    } catch (err) {
      return { status: "unreadable", reason: "decrypting the project-key cache failed", cause: err };
    }
    if (plaintext.trim().length === 0) return { status: "missing" };

    try {
      const parsed: unknown = JSON.parse(plaintext);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return { status: "unreadable", reason: "the project-key cache is not a JSON object" };
      }
      return { status: "ok", document: parsed as ProjectKeysDocument };
    } catch (err) {
      // SECURITY: the parse error quotes decrypted bytes (key material) — keep it on `cause` only.
      return { status: "unreadable", reason: "parsing the project-key cache failed (corrupted content)", cause: err };
    }
  }

  /** The cached entry for `(issuer, pin)`, or undefined (missing/unreadable cache, or no entry). */
  get(issuer: string, pin: string): ProjectKeyEntry | undefined {
    let name: string;
    try {
      name = projectKeyCacheKey(issuer, pin);
    } catch {
      return undefined;
    }
    const state = this.readState();
    if (state.status !== "ok") return undefined;
    const entry = state.document.keys?.[name];
    return isUsableEntry(entry) ? entry : undefined;
  }

  /**
   * Insert/replace the entry for `(entry.issuer, entry.pin)` and persist atomically, preserving every
   * other entry and every unknown top-level field. The document is re-read immediately before the
   * write so a concurrent writer's other entries survive. Throws a
   * {@link ProjectKeyStoreWriteError} when the existing cache is UNREADABLE (it is never overwritten —
   * a DPAPI failure may be recoverable), encrypting fails, or the write fails.
   */
  put(entry: ProjectKeyEntry): void {
    const state = this.readState();
    if (state.status === "unreadable") {
      throw new ProjectKeyStoreWriteError("unreadable", this.filePath, state.cause, state.reason);
    }
    const current: ProjectKeysDocument = state.status === "ok" ? state.document : {};
    const name = projectKeyCacheKey(entry.issuer, entry.pin);
    const keys: Record<string, ProjectKeyEntry> = isPlainObject(current.keys) ? { ...current.keys } : {};
    // Replace the known fields but keep the replaced entry's unknown (forward-compat) fields. A known
    // field is never inherited: an entry put without `sub` must not keep the previous account's `sub`.
    const previous: Record<string, unknown> = isPlainObject(keys[name]) ? { ...keys[name] } : {};
    for (const field of KNOWN_ENTRY_FIELDS) delete previous[field];
    keys[name] = { ...previous, ...entry, pin: normalizePin(entry.pin), issuer: issuerOrigin(entry.issuer) };
    const document: ProjectKeysDocument = {
      ...current,
      version: typeof current.version === "number" ? current.version : PROJECT_KEYS_SCHEMA_VERSION,
      keys,
    };
    let bytes: Buffer;
    try {
      bytes = this._codec.encrypt(Buffer.from(JSON.stringify(document, null, 2), "utf-8"));
    } catch (err) {
      throw new ProjectKeyStoreWriteError("encrypt", this.filePath, err);
    }
    try {
      writeFileAtomicSync(this.filePath, bytes);
    } catch (err) {
      throw new ProjectKeyStoreWriteError("write", this.filePath, err);
    }
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function isUsableEntry(entry: unknown): entry is ProjectKeyEntry {
  if (!entry || typeof entry !== "object") return false;
  const e = entry as Partial<ProjectKeyEntry>;
  return typeof e.key === "string" && e.key.startsWith(PROJECT_KEY_PREFIX) && typeof e.pin === "string";
}

// ── transport (contract §2) ─────────────────────────────────────────────────────────────────────

/** The body of a mint request (contract §2). */
export interface ProjectKeyMintRequest {
  issuer: string;
  accessToken: string;
  pin: string;
  engine: ProjectKeyEngine;
  machineName: string;
  label?: string;
}

/** A successful mint (contract §2 `201`). */
export interface MintedProjectKey {
  key: string;
  keyId: string;
  pin: string;
  createdAt: string;
}

/** A mint outcome — a value, never a throw. `status` is the HTTP status (0 = network failure). */
export type ProjectKeyMintResult =
  | { ok: true; minted: MintedProjectKey }
  | { ok: false; status: number; reason: string };

/** A validate outcome (`GET …/current`): `invalid` only on an authoritative rejection. */
export type ProjectKeyValidation = "valid" | "invalid" | "transient";

/** A revoke outcome — a value, never a throw. `status` 0 = network/input failure. */
export type ProjectKeyRevokeResult = { ok: true } | { ok: false; status: number; reason: string };

/** The HTTP seam for the mint/validate/revoke endpoints (injectable for tests). */
export interface ProjectKeyTransport {
  mint(request: ProjectKeyMintRequest): Promise<ProjectKeyMintResult>;
  validate(issuer: string, key: string, pin: string): Promise<ProjectKeyValidation>;
  /** `DELETE {issuerOrigin}/api/mcp/project-keys/{keyId}` with the machine access token. */
  revoke(issuer: string, accessToken: string, keyId: string): Promise<ProjectKeyRevokeResult>;
}

/** Options for {@link HttpProjectKeyTransport}. */
export interface HttpProjectKeyTransportOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/** The default fetch-backed {@link ProjectKeyTransport}. Never logs key or token material. */
export class HttpProjectKeyTransport implements ProjectKeyTransport {
  private readonly _fetch: typeof fetch;
  private readonly _timeoutMs: number;

  constructor(options: HttpProjectKeyTransportOptions = {}) {
    this._fetch = options.fetchImpl ?? fetch;
    this._timeoutMs = options.timeoutMs ?? DEFAULT_PROJECT_KEY_HTTP_TIMEOUT_MS;
  }

  async mint(request: ProjectKeyMintRequest): Promise<ProjectKeyMintResult> {
    let url: string;
    let requestPin: string;
    try {
      url = `${issuerOrigin(request.issuer)}${PROJECT_KEYS_API_PATH}`;
      requestPin = normalizePin(request.pin);
    } catch (err) {
      return { ok: false, status: 0, reason: err instanceof Error ? err.message : String(err) };
    }
    const body: Record<string, string> = {
      project_pin: requestPin,
      engine: request.engine,
      machine_name: request.machineName,
    };
    if (request.label) body["label"] = request.label;
    let response: Response;
    try {
      response = await this._fetch(url, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${request.accessToken}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(this._timeoutMs),
      });
    } catch (err) {
      return { ok: false, status: 0, reason: `network error: ${err instanceof Error ? err.name : "unknown"}` };
    }
    const json = await readJson(response);
    if (response.status !== 201 && response.status !== 200) {
      const error = typeof json?.["error"] === "string" ? json["error"] : typeof json?.["detail"] === "string" ? json["detail"] : "";
      return { ok: false, status: response.status, reason: `HTTP ${response.status}${error ? ` ${error}` : ""}` };
    }
    const key = json?.["key"];
    const keyId = json?.["key_id"];
    const pin = json?.["project_pin"];
    if (typeof key !== "string" || !key.startsWith(PROJECT_KEY_PREFIX) || (typeof keyId !== "string" && typeof keyId !== "number")) {
      return { ok: false, status: response.status, reason: "malformed mint response" };
    }
    if (typeof pin !== "string" || pin.toLowerCase() !== requestPin) {
      return { ok: false, status: response.status, reason: "mint response is bound to a different project pin" };
    }
    const createdAt = typeof json?.["created_at"] === "string" ? (json["created_at"] as string) : new Date().toISOString();
    return { ok: true, minted: { key, keyId: String(keyId), pin: pin.toLowerCase(), createdAt } };
  }

  async revoke(issuer: string, accessToken: string, keyId: string): Promise<ProjectKeyRevokeResult> {
    let url: string;
    try {
      url = `${issuerOrigin(issuer)}${PROJECT_KEYS_API_PATH}/${encodeURIComponent(keyId)}`;
    } catch (err) {
      return { ok: false, status: 0, reason: err instanceof Error ? err.message : String(err) };
    }
    let response: Response;
    try {
      response = await this._fetch(url, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${accessToken}`, Accept: "application/json" },
        signal: AbortSignal.timeout(this._timeoutMs),
      });
    } catch (err) {
      return { ok: false, status: 0, reason: `network error: ${err instanceof Error ? err.name : "unknown"}` };
    }
    // 404 = already revoked/unknown — the goal (the old key no longer works) holds either way.
    if (response.ok || response.status === 404) return { ok: true };
    return { ok: false, status: response.status, reason: `HTTP ${response.status}` };
  }

  async validate(issuer: string, key: string, pin: string): Promise<ProjectKeyValidation> {
    let response: Response;
    try {
      response = await this._fetch(`${issuerOrigin(issuer)}${PROJECT_KEYS_CURRENT_API_PATH}`, {
        method: "GET",
        headers: { Authorization: `Bearer ${key}`, Accept: "application/json" },
        signal: AbortSignal.timeout(this._timeoutMs),
      });
    } catch {
      return "transient";
    }
    if (response.status === 401) return "invalid";
    if (response.status !== 200) return "transient";
    const json = await readJson(response);
    if (!json) return "transient";
    if (json["active"] === false) return "invalid";
    if (typeof json["project_pin"] === "string" && json["project_pin"].toLowerCase() !== pin.toLowerCase()) {
      return "invalid";
    }
    return "valid";
  }
}

async function readJson(response: Response): Promise<Record<string, unknown> | null> {
  try {
    const parsed: unknown = await response.json();
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

// ── get-or-mint (contract §6) ────────────────────────────────────────────────────────────────────

/** Inputs to {@link getOrMintProjectKey} / {@link regenerateProjectKey}. */
export interface GetOrMintProjectKeyOptions {
  /** Limit for reading the saved sign-in, for each step that reads it (up to three, twice when the sign-in changes meanwhile); as in `CredentialCallOptions`. */
  readTimeoutMs?: number;
  /** The v2 routing pin (8 hex). */
  pin: string;
  /** The engine the key is for. */
  engine: ProjectKeyEngine;
  /** The issuer (authorization-server root), e.g. `https://ai-game.dev`. */
  issuer: string;
  /** Display machine name; defaults to `os.hostname()`. */
  machineName?: string;
  /** Optional display label (e.g. the project folder path). */
  label?: string;
  /** The machine credential provider (agent/plugin family access token). */
  credentials: MachineCredentialProvider;
  /** The local cache; defaults to `~/.ai-game-dev/project-keys.json`. */
  store?: ProjectKeyStore;
  /** The HTTP seam; defaults to {@link HttpProjectKeyTransport}. */
  transport?: ProjectKeyTransport;
}

/**
 * The outcome of get-or-mint:
 *  - `ok` — a usable key; `source` says whether it was `reused` from the cache or freshly `minted`.
 *    `warnings` carries non-fatal notes (e.g. the cache could not be written).
 *  - `no-login` — no usable machine credential for this issuer: fall back to the URL-only config.
 *  - `error` — minting failed (network, server rejection); fall back to the URL-only config.
 */
export type ProjectKeyResult =
  | {
      kind: "ok";
      key: string;
      keyId: string;
      pin: string;
      source: "reused" | "minted";
      warnings: string[];
      /**
       * Present only on a regenerate that replaced a cached key: revokes that PREVIOUS key with the
       * access token used for the mint. Call it after the configs are rewritten (contract §7). It
       * never throws; a failure is returned as a warning string and must not fail the regenerate.
       */
      revokePrevious?: () => Promise<string | undefined>;
      /**
       * The PREVIOUS key's raw value, present exactly when {@link revokePrevious} is: setup-mcp moves
       * every other config of the project that still carries it to the new key before revoking it.
       */
      previousKey?: string;
    }
  /** `codecFailure`: there is a saved sign-in, but it could not be read; `timeout` means retry, not sign in again. */
  | { kind: "no-login"; reason: string; codecFailure?: CredentialCodecFailure }
  | { kind: "error"; reason: string };

/** Get-or-mint a project key for `(issuer, pin)` per contract §6. Never throws. */
export async function getOrMintProjectKey(options: GetOrMintProjectKeyOptions): Promise<ProjectKeyResult> {
  return resolveProjectKey(options, false);
}

/** Mint a fresh key for `(issuer, pin)`, overwrite the cache entry, and return it. Never throws. */
export async function regenerateProjectKey(options: GetOrMintProjectKeyOptions): Promise<ProjectKeyResult> {
  return resolveProjectKey(options, true);
}

async function resolveProjectKey(options: GetOrMintProjectKeyOptions, forceMint: boolean): Promise<ProjectKeyResult> {
  try {
    // Started over once, for the new sign-in; one that keeps changing is left to the user.
    return (
      (await tryResolveProjectKey(options, forceMint)) ??
      (await tryResolveProjectKey(options, forceMint)) ?? {
        kind: "error",
        reason: "minting a project key failed: the saved sign-in changed meanwhile; try again",
      }
    );
  } catch (err) {
    return { kind: "error", reason: errorMessage(err) };
  }
}

/**
 * One try for the account that is signed in at its start. `undefined`: another account or server was signed in
 * meanwhile. Its token was not sent and nothing was minted or cached.
 */
async function tryResolveProjectKey(options: GetOrMintProjectKeyOptions, forceMint: boolean): Promise<ProjectKeyResult | undefined> {
  const pin = normalizePin(options.pin);
  const store = options.store ?? new ProjectKeyStore(options.credentials.store.baseDirectory);
  const transport = options.transport ?? new HttpProjectKeyTransport();

  const login = await currentLogin(options.credentials, options.issuer, options.readTimeoutMs);
  if (login.kind === "no-login") return login;

  // Reuse needs only the account identity + the key's own validity — never the access token, so
  // a near-expiry machine token does not trigger a refresh round-trip here.
  const cached = store.get(options.issuer, pin);
  if (!forceMint) {
    if (cached && login.sub !== undefined && cached.sub === login.sub) {
      const verdict = await transport.validate(options.issuer, cached.key, pin);
      if (verdict !== "invalid") {
        return { kind: "ok", key: cached.key, keyId: cached.keyId, pin, source: "reused", warnings: [] };
      }
    }
  }

  // Every token below comes from a new read of the store, so each is checked before it is sent.
  const sameLogin = (document: MachineCredentials): boolean => {
    const now = loginOf(document, options.issuer);
    return now.kind === "ok" && now.sub === login.sub;
  };
  let current: MachineCredentials & { accessToken: string };
  try {
    current = await options.credentials.getCredentials({ family: "plugin", readTimeoutMs: options.readTimeoutMs });
  } catch (err) {
    return noLogin(errorMessage(err), (err as LoginRequiredError).codecFailure);
  }
  if (!sameLogin(current)) return undefined;
  const { accessToken } = current;
  const request: ProjectKeyMintRequest = {
    issuer: options.issuer,
    accessToken,
    pin,
    engine: options.engine,
    machineName: options.machineName ?? os.hostname(),
    label: options.label,
  };
  let mintToken = accessToken;
  let minted = await transport.mint(request);
  if (!minted.ok && minted.status === 401) {
    // Reactive: the access token was rejected — refresh once and retry with the rotated token.
    let refreshed: MachineCredentials | undefined;
    try {
      refreshed = await options.credentials.refresh({
        family: "plugin",
        readTimeoutMs: options.readTimeoutMs,
        rejectedAccessToken: accessToken,
      });
    } catch (err) {
      if (isSignInReadTimeout(err)) return noLogin(errorMessage(err), "timeout");
    }
    if (refreshed?.accessToken) {
      if (!sameLogin(refreshed)) return undefined;
      mintToken = refreshed.accessToken;
      minted = await transport.mint({ ...request, accessToken: mintToken });
    }
  }
  if (!minted.ok) return { kind: "error", reason: `minting a project key failed: ${minted.reason}` };

  const warnings: string[] = [];
  let cachedNewKey = true;
  try {
    // The read-merge-write runs under the machine store lock (credentials.lock — shared with the
    // C# plugin), so two concurrent writers cannot drop each other's entries. In turn: a refresh of
    // the same provider may hold that lock object, which is not reentrant.
    const { lock } = options.credentials;
    await inTurn(lock, () => lock.withLock(() => store.put({
      key: minted.minted.key,
      keyId: minted.minted.keyId,
      pin,
      issuer: issuerOrigin(options.issuer),
      sub: login.sub,
      engine: options.engine,
      createdAt: minted.minted.createdAt,
    })));
  } catch (err) {
    cachedNewKey = false;
    warnings.push(
      `The project key was minted but could not be cached: ${errorMessage(err)}. ` +
        "Until that is fixed, every setup-mcp mints a new key.",
    );
  }
  const newKeyId = minted.minted.keyId;
  // Revoke only a key this regenerate actually REPLACED: the new key is cached (else the cache still
  // points at the old one), and the old entry belongs to the signed-in account (another account's
  // key is not ours to revoke with our token) and names a real id other than the new one.
  const previousKeyId =
    forceMint &&
    cachedNewKey &&
    cached &&
    login.sub !== undefined &&
    cached.sub === login.sub &&
    typeof cached.keyId === "string" &&
    cached.keyId !== "" &&
    cached.keyId !== newKeyId
      ? cached.keyId
      : undefined;
  const revokePrevious =
    previousKeyId === undefined
      ? undefined
      : async (): Promise<string | undefined> => {
          const revoked = await transport
            .revoke(options.issuer, mintToken, previousKeyId)
            .catch((err: unknown) => ({ ok: false as const, status: 0, reason: String(err) }));
          return revoked.ok
            ? undefined
            : `The previous project key (id ${previousKeyId}) could not be revoked (${revoked.reason}) — revoke it from your account page.`;
        };
  return {
    kind: "ok",
    key: minted.minted.key,
    keyId: newKeyId,
    pin,
    source: "minted",
    warnings,
    revokePrevious,
    previousKey: revokePrevious ? cached?.key : undefined,
  };
}

const noLogin = (reason: string, codecFailure?: CredentialCodecFailure): Extract<ProjectKeyResult, { kind: "no-login" }> => ({
  kind: "no-login",
  reason,
  ...(codecFailure !== undefined ? { codecFailure } : {}),
});

type LoginState = { kind: "ok"; sub: string | undefined } | Extract<ProjectKeyResult, { kind: "no-login" }>;

/** The signed-in account for `issuer`, from ONE read of the machine store. */
async function currentLogin(credentials: MachineCredentialProvider, issuer: string, timeoutMs: number | undefined): Promise<LoginState> {
  const state = await credentials.store.readStateAsync({ timeoutMs });
  if (state.status === "unreadable") {
    const reason = readTimedOut(state) ? state.reason : "the machine credential store is unreadable — sign in again";
    return noLogin(reason, state.codecFailure);
  }
  // A document of `null` parses, and holds no sign-in.
  if (state.status === "missing" || !state.credentials) return { kind: "no-login", reason: "not signed in" };
  return loginOf(state.credentials, issuer);
}

/**
 * The account `document` holds for `issuer`. The credential must have been issued BY this issuer (its
 * `serverTarget` origin; absent ⇒ the hosted default) — presenting another server's access token here
 * would leak it, so a mismatch is `no-login`. The account `sub` is the stored `subject`, else the `sub`
 * claim of the agent/plugin/legacy access token.
 */
function loginOf(document: MachineCredentials, issuer: string): LoginState {
  const target = typeof document.serverTarget === "string" && document.serverTarget ? document.serverTarget : DEFAULT_CLOUD_BASE_URL;
  const origin = issuerOrigin(issuer);
  const targetOrigin = safeOrigin(target);
  if (targetOrigin !== origin) {
    return { kind: "no-login", reason: `the machine credential belongs to ${targetOrigin ?? "another server"}, not ${origin}` };
  }
  const families = effectiveFamilies(document);
  const token = (families.agent ?? families.plugin ?? families.legacy)?.accessToken;
  if (!token) return { kind: "no-login", reason: "not signed in" };
  const sub = (typeof document.subject === "string" && document.subject) || decodeJwtSubject(token);
  return { kind: "ok", sub: sub || undefined };
}

function safeOrigin(url: string): string | undefined {
  try {
    return issuerOrigin(url);
  } catch {
    return undefined;
  }
}
