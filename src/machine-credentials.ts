import { execFile, execFileSync, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { isErrno, writeFileAtomicSync } from "./atomic-file.js";
import type { MachineCredentialLock } from "./credential-lock.js";
import { errorMessage } from "./network-error.js";
import { isOfOtherServer } from "./server-origin.js";

/**
 * TypeScript client of the shared machine credential store — the same on-disk contract the plugin's
 * C# `MachineCredentialStore` (MCP-Plugin-dotnet, `com.IvanMurzak.McpPlugin.AgentConfig`) reads and
 * writes. A single ai-game.dev account credential lives once per machine at
 * `~/.ai-game-dev/credentials.json`, so `login` writes it here and every engine plugin/CLI reads it —
 * sign-in happens once per machine, never per project, and the credential is NEVER written into a
 * project file / VCS.
 *
 * **Schema v2 (unified-machine-auth 04 §1):** the document carries per-plane token families under
 * `families.{agent,plugin,legacy}`, each with its own `clientId` + `scope`. For the transition
 * window every v2 write also mirrors the **plugin-plane** family's three token fields at top level
 * (v1 compat mirror), because the shipped v1 readers key on top-level `accessToken`. A v1 document
 * (`{version:1, accessToken…}`) is interpreted as `families.legacy`; the first write by updated
 * code upgrades it to v2 (+mirror). See {@link adoptToV2} / {@link effectiveFamilies}.
 *
 * **At-rest protection matches the C# store byte-for-byte so the plugin can read what the CLI wrote:**
 *   - **POSIX** — plaintext JSON, file mode `0600`, inside a `0700` directory.
 *   - **Windows** — DPAPI-encrypted (CurrentUser scope, no entropy) via
 *     `System.Security.Cryptography.ProtectedData`, invoked through PowerShell. This is
 *     interoperable with the C# store's `CryptProtectData`/`CryptUnprotectData` (the description
 *     string and `CRYPTPROTECT_UI_FORBIDDEN` flag do not affect decryptability).
 *
 * **Unreadable store ≠ empty store (04 §1):** when the DPAPI unprotect fails (password reset,
 * roaming profile, service account, corrupted blob) or the PowerShell codec is blocked entirely
 * (WDAC/AppLocker **Constrained Language Mode** blocks `Add-Type`), the store surfaces a distinct
 * structured `"unreadable"` state via {@link MachineCredentialStore.readState} — it never crashes
 * the caller with a raw spawn error, never deletes the file, and never lets a background write
 * ({@link MachineCredentialStore.rotate}) overwrite it. Only an explicit re-authorization
 * (a fresh {@link MachineCredentialStore.write} from a login flow) may replace an unreadable store.
 * The write side has the mirror-image mapping: a codec failure on {@link
 * MachineCredentialStore.write} throws the structured {@link MachineCredentialStoreUnwritableError}
 * rather than a raw spawn error. The PowerShell host itself is resolved by ABSOLUTE PATH with
 * fallbacks ({@link powerShellHostCandidates}) so a PATH missing
 * `%SystemRoot%\System32\WindowsPowerShell\v1.0` no longer breaks the codec at all.
 *
 * **Corruption safety (auth-fixes design 03 F4 / DoD):** writes go through
 * {@link ../atomic-file.writeFileAtomicSync} — a **same-directory sibling** temp file that is
 * fsync'd and permission-restricted, then atomically `rename`d over the target (with an advisory
 * parent-directory fsync on POSIX). A crash, an exception while encrypting, or a full disk
 * therefore never leaves a torn/half-written `credentials.json` — the previous good file (or no
 * file) survives. See {@link MachineCredentialStore.write}.
 */

/** Directory name under the user home (or a project root) that holds the store. */
export const MACHINE_STORE_DIR_NAME = ".ai-game-dev";

/** File name of the secret credential document. */
export const CREDENTIALS_FILE_NAME = "credentials.json";

/** Schema version of the flat single-credential document (top-level token fields only). */
export const CREDENTIALS_SCHEMA_VERSION_V1 = 1;

/** Schema version of the families document (04 §1: `families.{agent,plugin,legacy}` + v1 mirror). */
export const CREDENTIALS_SCHEMA_VERSION_V2 = 2;

/**
 * @deprecated The store no longer stamps one global version on every write — {@link
 * MachineCredentialStore.write} persists each document's **actual** version (04 §1 "version
 * passthrough"; force-stamping produced hybrid `{version:1, families:{…}}` documents, 06
 * §Rollback). Kept at the v1 value so existing `version === CREDENTIALS_SCHEMA_VERSION` checks
 * retain their meaning ("is this a v1 document"). Use the V1/V2 constants explicitly.
 */
export const CREDENTIALS_SCHEMA_VERSION = CREDENTIALS_SCHEMA_VERSION_V1;

/**
 * One token family (04 §1): the token triple plus the OAuth client identity it was minted under.
 * `clientId`/`scope` are REQUIRED for the `agent`/`plugin` families (written from the value
 * actually presented at mint/exchange — never inferred) and absent BY DEFINITION for `legacy`
 * (a v1 credential's mint client is unknown). Unknown fields are preserved for forward-compat.
 */
export interface MachineTokenFamily {
  /** The current short-lived JWT access token for this family's plane. */
  accessToken?: string;
  /** The rotating refresh token used to mint a new access token before `expiresAt`. */
  refreshToken?: string;
  /** ISO-8601 absolute expiry of `accessToken`; used to schedule proactive refresh. */
  expiresAt?: string;
  /** OAuth client id the family was minted under (absent for `legacy` — unknown by definition). */
  clientId?: string;
  /** OAuth scope of the family's grant (`mcp:agent` / `mcp:plugin`; absent for `legacy`). */
  scope?: string;
  [key: string]: unknown;
}

/** The per-plane token families of a v2 document (04 §1). Unknown family names are preserved. */
export interface MachineCredentialFamilies {
  /** The `mcp:agent`-scope family (agent plane). */
  agent?: MachineTokenFamily;
  /** The `mcp:plugin`-scope family (plugin plane), minted via RFC 8693 token exchange. */
  plugin?: MachineTokenFamily;
  /** A v1 credential adopted into a v2 document (F11.1) — mint client/scope unknown. */
  legacy?: MachineTokenFamily;
  [key: string]: MachineTokenFamily | undefined;
}

/**
 * The secret credential material persisted in the store. Mirrors the C# `MachineCredentials` schema
 * (camelCase JSON keys). Unknown fields are preserved on read for forward-compatibility.
 *
 * In a **v2** document the top-level `accessToken`/`refreshToken`/`expiresAt` are the v1 COMPAT
 * MIRROR of the plugin-plane family (04 §1) — old readers key on them; updated readers use
 * {@link effectiveFamilies}. In a **v1** document they are the credential itself.
 */
export interface MachineCredentials {
  /** Schema version of the persisted document (1 = flat, 2 = families; written as-is, never stamped). */
  version?: number;
  /** v1: the access token. v2: the v1-compat mirror of the plugin-plane family's access token. */
  accessToken?: string;
  /** v1: the refresh token. v2: the v1-compat mirror of the plugin-plane family's refresh token. */
  refreshToken?: string;
  /** v1: the expiry. v2: the v1-compat mirror of the plugin-plane family's expiry. */
  expiresAt?: string;
  /** The server target the credential was issued for (hosted `https://ai-game.dev` or a local URL). */
  serverTarget?: string;
  /** The account id (`sub`) the credential resolves to. Audit/diagnostic only. */
  subject?: string;
  /** v2 (04 §1): the per-plane token families. Absent in a v1 document. */
  families?: MachineCredentialFamilies;
  [key: string]: unknown;
}

/**
 * Structured result of {@link MachineCredentialStore.readState} (04 §1 "unreadable ≠ empty"):
 *  - `ok` — the document parsed; `credentials` holds it.
 *  - `missing` — no credential file (or an empty one). The machine has no stored credential.
 *  - `unreadable` — a credential file EXISTS but cannot be read (DPAPI unprotect failed, the
 *    PowerShell codec is blocked by Constrained Language Mode, or the content is corrupted).
 *    Callers must surface "sign in required" and MUST NOT delete or overwrite the file until the
 *    user explicitly re-authorizes. This state is why `exists` alone is never a signed-in signal.
 *    `codecFailure` is set when the codec did not decrypt it (or reading the file itself timed out), a
 *    closed value that is safe to report.
 *    `timeout` is not "sign in required": PowerShell did not answer, nothing is known about the
 *    sign-in, which is most likely good. Never show it as signed out; try again
 *    ({@link MachineCredentialStore.readStateAsync}).
 */
export type MachineCredentialStoreState =
  | { status: "ok"; credentials: MachineCredentials }
  | { status: "missing" }
  | { status: "unreadable"; reason: string; cause?: unknown; codecFailure?: CredentialCodecFailure };

/**
 * Thrown by {@link MachineCredentialStore.read} / {@link MachineCredentialStore.rotate} when the
 * store is in the structured `"unreadable"` state — a typed error so callers can distinguish
 * "sign in required (store unreadable)" from a programming error, and so background writers fail
 * CLOSED instead of overwriting a credential file the user can still recover (04 §1).
 */
export class MachineCredentialStoreUnreadableError extends Error {
  /** As in the `unreadable` {@link MachineCredentialStoreState}. */
  readonly codecFailure?: CredentialCodecFailure;

  constructor(reason: string, cause?: unknown, codecFailure?: CredentialCodecFailure) {
    super(`machine credential store unreadable: ${reason}`, cause === undefined ? undefined : { cause });
    this.name = "MachineCredentialStoreUnreadableError";
    if (codecFailure !== undefined) this.codecFailure = codecFailure;
  }
}

/**
 * Thrown by {@link MachineCredentialStore.write} when the at-rest codec cannot PROTECT the document
 * — the mirror image of {@link MachineCredentialStoreUnreadableError}, and the reason `write()` no
 * longer escapes a raw `Error: spawnSync powershell.exe ENOENT` to its caller.
 *
 * Why this matters (customer incident): `write()` is the login-commit path
 * ({@link ../login-commit.writeFreshDocument}). On a Windows box whose `PATH` has lost
 * `%SystemRoot%\System32\WindowsPowerShell\v1.0` (edited/truncated PATH, hardened or "debloated"
 * Windows), the DPAPI shell-out failed to spawn and the raw errno error propagated out of the
 * credential persist that runs immediately after a SUCCESSFUL sign-in — so the user could complete
 * OAuth over and over (eight full cycles in 3.5 minutes on the server side) and never get past
 * login. `readState()` already mapped its codec failures to the structured `"unreadable"` state;
 * `write()` had no such mapping. It does now.
 *
 * The ordering guarantee is unchanged and is what makes this error safe to surface: encryption
 * happens fully in memory BEFORE any file is touched, so a store that already holds a good
 * `credentials.json` is left byte-identical, with no new file and no temp sibling behind.
 *
 * SECURITY: `reason` is a static, actionable string. Like the JSON-parse branch of
 * {@link MachineCredentialStore.readState}, the raw error rides only on `cause` — never
 * interpolated into `reason`/`message`, which are UI and telemetry surfaces.
 */
/**
 * The remedy for a DPAPI codec that could not run (no PowerShell host, too slow, Constrained Language
 * Mode), shared by every store's encrypt-failure message. `AIGD_DPAPI_POWERSHELL` is
 * {@link DPAPI_POWERSHELL_HOST_ENV} (declared further down; a module constant cannot be read before it).
 */
export const DPAPI_HOST_REMEDY =
  "add %SystemRoot%\\System32\\WindowsPowerShell\\v1.0 to PATH, or set AIGD_DPAPI_POWERSHELL to the " +
  "absolute path of powershell.exe (or pwsh.exe)";

/**
 * The static, actionable `reason` {@link MachineCredentialStore.write} reports when the at-rest
 * codec throws. Deliberately free of any interpolated error text (SECURITY — see
 * {@link MachineCredentialStoreUnwritableError}), and it names both remedies a support engineer
 * can hand the customer without shipping a release.
 */
export const CODEC_ENCRYPT_FAILURE_REASON =
  "encrypting the credential document failed, so nothing was written (an existing credential file " +
  "is untouched). On Windows this means the DPAPI codec could not run: no PowerShell host could be " +
  "started, PowerShell did not finish in time even after a retry (a very slow cold start), or " +
  `PowerShell is locked down by Constrained Language Mode. Remedy: ${DPAPI_HOST_REMEDY}, then sign in again`;

/**
 * The `reason` {@link MachineCredentialStore.readState} reports for a credential file that exists but
 * cannot be decrypted or parsed (DPAPI refused the blob, a corrupted file, PowerShell blocked or too
 * slow). One clear, actionable line: the raw codec error (PowerShell's exception text, the command
 * line) rides only on `cause`, and the codec's stderr is captured, never inherited.
 */
export const STORED_SIGN_IN_UNREADABLE_REASON = "the stored ai-game.dev sign-in cannot be read; run login";

/** The `readState` reason when PowerShell did not finish the decrypt in time: transient, so retry, not login. */
export const STORED_SIGN_IN_READ_TIMEOUT_REASON =
  "the stored ai-game.dev sign-in could not be read in time (PowerShell did not answer); retry";

/**
 * Thrown by the DPAPI codec when no PowerShell host could be started at all. Distinct from a codec
 * failure: signing in again would not help, so the store reports this message (it names the remedy)
 * instead of {@link STORED_SIGN_IN_UNREADABLE_REASON}.
 */
export class PowerShellHostUnavailableError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PowerShellHostUnavailableError";
  }
}

/**
 * Why the at-rest codec could not run, as a closed value that is safe for telemetry and UI (never
 * PowerShell's text or a path):
 *  - `no_host` — no PowerShell host could be started ({@link PowerShellHostUnavailableError});
 *  - `timeout` — PowerShell started and did not answer in time;
 *  - `refused` — a security policy said no: Constrained Language Mode, or Windows would not start the host;
 *  - `other` — anything else (PowerShell or DPAPI reported another error, or answered nothing).
 */
export type CredentialCodecFailure = "no_host" | "timeout" | "refused" | "other";

/**
 * What PowerShell reports for a call its language mode forbids. Windows PowerShell prints an error id,
 * which is never localized (`Add-Type`: `CannotDefineNewType`); PowerShell 7 prints only its message.
 */
const LANGUAGE_MODE_ERROR = /CannotDefineNewType|In(?:Constrained|Restricted|No)Language|in this\s+language\s+mode/;

/** Classify what a codec call threw. The raw error is only read here, never quoted. */
export function credentialCodecFailure(err: unknown): CredentialCodecFailure {
  if (err instanceof PowerShellHostUnavailableError) return "no_host";
  const { code, killed, stderr } = (err ?? {}) as { code?: unknown; killed?: unknown; stderr?: unknown };
  // `execFileSync` reports its timeout as ETIMEDOUT, `execFile` only as a child it killed.
  if (code === "ETIMEDOUT" || killed === true) return "timeout";
  // libuv has no name for "blocked by policy" / "blocked by antivirus": those spawns fail as UNKNOWN.
  if (code === "EPERM" || code === "UNKNOWN") return "refused";
  return typeof stderr === "string" && LANGUAGE_MODE_ERROR.test(stderr) ? "refused" : "other";
}

type UnreadableState = Extract<MachineCredentialStoreState, { status: "unreadable" }>;

/** The read did not finish in time: nothing is known about the document, not even that it is damaged. */
export const readTimedOut = (
  state: MachineCredentialStoreState | null,
): state is UnreadableState & { codecFailure: "timeout" } =>
  state?.status === "unreadable" && state.codecFailure === "timeout";

export class MachineCredentialStoreUnwritableError extends Error {
  /** Why the codec could not run, classified from `cause`. */
  readonly codecFailure: CredentialCodecFailure;

  constructor(reason: string, cause?: unknown) {
    super(`machine credential store unwritable: ${reason}`, cause === undefined ? undefined : { cause });
    this.name = "MachineCredentialStoreUnwritableError";
    this.codecFailure = credentialCodecFailure(cause);
  }
}

/**
 * The schema version {@link MachineCredentialStore.write} will persist for `credentials` — the
 * document's own version, passed through (04 §1). Defaults by shape when absent (families ⇒ v2,
 * flat ⇒ v1). A families-bearing document is NEVER written with a version below 2: the hybrid
 * `{version:1, families:{…}}` form is exactly what 06 §Rollback forbids shipping.
 */
export function documentSchemaVersion(credentials: MachineCredentials): number {
  const hasFamilies = credentials.families !== undefined;
  if (typeof credentials.version === "number") {
    if (hasFamilies && credentials.version < CREDENTIALS_SCHEMA_VERSION_V2) {
      return CREDENTIALS_SCHEMA_VERSION_V2;
    }
    return credentials.version;
  }
  return hasFamilies ? CREDENTIALS_SCHEMA_VERSION_V2 : CREDENTIALS_SCHEMA_VERSION_V1;
}

/**
 * Return `document` with the v1 COMPAT MIRROR applied (04 §1): in a v2 (families-bearing)
 * document, the top-level token triple is set from the plugin-plane family — `families.plugin`,
 * falling back to `families.legacy` when no plugin family exists (an adopted v1 credential IS the
 * plugin-plane credential). When the document has no plugin-plane family at all, the top-level
 * triple is REMOVED — a stale mirror would hand old readers a token the families say is gone.
 *
 * A v1 document (no `families`) is returned unchanged: its top-level fields are the credential
 * itself, not a mirror.
 */
export function applyV1CompatMirror(document: MachineCredentials): MachineCredentials {
  if (document.families === undefined) {
    return { ...document };
  }
  const mirrored: MachineCredentials = { ...document };
  const source = document.families.plugin ?? document.families.legacy;
  if (source !== undefined) {
    mirrored.accessToken = source.accessToken;
    mirrored.refreshToken = source.refreshToken;
    mirrored.expiresAt = source.expiresAt;
  } else {
    delete mirrored.accessToken;
    delete mirrored.refreshToken;
    delete mirrored.expiresAt;
  }
  return mirrored;
}

/**
 * Upgrade a credential document to schema v2 (04 §1 / F11.1). A v1 document's top-level token
 * triple becomes `families.legacy` (mint client/scope unknown by definition); identity fields
 * (`serverTarget`/`subject`) and every unknown forward-compat field are preserved; the v1 compat
 * mirror is applied. An already-v2 document is returned mirror-normalized. Pure — does not write.
 */
export function adoptToV2(credentials: MachineCredentials): MachineCredentials {
  if (credentials.families !== undefined) {
    return applyV1CompatMirror({ ...credentials, version: documentSchemaVersion(credentials) });
  }

  const { version: _version, accessToken, refreshToken, expiresAt, ...rest } = credentials;
  const hasTokens = accessToken !== undefined || refreshToken !== undefined || expiresAt !== undefined;
  const families: MachineCredentialFamilies = hasTokens
    ? { legacy: { accessToken, refreshToken, expiresAt } }
    : {};
  return applyV1CompatMirror({
    ...rest,
    version: CREDENTIALS_SCHEMA_VERSION_V2,
    families,
  });
}

/**
 * The families view of a credential document, independent of its stored schema version (04 §1
 * v1 read-compat): a v2 document's own `families`; a v1 document's top-level token triple viewed
 * as `families.legacy`. Pure — never mutates or writes.
 */
export function effectiveFamilies(credentials: MachineCredentials): MachineCredentialFamilies {
  if (credentials.families !== undefined) {
    return credentials.families;
  }
  const { accessToken, refreshToken, expiresAt } = credentials;
  if (accessToken === undefined && refreshToken === undefined && expiresAt === undefined) {
    return {};
  }
  return { legacy: { accessToken, refreshToken, expiresAt } };
}

/**
 * The at-rest transform applied to the credential bytes before they hit disk. The default is
 * platform-selected ({@link defaultCredentialCodec}); it is injectable so tests can exercise the
 * store's atomic-write / corruption-safety behaviour without spawning PowerShell, and so a future
 * engine adapter can substitute a different keystore.
 */
export interface CredentialCodec {
  /** Encrypt (or pass through) the plaintext credential document on its way to disk. */
  encrypt(plaintext: Buffer): Buffer;
  /** Decrypt (or pass through) the on-disk credential bytes on their way back to memory. */
  decrypt(ciphertext: Buffer): Buffer;
}

const isWindows = process.platform === "win32";

/** Identity codec — the POSIX at-rest form (plaintext, protected by `0600`/`0700` file modes). */
export const identityCredentialCodec: CredentialCodec = {
  encrypt: (plaintext) => plaintext,
  decrypt: (ciphertext) => ciphertext,
};

/** Windows DPAPI codec (CurrentUser scope) — interoperable with the C# store. */
export const dpapiCredentialCodec: CredentialCodec = {
  encrypt: (plaintext) => dpapiTransform("Protect", plaintext),
  decrypt: (ciphertext) => dpapiTransform("Unprotect", ciphertext),
};

/** The platform-default codec: DPAPI on Windows, plaintext-with-0600 on POSIX (matches C#). */
export const defaultCredentialCodec: CredentialCodec = isWindows
  ? dpapiCredentialCodec
  : identityCredentialCodec;

/**
 * A renewed sign-in the file does not hold yet, because it could not be written (PowerShell did not
 * answer). The refresh token in the file is spent: sent again past the server's grace time, it revokes
 * the whole sign-in. So every read in this process returns the renewed family instead.
 */
interface UnsavedRenewal {
  /** The file as it was read under the lock hold of the renewal. */
  file: Buffer;
  /** The document that is to replace `file`. */
  credentials: MachineCredentials;
  /** Per renewed family. */
  families: Record<string, RenewedFamily>;
}

interface RenewedFamily {
  /** The tokens sent since the last save, oldest first: the ones in the file, then renewals never saved. */
  spent: MachineTokenFamily[];
  /** What replaces them. */
  renewed: MachineTokenFamily;
}

/** By {@link MachineCredentialStore.renewalKey}, for all stores and providers of this process. */
const unsavedRenewals = new Map<string, UnsavedRenewal>();

/** The file bytes a state was read from: they prove that the file has not changed since. */
const fileOfState = new WeakMap<MachineCredentialStoreState, Buffer>();

const sameTokens = (a: MachineTokenFamily | undefined, b: MachineTokenFamily): boolean =>
  a !== undefined && a.accessToken === b.accessToken && a.refreshToken === b.refreshToken;

/**
 * True when `family` was renewed by this process: its refresh token was sent, whichever access token stands
 * next to it. A server that keeps the refresh token leaves only the access token to tell.
 */
const isSpent = (family: MachineTokenFamily | undefined, { spent, renewed }: RenewedFamily): boolean =>
  spent.some((sent) =>
    sent.refreshToken === renewed.refreshToken ? sameTokens(family, sent) : family?.refreshToken === sent.refreshToken,
  );

/** `credentials` as a v2 document with the family `name` replaced and the v1 compat mirror applied. */
function withFamily(credentials: MachineCredentials, name: string, family: MachineTokenFamily): MachineCredentials {
  const adopted = adoptToV2(credentials);
  return applyV1CompatMirror({ ...adopted, families: { ...adopted.families, [name]: family } });
}

/** How long {@link MachineCredentialStore.readStateAsync} may wait for PowerShell. No other codec waits. */
export interface ReadStateOptions {
  /** Ends the wait. The read then rejects with the signal's reason: it says nothing about the sign-in. */
  signal?: AbortSignal | undefined;
  /** Limit of the whole read; past it the state is `unreadable`/`timeout`. Absent: two tries of 60 s. */
  timeoutMs?: number | undefined;
}

/**
 * The shared machine credential store. Defaults to `~/.ai-game-dev/`; pass an explicit
 * `baseDirectory` for tests or for the `--project` per-project store (`<project>/.ai-game-dev/`),
 * and an explicit `codec` to override the platform-default at-rest transform (tests).
 */
export class MachineCredentialStore {
  private readonly _baseDirectory: string;
  private readonly _codec: CredentialCodec;
  private _decrypting: { file: Buffer; stop: AbortController; result: Promise<Buffer>; waiting: number } | undefined;

  constructor(baseDirectory?: string, codec: CredentialCodec = defaultCredentialCodec) {
    this._baseDirectory = baseDirectory ?? path.join(os.homedir(), MACHINE_STORE_DIR_NAME);
    this._codec = codec;
  }

  /** Absolute path of the store directory. */
  get baseDirectory(): string {
    return this._baseDirectory;
  }

  /** Absolute path of the secret credential file. */
  get credentialsPath(): string {
    return path.join(this._baseDirectory, CREDENTIALS_FILE_NAME);
  }

  /**
   * True when a credential file exists in the store. **Never a signed-in signal** (04 §1): the
   * file may be present yet unreadable (DPAPI/CLM) — use {@link readState} to decide.
   */
  get exists(): boolean {
    return fs.existsSync(this.credentialsPath);
  }

  /**
   * Encrypt (Windows) / restrict (POSIX) and write `credentials` to the store, creating the store
   * directory with owner-only permissions if needed. The persisted `version` is the DOCUMENT'S
   * OWN version, passed through ({@link documentSchemaVersion} — 04 §1; the store must never
   * force-stamp v1, which produced hybrid `{version:1, families:{…}}` documents, 06 §Rollback).
   * On a v2 (families-bearing) document the v1 compat mirror is normalized on EVERY write
   * ({@link applyV1CompatMirror}). Undefined fields are omitted (matching the C# `WhenWritingNull`
   * policy).
   *
   * This is the EXPLICIT write path (login / re-auth flows) — it intentionally can replace an
   * unreadable store. Background writers go through {@link rotate} / {@link writeFamily}, which
   * refuse to touch an unreadable store.
   *
   * The write is **atomic and corruption-safe**: the document is serialized and encrypted fully in
   * memory (any failure here throws before touching disk), then written to a unique same-directory
   * sibling temp file, fsync'd, permission-restricted, and finally `rename`d over the target. The
   * temp file is always cleaned up on failure, so an interrupted or failed write never corrupts an
   * existing good credential file.
   *
   * A codec failure throws the structured {@link MachineCredentialStoreUnwritableError} — never a
   * raw `spawnSync powershell.exe ENOENT`. That mapping mirrors {@link readState}'s `"unreadable"`
   * state and exists because this is the LOGIN-COMMIT path: an unmapped spawn error here makes a
   * successful sign-in unusable forever (see the class docblock). Because encryption completes in
   * memory first, that throw leaves an existing good credential file byte-identical.
   */
  write(credentials: MachineCredentials): void {
    // Serialize + encrypt BEFORE creating any file: a failure here must not touch the store.
    let bytes: Buffer;
    try {
      bytes = this._codec.encrypt(serialize(credentials));
    } catch (err) {
      // SECURITY: static reason only — the raw error (which can quote command lines and codec
      // output) rides on `cause`, never in a message that reaches UI/telemetry.
      throw new MachineCredentialStoreUnwritableError(CODEC_ENCRYPT_FAILURE_REASON, err);
    }

    writeFileAtomicSync(this.credentialsPath, bytes);
    unsavedRenewals.delete(this.renewalKey); // a document made from a read holds them; any other replaces the sign-in
  }

  /**
   * Pay a cold at-rest-codec start BEFORE a write that will run under the credential lock (the
   * Windows DPAPI PowerShell host — see {@link DPAPI_TIMEOUTS_MS}). Asynchronous, never throws, and
   * a no-op for any other codec or while the codec answers in this process. Best
   * effort, for `derivePluginFamily`; a login commit uses {@link prepareCodec}.
   */
  async warmUpCodec(): Promise<void> {
    if (this._codec === dpapiCredentialCodec) {
      await warmUpDpapi(dpapiTimeoutsMs.warmUp);
    }
  }

  /**
   * {@link warmUpCodec} for a login commit: throws {@link MachineCredentialStoreUnwritableError} when
   * the codec cannot run, so the commit fails here — asynchronously, with no lock held and nothing
   * asked or revoked — instead of blocking the event loop and the credential lock on a PowerShell
   * that does not answer. A no-op for any other codec or while the codec answers in this process.
   * `signal` ends the wait. The codec has not run then, so it throws as well: a caller that aborts
   * checks its own signal before it reads the error as a storage failure.
   */
  async prepareCodec(signal?: AbortSignal): Promise<void> {
    if (this._codec !== dpapiCredentialCodec) return;
    let failure = await warmUpDpapi(dpapiTimeoutsMs.warmUp, signal);
    // One more, short try: a first start that overran its budget may have paged the host in, and any
    // other error may be a passing one. A missing or a forbidden host stays so.
    if (failure && !["no_host", "refused"].includes(credentialCodecFailure(failure)) && !signal?.aborted) {
      failure = await warmUpDpapi(dpapiTimeoutsMs.call, signal);
    }
    if (failure !== undefined) throw new MachineCredentialStoreUnwritableError(CODEC_ENCRYPT_FAILURE_REASON, failure);
  }

  /**
   * Read the store into its structured state (04 §1): `ok` with the parsed document, `missing`
   * when no credential file exists (or it is empty), or `unreadable` when a file exists but
   * cannot be decrypted/parsed — DPAPI unprotect failure, the PowerShell codec blocked by
   * Constrained Language Mode, or a corrupted blob. NEVER throws for an environmental failure and
   * NEVER deletes or rewrites the file: an unreadable store stays on disk untouched until the
   * user explicitly re-authorizes.
   */
  readState(): MachineCredentialStoreState {
    const file = this.readFile();
    if (!Buffer.isBuffer(file)) return file;
    try {
      return this.unsavedState(file) ?? this.stateOf(file, this._codec.decrypt(file));
    } catch (err) {
      return undecryptable(err);
    }
  }

  /** The state of a decrypted `file`. */
  private stateOf(file: Buffer, plaintext: Buffer): MachineCredentialStoreState {
    return this.withRenewals(file, parseDocument(plaintext));
  }

  /** `state`, which was read from `file`, with the renewals of this process that the file does not hold yet. */
  private withRenewals(file: Buffer, state: MachineCredentialStoreState): MachineCredentialStoreState {
    if (state.status === "ok" && state.credentials) {
      for (const [name, entry] of Object.entries(unsavedRenewals.get(this.renewalKey)?.families ?? {})) {
        if (isSpent(effectiveFamilies(state.credentials)[name], entry)) {
          state.credentials = withFamily(state.credentials, name, { ...entry.renewed });
        }
      }
    }
    fileOfState.set(state, file);
    return state;
  }

  /** The state of `file` when it is the one an unsaved renewal is to replace: known without PowerShell. */
  private unsavedState(file: Buffer): MachineCredentialStoreState | undefined {
    const unsaved = unsavedRenewals.get(this.renewalKey);
    if (!unsaved?.file.equals(file)) return undefined;
    const state: MachineCredentialStoreState = { status: "ok", credentials: structuredClone(unsaved.credentials) };
    fileOfState.set(state, file);
    return state;
  }

  /** @internal The store directory however it was spelled (relative, through a link, in another letter case). */
  get renewalKey(): string {
    try {
      return fs.realpathSync.native(this._baseDirectory);
    } catch {
      return path.resolve(this._baseDirectory); // not created yet, or on a drive that cannot tell
    }
  }

  /** @internal True while this process holds a renewed sign-in that is not in the file. */
  get hasUnsavedRenewal(): boolean {
    return unsavedRenewals.has(this.renewalKey);
  }

  /**
   * @internal Remember a renewed `family` until a write of it succeeds, for the reads of this process and for
   * {@link saveRenewal}. Call it once per renewal, before the write, in the lock hold of the renewal; `state` is what a
   * read in that hold returned.
   */
  keepRenewal(state: MachineCredentialStoreState, name: string, family: MachineTokenFamily): void {
    if (state.status !== "ok") return;
    const file = fileOfState.get(state);
    const replaced = effectiveFamilies(state.credentials)[name];
    if (file === undefined || replaced === undefined) return;
    const families = unsavedRenewals.get(this.renewalKey)?.families ?? {};
    // Renewed again before the save: the file still holds what the first renewal sent.
    const earlier = families[name];
    const spent = earlier && sameTokens(replaced, earlier.renewed) ? [...earlier.spent, replaced] : [replaced];
    unsavedRenewals.set(this.renewalKey, {
      file,
      // Copies: the caller's document shares these objects, and changing it must not change what is saved.
      credentials: structuredClone(withFamily(state.credentials, name, family)),
      families: { ...families, [name]: { spent: structuredClone(spent), renewed: { ...family } } },
    });
  }

  /**
   * @internal One try to write the unsaved renewal. PowerShell runs before the lock is taken, for at most
   * `DPAPI_TIMEOUTS_MS.warmUp`; the hold only compares the file with the one the document was made
   * from and replaces it. A file changed meanwhile is read again: the renewal is dropped when the sign-in
   * is gone or its tokens are no longer the spent ones, else it goes into the new document. Throws when
   * nothing could be written; {@link hasUnsavedRenewal} tells the outcome.
   */
  async saveRenewal(lock: MachineCredentialLock): Promise<void> {
    const deadline = Date.now() + dpapiTimeoutsMs.warmUp;
    const timeLeft = () => Math.max(1, deadline - Date.now());
    const key = this.renewalKey;
    for (let tries = 0; tries < 3; tries++) {
      const unsaved = unsavedRenewals.get(key);
      if (unsaved === undefined) return;
      const state = await this.readStateAsync({ timeoutMs: timeLeft() });
      if (unsavedRenewals.get(key) !== unsaved) continue; // renewed again meanwhile
      if (state.status === "unreadable") throw unreadableError(state);
      if (state.status === "missing") {
        // Signed out, unless the file is only out of sight (a peer replacing it, a network home): the lock tells.
        const gone = await lock.withLock(() => {
          const now = this.readFile();
          return !Buffer.isBuffer(now) && now.status === "missing" && unsavedRenewals.delete(key);
        });
        if (gone) return;
        continue;
      }
      const { credentials } = state;
      const current = credentials ? effectiveFamilies(credentials) : {};
      const file = fileOfState.get(state);
      const wanted = Object.entries(unsaved.families).some(([name, { renewed }]) => sameTokens(current[name], renewed));
      if (!credentials || !file || !wanted) {
        unsavedRenewals.delete(key); // a newer sign-in
        return;
      }
      const bytes = await this.encryptAsync(serialize(credentials), timeLeft());
      const written = await lock.withLock(() => {
        return unsavedRenewals.get(key) === unsaved && this.replaceUnchanged(file, bytes);
      });
      if (written) return;
    }
    throw new Error("the credential file kept changing");
  }

  private async encryptAsync(plaintext: Buffer, timeoutMs: number): Promise<Buffer> {
    try {
      return this._codec === dpapiCredentialCodec
        ? await dpapiTransformAsync("Protect", plaintext, timeoutMs)
        : this._codec.encrypt(plaintext);
    } catch (err) {
      throw new MachineCredentialStoreUnwritableError(CODEC_ENCRYPT_FAILURE_REASON, err);
    }
  }

  /**
   * {@link readState} for a caller that can wait: PowerShell blocks nothing and gets more time than
   * the synchronous call's 20 s, up to `DPAPI_TIMEOUTS_MS.warmUp`, twice. For any other codec it is
   * the plain {@link readState}. Takes no lock, and a holder of the credential lock must limit it to
   * {@link dpapiCallTimeoutMs}: the default wait outlasts `LOCK_STALE_MS`.
   *
   * A file replaced or removed during the wait is read again, so an account that signed out meanwhile
   * is not returned. Concurrent reads of the same file share one PowerShell.
   *
   * `known` is what an earlier read of this store returned: a file that has not changed since is not
   * decrypted again.
   */
  async readStateAsync(options: ReadStateOptions = {}, known?: MachineCredentialStoreState): Promise<MachineCredentialStoreState> {
    if (this._codec !== dpapiCredentialCodec) return this.readState();
    const deadline = options.timeoutMs === undefined ? Infinity : Date.now() + options.timeoutMs;
    for (let retried = false; ; retried = true) {
      const file = this.readFile();
      if (!Buffer.isBuffer(file)) return file;
      const unsaved = this.unsavedState(file);
      if (unsaved) return unsaved;
      if (known?.status === "ok" && fileOfState.get(known)?.equals(file)) return this.withRenewals(file, structuredClone(known));
      let state: MachineCredentialStoreState;
      try {
        state = this.stateOf(file, await this.decryptShared(file, deadline, options.signal));
      } catch (err) {
        options.signal?.throwIfAborted();
        state = undecryptable(err);
      }
      const current = this.readFile();
      const changed = Buffer.isBuffer(current) && !current.equals(file);
      // A file that is only locked right now (an antivirus, a peer replacing it) does not void what was read.
      if (!Buffer.isBuffer(current) && current.status === "missing") return current;
      const outOfTime = deadline - Date.now() < 50; // a timer may fire a little early
      if (!(changed || readTimedOut(state)) || retried || outOfTime) return state;
    }
  }

  /** Decrypt `file`, joining a decrypt of the same bytes already under way. PowerShell is stopped once nobody waits. */
  private async decryptShared(file: Buffer, deadline: number, signal: AbortSignal | undefined): Promise<Buffer> {
    signal?.throwIfAborted();
    let shared = this._decrypting;
    if (shared === undefined || shared.stop.signal.aborted || !shared.file.equals(file)) {
      const stop = new AbortController();
      const result = dpapiTransformAsync("Unprotect", file, dpapiTimeoutsMs.warmUp, stop.signal);
      shared = this._decrypting = { file, stop, result, waiting: 0 };
    }
    shared.waiting++;
    let timer: NodeJS.Timeout | undefined, onAbort: (() => void) | undefined;
    try {
      const ended = new Promise<never>((_, reject) => {
        onAbort = () => reject(signal?.reason);
        signal?.addEventListener("abort", onAbort, { once: true });
        if (deadline !== Infinity) {
          const late = Object.assign(new Error("PowerShell did not answer in the caller's time"), { code: "ETIMEDOUT" });
          timer = setTimeout(() => reject(late), Math.min(deadline - Date.now(), 2 ** 31 - 1)); // more overflows to 1 ms
        }
      });
      return await Promise.race([shared.result, ended]);
    } finally {
      clearTimeout(timer);
      if (onAbort) signal?.removeEventListener("abort", onAbort);
      if (--shared.waiting === 0) {
        shared.stop.abort();
        if (this._decrypting === shared) this._decrypting = undefined;
      }
    }
  }

  /** Under the lock: write the encrypted document `bytes`, renewals included, unless the file is no longer `file`. */
  private replaceUnchanged(file: Buffer | undefined, bytes: Buffer): boolean {
    if (!this.fileIs(file)) return false;
    writeFileAtomicSync(this.credentialsPath, bytes);
    unsavedRenewals.delete(this.renewalKey);
    return true;
  }

  /** True while the credential file holds exactly `bytes`. */
  private fileIs(bytes: Buffer | undefined): boolean {
    const file = this.readFile();
    return bytes !== undefined && Buffer.isBuffer(file) && file.equals(bytes);
  }

  /** The bytes of the credential file, or the state of a store that has none to decrypt. */
  private readFile(): Buffer | MachineCredentialStoreState {
    try {
      if (!fs.existsSync(this.credentialsPath)) return { status: "missing" };
      const raw = fs.readFileSync(this.credentialsPath);
      return raw.length === 0 ? { status: "missing" } : raw;
    } catch (err) {
      return {
        status: "unreadable",
        reason: `reading the credential file failed: ${errorMessage(err)}`,
        cause: err,
        ...(isErrno(err, "ETIMEDOUT") ? { codecFailure: "timeout" as const } : {}), // a home on a slow network share
      };
    }
  }

  /**
   * Read and decrypt the stored credentials, or null when none are present / the file is empty.
   * Throws {@link MachineCredentialStoreUnreadableError} when the store exists but is unreadable
   * (04 §1) — callers that need the distinction without an exception use {@link readState}.
   */
  read(): MachineCredentials | null {
    const state = this.readState();
    if (state.status === "ok") {
      return state.credentials;
    }
    if (state.status === "missing") {
      return null;
    }
    throw unreadableError(state);
  }

  /**
   * Replace the plugin-plane token material (access + refresh + expiry) while preserving the
   * stored identity fields (`serverTarget` / `subject`), every other family, and any unknown
   * forward-compat fields, then persist atomically. Returns the written credentials.
   *
   * v2 semantics (04 §1): the rotation lands in the plugin-plane family — `families.plugin`,
   * falling back to `families.legacy` — and the v1 compat mirror follows it. A v1 document is
   * adopted to v2 on this write (F11.1 "first write by updated code upgrades"), its credential
   * continuing as `families.legacy`. Mirrors the C# `MachineCredentialStore.Rotate` used by the
   * proactive refresh loop.
   *
   * Fails CLOSED on an unreadable store: throws {@link MachineCredentialStoreUnreadableError}
   * without touching the file — a background refresh must never overwrite a store the user could
   * still recover (04 §1).
   */
  rotate(accessToken: string, refreshToken: string, expiresAt?: string): MachineCredentials {
    const current = this.read() ?? {};
    const adopted = adoptToV2(current);
    const families = adopted.families ?? {};
    const targetFamily: "plugin" | "legacy" = families.plugin !== undefined ? "plugin" : "legacy";
    const rotated = withFamily(adopted, targetFamily, { ...families[targetFamily], accessToken, refreshToken, expiresAt });
    this.write(rotated);
    return rotated;
  }

  /**
   * Set one token family in the store (04 §1) and persist atomically: read the current document,
   * adopt it to v2 if it is still v1 (preserving the old credential as `families.legacy` and all
   * unknown fields), replace `family`, re-apply the v1 compat mirror, write. Returns the written
   * document.
   *
   * A document has one server for all its tokens. When `options.serverTarget` is another server than the
   * stored one, the document is replaced, not merged: its other tokens would be sent to the new server.
   *
   * Fails CLOSED on an unreadable store unless `options.replaceUnreadable` is set — pass it ONLY
   * from an explicit user re-authorization flow (a fresh login owns the store; a background writer
   * never does). Even then a read that timed out is not replaced: that document is not damaged, and
   * its other families would be lost. It throws {@link MachineCredentialStoreUnwritableError}, so
   * the login can be saved again.
   *
   * `options.state` saves the second decrypt: what a read in the SAME lock hold returned. It is
   * used only while the file is still the one it was read from.
   */
  writeFamily(
    name: "agent" | "plugin" | "legacy",
    family: MachineTokenFamily,
    options: { serverTarget?: string; subject?: string; replaceUnreadable?: boolean; state?: MachineCredentialStoreState } = {},
  ): MachineCredentials {
    const state = options.state && this.fileIs(fileOfState.get(options.state)) ? options.state : this.readState();
    if (state.status === "unreadable") {
      if (options.replaceUnreadable !== true) throw unreadableError(state);
      if (readTimedOut(state)) throw new MachineCredentialStoreUnwritableError(CODEC_ENCRYPT_FAILURE_REASON, state.cause);
    }
    const { serverTarget } = options;
    const stored = state.status === "ok" ? state.credentials : {};
    const current = isOfOtherServer(stored, serverTarget) ? {} : stored;
    const document: MachineCredentials = {
      ...withFamily(current, name, family),
      ...(serverTarget !== undefined ? { serverTarget } : {}),
      ...(options.subject !== undefined ? { subject: options.subject } : {}),
    };
    this.write(document);
    return document;
  }

  /**
   * @internal {@link writeFamily} for a renewed `family`, without blocking the event loop while PowerShell encrypts, for
   * at most the 20 s of the synchronous call. Call it in the hold of `lock` in which `state` was read, after
   * {@link keepRenewal}: this process then reads the new tokens meanwhile, and a write that failed is made up for by
   * {@link saveRenewal}. Throws also when the file is no longer the one `state` was read from: saveRenewal merges the two.
   *
   * The old refresh token is spent by now, so a `process.exit` meanwhile does not lose the new one: the exit
   * waits for a synchronous save and releases the lock. It has the whole 20 s again: PowerShell starts anew. The lock is
   * refreshed first, so that it does not go stale meanwhile. The later tries of
   * {@link saveRenewal} have no such protection.
   */
  async writeRenewedFamily(
    name: "agent" | "plugin" | "legacy",
    family: MachineTokenFamily,
    state: MachineCredentialStoreState,
    lock: MachineCredentialLock,
  ): Promise<MachineCredentials> {
    if (this._codec !== dpapiCredentialCodec || state.status !== "ok") return this.writeFamily(name, family, { state });
    const file = fileOfState.get(state);
    const document = withFamily(state.credentials, name, family);
    const plaintext = serialize(document);
    const saveOnExit = (): void => {
      try {
        lock.refresh();
        this.replaceUnchanged(file, this._codec.encrypt(plaintext));
      } catch {
        // nothing is left to retry it, and the file is untouched
      }
      lock.release();
    };
    process.once("exit", saveOnExit);
    try {
      if (!this.replaceUnchanged(file, await this.encryptAsync(plaintext, dpapiCallTimeoutMs()))) {
        throw new Error("the credential file changed while the renewed sign-in was encrypted");
      }
    } finally {
      process.removeListener("exit", saveOnExit);
    }
    return document;
  }

  /** Delete the stored credentials (explicit sign-out only). No-op when none exist. */
  delete(): void {
    if (fs.existsSync(this.credentialsPath)) {
      fs.rmSync(this.credentialsPath);
    }
    unsavedRenewals.delete(this.renewalKey);
  }
}

/** The error of an `unreadable` state, with its codec failure. */
export const unreadableError = (state: UnreadableState): MachineCredentialStoreUnreadableError =>
  new MachineCredentialStoreUnreadableError(state.reason, state.cause, state.codecFailure);

/** The state of a file the codec did not decrypt. The raw error (PowerShell's text, its command line) stays on `cause`. */
function undecryptable(err: unknown): MachineCredentialStoreState {
  const codecFailure = credentialCodecFailure(err);
  return {
    status: "unreadable",
    reason:
      err instanceof PowerShellHostUnavailableError
        ? err.message
        : codecFailure === "timeout"
          ? STORED_SIGN_IN_READ_TIMEOUT_REASON
          : STORED_SIGN_IN_UNREADABLE_REASON,
    cause: err,
    codecFailure,
  };
}

/** The state a decrypted document stands for. */
function parseDocument(plaintext: Buffer): MachineCredentialStoreState {
  const json = plaintext.toString("utf-8");
  if (json.trim().length === 0) {
    return { status: "missing" };
  }
  try {
    return { status: "ok", credentials: JSON.parse(json) as MachineCredentials };
  } catch (err) {
    // SECURITY (review B1): never interpolate the parse error into the reason — V8's
    // "Unexpected token" message quotes head-of-input bytes, i.e. DECRYPTED store content
    // (potential token material), and `reason` is a UI/telemetry surface that also rides
    // MachineCredentialStoreUnreadableError.message. The raw error stays on `cause` for
    // programmatic access only.
    return { status: "unreadable", reason: STORED_SIGN_IN_UNREADABLE_REASON, cause: err };
  }
}

/** The plaintext of the credential file for `credentials`. */
function serialize(credentials: MachineCredentials): Buffer {
  const document = applyV1CompatMirror({ ...credentials, version: documentSchemaVersion(credentials) });
  return Buffer.from(JSON.stringify(document, undefinedOmittingReplacer, 2), "utf-8");
}

/** JSON replacer that omits `undefined`-valued keys (matches C# `JsonIgnoreCondition.WhenWritingNull`). */
function undefinedOmittingReplacer(_key: string, value: unknown): unknown {
  return value === undefined ? undefined : value;
}

/**
 * Environment variable that overrides which PowerShell binary the DPAPI codec shells out to.
 *
 * **Support lever, deliberately narrow.** It exists so an affected customer can be unblocked with
 * no release at all (set it, sign in again) — but it is honoured ONLY when it is an ABSOLUTE path
 * that `fs.existsSync` confirms. A bare or relative name is IGNORED and resolution continues down
 * the candidate list, because honouring one would re-introduce exactly the PATH-resolved spawn this
 * fix removes and would additionally let anything earlier on PATH answer to the name.
 *
 * Trade-off, stated plainly: the named binary is executed with the base64 **plaintext credential
 * document** in its environment. Anyone who can set this variable for the user's process can
 * therefore read the credential. That is NOT a new exposure — it is the same local-attacker model
 * the store already accepts (an attacker with that much reach can also read the DPAPI-protected
 * file and call `CryptUnprotectData` as the same user, which is the whole of CurrentUser-scope
 * DPAPI's threat model). What must never be accepted is a BARE NAME resolved through PATH, which
 * would turn a PATH entry — a much weaker thing to control — into code execution with the
 * plaintext in hand.
 */
export const DPAPI_POWERSHELL_HOST_ENV = "AIGD_DPAPI_POWERSHELL";

/** Relative path of the Windows PowerShell 5.1 host inside a `System32`/`SysWOW64` directory. */
const WINDOWS_POWERSHELL_RELATIVE_PATH = path.join("WindowsPowerShell", "v1.0", "powershell.exe");

/**
 * The ordered PowerShell host candidates the DPAPI codec will try, most-specific first:
 *
 *  1. `$AIGD_DPAPI_POWERSHELL` — only when absolute AND existing ({@link DPAPI_POWERSHELL_HOST_ENV}).
 *  2. `<SystemRoot>\System32\WindowsPowerShell\v1.0\powershell.exe` — the native host.
 *  3. `<SystemRoot>\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` — the 32-bit host, which is
 *     what a 32-bit Node process reaches under WOW64 file-system redirection, and a real fallback
 *     when System32's copy has been removed.
 *  4. `pwsh.exe` — PowerShell 7, via PATH. Verified on Windows 11 to support the identical call
 *     (`Add-Type -AssemblyName System.Security` then `ProtectedData::Protect`), producing blobs
 *     interoperable with the 5.1 host and with the C# `CryptProtectData` twin.
 *  5. `powershell.exe` — via PATH, last resort; preserves the historical behaviour exactly.
 *
 * `SystemRoot` is read from `SystemRoot`, then `windir`, then the `C:\Windows` default. Candidates
 * 2 and 3 are selected with `existsSync`; 4 and 5 are bare names that can only be tested by
 * spawning, so they are always offered and {@link dpapiTransform} discovers which one starts.
 *
 * Exported for tests (preference-order assertions) — production code goes through the cache.
 */
export function powerShellHostCandidates(): string[] {
  const candidates: string[] = [];

  const override = process.env[DPAPI_POWERSHELL_HOST_ENV]?.trim();
  if (override !== undefined && override.length > 0 && path.isAbsolute(override) && fs.existsSync(override)) {
    candidates.push(override);
  }

  const systemRoot = process.env.SystemRoot ?? process.env.windir ?? "C:\\Windows";
  for (const systemDirectory of ["System32", "SysWOW64"]) {
    const candidate = path.join(systemRoot, systemDirectory, WINDOWS_POWERSHELL_RELATIVE_PATH);
    if (fs.existsSync(candidate)) {
      candidates.push(candidate);
    }
  }

  candidates.push("pwsh.exe");
  candidates.push("powershell.exe");
  return candidates;
}

interface PowerShellHostResolution {
  /** Environment fingerprint this resolution was computed from. */
  signature: string;
  /** Ordered candidates from {@link powerShellHostCandidates}. */
  candidates: string[];
  /** The candidate last observed to actually START (not necessarily to succeed). */
  spawnable?: string;
}

let powerShellHostResolution: PowerShellHostResolution | undefined;

/**
 * Fingerprint of every environment value {@link powerShellHostCandidates} reads. Cheap (env reads
 * only, no filesystem), and it is what makes the cache SELF-INVALIDATING: change `PATH`,
 * `SystemRoot`, `windir` or the override and the next call re-probes. Without this a test that
 * warmed the cache would silently decide the next test's outcome.
 */
function powerShellHostSignature(): string {
  return JSON.stringify([
    process.env[DPAPI_POWERSHELL_HOST_ENV] ?? null,
    process.env.SystemRoot ?? null,
    process.env.windir ?? null,
    process.env.PATH ?? process.env.Path ?? null,
  ]);
}

/**
 * The cached candidate resolution for the CURRENT environment, recomputing (and re-`existsSync`ing)
 * only when the environment fingerprint changes.
 *
 * The cache is not an optimization detail: `readState()` runs on the connectivity probe, the
 * cold-connect watcher and every tool call, and each DPAPI round trip already costs 165–365 ms —
 * re-probing the filesystem on every one of those is waste we can simply not incur.
 */
function resolvePowerShellHosts(): PowerShellHostResolution {
  const signature = powerShellHostSignature();
  if (powerShellHostResolution === undefined || powerShellHostResolution.signature !== signature) {
    powerShellHostResolution = { signature, candidates: powerShellHostCandidates() };
  }
  return powerShellHostResolution;
}

/**
 * Drop the cached PowerShell host resolution. Exported for tests; the cache also invalidates itself
 * whenever the environment fingerprint changes ({@link powerShellHostSignature}), so this is a
 * belt-and-braces hook rather than the only way to force a re-resolve.
 */
export function resetPowerShellHostCache(): void {
  powerShellHostResolution = undefined;
  dpapiWarm = false;
}

/**
 * True when `err` says the child could not be STARTED at all (the binary is not where we looked),
 * as opposed to "it started and then failed" — a non-zero exit, a timeout, or a CLM refusal.
 * Only the former may advance to the next candidate: a host that ran and refused has given us a
 * real answer about DPAPI, and silently retrying a different host would mask it.
 *
 * The string-type guard matters: on a NON-ZERO EXIT Node can put the numeric exit status on
 * `code`, and a numeric `code` must never be read as a spawn failure.
 */
export function isHostStartFailure(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return typeof code === "string" && (code === "ENOENT" || code === "ENOTDIR" || code === "EACCES");
}

/**
 * Time budgets (ms) for the DPAPI PowerShell codec: `call` for every synchronous round trip and every
 * read or renewal write under the credential lock, `warmUp` for the ASYNCHRONOUS warm-up a login commit runs before it takes
 * that lock (tried once more, within the `call` budget, when that may help: `prepareCodec`). A read that can wait (`readStateAsync`) has the
 * `warmUp` budget twice.
 *
 * Why a warm-up (GlitchTip desktop #1260): a warm round trip costs 165–365 ms, but a COLD Windows
 * PowerShell 5.1 start — first launch after boot, an old laptop on a spinning disk, Defender
 * scanning the .NET assemblies `Add-Type` loads — was measured in the field to overrun the whole
 * 20 s budget. On the login commit that surfaced as `MachineCredentialStoreUnwritableError`
 * (`spawnSync … powershell.exe ETIMEDOUT`) right after the user APPROVED the sign-in.
 *
 * Why not simply retry the sync call with a longer budget: (1) the call is synchronous, so a retry
 * blocks the event loop — unacceptable on `readState()`, which runs on the connectivity probe and
 * every tool call; and (2) the write runs INSIDE the credential lock, whose ordering contract
 * (`credential-lock.ts`: readState + Protect + HTTP < `LOCK_STALE_MS` = 60 s) a 20 s + 60 s write
 * would break, letting another process take the lock over mid-write. The warm-up pays the cold
 * start ASYNCHRONOUSLY and OUTSIDE the lock, so every in-lock call keeps its single 20 s budget.
 */
const DPAPI_TIMEOUTS_MS = { call: 20_000, warmUp: 60_000 };

let dpapiTimeoutsMs = DPAPI_TIMEOUTS_MS;

/**
 * @internal Shrink the DPAPI budgets — for this package's own tests only (a real-spawn test cannot
 * wait 20 s for a timeout); deliberately NOT exported from the package index. `undefined` restores.
 */
export function setDpapiTimeoutsForTests(timeoutsMs: typeof DPAPI_TIMEOUTS_MS | undefined): void {
  dpapiTimeoutsMs = timeoutsMs ?? DPAPI_TIMEOUTS_MS;
}

/** @internal The budget of one synchronous codec call, and of one read or renewal write under the credential lock. */
export const dpapiCallTimeoutMs = (): number => dpapiTimeoutsMs.call;

/**
 * True while the last DPAPI round trips of this process were answered in time: the host and its assemblies
 * are then paged in, and a warm-up would only cost a spawn. A synchronous call that times out clears it.
 */
let dpapiWarm = false;

/** The PowerShell argv + env for one DPAPI round trip. Input/output travel base64 via env. */
function dpapiInvocation(action: "Protect" | "Unprotect", input: Buffer): { args: string[]; env: NodeJS.ProcessEnv } {
  const script =
    "$ErrorActionPreference='Stop';" +
    "Add-Type -AssemblyName System.Security;" +
    "$in=[Convert]::FromBase64String($env:AIGD_DPAPI_IN);" +
    `$out=[System.Security.Cryptography.ProtectedData]::${action}($in,$null,[System.Security.Cryptography.DataProtectionScope]::CurrentUser);` +
    "[Convert]::ToBase64String($out)";
  return {
    args: ["-NoProfile", "-NonInteractive", "-Command", script],
    env: { ...process.env, AIGD_DPAPI_IN: input.toString("base64") },
  };
}

/**
 * The PowerShell hosts to try for a one-off script, the one last seen to start first (the same
 * cached, self-invalidating resolution the DPAPI codec uses). Advance past a host only when
 * {@link isHostStartFailure} says it could not start.
 */
export function powerShellHostsInOrder(): string[] {
  return orderedHosts(resolvePowerShellHosts());
}

/** Hosts in try-order: the known-startable one first (it may have been uninstalled since). */
function orderedHosts(resolution: PowerShellHostResolution): string[] {
  return resolution.spawnable === undefined
    ? resolution.candidates
    : [resolution.spawnable, ...resolution.candidates.filter((c) => c !== resolution.spawnable)];
}

/**
 * Pay a cold PowerShell start ASYNCHRONOUSLY (a throwaway `Protect` of one byte within `timeoutMs`),
 * so the synchronous codec calls that follow — inside the credential lock — run warm. Never throws
 * and never blocks the event loop; a no-op while the codec answers in this process. Returns
 * what went wrong, `undefined` when the codec works.
 */
async function warmUpDpapi(timeoutMs: number, signal?: AbortSignal): Promise<Error | undefined> {
  if (dpapiWarm) return undefined;
  return dpapiTransformAsync("Protect", Buffer.from([0]), timeoutMs, signal).then(() => undefined, (err: Error) => err);
}

/** The PowerShell processes that asynchronous calls wait for. */
const waitedFor = new Set<ChildProcess>();

/** On `process.exit`: Node would leave them running, with the document in their environment. */
const stopWaitedFor = (): void => {
  for (const child of waitedFor) child.kill();
};

/** {@link dpapiTransform} without blocking the event loop, with the caller's own time budget. */
async function dpapiTransformAsync(
  action: "Protect" | "Unprotect",
  input: Buffer,
  timeoutMs: number,
  signal?: AbortSignal,
): Promise<Buffer> {
  const { args, env } = dpapiInvocation(action, input);
  const resolution = resolvePowerShellHosts();
  const hosts = orderedHosts(resolution);
  for (const host of hosts) {
    let output: string;
    try {
      // Node throws some spawn errors (EPERM, UNKNOWN: a policy or an antivirus) instead of reporting them:
      // inside the promise's executor a throw rejects it.
      output = await new Promise<string>((resolve, reject) => {
        const child = execFile(host, args, { env, timeout: timeoutMs, windowsHide: true, signal }, (error, stdout, stderr) => {
          waitedFor.delete(child);
          if (error) reject(Object.assign(error, { stderr }));
          else resolve(stdout.trim());
        });
        child.stdin?.end(); // as the synchronous call: no input to wait for
        if (waitedFor.size === 0) {
          process.removeListener("exit", stopWaitedFor);
          process.once("exit", stopWaitedFor);
        }
        waitedFor.add(child);
      });
    } catch (err) {
      if (isHostStartFailure(err)) continue;
      // It stopped answering in time: the next login commit waits for it asynchronously again.
      if (credentialCodecFailure(err) === "timeout") dpapiWarm = false;
      throw err;
    }
    if (output === "") throw noDpapiOutput();
    resolution.spawnable = host;
    dpapiWarm = true;
    return Buffer.from(output, "base64");
  }
  throw hostUnavailable(hosts);
}

/**
 * Neither direction ever yields nothing: written, an empty blob would read back as "no stored sign-in", and
 * a read that returned nothing would pass for one.
 */
const noDpapiOutput = (): Error => new Error("PowerShell exited without returning the document");

const hostUnavailable = (tried: readonly string[]): PowerShellHostUnavailableError =>
  new PowerShellHostUnavailableError(
    `no PowerShell host could be started for the DPAPI codec (tried: ${tried.join(", ")}). ` +
      "Add %SystemRoot%\\System32\\WindowsPowerShell\\v1.0 to PATH, or set " +
      `${DPAPI_POWERSHELL_HOST_ENV} to the absolute path of powershell.exe (or pwsh.exe).`,
  );

/**
 * Run a Windows DPAPI Protect/Unprotect round trip through PowerShell's
 * `System.Security.Cryptography.ProtectedData` (CurrentUser scope, no entropy) — interoperable with
 * the C# store's `CryptProtectData`/`CryptUnprotectData`. Input and output are passed as base64
 * through an environment variable so the plaintext never lands in argv or the process table. Only
 * ever invoked on Windows.
 *
 * The host is resolved by ABSOLUTE PATH first ({@link powerShellHostCandidates}), never by a bare
 * `"powershell.exe"` alone: a machine whose PATH has lost
 * `%SystemRoot%\System32\WindowsPowerShell\v1.0` (edited/truncated PATH, hardened or "debloated"
 * Windows) otherwise fails the spawn with `Error: spawnSync powershell.exe ENOENT` — which, on the
 * `write()` login-commit path, made a paying customer's desktop app unusable after every otherwise
 * successful sign-in.
 *
 * Under WDAC/AppLocker **Constrained Language Mode** the `Add-Type` call (and any .NET method
 * invocation) is blocked, so PowerShell exits non-zero and `execFileSync` throws. That is NOT a
 * start failure, so it is re-thrown immediately instead of walking to the next candidate; the store
 * maps it to the structured `"unreadable"` (read) / `"unwritable"` (write) outcome (04 §1/§4).
 */
function dpapiTransform(action: "Protect" | "Unprotect", input: Buffer): Buffer {
  const { args, env } = dpapiInvocation(action, input);
  const resolution = resolvePowerShellHosts();
  const attempts = orderedHosts(resolution);

  for (const host of attempts) {
    let stdout: string;
    try {
      stdout = execFileSync(host, args, {
        encoding: "utf-8",
        env,
        // Capture stderr instead of inheriting it (execFileSync's default): a refused blob would
        // otherwise print PowerShell's raw exception into the CLI's own stderr.
        stdio: ["ignore", "pipe", "pipe"],
        timeout: dpapiTimeoutsMs.call,
        windowsHide: true,
      });
    } catch (err) {
      if (isHostStartFailure(err)) {
        if (resolution.spawnable === host) {
          resolution.spawnable = undefined;
        }
        continue;
      }
      // The host STARTED — this is a real DPAPI/CLM/timeout failure, not a wrong-host failure.
      resolution.spawnable = host;
      // It stopped answering in time: the next login commit waits for it asynchronously again.
      if (credentialCodecFailure(err) === "timeout") dpapiWarm = false;
      throw err;
    }
    resolution.spawnable = host;
    if (stdout.trim() === "") throw noDpapiOutput();
    dpapiWarm = true;
    return Buffer.from(stdout.trim(), "base64");
  }

  throw hostUnavailable(attempts);
}
