import { CredentialLockBusyError, MachineCredentialLock } from "./credential-lock.js";
import { PersistedDeadFamilyMemo } from "./dead-family-memo.js";
import { engineAdapters } from "./engine-adapter.js";
import { inTurn } from "./lock-turns.js";
import {
  MachineCredentialStoreUnreadableError,
  dpapiCallTimeoutMs,
  effectiveFamilies,
  readTimedOut,
  unreadableError,
  type CredentialCodecFailure,
  type MachineCredentials,
  type MachineCredentialStore,
  type MachineCredentialStoreState,
  type MachineTokenFamily,
  type ReadStateOptions,
} from "./machine-credentials.js";
import { errorMessage } from "./network-error.js";
import { sleep } from "./process.js";
import {
  isClientIdMismatch,
  type TokenRefresher,
  type TokenRefreshResult,
} from "./token-refresher.js";

/**
 * `MachineCredentialProvider` — **the single TypeScript entry point for machine-credential access
 * and refresh** (unified-machine-auth 02/04). The three engine CLIs (d2/e2/f2, W2) and the desktop
 * App (W3) consume credentials EXCLUSIVELY through this class; nothing else re-implements refresh.
 * It owns the family-aware machine store view, the cross-process lock, and the 04 §3 refresh rules:
 *
 *  1. **Proactive** refresh inside the expiry skew (60 s) via {@link getAccessToken}; **reactive**
 *     refresh on a server 401 via {@link refresh}. Both run the 04 §2 critical section under the
 *     {@link MachineCredentialLock}: acquire → **re-read the store** (double-checked — a peer that
 *     already refreshed is adopted without a network call) → refresh (≤15 s) → write → release.
 *     Overlapping calls that need a refresh run one after another, in the order they came
 *     ({@link inTurn}); one that waited takes over what the call before it got:
 *     the new token, or the failure. A {@link refresh} that comes after such a renewal has ended
 *     takes it over too, when its caller names the token the server rejected
 *     ({@link CredentialRefreshOptions.rejectedAccessToken}).
 *  2. The refresh request presents the **family's stored `clientId`** (04 §1/D8). The component
 *     default (`defaultClientId` option) is used ONLY when the family stores none — the
 *     `families.legacy` case (§3.7, status-quo behavior) — never over a stored id.
 *  3. `scope`/`resource` are omitted entirely (P0-3; enforced by the {@link TokenRefresher} seam,
 *     which does not even carry them).
 *  4. A rotation response missing `refresh_token` keeps the previous one.
 *  5. `invalid_grant` → the lock is released and the store re-read once more (a racer may have won
 *     legitimately — its rotation is adopted); if the family is genuinely dead: the provider marks
 *     it signed-out, emits ONE structured telemetry event ({@link CredentialTelemetryEvent}),
 *     never deletes the store or any other family, and never loops. The verdict is also persisted
 *     as a hash-only sidecar ({@link PersistedDeadFamilyMemo}, shared with MCP-Plugin-dotnet) so
 *     the next CLI process does not re-present the dead token either.
 *  6. Rate discipline: at most one network refresh attempt per family per skew window per
 *     provider (one provider per CLI process). A TRANSIENT failure (network error, timeout, 5xx)
 *     is retried once promptly and then only held back for {@link TRANSIENT_REFRESH_COOLDOWN_MS}.
 *     A request the caller aborted is transient too; its prompt retry is left to a call that waited for it:
 *     the server may have rotated the token and lost the response, and the retry of the same
 *     token is absorbed only inside its short rotation grace window — holding it back for the
 *     whole skew window turned a lost response into a family revoke ("reuse detected").
 *  7. `families.legacy` refreshes with the component-default `clientId` and, on success, is
 *     written back as a v2 document's `families.legacy` (+ the v1 mirror while it is the sole
 *     plugin-plane credential) — F11.1 adoption under the lock. Its mint client is unknown by
 *     definition (an old engine plugin that predates `families` collapses the store to pure v1,
 *     dropping the plugin family's `clientId`), so when the server answers `client_id does not
 *     match the refresh token` — a check it makes on a live token, writing nothing — the provider
 *     presents the other first-party client ids ({@link FIRST_PARTY_REFRESH_CLIENT_IDS}) and
 *     stamps the one that worked onto the family. A family with a STORED `clientId` is never
 *     re-tried with another id.
 *  8. A rotation that could not be written (PowerShell did not answer) is never lost silently: every
 *     store and provider of this process reads the rotated family instead of the spent one in the
 *     file, and it is saved again outside the lock ({@link MachineCredentialStore.saveRenewal}).
 *
 * Failure honesty (04 §1 / c1 review A3): a store that turns **unreadable** during refresh is
 * busy/transient — the provider NEVER overwrites or deletes it; only an explicit re-auth flow
 * (login-commit.ts) may replace it. Lock-budget exhaustion surfaces as
 * {@link CredentialLockBusyError} ("busy — retry"), never as a lock-free refresh (D9) and never
 * as a spurious "sign in again".
 */

/**
 * Raised when the CLI has no usable credential and the user must sign in again — an expired/revoked
 * refresh family, a missing credential, or an unrecoverable refresh failure. Adapters translate this
 * into the user-facing `login required` message.
 */
export class LoginRequiredError extends Error {
  /** Why the saved sign-in could not be decrypted, when that is the cause: safe to report. Never `timeout`. */
  readonly codecFailure?: CredentialCodecFailure;

  constructor(reason?: string, codecFailure?: CredentialCodecFailure) {
    super(reason && reason.trim() ? `login required: ${reason}` : "login required");
    this.name = "LoginRequiredError";
    if (codecFailure !== undefined) this.codecFailure = codecFailure;
  }
}

/** Default proactive-refresh skew: refresh once the token is within 60s of expiry. */
export const DEFAULT_REFRESH_SKEW_MS = 60_000;

/**
 * After a transient refresh failure (and its one prompt in-call retry), the next attempt for that
 * family is allowed after this long — well inside the server's rotation grace window, so a retry
 * of a token whose rotation response was lost is absorbed instead of revoking the family.
 */
export const TRANSIENT_REFRESH_COOLDOWN_MS = 5_000;

/** Delay before the one in-call retry of a transient refresh failure. */
export const DEFAULT_TRANSIENT_RETRY_DELAY_MS = 1_000;

/** The synthetic client id the enroll redeem mints plugin credentials under. */
const ENROLL_CLIENT_ID = "agd_enroll";

/**
 * The first-party OAuth client ids a family with NO stored `clientId` may have been minted under
 * (rule 7): every engine adapter's plugin and CLI ids, the enroll redeem's synthetic
 * `agd_enroll`, and the App.
 */
export const FIRST_PARTY_REFRESH_CLIENT_IDS: readonly string[] = [
  ...Object.values(engineAdapters).flatMap((adapter) =>
    adapter.pluginClientId ? [adapter.pluginClientId, adapter.clientId] : [adapter.clientId],
  ),
  ENROLL_CLIENT_ID,
  "ai-game-dev-app",
];

/**
 * Wall-clock budget for the rule-7 client-id fallback inside one lock hold: no further candidate
 * is presented once this much time has passed, so the hold stays below `LOCK_STALE_MS` even when
 * the last request runs to `REFRESH_HTTP_TIMEOUT`.
 */
const CLIENT_ID_FALLBACK_BUDGET_MS = 20_000;

/**
 * Which credential a caller needs — resolved to a concrete store family by the provider:
 *
 *  - `"agent"` — the `families.agent` credential ONLY (`scope=mcp:agent`, `aud` = the `/mcp`
 *    resource). The desktop App's plane.
 *  - `"plugin"` (the default) — **the engine CLI's credential for the MCP server's HTTP API**:
 *    `/api/tools/*`, `/api/system-tools/*`, and the streamable `/mcp` endpoint. Resolves
 *    `families.agent` FIRST, then `families.plugin`, then `families.legacy`.
 *
 *    Why agent-first: the MCP server authorizes every HTTP route on its AGENT plane, which
 *    requires `aud` = its canonical `/mcp` resource and refuses the hub audience `urn:agd:hub`
 *    outright (MCP-Plugin-dotnet `AccessTokenValidator.AudienceEntryAccepted`). The
 *    exchange-derived `families.plugin` credential always carries `aud=urn:agd:hub`
 *    (AI-Game-Dev-Server `mint_plugin_tokens_for_sub`), so presenting it to `/api/tools/*` is
 *    a guaranteed `401 invalid_token` — which is what every Cloud-mode `run-tool` did while this
 *    plane resolved `plugin → legacy`. The engine CLIs shipped passing `"plugin"` for exactly
 *    those HTTP calls, so the fix lives in this resolution rather than in each consumer. A store
 *    with no agent family (a `--tools-only` login, an enroll-minted or adopted v1 credential)
 *    still falls back to the plugin-plane families, unchanged.
 *  - `"hub"` — the plugin-plane credential proper (`families.plugin`, then `families.legacy`):
 *    for a caller that connects to the SignalR hub (`/hub/mcp-server`, validated on the PLUGIN
 *    plane). No TypeScript consumer does today; the engine plugins read the store themselves.
 */
export type CredentialPlane = "agent" | "plugin" | "hub";

/** A concrete store family a refresh operates on (see {@link CredentialPlane} for the resolution). */
export type CredentialFamilyName = "agent" | "plugin" | "legacy";

/**
 * Structured telemetry event (04 §3 rule 5). Carries NO token material. Exactly one
 * `family-dead` event is emitted per family death per provider.
 */
export interface CredentialTelemetryEvent {
  type: "family-dead";
  family: CredentialFamilyName;
  /** The server error that killed the family (e.g. `invalid_grant`). Never token material. */
  reason: string;
  /** The server's `error_description`, when it sent one (e.g. `refresh token has expired`). */
  description?: string;
}

export interface MachineCredentialProviderOptions {
  /** Proactive-refresh skew (ms); defaults to {@link DEFAULT_REFRESH_SKEW_MS}. */
  refreshSkewMs?: number;
  /** Injectable clock (ms since epoch); defaults to `Date.now`. For deterministic expiry tests. */
  clock?: () => number;
  /** Optional structured warning sink (never receives token material). */
  onWarning?: (message: string) => void;
  /**
   * The cross-process store lock (04 §2). Defaults to a {@link MachineCredentialLock} on the
   * store's own directory — pass one only to share an instance or to tune TEST-ONLY timings.
   */
  lock?: MachineCredentialLock;
  /**
   * The component's own OAuth client id (`unity-mcp-cli` / `unreal-mcp-cli` / `godot-cli` / the
   * App's DCR id). Used ONLY for families that store no `clientId` — `families.legacy` (§3.7) and
   * transitional enroll-minted plugin families from servers that predate a6. A **stored**
   * `clientId` always wins (04 §3 rule 2); this is never presented over one.
   */
  defaultClientId?: string;
  /** Structured telemetry sink (04 §3 rule 5); defaults to a no-op. Never receives token material. */
  onTelemetry?: (event: CredentialTelemetryEvent) => void;
  /**
   * Client ids presented (in order, after `defaultClientId`) when a family that stores NO
   * `clientId` is refused with `client_id does not match the refresh token` (rule 7). Defaults to
   * {@link FIRST_PARTY_REFRESH_CLIENT_IDS}, the default id's sibling plugin first. `[]` disables.
   */
  fallbackClientIds?: readonly string[];
  /** Delay before the in-call retry of a transient failure; defaults to {@link DEFAULT_TRANSIENT_RETRY_DELAY_MS}. */
  transientRetryDelayMs?: number;
  /**
   * Persist dead-family verdicts as the hash-only sidecar next to the store (rule 5); defaults to
   * `true`. Pass `false` only for an in-memory/test store.
   */
  persistDeadFamilyMemo?: boolean;
}

/** Options of {@link MachineCredentialProvider.getAccessToken}; {@link MachineCredentialProvider.refresh} takes one more. */
export interface CredentialCallOptions {
  family?: CredentialPlane;
  /** Ends the wait for the saved sign-in, for an earlier call of this provider and for the refresh request. */
  signal?: AbortSignal;
  /**
   * Limit for reading the saved sign-in ({@link ReadStateOptions.timeoutMs}), all reads of the call together: the
   * first one, and those of a refresh when another process replaced the file meanwhile. Past it the call fails with
   * the timeout error. A refresh already sent is never cut short, and the wait for the lock or for an earlier
   * call of this provider is not counted.
   */
  readTimeoutMs?: number;
}

/** Options of {@link MachineCredentialProvider.refresh}. */
export interface CredentialRefreshOptions extends CredentialCallOptions {
  /**
   * The access token the server answered with a 401. When another one is saved by now that is not about to expire,
   * the call returns it instead of renewing it again. Without this the call cannot tell "already renewed" from
   * "the new one was rejected too", so a call that comes after a renewal meets the limit of rule 6.
   */
  rejectedAccessToken?: string;
}

/**
 * A renewed sign-in that could not be written is saved again at once, then after these delays. Only the
 * a try under way keeps a finished process alive (while its PowerShell runs, at most 60 s): the timers do
 * not, they are for a process that stays, such as the App. After the last one the next renewal saves.
 */
const SAVE_RETRY_DELAYS_MS: readonly number[] = [60_000, 5 * 60_000, 15 * 60_000];

interface PendingSave {
  /** The delays before the tries that are left. */
  delays: readonly number[];
  running?: Promise<void> | undefined;
  timer?: NodeJS.Timeout;
}

/** The save under way or waiting for its timer, by store directory: one for all providers of the process. */
const pendingSaves = new Map<string, PendingSave>();

/** Start saving the store's unsaved renewal, or join the try under way. Resolves after that try; never rejects. */
function saveRenewal(
  store: MachineCredentialStore,
  onWarning: (message: string) => void,
  delays: readonly number[] = SAVE_RETRY_DELAYS_MS,
): Promise<void> {
  const key = store.renewalKey;
  const pending = pendingSaves.get(key);
  if (pending?.running) {
    pending.delays = delays; // the try under way takes in the newer renewal, which has all its tries left
    return pending.running;
  }
  clearTimeout(pending?.timer);
  const save: PendingSave = { delays };
  pendingSaves.set(key, save);
  save.running = (async () => {
    let failure: unknown;
    try {
      // Its own lock object: the provider's may be held by the next refresh, and it is not reentrant.
      await store.saveRenewal(new MachineCredentialLock(store.baseDirectory, { onWarning }));
    } catch (err) {
      failure = err;
    }
    save.running = undefined;
    const [delay, ...rest] = save.delays;
    if (store.hasUnsavedRenewal && delay !== undefined) {
      save.timer = setTimeout(() => void saveRenewal(store, onWarning, rest), delay).unref();
      return;
    }
    pendingSaves.delete(key);
    if (store.hasUnsavedRenewal) {
      try {
        onWarning(`Saving the renewed credential failed for good (${errorMessage(failure)}); it is kept in memory only.`);
      } catch {
        // a sink that throws: nobody may be waiting for this promise
      }
    }
  })();
  return save.running;
}

/** The reads of the saved sign-in within one call: they share its time limit, and a file that has not changed is decrypted once. */
class SignInReads {
  private _known: MachineCredentialStoreState | undefined;
  private _timeLeftMs: number;

  constructor(
    private readonly _store: MachineCredentialStore,
    readonly signal: AbortSignal | undefined,
    timeoutMs: number | undefined,
  ) {
    this._timeLeftMs = timeoutMs ?? Infinity;
  }

  /** `limitMs` is the limit of this read alone. Rejects as {@link MachineCredentialStore.readStateAsync} does. */
  async read(limitMs = Infinity): Promise<MachineCredentialStoreState> {
    const limit = Math.max(0, Math.min(limitMs, this._timeLeftMs));
    const startedAt = Date.now();
    try {
      return (this._known = await this._store.readStateAsync({ signal: this.signal, timeoutMs: limit }, this._known));
    } finally {
      this._timeLeftMs -= Date.now() - startedAt;
    }
  }
}

/** Internal outcome of one family-refresh attempt. */
type RefreshOutcome =
  | { kind: "refreshed"; family: MachineTokenFamily; document: MachineCredentials }
  | { kind: "adopted"; family: MachineTokenFamily; document: MachineCredentials }
  | {
      kind: "invalid-grant";
      reason: string;
      description?: string;
      presentedRefreshToken: string;
    }
  | { kind: "dead"; reason: string }
  | { kind: "busy"; error: CredentialLockBusyError }
  | { kind: "unreadable"; error: MachineCredentialStoreUnreadableError }
  | { kind: "failed"; reason: string; transient?: boolean };

/**
 * How the last refresh of a family failed, or (`busy`, for all families) the last wait for the lock, and when that
 * call ended: a call that waited for it meanwhile fails the same way. The `_lastAttempt` of a provider does not do
 * for that: it counts from the start of a request, so after a timeout it holds back nothing. By lock object, like
 * the turns: providers that share one wait for each other.
 */
type LastFailures = Map<
  CredentialFamilyName | "busy",
  { endedAt: number; refreshToken: string | undefined; outcome: RefreshOutcome }
>;
const lastFailuresByLock = new WeakMap<object, LastFailures>();

const STORE_READ_FAILED: RefreshOutcome = { kind: "failed", reason: "reading the machine credential store failed" };

export class MachineCredentialProvider {
  private readonly _store: MachineCredentialStore;
  private readonly _refresher: TokenRefresher;
  private readonly _skewMs: number;
  private readonly _clock: () => number;
  private readonly _onWarning: (message: string) => void;
  private readonly _lock: MachineCredentialLock;
  private readonly _defaultClientId: string | undefined;
  private readonly _onTelemetry: (event: CredentialTelemetryEvent) => void;
  private readonly _fallbackClientIds: readonly string[];
  private readonly _transientRetryDelayMs: number;
  private readonly _persistedMemo: PersistedDeadFamilyMemo | undefined;

  /** Rate discipline (04 §3 rule 6): last network attempt per family, whether it was transient, and whether its caller aborted. */
  private readonly _lastAttempt = new Map<CredentialFamilyName, { at: number; transient: boolean; aborted?: boolean }>();
  /** Families this process observed dying (rule 5): family → {reason, the dead refresh token}. */
  private readonly _deadFamilies = new Map<
    CredentialFamilyName,
    { reason: string; refreshToken: string | undefined }
  >();
  /**
   * Rule 7 + transient: the client id whose presentation of `refreshToken` failed transiently. The
   * server may have rotated under that id and lost the response; the next presentation of the
   * same token must use that id FIRST — re-presenting a rotated token under another id misses the
   * server's same-client grace window and revokes the whole family ("reuse detected").
   */
  private readonly _transientClientIds = new Map<
    CredentialFamilyName,
    { refreshToken: string; clientId: string }
  >();
  private _lastFailureReason: string | undefined;

  constructor(
    store: MachineCredentialStore,
    refresher: TokenRefresher,
    options: MachineCredentialProviderOptions = {},
  ) {
    this._store = store;
    this._refresher = refresher;
    this._skewMs = options.refreshSkewMs ?? DEFAULT_REFRESH_SKEW_MS;
    this._clock = options.clock ?? Date.now;
    this._onWarning = options.onWarning ?? (() => {});
    this._lock =
      options.lock ??
      new MachineCredentialLock(store.baseDirectory, { onWarning: this._onWarning });
    this._defaultClientId = options.defaultClientId;
    this._onTelemetry = options.onTelemetry ?? (() => {});
    this._fallbackClientIds = orderFallbackClientIds(
      options.fallbackClientIds ?? FIRST_PARTY_REFRESH_CLIENT_IDS,
      options.defaultClientId,
    );
    this._transientRetryDelayMs = options.transientRetryDelayMs ?? DEFAULT_TRANSIENT_RETRY_DELAY_MS;
    this._persistedMemo =
      options.persistDeadFamilyMemo === false ? undefined : new PersistedDeadFamilyMemo(store.baseDirectory);
  }

  /** The underlying store (for callers that need identity fields / sign-out). */
  get store(): MachineCredentialStore {
    return this._store;
  }

  /** The cross-process lock guarding this provider's store writes (04 §2). */
  get lock(): MachineCredentialLock {
    return this._lock;
  }

  /**
   * True when a usable (access-token-bearing) credential is present on disk for `plane`
   * (default `plugin` — see {@link CredentialPlane} for how each plane resolves to a family).
   * Never throws — an unreadable store reads as signed-out here (04 §1: surface "sign in
   * required"). So `false` is not "signed out" when PowerShell did not answer in time: a surface that
   * shows the sign-in state asks {@link MachineCredentialStore.readStateAsync} instead.
   */
  isSignedIn(plane: CredentialPlane = "plugin"): boolean {
    const current = this.safeRead();
    if (!current) return false;
    return this.resolvePlane(current, plane)?.family.accessToken != null;
  }

  /**
   * Return a valid access token for `options.family` (default `plugin` — the engine CLI's
   * MCP-server HTTP credential, resolved agent → plugin → legacy; see {@link CredentialPlane}),
   * proactively refreshing under the lock when it is within the skew window of expiry. The
   * refresh operates on the family that SERVED the request, presenting that family's stored
   * `clientId`.
   *
   * Throws {@link LoginRequiredError} when signed out or when the token is expired and the family
   * is dead / the refresh failed; {@link CredentialLockBusyError} when the token is expired and
   * the lock stayed contended (retry later — NOT a sign-in problem); and
   * {@link MachineCredentialStoreUnreadableError} when the token is expired and the store turned
   * unreadable under the lock, or when a read timed out (`codecFailure: "timeout"`: retry later
   * — NOT a sign-in problem either). The file is never touched. Every read waits for
   * PowerShell without blocking ({@link MachineCredentialStore.readStateAsync}); `signal` ends the wait,
   * and the call then rejects with the signal's reason. It also ends the wait for an earlier call of this
   * provider, and the refresh request.
   * A refresh failure while the current token is still valid returns the current token, also when
   * `signal` ended the request.
   */
  async getAccessToken(
    options: CredentialCallOptions = {},
  ): Promise<string> {
    return (await this.getCredentials(options)).accessToken;
  }

  /**
   * {@link getAccessToken} for a caller that must know whose token it is: the machine-store document the token
   * comes from (its `subject` and `serverTarget`), with the top level as {@link refresh} returns it.
   */
  async getCredentials(
    options: CredentialCallOptions = {},
  ): Promise<MachineCredentials & { accessToken: string }> {
    const plane = options.family ?? "plugin";
    const reads = new SignInReads(this._store, options.signal, options.readTimeoutMs);
    const current = await this.readOrThrowLoginRequired(reads);
    const resolved = current === null ? null : this.resolvePlane(current, plane);
    if (!current || !resolved?.family.accessToken) {
      throw new LoginRequiredError("not signed in");
    }
    const served = (document: MachineCredentials, family: MachineTokenFamily, accessToken: string) => ({
      ...this.servedDocument(document, family),
      accessToken,
    });

    if (!this.shouldRefresh(resolved.family)) {
      return served(current, resolved.family, resolved.family.accessToken);
    }

    // The in-call transient retry only when the caller cannot proceed without a new token — a
    // still-valid token is returned at once and the next call retries after the short cooldown.
    const outcome = await this.refreshInTurn(plane, resolved, reads, (family) => this.isExpired(family));
    if ((outcome.kind === "refreshed" || outcome.kind === "adopted") && outcome.family.accessToken) {
      return served(outcome.document, outcome.family, outcome.family.accessToken);
    }

    // Refresh did not produce a token. A still-valid current token must not break the command
    // (transient hiccup, busy lock, or even a just-declared-dead family whose access token has
    // seconds left — the hub will 401 it if it was revoked, landing in the reactive path).
    if (!this.isExpired(resolved.family)) {
      return served(current, resolved.family, resolved.family.accessToken);
    }
    throw this.failureToError(outcome, options.signal);
  }

  /**
   * Reactively refresh now (driven by a server 401) for `options.family` (default `plugin`),
   * refreshing the SAME family {@link getAccessToken} resolves for that plane — the one whose
   * token the server just rejected — with that family's stored `clientId`.
   *
   * Returns the machine-store document holding the rotated family on success. Its top-level
   * `accessToken`/`refreshToken`/`expiresAt` are those of the family that was refreshed — for a
   * plugin/legacy family that is exactly the on-disk v1 compat mirror, for the agent family it is
   * a view (the on-disk mirror keeps following the plugin plane). This holds even when the
   * rotation could NOT be persisted: the top level then carries the in-memory rotated token,
   * never the stale token still on disk. Throws
   * {@link LoginRequiredError} when refresh is impossible or the family is dead (expiry /
   * family-revoke), {@link CredentialLockBusyError} on a contended lock (retry later), and
   * {@link MachineCredentialStoreUnreadableError} on an unreadable store or, as {@link getAccessToken},
   * a read that timed out. `signal` works as there.
   *
   * With `rejectedAccessToken`, a different token that is already saved is returned without a request, also when
   * its family has no refresh token. One about to expire is renewed first. When a renewal fails for any reason but
   * an abort (a dead family or a busy lock too), the different token saved by then is returned, or the one read
   * first when the store cannot be read any more. An expired one never is.
   */
  async refresh(
    options: CredentialRefreshOptions = {},
  ): Promise<MachineCredentials> {
    const plane = options.family ?? "plugin";
    const reads = new SignInReads(this._store, options.signal, options.readTimeoutMs);
    const current = await this.readOrThrowLoginRequired(reads);
    const resolved = current === null ? null : this.resolvePlane(current, plane);
    if (!current || !resolved) throw new LoginRequiredError("no refresh token");

    const rejected = options.rejectedAccessToken;
    const alreadyRenewed = (family: MachineTokenFamily) => !!rejected && this.hasOtherLiveToken(family, rejected);
    const renewable = !!resolved.family.refreshToken;
    if (alreadyRenewed(resolved.family) && (!renewable || !this.shouldRefresh(resolved.family))) {
      options.signal?.throwIfAborted();
      return this.servedDocument(current, resolved.family);
    }
    if (!renewable) throw new LoginRequiredError("no refresh token");

    const outcome = await this.refreshInTurn(plane, resolved, reads, (family) => !alreadyRenewed(family));
    if (outcome.kind === "refreshed" || outcome.kind === "adopted") {
      return this.servedDocument(outcome.document, outcome.family);
    }
    // As in getAccessToken, a token that still works is better than an error; but an aborted refresh() rejects.
    if (rejected && !options.signal?.aborted) {
      // Read again (an unchanged file costs nothing): another process may have renewed it meanwhile, or the user
      // signed out or in as another one.
      const state = await this.readAgain(reads);
      // Not readable now: go by what this call read first.
      const latest = state === null || state.status === "unreadable" ? current : state.status === "ok" ? state.credentials : null;
      const now = latest && this.resolvePlane(latest, plane);
      if (latest && now && alreadyRenewed(now.family)) return this.servedDocument(latest, now.family);
    }
    throw this.failureToError(outcome, options.signal);
  }

  // ── refresh machinery ─────────────────────────────────────────────────────────────────────────

  /**
   * {@link refreshFamily} for the family that serves `plane`, after every earlier refresh on this lock (rule 1).
   * `resolved` is what the call read before it got its turn. After a wait it is read again: the call before
   * may have renewed it, and the checks of {@link refreshFamily} are about the sign-in as it is now.
   */
  private async refreshInTurn(
    plane: CredentialPlane,
    resolved: { name: CredentialFamilyName; family: MachineTokenFamily },
    reads: SignInReads,
    retryTransient: (family: MachineTokenFamily) => boolean,
  ): Promise<RefreshOutcome> {
    const queuedAt = performance.now();
    const lastFailures: LastFailures = lastFailuresByLock.get(this._lock) ?? new Map();
    lastFailuresByLock.set(this._lock, lastFailures);
    const outcome = await inTurn(this._lock, async (waited): Promise<RefreshOutcome> => {
      let { name, family } = resolved;
      let renewed: RefreshOutcome | undefined;
      let failure: RefreshOutcome | undefined;
      if (waited) {
        const state = await this.readAgain(reads);
        if (state === null) return STORE_READ_FAILED;
        if (state.status === "unreadable") return { kind: "unreadable", error: unreadableError(state) };
        const now = state.status === "ok" && state.credentials ? this.resolvePlane(state.credentials, plane) : null;
        if (state.status !== "ok" || now === null) return { kind: "failed", reason: "not signed in" };
        if (this.hasOtherLiveToken(now.family, family.accessToken)) {
          const adopted: RefreshOutcome = { kind: "adopted", family: now.family, document: state.credentials };
          if (!this.shouldRefresh(now.family)) return adopted;
          renewed = adopted; // short-lived: good enough when no newer one comes
        }
        ({ name, family } = now);
        const [own, busy] = [lastFailures.get(name), lastFailures.get("busy")];
        if (own && own.endedAt >= queuedAt && own.refreshToken === family.refreshToken) failure = own.outcome;
        else if (busy && busy.endedAt >= queuedAt) failure = busy.outcome;
      }
      if (failure === undefined) {
        const own = await this.refreshFamily(name, family, reads, { retryTransient: retryTransient(family), waited });
        if (own.kind === "refreshed" || own.kind === "adopted") return own;
        failure = own;
        // Not an abort, of this call or of the one whose cooldown it met: the next one that needs a token retries.
        const aborted = reads.signal?.aborted || this._lastAttempt.get(name)?.aborted;
        if (own.kind === "busy" || (own.kind === "failed" && !(own.transient && aborted))) {
          lastFailures.set(own.kind === "busy" ? "busy" : name, {
            endedAt: performance.now(),
            refreshToken: family.refreshToken,
            outcome: own,
          });
        }
      }
      return renewed ?? failure;
    }, reads.signal);
    // After the turn: the next call reads the renewal from memory and need not wait for the save.
    if (outcome.kind === "refreshed" && this._store.hasUnsavedRenewal) await this.waitForSave(reads.signal);
    return outcome;
  }

  /**
   * One full family-refresh attempt: dead-family memo → rate discipline → lock → critical section
   * (re-read → decide → network → write) → post-failure re-read for `invalid_grant` (F3.5).
   */
  private async refreshFamily(
    name: CredentialFamilyName,
    snapshot: MachineTokenFamily,
    reads: SignInReads,
    options: { retryTransient: boolean; waited: boolean },
  ): Promise<RefreshOutcome> {
    const { signal } = reads;
    // Rule 5, "never loop": a family this process saw die stays dead — unless the credential was
    // replaced since (a fresh login by another surface), which re-arms the family.
    const dead = this._deadFamilies.get(name);
    if (dead !== undefined) {
      if (dead.refreshToken === snapshot.refreshToken) {
        return { kind: "dead", reason: dead.reason };
      }
      this._deadFamilies.delete(name);
    }

    // Rule 6: at most one network attempt per family per skew window per provider/process — but a
    // transient failure only holds the family back for the short transient cooldown.
    const last = this._lastAttempt.get(name);
    const window = last?.transient ? TRANSIENT_REFRESH_COOLDOWN_MS : this._skewMs;
    if (last !== undefined && this._clock() - last.at < window) {
      // A call that waited for one its caller aborted is not to fail for that: it makes the prompt retry
      // the aborted one left out.
      if (!(options.waited && options.retryTransient && last.aborted)) {
        return {
          kind: "failed",
          reason:
            this._lastFailureReason ??
            "refresh already attempted for this family within the current skew window",
          transient: last.transient,
        };
      }
      await sleep(this._transientRetryDelayMs);
    }

    // Rule 5 across processes: an earlier process (this CLI's previous run, an engine plugin, the
    // App) already got the dead verdict for exactly this token — adopt it without a network call
    // and without a second telemetry event (it fired with the original verdict). `match` already
    // drops a recorded client-id mismatch (rule 7).
    const persisted =
      snapshot.refreshToken !== undefined ? this._persistedMemo?.match(snapshot.refreshToken) : undefined;
    if (persisted !== undefined) {
      const reason = persisted.reason || "invalid_grant";
      this._deadFamilies.set(name, { reason, refreshToken: snapshot.refreshToken });
      this._onWarning(
        `Account credential family '${name}' was already declared invalid (${reason}); sign-in required.`,
      );
      return { kind: "dead", reason };
    }

    let outcome = await this.lockedAttempt(name, snapshot, reads);
    if (options.retryTransient && outcome.kind === "failed" && outcome.transient && !signal?.aborted) {
      // One prompt retry: if the server rotated and only the response was lost, this re-presents
      // the same token seconds later — inside the server's grace window, so it gets the same
      // successor back. The critical section re-reads the store first, so a peer's rotation in
      // the meantime is adopted instead.
      await sleep(this._transientRetryDelayMs);
      if (!signal?.aborted) {
        outcome = await this.lockedAttempt(name, snapshot, reads);
      }
    }

    if (outcome.kind === "failed" && outcome.transient && signal?.aborted) {
      const attempt = this._lastAttempt.get(name);
      if (attempt) attempt.aborted = true;
    }

    if (outcome.kind !== "invalid-grant") {
      return outcome;
    }

    // F3.5: lock released — re-read ONCE more; a racer (an old, non-lock-honoring client) may
    // have rotated legitimately while our doomed request was in flight.
    const reRead = await this.readAgain(reads);
    // The file changed and could not be read in time: most likely the racer's sign-in, so no verdict.
    if (readTimedOut(reRead)) return { kind: "unreadable", error: unreadableError(reRead) };
    if (reRead?.status === "ok") {
      const family = effectiveFamilies(reRead.credentials)[name];
      if (
        family?.refreshToken !== undefined &&
        family.refreshToken !== outcome.presentedRefreshToken
      ) {
        return { kind: "adopted", family, document: reRead.credentials };
      }
    }

    // Genuinely dead: mark signed-out for this process, ONE telemetry event, never delete
    // anything (another family in the file may still be alive), never loop.
    return { kind: "dead", reason: this.markFamilyDead(name, outcome) };
  }

  /** {@link criticalSection} under the lock; a contended lock becomes the `busy` outcome. */
  private async lockedAttempt(
    name: CredentialFamilyName,
    snapshot: MachineTokenFamily,
    reads: SignInReads,
  ): Promise<RefreshOutcome> {
    try {
      return await this._lock.withLock(() => this.criticalSection(name, snapshot, reads));
    } catch (err) {
      if (err instanceof CredentialLockBusyError) {
        this._onWarning(
          `Credential refresh is busy (${name} family): another process holds the store lock; retry later.`,
        );
        return { kind: "busy", error: err };
      }
      throw err;
    }
  }

  /**
   * Save a renewal whose write failed, outside the lock. The call waits for the first try, up to one codec
   * budget (20 s) or until `signal`: a CLI often calls `process.exit` right after its command, and
   * a token that is lost then costs the user the whole sign-in. The try goes on after the wait.
   */
  private async waitForSave(signal: AbortSignal | undefined): Promise<void> {
    const save = saveRenewal(this._store, this._onWarning);
    if (signal?.aborted) return;
    let stopWaiting!: () => void;
    const waited = new Promise<void>((resolve) => (stopWaiting = resolve));
    const timer = setTimeout(stopWaiting, dpapiCallTimeoutMs());
    signal?.addEventListener("abort", stopWaiting, { once: true });
    await Promise.race([save, waited]);
    clearTimeout(timer);
    signal?.removeEventListener("abort", stopWaiting);
  }

  /**
   * The 04 §2 critical section, entered ONLY while holding the lock: re-read store → decide
   * (adopt a peer's refresh without a network call when possible) → network refresh presenting
   * the stored `clientId` → write the rotated family (same lock hold — c1 review A1).
   */
  private async criticalSection(
    name: CredentialFamilyName,
    snapshot: MachineTokenFamily,
    reads: SignInReads,
  ): Promise<RefreshOutcome> {
    const state = await this.readAgain(reads);
    if (state === null) {
      return STORE_READ_FAILED;
    }
    if (state.status === "unreadable") {
      // c1 review A3: unreadable mid-refresh is busy/transient — NEVER a signal to overwrite.
      return {
        kind: "unreadable",
        error: unreadableError(state),
      };
    }
    const document = state.status === "ok" ? state.credentials : null;
    const family = document === null ? undefined : effectiveFamilies(document)[name];

    // Double-checked refresh: adopt a PEER's rotation observed on the under-lock re-read. The
    // re-read family must actually DIFFER from our snapshot — re-adopting the very token the
    // caller just saw fail (a reactive 401) would bounce the same rejected token back to the hub.
    if (document !== null && family?.accessToken && family.accessToken !== snapshot.accessToken) {
      if (!this.shouldRefresh(family) || this.parseExpiry(family.expiresAt) === null) {
        // Fresh beyond the skew — or rotated with unknown expiry (recover reactively if needed).
        return { kind: "adopted", family, document };
      }
    }

    const refreshToken = family?.refreshToken;
    if (document === null || family === undefined || refreshToken === undefined || refreshToken === "") {
      this._lastFailureReason = "no refresh token";
      return { kind: "failed", reason: "no refresh token" };
    }

    // 04 §3 rule 2: the family's STORED clientId — the component default is only the §3.7
    // fallback for families that store none (legacy / pre-a6 enroll), never an override.
    const storedClientId =
      typeof family.clientId === "string" && family.clientId.trim() ? family.clientId.trim() : undefined;
    const clientId = storedClientId ?? this._defaultClientId;
    if (!clientId) {
      this._lastFailureReason = "no client id available for refresh";
      return {
        kind: "failed",
        reason:
          "no client id available for refresh (the family stores none and no component default is configured)",
      };
    }

    // Aborted before anything was sent (during the wait for the lock, say): no attempt, so no cooldown.
    if (reads.signal?.aborted) {
      return { kind: "failed", reason: errorMessage(reads.signal.reason), transient: true };
    }

    const attempt = { at: this._clock(), transient: false };
    this._lastAttempt.set(name, attempt);
    // Rule 7: only a family with NO stored clientId (so `clientId` is the component default,
    // which the fallback list never contains) may be re-presented under another client id.
    let candidates = storedClientId ? [clientId] : [clientId, ...this._fallbackClientIds];
    const pending = this._transientClientIds.get(name);
    if (pending?.refreshToken === refreshToken && candidates.includes(pending.clientId)) {
      candidates = [pending.clientId, ...candidates.filter((id) => id !== pending.clientId)];
    }
    const startedAt = Date.now();
    let result!: TokenRefreshResult;
    let presentedClientId = clientId;
    for (const candidate of candidates) {
      presentedClientId = candidate;
      try {
        result = await this._refresher.refresh({
          refreshToken,
          clientId: candidate,
          serverTarget: document.serverTarget,
          signal: reads.signal,
        });
      } catch (err) {
        // Defensive: a well-behaved refresher fails closed, but a throw is no verdict on the token
        // either — treat it like the transient network failure it almost always is.
        this._onWarning(`Token refresh error (${errorMessage(err)}).`);
        result = { ok: false, reason: errorMessage(err), transient: true };
        break;
      }
      if (!isClientIdMismatch(result) || Date.now() - startedAt > CLIENT_ID_FALLBACK_BUDGET_MS) {
        break;
      }
    }

    // The abort of the caller is no verdict on the token either, whatever an injected refresher makes of it.
    if (!result.ok && reads.signal?.aborted && !isTokenVerdict(result.reason)) {
      result = { ...result, transient: true };
    }

    if (!result.ok && result.transient === true) {
      this._transientClientIds.set(name, { refreshToken, clientId: presentedClientId });
    } else {
      this._transientClientIds.delete(name);
    }

    if (!result.ok || !result.accessToken) {
      const reason = result.ok ? "empty access token" : result.reason;
      this._lastFailureReason = describeFailure(reason, result.ok ? undefined : result.description);
      // D2 REVISED (defensive): `invalid_target` on refresh is terminal exactly like
      // `invalid_grant` — same dead-family outcome kind, its own raw reason preserved
      // end-to-end (telemetry/warning show `invalid_target`, never a remap). Our refresher
      // sends no `resource` on refresh (rule 3, token-refresher.ts), so this cannot fire
      // today; the mapping exists so any future resource-bearing refresh inherits sane
      // terminal behavior instead of retry-forever via the generic `failed` path.
      //
      // Never a verdict: a TRANSIENT failure (a 5xx that happens to carry `invalid_grant`), or a
      // client-id mismatch — the token is live for its real mint client (rule 7).
      const mismatch = isClientIdMismatch(result);
      if (!result.ok && !result.transient && !mismatch && isTokenVerdict(reason)) {
        return {
          kind: "invalid-grant",
          reason,
          description: result.description,
          presentedRefreshToken: refreshToken,
        };
      }
      const transient = !result.ok && result.transient === true;
      attempt.transient = transient;
      this._onWarning(`Account credential refresh failed (${this._lastFailureReason}).`);
      if (mismatch) {
        this._lastFailureReason = `the saved sign-in was issued to another application (${this._lastFailureReason}); sign in again`;
      }
      return { kind: "failed", reason: this._lastFailureReason, transient };
    }

    // Rule 4: preserve the previous refresh token when the server did not rotate one.
    const rotated: MachineTokenFamily = {
      ...family,
      accessToken: result.accessToken,
      refreshToken: result.refreshToken ?? refreshToken,
      expiresAt: result.expiresAt,
    };
    if (presentedClientId !== clientId) {
      // Rule 7: the server accepted another first-party id — record it so every later refresh
      // (this CLI's, an engine plugin's, the App's) presents the real mint client directly.
      rotated.clientId = presentedClientId;
      this._onWarning(
        `Account credential family '${name}' stored no client id; it was minted under '${presentedClientId}' and now records it.`,
      );
    }

    // From here on this process reads the new tokens: the ones in the file are spent. A write that fails is made up for
    // once the lock is released.
    this._store.keepRenewal(state, name, rotated);
    try {
      // Same lock hold (c1 review A1): the read-modify-write cycle is entirely inside the lock.
      // For `legacy` this rewrites a v1 document as v2 `families.legacy` (+ mirror while it is
      // the sole plugin-plane credential) — §3.7 / F11.1.
      const written = await this._store.writeRenewedFamily(name, rotated, state, this._lock);
      return { kind: "refreshed", family: rotated, document: written };
    } catch (err) {
      const unsaved = { ...document, families: { ...effectiveFamilies(document), [name]: rotated } };
      if (err instanceof MachineCredentialStoreUnreadableError) {
        // A3: something corrupted the store under us (a non-lock-honoring writer) — never
        // overwrite it. Keep the fresh token in memory so the command can proceed.
        this._onWarning(
          "Persisting the refreshed credential was skipped: the store became unreadable (never overwritten); using the in-memory token.",
        );
        return { kind: "refreshed", family: rotated, document: unsaved };
      }
      // Disk-write failure: the atomic write left any existing good file intact. The command
      // can proceed on the in-memory token.
      this._onWarning(
        `Persisting refreshed credential failed (${errorMessage(err)}); using in-memory token.`,
      );
      return { kind: "refreshed", family: rotated, document: unsaved };
    }
  }

  /**
   * Mark a family dead (rule 5): memoized in memory AND in the hash-only sidecar, exactly ONE
   * structured telemetry event, one warning. A client-id mismatch is never persisted (the memo
   * drops it): the token is still alive for its real mint client, which must not be told it is
   * dead. Returns the surfaced reason (`invalid_grant: <description>`).
   */
  private markFamilyDead(
    name: CredentialFamilyName,
    failure: { reason: string; description?: string; presentedRefreshToken: string },
  ): string {
    const detail = describeFailure(failure.reason, failure.description);
    if (this._deadFamilies.has(name)) {
      return detail;
    }
    this._deadFamilies.set(name, { reason: detail, refreshToken: failure.presentedRefreshToken });
    this._persistedMemo?.write(failure.presentedRefreshToken, detail, this._clock());
    this._onTelemetry({
      type: "family-dead",
      family: name,
      reason: failure.reason,
      ...(failure.description !== undefined && { description: failure.description }),
    });
    this._onWarning(
      `Account credential family '${name}' is no longer valid (${detail}); sign-in required. Other families are untouched.`,
    );
    return detail;
  }

  /** What the call rejects with: the reason of an aborted `signal`, unless there is a verdict on the sign-in. */
  private failureToError(outcome: RefreshOutcome, signal: AbortSignal | undefined): unknown {
    if (signal?.aborted && (outcome.kind === "busy" || (outcome.kind === "failed" && outcome.transient))) {
      return signal.reason;
    }
    switch (outcome.kind) {
      case "busy":
        return outcome.error;
      case "unreadable":
        return outcome.error;
      case "dead":
        return new LoginRequiredError(`the saved sign-in is no longer valid (${outcome.reason}); sign in again`);
      case "failed":
        return new LoginRequiredError(
          outcome.transient
            ? `the access token expired and refreshing it failed temporarily (${outcome.reason}); retry shortly`
            : outcome.reason,
        );
      default:
        return new LoginRequiredError(this._lastFailureReason);
    }
  }

  // ── store access / family resolution ─────────────────────────────────────────────────────────

  /**
   * Resolve the concrete family serving `plane` (see {@link CredentialPlane}): agent → `agent`;
   * plugin → `agent`, then `plugin`, then `legacy`; hub → `plugin`, then `legacy`.
   */
  private resolvePlane(
    credentials: MachineCredentials,
    plane: CredentialPlane,
  ): { name: CredentialFamilyName; family: MachineTokenFamily } | null {
    const families = effectiveFamilies(credentials);
    if (plane === "agent" || plane === "plugin") {
      if (families.agent) {
        return { name: "agent", family: families.agent };
      }
      if (plane === "agent") {
        return null;
      }
    }
    if (families.plugin) {
      return { name: "plugin", family: families.plugin };
    }
    if (families.legacy) {
      return { name: "legacy", family: families.legacy };
    }
    return null;
  }

  /**
   * Read for the entry points: unreadable → distinct "sign in required (store unreadable)", except a read
   * that timed out: the user is most likely signed in, so that is the store's own, retryable error.
   */
  private async readOrThrowLoginRequired(reads: SignInReads): Promise<MachineCredentials | null> {
    let state: MachineCredentialStoreState;
    try {
      state = await reads.read();
    } catch (err) {
      if (reads.signal?.aborted) throw err;
      this.warnReadFailed(err);
      throw new LoginRequiredError("reading the machine credential store failed");
    }
    if (state.status === "unreadable") {
      // 04 §1: a distinct signed-out state; the file is NEVER deleted or overwritten here.
      this._onWarning(`Machine credential store is unreadable: ${state.reason}`);
      if (readTimedOut(state)) throw unreadableError(state);
      throw new LoginRequiredError(`machine credential store unreadable (${state.reason})`, state.codecFailure);
    }
    return state.status === "ok" ? state.credentials : null;
  }

  /**
   * Read once more during a refresh, with the time the call has left and at most one codec budget: the store's
   * lock may be held. `null` when the store cannot be read at all; an aborted signal rejects with its reason.
   */
  private async readAgain(reads: SignInReads): Promise<MachineCredentialStoreState | null> {
    try {
      return await reads.read(dpapiCallTimeoutMs());
    } catch (err) {
      if (reads.signal?.aborted) throw err;
      this.warnReadFailed(err);
      return null;
    }
  }

  private safeRead(): MachineCredentials | null {
    try {
      const state = this._store.readState();
      return state.status === "ok" ? state.credentials : null;
    } catch (err) {
      this.warnReadFailed(err);
      return null;
    }
  }

  private warnReadFailed(err: unknown): void {
    this._onWarning(`Reading the machine credential store failed: ${errorMessage(err)}`);
  }

  /**
   * The document {@link refresh} hands back: `document` with its top-level token triple set to
   * the family that was refreshed, so a caller reading `document.accessToken` retries with the
   * token it asked for — never the plugin-plane mirror when the agent family was refreshed, and
   * never the stale on-disk token when the rotation could not be persisted.
   */
  private servedDocument(document: MachineCredentials, family: MachineTokenFamily): MachineCredentials {
    const served: MachineCredentials = { ...document };
    for (const key of ["accessToken", "refreshToken", "expiresAt"] as const) {
      if (family[key] === undefined) {
        delete served[key];
      } else {
        served[key] = family[key];
      }
    }
    return served;
  }

  // ── expiry math ───────────────────────────────────────────────────────────────────────────────

  private shouldRefresh(family: MachineTokenFamily): boolean {
    const expiresAtMs = this.parseExpiry(family.expiresAt);
    // Unknown expiry — recover reactively on server rejection instead of guessing.
    if (expiresAtMs == null) return false;
    return expiresAtMs - this._clock() <= this._skewMs;
  }

  private isExpired(family: MachineTokenFamily): boolean {
    const expiresAtMs = this.parseExpiry(family.expiresAt);
    if (expiresAtMs == null) return false;
    return expiresAtMs <= this._clock();
  }

  /** Whether `family` holds an access token other than `known`, the one the caller cannot use, and it has not expired. */
  private hasOtherLiveToken(family: MachineTokenFamily, known: string | undefined): boolean {
    return !!family.accessToken && family.accessToken !== known && !this.isExpired(family);
  }

  private parseExpiry(expiresAt: string | undefined): number | null {
    if (!expiresAt) return null;
    const ms = Date.parse(expiresAt);
    return Number.isNaN(ms) ? null : ms;
  }
}

/** True for the OAuth errors that end a refresh token (a client-id mismatch, rule 7, has the same code). */
function isTokenVerdict(reason: string): boolean {
  return reason === "invalid_grant" || reason === "invalid_target";
}

/** `invalid_grant: refresh token has expired` — the OAuth code plus the server's description. */
function describeFailure(reason: string, description: string | undefined): string {
  return description ? `${reason}: ${description}` : reason;
}

/**
 * Fallback order (rule 7): the default id's sibling plugin (the collapsed-v1 case), then
 * `agd_enroll` (enroll credentials from servers that predate `client_id` in the redeem response),
 * then the rest in the given order — only ids from `ids`, never the default itself.
 */
function orderFallbackClientIds(ids: readonly string[], defaultClientId: string | undefined): readonly string[] {
  const sibling = Object.values(engineAdapters).find((adapter) => adapter.clientId === defaultClientId)?.pluginClientId;
  const preferred = [sibling, ENROLL_CLIENT_ID].filter((id): id is string => id !== undefined && ids.includes(id));
  return [...new Set([...preferred, ...ids])].filter((id) => id.trim() !== "" && id !== defaultClientId);
}

