import { CredentialLockBusyError, MachineCredentialLock } from "./credential-lock.js";
import {
  MachineCredentialStoreUnreadableError,
  MachineCredentialStoreUnwritableError,
  CODEC_ENCRYPT_FAILURE_REASON,
  applyV1CompatMirror,
  credentialCodecFailure,
  documentSchemaVersion,
  effectiveFamilies,
  readTimedOut,
  type CredentialCodecFailure,
  type MachineCredentials,
  type MachineCredentialStore,
  type MachineTokenFamily,
} from "./machine-credentials.js";
import { DEFAULT_PLUGIN_SCOPE, MCP_AGENT_SCOPE } from "./oauth-device-flow.js";
import { isOfOtherServer, normalizeServerBase, safeOrigin, serverTargetOf } from "./server-origin.js";
import type { TokenExchangeClient } from "./token-exchange.js";

/**
 * Login-surface commit plumbing (unified-machine-auth 03 F1/F2/F6/F7/F10, 04 §4) — the shared
 * machinery every TypeScript login surface (the three CLIs, the App) uses to turn a successful
 * mint into machine-store state. Owns three invariants no surface may re-implement:
 *
 *  - **The two-lock-hold commit sequence (F1.3/F1.4):** commit the agent family under a FIRST
 *    lock hold, perform the RFC 8693 token exchange with the lock RELEASED, then write the
 *    derived plugin family (+ v1 mirror) under a SECOND hold. Two holds by design: a failed
 *    exchange leaves a valid, committed agent family and the surface reports
 *    "partially authorized, retrying" ({@link CommitAgentLoginResult} `partial`) — it retries
 *    the derivation alone via {@link derivePluginFamily}.
 *  - **The account-switch guard (D6/F7):** before ANY write, the new mint's `subject` is compared
 *    with the store's. A mismatch requires explicit confirmation; **decline revokes the
 *    just-minted family (best effort, RFC 7009) and aborts with the store untouched** — no orphan
 *    device row. Confirm REPLACES the store (single-account store, D6), then revokes the old
 *    account's families (best effort): never before the new sign-in is on disk. Missing subjects
 *    (pre-O5 servers) compare as "proceed" — F7.3.
 *  - **Tools-only mode (O10/F10, `--tools-only`):** {@link commitToolsOnlyLogin} commits a
 *    `scope=mcp:plugin` mint as a plugin family ONLY — the store then holds no agent family, so
 *    App pickup is impossible by design and the runner appears as its own revocable device group.
 *
 * Plus the machine-wide sign-out ({@link signOutMachineWide}, F6/D5) and the RFC 7009 revocation
 * seam ({@link revokeTokenBestEffort}). Nothing here logs token material.
 */

/** Path (relative to the AS root) of the RFC 7009 token-revocation endpoint. */
export const OAUTH_REVOCATION_PATH = "/oauth/revoke";

/** Absolute revocation URL for an AS root. */
export function revocationUrl(serverBaseUrl: string): string {
  return `${serverBaseUrl.replace(/\/+$/, "")}${OAUTH_REVOCATION_PATH}`;
}

/** Options for {@link revokeTokenBestEffort}. */
export interface RevokeTokenOptions {
  /** The credential's server target (AS root or `/mcp` hub URL — normalized before use). */
  serverTarget: string;
  /** The token to revoke (revoking a refresh token revokes its whole family server-side). */
  token: string;
  /** The client id to present — the family's stored id, or the component default (F6.2). */
  clientId: string;
  /** RFC 7009 §2.1 hint. Defaults to `refresh_token`. */
  tokenTypeHint?: "refresh_token" | "access_token";
  /** Injectable for tests; defaults to the global `fetch`. */
  fetchImpl?: typeof fetch;
  /** Per-request network timeout (ms). Default 15s. */
  timeoutMs?: number;
}

/**
 * RFC 7009 revocation, best effort: POSTs `token` + `token_type_hint` + `client_id` to
 * `{AS root}/oauth/revoke`. Returns true on an HTTP 2xx (the RFC returns 200 even for invalid
 * tokens) and false on ANY failure — it never throws (offline sign-out must proceed, F6.4).
 */
export async function revokeTokenBestEffort(options: RevokeTokenOptions): Promise<boolean> {
  const base = normalizeServerBase(options.serverTarget);
  if (!base || !options.token || !options.clientId) {
    return false;
  }
  const doFetch = options.fetchImpl ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 15_000);
  try {
    const response = await doFetch(revocationUrl(base), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        token: options.token,
        token_type_hint: options.tokenTypeHint ?? "refresh_token",
        client_id: options.clientId,
      }).toString(),
      signal: controller.signal,
    });
    return response.ok;
  } catch {
    return false;
  } finally {
    clearTimeout(timer);
  }
}

// ── account-switch guard (D6/F7) ────────────────────────────────────────────────────────────────

/** The guard's verdict: write may proceed, or the surface must confirm the account switch. */
export type AccountSwitchDecision =
  | { kind: "proceed" }
  | { kind: "confirm-required"; storedSubject: string; newSubject: string };

/**
 * The D6/F7 account-switch guard primitive: compare the new mint's `subject` against the stored
 * document's BEFORE any write. Only a genuine mismatch of two KNOWN subjects requires
 * confirmation — when either side is unknown (subject-less v1 / pre-O5 enroll credentials, or an
 * unreadable/missing store, absent a `fallbackStoredSubject`) the guard cannot judge and the write
 * proceeds (F7.3: the guard becomes fully effective once every mint path carries `sub`).
 *
 * `fallbackStoredSubject` is compared instead when the store names no account
 * ({@link AccountSwitchGuardOptions.fallbackStoredSubject}).
 */
export function evaluateAccountSwitch(
  stored: MachineCredentials | null,
  newSubject: string | undefined,
  fallbackStoredSubject?: string,
): AccountSwitchDecision {
  const storedSubject = nonEmptySubject(stored?.subject) ?? nonEmptySubject(fallbackStoredSubject);
  if (!storedSubject || !newSubject || storedSubject === newSubject) {
    return { kind: "proceed" };
  }
  return { kind: "confirm-required", storedSubject, newSubject };
}

/**
 * Best-effort revocation seam used by the commit/sign-out flows (injectable for tests/surfaces).
 *
 * `serverTarget` is the server that issued the token; absent when the saved sign-in names none. A sign-out
 * ({@link signOutMachineWide}) revokes whatever is saved, so its token may be of another server than the surface
 * uses: send it to `serverTarget`, never to a fixed server.
 */
export type RevokeTokenFn = (
  token: string,
  clientId: string,
  tokenTypeHint: "refresh_token" | "access_token",
  serverTarget?: string,
) => boolean | Promise<boolean>;

/** Options for {@link runAccountSwitchGuard} — the shared D6/F7 guard runner for login surfaces. */
export interface AccountSwitchGuardOptions {
  store: MachineCredentialStore;
  /** The client id presented when revoking the JUST-MINTED family on decline. */
  clientId: string;
  /** The freshly minted credentials being committed (subject compared; tokens revoked on decline). */
  credentials: MachineCredentials;
  /**
   * The account the surface is signed in as (the App's session subject). When the store names no
   * account (missing, unreadable, subject-less), a mint for another one asks `confirmAccountSwitch`
   * with this as `storedSubject`. A confirmed switch away from it writes as a login to an
   * account-less store does: merged in (families of an unknown account are kept, not revoked), and
   * re-verified under the lock against the store alone, so a store naming any other account written
   * while the question waited (the fallback account included) aborts the commit.
   */
  fallbackStoredSubject?: string | undefined;
  confirmAccountSwitch?:
    | ((info: { storedSubject: string; newSubject: string }) => boolean | Promise<boolean>)
    | undefined;
  /**
   * True: on a confirmed switch the guard leaves the old account's families alone, and the caller revokes
   * those of {@link FamilyCommitOutcome} `replaced` once its write succeeded (as every commit in this package
   * does). Absent: the guard revokes them itself, BEFORE the caller's write; a write that then fails leaves a
   * saved sign-in the server no longer accepts.
   */
  revokeReplacedAfterWrite?: boolean | undefined;
  /** Ends the wait for a codec that stopped answering (`prepareCodec`). */
  signal?: AbortSignal | undefined;
  revokeToken?: RevokeTokenFn | undefined;
  fetchImpl?: typeof fetch | undefined;
  onWarning?: ((message: string) => void) | undefined;
}

/**
 * The guard's outcome. `premiseSubject` is the stored subject the decision was based on —
 * {@link commitFamilyUnderHold} RE-VERIFIES it under the lock before writing (review fix B2b:
 * the guard evaluates on a lock-free read and the confirm dialog can wait unbounded, so the
 * premise must still hold at write time).
 */
export type AccountSwitchGuardOutcome =
  | { kind: "proceed"; confirmedSwitch: boolean; premiseSubject: string | undefined }
  | { kind: "declined"; storedSubject: string; newSubject: string };

function nonEmptySubject(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

/**
 * Run the D6/F7 guard including the decline path (revoke just-minted, abort, store untouched)
 * and — on a CONFIRMED switch, unless `revokeReplacedAfterWrite` — the best-effort revocation of the
 * old account's families. Shared by every login surface commit path (agent login, tools-only login, enroll).
 *
 * A read that timed out is repeated once the codec answers again; until then nothing is judged, and a codec
 * that stays silent throws {@link MachineCredentialStoreUnwritableError} here, without the lock.
 */
export async function runAccountSwitchGuard(
  options: AccountSwitchGuardOptions,
): Promise<AccountSwitchGuardOutcome> {
  const { store, credentials } = options;
  let state = safeReadState(store);
  if (readTimedOut(state)) {
    await store.prepareCodec(options.signal);
    state = safeReadState(store);
  }
  const stored = state?.status === "ok" ? state.credentials : null;
  const premiseSubject = nonEmptySubject(stored?.subject);
  const decision = evaluateAccountSwitch(stored, credentials.subject, options.fallbackStoredSubject);
  if (decision.kind === "proceed") {
    return { kind: "proceed", confirmedSwitch: false, premiseSubject };
  }

  const confirmed =
    options.confirmAccountSwitch === undefined
      ? false // fail closed: an unconfirmable switch is a declined switch (CLI: `--yes`-gated)
      : await options.confirmAccountSwitch({
          storedSubject: decision.storedSubject,
          newSubject: decision.newSubject,
        });

  const revoke = resolveRevoker(options);
  if (!confirmed) {
    // F7.2 decline: revoke the JUST-MINTED family (best effort) and abort; F untouched.
    const minted = credentials.refreshToken ?? credentials.accessToken;
    if (minted) {
      await tryRevoke(revoke, minted, options.clientId, credentials.refreshToken ? "refresh_token" : "access_token", credentials.serverTarget, options.onWarning);
    }
    return { kind: "declined", storedSubject: decision.storedSubject, newSubject: decision.newSubject };
  }

  // Confirmed away from the fallback account: the store names no account, so nothing in it is provably
  // that account's to revoke or replace; the write is the plain one, re-verified against the store alone.
  if (premiseSubject === undefined) {
    return { kind: "proceed", confirmedSwitch: false, premiseSubject };
  }
  // F7.2 confirm: a caller that did not take the revocation over gets it here, as before.
  if (stored && options.revokeReplacedAfterWrite !== true) await revokeFamilies(stored, options);
  return { kind: "proceed", confirmedSwitch: true, premiseSubject };
}

/** How long the new sign-in waits for the server of the one it replaced, which may be gone (ms). */
const OTHER_SERVER_REVOKE_TIMEOUT_MS = 3_000;

/**
 * Revoke every family of `document` (the replaced sign-in), best effort, on the server that issued it. An
 * injected `revokeToken` is bound to the server of the new sign-in, so another server's token never goes through
 * it. A document that names no server may not be of the hosted one: then nothing is sent to another server.
 */
async function revokeFamilies(
  document: MachineCredentials,
  options: Pick<AccountSwitchGuardOptions, "clientId" | "credentials" | "revokeToken" | "fetchImpl" | "onWarning">,
): Promise<void> {
  const revoke = resolveRevoker(
    isOfOtherServer(document, options.credentials.serverTarget)
      ? { serverTarget: document.serverTarget, fetchImpl: options.fetchImpl, timeoutMs: OTHER_SERVER_REVOKE_TIMEOUT_MS }
      : options,
  );
  // At once: a server that is gone costs one timeout, not one per family.
  await Promise.all(
    Object.values(effectiveFamilies(document)).map(async (family) => {
      const token = family?.refreshToken;
      if (!token) return;
      const familyClientId = typeof family.clientId === "string" && family.clientId ? family.clientId : options.clientId;
      await tryRevoke(revoke, token, familyClientId, "refresh_token", document.serverTarget, options.onWarning);
    }),
  );
}

/**
 * After a successful {@link commitFamilyUnderHold}: revoke the sign-in it replaced (best effort). Only
 * now, with the new sign-in on disk: a process that dies in between leaves an old token valid until it expires,
 * never a saved sign-in the server refuses.
 */
export async function revokeReplacedFamilies(
  outcome: Extract<FamilyCommitOutcome, { committed: true }>,
  options: Pick<AccountSwitchGuardOptions, "clientId" | "credentials" | "revokeToken" | "fetchImpl" | "onWarning">,
): Promise<void> {
  const { replaced, document } = outcome;
  if (!replaced) return;
  if (isOfOtherServer(replaced, serverTargetOf(document)) && Object.keys(effectiveFamilies(replaced)).length > 0) {
    options.onWarning?.(`The saved sign-in on ${safeOrigin(replaced.serverTarget ?? "") ?? "another server"} was replaced by this one.`);
  }
  await revokeFamilies(replaced, options);
}

function resolveRevoker(options: {
  revokeToken?: RevokeTokenFn | undefined;
  credentials?: MachineCredentials;
  serverTarget?: string | undefined;
  fetchImpl?: typeof fetch | undefined;
  timeoutMs?: number;
}): RevokeTokenFn {
  if (options.revokeToken) {
    return options.revokeToken;
  }
  const serverTarget = options.serverTarget ?? options.credentials?.serverTarget;
  return (token, clientId, tokenTypeHint) =>
    serverTarget
      ? revokeTokenBestEffort({
          serverTarget,
          token,
          clientId,
          tokenTypeHint,
          ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        })
      : false;
}

async function tryRevoke(
  revoke: RevokeTokenFn,
  token: string,
  clientId: string,
  tokenTypeHint: "refresh_token" | "access_token",
  serverTarget: string | undefined,
  onWarning?: (message: string) => void,
): Promise<boolean> {
  try {
    const ok = await revoke(token, clientId, tokenTypeHint, serverTarget);
    if (!ok) onWarning?.("Best-effort token revocation did not succeed (continuing).");
    return ok;
  } catch {
    onWarning?.("Best-effort token revocation failed (continuing).");
    return false;
  }
}

// ── family builders ─────────────────────────────────────────────────────────────────────────────

function tokenFamily(
  credentials: Pick<MachineCredentials, "accessToken" | "refreshToken" | "expiresAt">,
  clientId: string,
  scope: string,
): MachineTokenFamily {
  return {
    accessToken: credentials.accessToken,
    ...(credentials.refreshToken !== undefined ? { refreshToken: credentials.refreshToken } : {}),
    ...(credentials.expiresAt !== undefined ? { expiresAt: credentials.expiresAt } : {}),
    clientId,
    scope,
  };
}

/** Write a FRESH single-family v2 document (confirmed account switch: the store is replaced). */
function writeFreshDocument(
  store: MachineCredentialStore,
  name: "agent" | "plugin",
  family: MachineTokenFamily,
  serverTarget: string | undefined,
  subject: string | undefined,
): MachineCredentials {
  const document: MachineCredentials = {
    ...(serverTarget !== undefined ? { serverTarget } : {}),
    ...(subject !== undefined ? { subject } : {}),
    families: { [name]: family },
  };
  store.write(document);
  return applyV1CompatMirror({ ...document, version: documentSchemaVersion(document) });
}

type StoreRead = ReturnType<MachineCredentialStore["readState"]> | null;

function safeReadState(store: MachineCredentialStore): StoreRead {
  try {
    return store.readState();
  } catch {
    return null;
  }
}

/**
 * Why a commit path aborted without writing (review fix B2):
 *  - `guard-premise-changed` — the store's subject changed between the lock-free guard
 *    evaluation (or the confirm dialog) and the write hold; re-run the commit so the guard
 *    re-evaluates against the CURRENT store.
 *  - `subject-changed` — a confirmed account switch landed between the two commit holds; the
 *    derived family belongs to the OLD account and was not written. Also when a sign-in on another
 *    server landed there.
 *  - `store-missing` — a machine-wide sign-out (F6) landed between the holds; the store is
 *    deliberately NOT recreated (a signed-out machine stays signed out).
 *  - `store-unreadable` — the store turned unreadable at the write hold; it is never overwritten
 *    by this path (04 §1) and the condition surfaces as a result, not a throw.
 */
export type CommitAbortReason =
  | "guard-premise-changed"
  | "subject-changed"
  | "store-missing"
  | "store-unreadable";

/** Parameters of {@link commitFamilyUnderHold} — one guarded family write under ONE lock hold. */
export interface FamilyCommitParams {
  store: MachineCredentialStore;
  lock: MachineCredentialLock;
  name: "agent" | "plugin";
  family: MachineTokenFamily;
  serverTarget?: string | undefined;
  subject?: string | undefined;
  /** The {@link runAccountSwitchGuard} proceed outcome whose premise is re-verified under the hold. */
  guard: { confirmedSwitch: boolean; premiseSubject: string | undefined };
}

/**
 * Set on a `guard-premise-changed` abort of a CONFIRMED switch when the store does not name another account: it
 * could not be read under the lock, so the confirmed premise could not be checked. The value says why. Nothing
 * was written or revoked (the new mint included); the same commit can be tried again without asking again.
 */
export interface StoreUnreadableUnderHold {
  storeUnreadable?: CredentialCodecFailure;
}

/** Outcome of {@link commitFamilyUnderHold}: written, or the guard premise no longer held (or could not be checked). */
export type FamilyCommitOutcome =
  /**
   * `replaced`: the document of the old account (a confirmed switch) or of another server that this write
   * replaced, for its best-effort revocation.
   */
  | { committed: true; document: MachineCredentials; replaced?: MachineCredentials }
  | ({ committed: false; reason: "guard-premise-changed" } & StoreUnreadableUnderHold);

/**
 * Write one family under ONE lock hold, RE-VERIFYING the account-switch guard's premise inside
 * the hold before touching the store (review fix B2b — the guard evaluated on a lock-free read,
 * and a confirm dialog may have waited unbounded):
 *
 *  - confirmed switch: the store's subject must still equal the premise the user confirmed
 *    replacing; anything else (a concurrent login as a third account, a sign-out) aborts — the
 *    confirmation described a state that no longer exists. A store that cannot be read right now
 *    aborts too, told apart by {@link StoreUnreadableUnderHold}.
 *  - plain path: the guard is re-evaluated against the CURRENT store; a mismatch that appeared
 *    since the lock-free read aborts (the confirm dialog cannot run under the lock). The
 *    explicit-login `replaceUnreadable` semantic is preserved (04 §1), except for a read that timed
 *    out: that store is not damaged, and two more calls to a codec that does not answer would hold the
 *    lock up to `LOCK_STALE_MS`. It throws {@link MachineCredentialStoreUnwritableError}, as the write would.
 *    A store of another server is replaced, not merged, as in {@link MachineCredentialStore.writeFamily}.
 *
 * On `committed: false` the caller returns `guard-premise-changed` and the surface re-runs its
 * commit — the guard then re-evaluates against the new store state.
 */
export async function commitFamilyUnderHold(params: FamilyCommitParams): Promise<FamilyCommitOutcome> {
  const { store, name, family, serverTarget, subject } = params;
  const replace = (stored: MachineCredentials | null): FamilyCommitOutcome => ({
    committed: true,
    document: writeFreshDocument(store, name, family, serverTarget, subject),
    ...(stored ? { replaced: stored } : {}),
  });
  return params.lock.withLock((): FamilyCommitOutcome => {
    const state = safeReadState(store);
    const stored = state?.status === "ok" ? state.credentials : null;
    if (params.guard.confirmedSwitch) {
      if (state === null || state.status === "unreadable") {
        return { committed: false, reason: "guard-premise-changed", storeUnreadable: credentialCodecFailure(state?.cause) };
      }
      // The user confirmed replacing EXACTLY `premiseSubject`; replace only that store.
      if (nonEmptySubject(stored?.subject) !== params.guard.premiseSubject) {
        return { committed: false, reason: "guard-premise-changed" };
      }
      return replace(stored);
    }
    if (readTimedOut(state)) {
      throw new MachineCredentialStoreUnwritableError(CODEC_ENCRYPT_FAILURE_REASON, state.cause);
    }
    // Plain path: a mismatch appearing since the lock-free evaluation voids the premise.
    if (evaluateAccountSwitch(stored, subject).kind !== "proceed") {
      return { committed: false, reason: "guard-premise-changed" };
    }
    if (stored && isOfOtherServer(stored, serverTarget)) return replace(stored);
    return {
      committed: true,
      document: store.writeFamily(name, family, {
        ...(serverTarget !== undefined ? { serverTarget } : {}),
        ...(subject !== undefined ? { subject } : {}),
        replaceUnreadable: true, // explicit re-authorization owns the store (04 §1)
      }),
    };
  });
}

// ── agent login commit (F1/F2) ──────────────────────────────────────────────────────────────────

export interface CommitAgentLoginOptions {
  store: MachineCredentialStore;
  /** The 04 §2 lock; defaults to one on the store's own directory. */
  lock?: MachineCredentialLock;
  /** The RFC 8693 exchange client used to derive the plugin family (04 §4). */
  exchangeClient: TokenExchangeClient;
  /** The login surface's OWN OAuth client id — stamped onto BOTH families (D8/O2). */
  clientId: string;
  /**
   * The agent-plane mint result from `deviceLogin`/`authCodeLogin` (scope `mcp:agent`): access +
   * refresh tokens, expiry, `serverTarget`, and `subject` (from the JWT `sub`).
   */
  credentials: MachineCredentials;
  /** See {@link AccountSwitchGuardOptions.fallbackStoredSubject}. Omit to ask about the store only. */
  fallbackStoredSubject?: string | undefined;
  /** D6/F7 confirmation callback. ABSENT ⇒ a subject mismatch is DECLINED (fail closed). */
  confirmAccountSwitch?: (info: {
    storedSubject: string;
    newSubject: string;
  }) => boolean | Promise<boolean>;
  /** Injectable best-effort revoker; defaults to RFC 7009 against the credential's serverTarget. */
  revokeToken?: RevokeTokenFn;
  /** Injectable `fetch` for the default revoker (tests). */
  fetchImpl?: typeof fetch;
  onWarning?: (message: string) => void;
  signal?: AbortSignal;
}

export type CommitAgentLoginResult =
  /** Agent family committed AND plugin family derived + mirrored — the machine is fully signed in. */
  | { status: "committed"; document: MachineCredentials }
  /**
   * F1 failure path: the agent family IS committed, but the exchange failed — the surface shows
   * "partially authorized, retrying" and retries {@link derivePluginFamily} with backoff.
   */
  | { status: "partial"; document: MachineCredentials; exchangeFailure: string }
  /** D6/F7 decline: the just-minted family was revoked (best effort); the store is untouched. */
  | { status: "switch-declined"; storedSubject: string; newSubject: string }
  /** Review fix B2: a concurrent store change voided the commit — see {@link CommitAbortReason}. */
  | ({ status: "aborted"; reason: CommitAbortReason; detail?: string } & StoreUnreadableUnderHold);

/**
 * Commit an agent-plane login (03 F1.3–F1.4 / F2.2): D6 guard → agent family under the FIRST
 * lock hold → RFC 8693 exchange (lock released) → plugin family + v1 mirror under the SECOND
 * hold. On a confirmed account switch the store is REPLACED, then the old families are revoked (best effort);
 * otherwise the agent family is merged in, `replaceUnreadable` — an explicit login owns the
 * store (04 §1).
 */
export async function commitAgentLogin(
  options: CommitAgentLoginOptions,
): Promise<CommitAgentLoginResult> {
  const { store, credentials } = options;
  if (!credentials.accessToken) {
    throw new Error("agent credentials carry no access token");
  }
  // GlitchTip #1260: pay a cold DPAPI PowerShell start now — async and lock-free — so the guard's
  // read and the writes under the lock run warm within their 20 s budget. A codec that cannot run
  // ends the commit here, before the switch question is asked (DESKTOP-2595).
  await store.prepareCodec(options.signal);
  const lock = options.lock ?? new MachineCredentialLock(store.baseDirectory);

  const guard = await runAccountSwitchGuard({ ...options, revokeReplacedAfterWrite: true });
  if (guard.kind === "declined") {
    return {
      status: "switch-declined",
      storedSubject: guard.storedSubject,
      newSubject: guard.newSubject,
    };
  }

  const agentFamily = tokenFamily(credentials, options.clientId, MCP_AGENT_SCOPE);
  const serverTarget = credentials.serverTarget;
  const subject = credentials.subject;

  // FIRST lock hold (F1.3): the agent family is committed before the exchange is attempted, so a
  // failed exchange still leaves the machine's root of trust on disk. The guard's premise is
  // re-verified INSIDE the hold (review fix B2b) — the confirm dialog may have waited unbounded.
  const hold1 = await commitFamilyUnderHold({
    store,
    lock,
    name: "agent",
    family: agentFamily,
    serverTarget,
    subject,
    guard,
  });
  if (!hold1.committed) {
    options.onWarning?.(
      hold1.storeUnreadable !== undefined
        ? SWITCH_UNREADABLE_WARNING
        : "Login commit aborted: the machine's stored account changed while the sign-in was being confirmed; retry to re-evaluate.",
    );
    return abortedByHold(hold1);
  }
  await revokeReplacedFamilies(hold1, options);

  // Exchange + SECOND hold (F1.4) — deliberately outside the first hold.
  const derived = await derivePluginFamily({
    store,
    lock,
    exchangeClient: options.exchangeClient,
    clientId: options.clientId,
    agentAccessToken: credentials.accessToken,
    ...(subject !== undefined ? { expectedSubject: subject } : {}),
    ...(serverTarget !== undefined ? { serverTarget } : {}),
    ...(options.revokeToken ? { revokeToken: options.revokeToken } : {}),
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
    ...(options.onWarning ? { onWarning: options.onWarning } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
  if (derived.status === "derived") {
    return { status: "committed", document: derived.document };
  }
  if (derived.status === "aborted") {
    // The hold-2 re-verification refused the write (subject changed / store gone / unreadable).
    // Never `plugin-changed`: the login commit's write is unconditional (no expectedPluginRefreshToken).
    return {
      status: "aborted",
      reason: derived.reason as Exclude<DeriveAbortReason, "plugin-changed">,
      ...(derived.detail !== undefined ? { detail: derived.detail } : {}),
    };
  }
  options.onWarning?.(
    `Token exchange failed (${derived.reason}) — partially authorized; the agent family is committed and the plugin derivation will be retried.`,
  );
  return { status: "partial", document: hold1.document, exchangeFailure: derived.reason };
}

export const SWITCH_UNREADABLE_WARNING =
  "The machine credential store could not be read to finish the confirmed account switch; nothing was changed. Try again.";

/** The commit result of a first hold that wrote nothing. */
export const abortedByHold = (hold: Extract<FamilyCommitOutcome, { committed: false }>) => ({
  status: "aborted" as const,
  reason: hold.reason,
  ...(hold.storeUnreadable !== undefined ? { storeUnreadable: hold.storeUnreadable } : {}),
});

export interface DerivePluginFamilyOptions {
  store: MachineCredentialStore;
  lock?: MachineCredentialLock;
  exchangeClient: TokenExchangeClient;
  /** The exchanging client's OWN id (stamped onto the derived family — O2). */
  clientId: string;
  /** A FRESH agent-plane access token (the exchange `subject_token`). */
  agentAccessToken: string;
  /**
   * The subject the agent credential belongs to (review fix B2a). When the store's subject at
   * the write hold is a DIFFERENT known subject — a confirmed account switch landed between the
   * holds — the write is refused (`aborted`/`subject-changed`): the derived family belongs to
   * the old account and must not enter the new account's store. Omit only when the mint carried
   * no `sub` (pre-O5 servers — nothing to compare, F7.3).
   */
  expectedSubject?: string;
  serverTarget?: string;
  /**
   * Conditional write — a compare-and-swap on the store's plugin plane, for a surface that
   * REPLACES a plugin family it read (a re-derivation of a revoked one) rather than committing a
   * login. When set (`null` = the store held no plugin-plane credential), the derived family is
   * written only if, under the SAME lock hold as the write, the store still matches what the
   * caller read:
   *  - its plugin family's refresh token is still this value (`null`: still no plugin family),
   *    and it holds no `legacy` family (which serves the plugin plane);
   *  - with `expectedSubject`, it names exactly that account (an unknown subject is a change too);
   *  - with `serverTarget`, it names the same server (`/mcp` hub URL ≡ AS root; no server is the hosted one).
   * Otherwise nothing is written: `aborted`/`plugin-changed` (a store naming a different known
   * account stays `subject-changed`), and the just-minted family is revoked best effort. Another tool's fresh plugin sign-in committed during the exchange is
   * therefore never overwritten. Omit (the default) for the login commit's unconditional write.
   * A stored plugin family without a refresh token, or a `legacy` one, never matches.
   */
  expectedPluginRefreshToken?: string | null;
  /**
   * Refuse a minted family that is not `expectedSubject`'s: an exchange response whose `sub` is
   * absent or names another account is revoked best effort and nothing is written
   * (`exchange-failed`/{@link EXCHANGE_SUBJECT_MISMATCH}). Requires `expectedSubject` (throws
   * before the exchange without it). The mismatch is final: retrying mints and revokes again.
   */
  requireExchangeSubject?: boolean;
  /** Injectable best-effort revoker for a derived family orphaned by an abort. */
  revokeToken?: RevokeTokenFn;
  fetchImpl?: typeof fetch;
  onWarning?: (message: string) => void;
  signal?: AbortSignal;
}

/** {@link DerivePluginFamilyResult} `exchange-failed` reason of a minted family for another (or no) account. */
export const EXCHANGE_SUBJECT_MISMATCH = "subject-mismatch";

/**
 * Why {@link derivePluginFamily}'s write hold refused: a {@link CommitAbortReason} of the second
 * hold, or `plugin-changed` (only with {@link DerivePluginFamilyOptions.expectedPluginRefreshToken}).
 */
type DeriveAbortReason = Exclude<CommitAbortReason, "guard-premise-changed"> | "plugin-changed";

export type DerivePluginFamilyResult =
  | { status: "derived"; document: MachineCredentials }
  | { status: "exchange-failed"; reason: string }
  /** Review fix B2a: the hold-2 re-verification refused the write; nothing was written. */
  | { status: "aborted"; reason: DeriveAbortReason; detail?: string };

/**
 * Whether `doc` still holds the plugin plane, account and server a conditional
 * {@link derivePluginFamily} write expects ({@link DerivePluginFamilyOptions.expectedPluginRefreshToken}).
 */
function pluginPlaneUnchanged(doc: MachineCredentials, options: DerivePluginFamilyOptions): boolean {
  const families = effectiveFamilies(doc);
  if (families.legacy) return false;
  const plugin = families.plugin;
  const pluginMatches =
    options.expectedPluginRefreshToken === null
      ? plugin === undefined
      : plugin !== undefined && plugin.refreshToken === options.expectedPluginRefreshToken;
  return (
    pluginMatches &&
    (options.expectedSubject === undefined || doc.subject === options.expectedSubject) &&
    !isOfOtherServer(doc, options.serverTarget)
  );
}

/**
 * The F1.4 derivation leg alone: RFC 8693 exchange → plugin family + v1 mirror under ONE lock
 * hold. Also the retry entry point for the `partial` state. On failure NOTHING is written.
 *
 * **Hold-2 re-verification (review fix B2a).** The exchange runs with the lock released, so the
 * world may have changed before the write hold. Under the hold, the store must still match the
 * commit's expectations, or the write is refused as a result (never a throw):
 *  - subject changed to a different known account (confirmed switch between holds) ⇒
 *    `aborted`/`subject-changed`;
 *  - the store is of another server than `serverTarget` (a sign-in there between holds, which may name no
 *    account) ⇒ `aborted`/`subject-changed` (`plugin-changed` with `expectedPluginRefreshToken`): this family's tokens would be sent to that server;
 *  - store gone (machine-wide sign-out, F6) ⇒ `aborted`/`store-missing` — a signed-out machine
 *    is NEVER signed back in by recreating its store;
 *  - store unreadable ⇒ `aborted`/`store-unreadable` — never overwritten by this path (04 §1);
 *  - with `expectedPluginRefreshToken`, the plugin plane changed ⇒ `aborted`/`plugin-changed`.
 * With `requireExchangeSubject`, a minted family for another (or no) account is refused before
 * the write hold (`exchange-failed`/{@link EXCHANGE_SUBJECT_MISMATCH}); `requireExchangeSubject`
 * without `expectedSubject` is a programming error and throws.
 * On any abort the just-derived (now orphaned) family is revoked best-effort — no orphan device
 * row; so it is when the write hold throws because the lock stayed busy or the store could not be
 * encrypted (nothing was written), before the error is rethrown.
 */
export async function derivePluginFamily(
  options: DerivePluginFamilyOptions,
): Promise<DerivePluginFamilyResult> {
  if (options.requireExchangeSubject === true && options.expectedSubject === undefined) {
    throw new Error("derivePluginFamily: requireExchangeSubject needs expectedSubject");
  }
  // Pay a cold DPAPI start before the write hold (as commitAgentLogin does): a hold slowed past
  // the lock's stale threshold could be taken over and break the conditional write's atomicity.
  await options.store.warmUpCodec();
  const lock = options.lock ?? new MachineCredentialLock(options.store.baseDirectory);
  const exchange = await options.exchangeClient.exchange({
    subjectToken: options.agentAccessToken,
    clientId: options.clientId,
    ...(options.serverTarget !== undefined ? { serverTarget: options.serverTarget } : {}),
    ...(options.signal ? { signal: options.signal } : {}),
  });
  if (!exchange.ok) {
    return { status: "exchange-failed", reason: exchange.reason };
  }
  if (options.requireExchangeSubject === true && exchange.sub !== options.expectedSubject) {
    await revokeOrphan(options, exchange);
    options.onWarning?.("Token exchange minted a plugin family for another (or no) account; it was revoked and not written.");
    return { status: "exchange-failed", reason: EXCHANGE_SUBJECT_MISMATCH };
  }

  const pluginFamily: MachineTokenFamily = {
    accessToken: exchange.accessToken,
    ...(exchange.refreshToken !== undefined ? { refreshToken: exchange.refreshToken } : {}),
    ...(exchange.expiresAt !== undefined ? { expiresAt: exchange.expiresAt } : {}),
    clientId: options.clientId,
    scope: exchange.scope ?? DEFAULT_PLUGIN_SCOPE,
  };

  // SECOND lock hold (F1.4): re-verify, then write the plugin family + the v1 compat mirror
  // (applied by writeFamily). `sub` from the exchange response backfills a missing store subject
  // (04 §4 "no path writes a subject-less credential") but never overwrites a present one.
  type Hold2Outcome =
    | { ok: true; document: MachineCredentials }
    | { ok: false; reason: DeriveAbortReason; detail?: string };
  const writeHold = (): Hold2Outcome => {
    const state = safeReadState(options.store);
    if (state === null) {
      return { ok: false, reason: "store-unreadable", detail: "reading the machine credential store failed" };
    }
    if (state.status === "unreadable") {
      return { ok: false, reason: "store-unreadable", detail: state.reason };
    }
    if (state.status === "missing") {
      return { ok: false, reason: "store-missing" }; // signed out between holds — never recreate
    }
    const storedSubject = nonEmptySubject(state.credentials.subject);
    if (
      options.expectedSubject !== undefined &&
      storedSubject !== undefined &&
      storedSubject !== options.expectedSubject
    ) {
      return { ok: false, reason: "subject-changed" };
    }
    if (options.expectedPluginRefreshToken !== undefined && !pluginPlaneUnchanged(state.credentials, options)) {
      // Compare-and-swap: checked and written under this one hold, so no lock-honoring writer
      // (another process included) can land between the check and the write.
      return { ok: false, reason: "plugin-changed" };
    }
    if (isOfOtherServer(state.credentials, options.serverTarget)) {
      return { ok: false, reason: "subject-changed" };
    }
    try {
      return {
        ok: true,
        document: options.store.writeFamily("plugin", pluginFamily, {
          ...(storedSubject === undefined && exchange.sub ? { subject: exchange.sub } : {}),
        }),
      };
    } catch (err) {
      if (err instanceof MachineCredentialStoreUnreadableError) {
        // A non-lock-honoring writer corrupted the store inside our microsecond window —
        // result-shaped, never an escaping throw, never an overwrite (B2a).
        return { ok: false, reason: "store-unreadable", detail: err.message };
      }
      throw err;
    }
  };
  let outcome: Hold2Outcome;
  try {
    outcome = await lock.withLock(writeHold);
  } catch (err) {
    // Nothing was written (lock never acquired / encryption failed before any file was touched):
    // revoke the minted family like an abort, then surface the error unchanged.
    if (err instanceof CredentialLockBusyError || err instanceof MachineCredentialStoreUnwritableError) {
      await revokeOrphan(options, exchange);
    }
    throw err;
  }

  if (!outcome.ok) {
    // The derived family has no home now — revoke it best-effort so no orphan device row lingers.
    await revokeOrphan(options, exchange);
    options.onWarning?.(
      outcome.reason === "plugin-changed"
        ? "Plugin-family derivation aborted (plugin-changed): another sign-in replaced the machine's plugin credential while the exchange ran; it was kept."
        : `Plugin-family derivation aborted (${outcome.reason}): the machine's credential store changed between the commit holds.`,
    );
    return {
      status: "aborted",
      reason: outcome.reason,
      ...(outcome.detail !== undefined ? { detail: outcome.detail } : {}),
    };
  }
  return { status: "derived", document: outcome.document };
}

/** Best-effort revocation of a derived family that is not written (no orphan device row). */
async function revokeOrphan(
  options: DerivePluginFamilyOptions,
  exchange: { accessToken: string; refreshToken?: string | undefined },
): Promise<void> {
  await tryRevoke(
    resolveRevoker(options),
    exchange.refreshToken ?? exchange.accessToken,
    options.clientId,
    exchange.refreshToken ? "refresh_token" : "access_token",
    options.serverTarget,
    options.onWarning,
  );
}

// ── tools-only login commit (O10/F10) ───────────────────────────────────────────────────────────

export interface CommitToolsOnlyLoginOptions {
  store: MachineCredentialStore;
  lock?: MachineCredentialLock;
  /** The minting surface's OWN OAuth client id (stamped onto the plugin family). */
  clientId: string;
  /** The `scope=mcp:plugin` mint result (device flow with `--tools-only`, or enroll). */
  credentials: MachineCredentials;
  confirmAccountSwitch?: (info: {
    storedSubject: string;
    newSubject: string;
  }) => boolean | Promise<boolean>;
  revokeToken?: RevokeTokenFn;
  fetchImpl?: typeof fetch;
  onWarning?: (message: string) => void;
}

export type CommitToolsOnlyLoginResult =
  | { status: "committed"; document: MachineCredentials }
  | { status: "switch-declined"; storedSubject: string; newSubject: string }
  /** Review fix B2b: the guard's premise changed before the write hold; nothing was written. */
  | ({ status: "aborted"; reason: "guard-premise-changed" } & StoreUnreadableUnderHold);

/**
 * Commit a `--tools-only` (O10) mint: ONE lock hold writing the plugin family only (F10 — the
 * store then holds no agent family; App pickup is impossible by design). The same D6/F7 guard
 * applies (premise re-verified under the hold — B2b); a confirmed switch replaces the store.
 */
export async function commitToolsOnlyLogin(
  options: CommitToolsOnlyLoginOptions,
): Promise<CommitToolsOnlyLoginResult> {
  const { store, credentials } = options;
  if (!credentials.accessToken) {
    throw new Error("plugin credentials carry no access token");
  }
  // As in `commitAgentLogin`: warm the codec, or fail, before the guard and the lock.
  await store.prepareCodec();
  const lock = options.lock ?? new MachineCredentialLock(store.baseDirectory);

  const guard = await runAccountSwitchGuard({ ...options, revokeReplacedAfterWrite: true });
  if (guard.kind === "declined") {
    return {
      status: "switch-declined",
      storedSubject: guard.storedSubject,
      newSubject: guard.newSubject,
    };
  }

  const hold = await commitFamilyUnderHold({
    store,
    lock,
    name: "plugin",
    family: tokenFamily(credentials, options.clientId, DEFAULT_PLUGIN_SCOPE),
    serverTarget: credentials.serverTarget,
    subject: credentials.subject,
    guard,
  });
  if (!hold.committed) {
    options.onWarning?.(
      hold.storeUnreadable !== undefined
        ? SWITCH_UNREADABLE_WARNING
        : "Tools-only login aborted: the machine's stored account changed while the sign-in was being confirmed; retry to re-evaluate.",
    );
    return abortedByHold(hold);
  }
  await revokeReplacedFamilies(hold, options);
  return { status: "committed", document: hold.document };
}

// ── machine-wide sign-out (F6/D5) ───────────────────────────────────────────────────────────────

export interface SignOutMachineWideOptions {
  store: MachineCredentialStore;
  lock?: MachineCredentialLock;
  /**
   * The component's own client id — presented when revoking a family that stores none
   * (`families.legacy`, F6.2; RFC 7009 returns 200 even for a wrong id/invalid token).
   */
  defaultClientId?: string;
  /** Injectable best-effort revoker, told the document's `serverTarget`; defaults to RFC 7009 against it. */
  revokeToken?: RevokeTokenFn;
  fetchImpl?: typeof fetch;
  onWarning?: (message: string) => void;
}

export interface SignOutMachineWideResult {
  /** Per-family best-effort revocation outcomes (empty when nothing was revocable). */
  revoked: Array<{ family: string; ok: boolean }>;
  /** True when the store file was deleted (the F6 delete path ran). */
  deleted: boolean;
}

/**
 * Machine-wide sign-out (F6, D5 — "signs out all tools on this machine"; the caller shows the
 * confirmation): best-effort RFC 7009 revocation of EVERY family's refresh token (stored
 * `clientId`, falling back to `defaultClientId` for legacy — F6.2), then the 04 §2 delete path —
 * acquire lock → unlink store → release → unlink lock. Failed/offline revokes never block the
 * local delete (F6.4: families die naturally at ≤30 d). Throws {@link CredentialLockBusyError}
 * when the lock stays contended — sign-out must not delete the store mid-rotation; retry.
 */
export async function signOutMachineWide(
  options: SignOutMachineWideOptions,
): Promise<SignOutMachineWideResult> {
  const { store } = options;
  const lock = options.lock ?? new MachineCredentialLock(store.baseDirectory);
  const revoked: Array<{ family: string; ok: boolean }> = [];

  const state = safeReadState(store);
  if (state?.status === "ok") {
    const document = state.credentials;
    const revoke =
      options.revokeToken ?? resolveRevoker({ credentials: document, ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}) });
    for (const [name, family] of Object.entries(effectiveFamilies(document))) {
      const token = family?.refreshToken;
      if (!token) continue;
      const clientId =
        typeof family.clientId === "string" && family.clientId
          ? family.clientId
          : options.defaultClientId;
      if (!clientId) {
        options.onWarning?.(
          `Cannot revoke the '${name}' family server-side (no client id known); it will be deleted locally and expire naturally.`,
        );
        continue;
      }
      revoked.push({
        family: name,
        ok: await tryRevoke(revoke, token, clientId, "refresh_token", document.serverTarget, options.onWarning),
      });
    }
  } else if (state?.status === "unreadable") {
    options.onWarning?.(
      "Machine credential store is unreadable — server-side revocation is impossible; deleting the local store (explicit sign-out).",
    );
  }

  // The 04 §2 delete path: acquire → unlink store → release (which unlinks the lock file).
  await lock.deleteStoreUnderLock(() => store.delete());
  return { revoked, deleted: true };
}
