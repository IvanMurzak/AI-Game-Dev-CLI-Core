# Changelog

All notable changes to `@baizor/gamedev-cli-core`.

Versions are set at publish time by the `release.yml` workflow input (`gh workflow run release.yml
-f version=X.Y.Z`); `package.json` intentionally stays at `0.0.0` in-repo. On the 0.x line the
MINOR component is the breaking-capable one (caret consumers on `^0.3.0` do not auto-resolve
`0.4.0` — adopt deliberately).

## Unreleased

### Fixed — saving a renewed sign-in on Windows no longer blocks the event loop (minor, DEV-1356)

- `MachineCredentialProvider` encrypted a renewed token with a synchronous PowerShell call, so a long-running host (the
  desktop App's sign-in service) answered nobody meanwhile: 0.3 to 0.6 s as a rule, up to 20 s. It now waits for PowerShell
  asynchronously, in the same hold of the credential lock and with the same 20 s limit. The file and its protection
  are the same.
- The renewed token is what this process reads from the start of that wait, so a sign-out meanwhile revokes it and not the
  spent one.
- A `process.exit` during that wait still saves the renewed token first, synchronously, and releases the lock.
- A file that something changed without the lock meanwhile is not overwritten; the renewal is merged into it after the lock.

### Fixed — a revoker given to a sign-out learns which server the saved tokens are of (minor, DEV-1337)

- `signOutMachineWide` gave every saved token to an injected `revokeToken` without its server, so a surface that uses one
  server sent it the tokens of another. `RevokeTokenFn` has a fourth, optional argument, `serverTarget`: the server that
  issued the token, absent when the saved sign-in names none. The login commits pass it too.
- **A surface that injects a revoker must send the token there to benefit.** A revoker with three parameters still
  type-checks and works as before; without one, tokens already went to their own server.

### Fixed — a sign-in on another server no longer relabels the saved tokens of the old one (minor, DEV-1336)

- The saved sign-in has one server for all its tokens. A sign-in on another server that named no account (an enroll
  answered without `sub`), or the same account id, was merged into it: the old server's tokens were then sent to the new
  server. `MachineCredentialStore.writeFamily` with a `serverTarget` of another server now replaces the document. The
  login commits and `runEnroll` then revoke the replaced tokens (best effort) and say so through `onWarning`.
- Replaced tokens are revoked on the server that issued them. After a confirmed account switch to another server they
  were sent to the new one. An injected `revokeToken` gets only tokens of the new sign-in's server; another server is
  asked directly, for at most 3 s, and not at all when the saved sign-in does not name it.
- `derivePluginFamily` with a `serverTarget` returns `aborted`/`subject-changed` (`plugin-changed` with
  `expectedPluginRefreshToken`) when the store is of another server by
  the time it writes; the tokens it got were saved as that server's.

### Fixed — a project key is never minted or cached for the wrong account when the sign-in changes meanwhile (minor, DEV-1333)

- `getOrMintProjectKey` and `regenerateProjectKey` checked the account and the server of the saved sign-in once, at the
  start. When someone signed in as another account before the mint or its retry after a 401, the key of the new account was
  cached as the old account's, and a regenerate asked to revoke the old account's key with the new account's token, which
  revokes nothing, without a warning. After a sign-in on another server, that server's token was sent to this issuer.
- The account and the server now come from the same saved sign-in as the token, each time. The key is cached as the account
  that minted it (the `sub` of the token, else the stored `subject`), only that account's previous key is revoked, and a sign-in on another server gives `no-login`.
- New: `MachineCredentialProvider.getCredentials`, which is `getAccessToken` that returns the document the token comes from.

### Fixed — a second 401 with the same old token no longer fails as "sign in again" (minor, DEV-1331)

- Two requests got a 401 with the same access token, and the second called `MachineCredentialProvider.refresh` just after
  the first had renewed it: it failed with "refresh already attempted for this family within the current skew window",
  although a good token was saved. `refresh` now takes `rejectedAccessToken`, the token the server refused. When another
  one is saved by now, also by another process, the call returns it without a request, even without a refresh token. One
  about to expire is renewed first, and returned when that fails; an expired one is only renewed. A token another process
  saves while the renewal of the rejected one fails is returned too.
- **Callers must pass the option to benefit**; without it `refresh` works as before. The new token rejected too still
  counts for the limit of one refresh per 60 s.
- The new type `CredentialRefreshOptions` is `CredentialCallOptions` plus that option; `getAccessToken` does not take it.
- `getOrMintProjectKey` and `regenerateProjectKey` pass it after a refused mint.

### Changed — `deviceLogin` polls at the interval the server gives, also below 5 s (minor, DEV-1319)

- An `interval` shorter than 5 s was raised to 5 s, so a server that grants at once still cost 5 s. It is now used as given,
  but never below 1 s. Without a usable `interval` (absent, zero, negative, not a number) it is 5 s as before.
  ai-game.dev gives 5 s, so sign-ins there poll as before.
- `defaultPollIntervalMs` is the interval for a server that gives none; it was a floor under the server's value.

### Fixed — `readTimeoutMs` limits every read of the saved sign-in, also during a refresh (minor, DEV-1325)

- A refresh read the store again under its lock with a call that blocked for up to 20 s, whatever `readTimeoutMs` said. A
  file that has not changed is no longer decrypted again (one PowerShell less per refresh). A changed one is read within
  what is left of `readTimeoutMs`, at most 20 s, without blocking the event loop; `signal` ends that wait too, and the
  call then rejects with the signal's reason.
- A refresh token the server refused while another process replaced the file: when that file cannot be read in time, the
  call fails with the timeout error (retry). It was "sign in again".
- The refresh after a refused mint of a project key keeps to `readTimeoutMs` too; when it times out the result is
  `no-login` with `codecFailure: "timeout"`, not the mint's `HTTP 401`.
- `setupMcp` says to retry when the sign-in could not be read in time; it said to sign in.

### Fixed — overlapping calls and an aborted refresh no longer fail as "sign in again" (minor, DEV-1327)

- Two calls of `MachineCredentialProvider.getAccessToken` / `refresh` at once, when the token needed a refresh: the second
  failed with `credential lock is non-reentrant`, even while its token was still valid. They now run one after another
  (also for different families, and for two providers with one `lock`), and a call that waited gets the token the one
  before it got, without a request of its own. When that one failed, it fails the same way. Its `signal` ends the wait;
  `readTimeoutMs` does not count it.
- A refresh ended by the caller's `signal` held the next one back for 60 s, with "This operation was aborted" as the
  reason to sign in. It is now 5 s, the message says to retry shortly, and the next request presents the same client id.
  The aborted call rejects with the signal's reason, unless its token is still valid or the server had refused it. A call
  aborted before its request sends none and holds nothing back. A call that waited for the aborted one and needs a new token
  sends the request again after 1 s instead of failing.
- `HttpTokenRefresher.refresh` returns `transient: true` for an abort too; it was `false`.
- `getOrMintProjectKey` and the regenerate call could not cache the new key while a refresh of the same provider ran.

### Added — what the CLIs say and how long they wait when the saved sign-in cannot be read or written (minor, DEV-1325)

- `createProjectKeyResolver` takes `{ readTimeoutMs }`. Without it the limit is `SIGN_IN_READ_LIMIT_MS` (60 s); it was two
  tries of 60 s.
- `savedSignInStatus`: whether there is a saved sign-in, without decrypting it.
- `signInError`, `isSignInReadTimeout`, `SIGN_IN_READ_TIMEOUT_MESSAGE`, `NO_KEY_READ_TIMEOUT_WARNING`,
  `SIGN_IN_READ_LIMIT_MS`, `SIGN_IN_RECHECK_MS`: from `cli/src/utils/sign-in-store.ts` of the three engine CLIs, where
  `isSignInReadTimeout` is `isReadTimeout`. Their `createKeyResolver(credentials)` is
  `createProjectKeyResolver(adapter, credentials)`.

## 0.15.0 — 2026-12-31

### Added — a refusal until the new Terms are accepted has its own code and exit 4 (minor, DEV-1210)

- `ExitCode.LegalAcceptanceRequired` (4) and the `ToolFailureCode` `LEGAL_ACCEPTANCE_REQUIRED`: `classifyHttpFailure` and
  `classifyToolFailure` return them for an HTTP 451 whose server text contains `LEGAL_ACCEPTANCE_REQUIRED` (it was `USAGE`,
  exit 2). Any other 451 is as before. A `Record<ToolFailureCode, …>` in a consumer needs the new key.
- `mcpReadinessProbe` counts a 451 as an answering server, like 401 and 403: a session starts no second editor and does not
  wait out its timeout; the call reports the refusal.

### Fixed — a saved sign-in that PowerShell did not decrypt in time is no longer taken for "signed out" (minor, DEV-1240)

- `MachineCredentialProvider.getAccessToken` and `refresh` throw `MachineCredentialStoreUnreadableError` with
  `codecFailure: "timeout"` when the read timed out; it was `LoginRequiredError`, which a surface shows as signed out.
  Every other unreadable store is `LoginRequiredError` as before.
- Both wait for PowerShell without blocking the event loop: up to 60 s, and once more after a timeout, so a PowerShell
  that never answers takes 120 s (it was one blocking call of 20 s). The new `readTimeoutMs` limits that read and
  nothing else; `signal` ends the wait too, and the call then rejects with the signal's reason. Concurrent reads of the
  same file share one PowerShell, and a file replaced or removed meanwhile is read again.
- `getOrMintProjectKey` and the regenerate call read the sign-in the same way (`readTimeoutMs` too); after a timeout their
  `no-login` reason says to retry, not to sign in again.
- `MachineCredentialStore.writeFamily` with `replaceUnreadable` (every login commit) no longer replaces a store whose
  read timed out: the other families in it were lost. It throws `MachineCredentialStoreUnwritableError`, as for a write
  that timed out, and the same sign-in can be saved again.
- A PowerShell that ends without an error and without output reads as `unreadable`; it was `missing`, i.e. never signed in.

### Fixed — a renewed token that could not be saved no longer costs the user the sign-in (minor, DEV-1243)

- When PowerShell hung after the server had renewed the token, the file kept the spent refresh token. The next process, or
  this one a minute later, sent it again, and the server could revoke the whole sign-in. `MachineCredentialProvider` now
  saves the renewed token again: at once, and in a process that stays three times more (1, then 5, then 15 minutes
  later). PowerShell then runs outside the credential lock, and a newer token, another account or a sign-out in the file
  is never overwritten.
- `getAccessToken` and `refresh` wait for the first of these tries, up to 20 s or until `signal`, so a CLI that calls
  `process.exit` after its command has saved it when PowerShell answers in that time. A process that ends by itself
  stays up to 60 s for a try under way (longer only while another process holds the credential lock), not for the next one.
  If PowerShell answers in none of them, the file keeps the spent token.
- Until it is saved, every `MachineCredentialStore` of the process reads the renewed token instead of the spent one in the
  file, a sign-out revokes it, and it is never sent twice.
- A renewal starts PowerShell three times instead of four: `MachineCredentialStore.writeFamily` takes the `state` read
  under the same lock hold, and uses it only while the file is unchanged.
- `process.exit` stops a PowerShell that an asynchronous read or write still waits for; it was left running.

### Added — why a saved sign-in could not be read (minor, DEV-1240)

- `codecFailure` (`CredentialCodecFailure`) on the `unreadable` state of `readState` and on
  `MachineCredentialStoreUnreadableError`, set when the codec did not decrypt the file, and
  `timeout` also when reading the file itself timed out (a network home). A closed value, safe to report.
  Also on a `LoginRequiredError` and a `no-login` project-key result that such a read caused.
- `MachineCredentialStore.readStateAsync({ signal?, timeoutMs? })`: `readState` for a surface that can wait, as above. Not for
  use under the credential lock.

## 0.14.0 — 2026-12-27

### Changed — an answer that `fetch` stopped waiting for is a `timeout` (minor, DEV-1074)

- `networkFailureReason` returns the new `NetworkFailureReason` value `timeout` for `UND_ERR_HEADERS_TIMEOUT` and
  `UND_ERR_BODY_TIMEOUT` (Node's `fetch`: 300 s without headers, or without a new part of the body); it returned
  `undefined`. `classifyToolFailure` maps it to `TIMEOUT` (exit 14): the operation may still be running. A
  `Record<NetworkFailureReason, …>` in a consumer needs the new key.
- A sign-in whose answer stalls in the body for 300 s now reads "Cannot reach the authorization server: …" instead of
  "Authentication failed: …", as a dropped connection does.

### Added — why the Windows credential codec could not run (minor, DEV-1031)

- `MachineCredentialStoreUnwritableError.codecFailure` (`CredentialCodecFailure`): `no_host`, `timeout`,
  `refused` (Constrained Language Mode, or Windows would not start PowerShell) or `other`. A closed value,
  safe to report and to word a message from; the raw error stays on `cause`.
- `MachineCredentialStore.prepareCodec(signal?)`: `warmUpCodec` that throws when the codec cannot run.
- `storeUnreadable` (a `CredentialCodecFailure`) on an `aborted`/`guard-premise-changed` result of
  `commitAgentLogin`, `commitToolsOnlyLogin`, `runEnroll` and `commitFamilyUnderHold`: the user confirmed the
  account switch, but the store could not be read under the lock. No other account was found, nothing was
  written or revoked, and the same commit can be tried again.
- `revokeReplacedAfterWrite` of `runAccountSwitchGuard`, `replaced` of `commitFamilyUnderHold` and
  `revokeReplacedFamilies`: for a surface that builds its own commit from these parts (see the fix below).

### Fixed — a confirmed account switch signs the old account out only once the new sign-in is saved (DEV-1031)

- `commitAgentLogin`, `commitToolsOnlyLogin` and `runEnroll` revoked the old account's tokens before the write:
  when that failed, the machine kept a saved sign-in the server refused. Now they are revoked right after the
  first successful write. `runAccountSwitchGuard` called without the new option behaves as before.
- A PowerShell that stops answering after it had worked: the credential lock is held for one 20 s call instead
  of up to three (a read that timed out is no longer followed by a write), and the next login commit waits for
  PowerShell asynchronously, without the lock.

### Changed — a login commit fails before the credential lock when PowerShell cannot encrypt (DEV-1031)

- `commitAgentLogin` and `commitToolsOnlyLogin` throw the same `MachineCredentialStoreUnwritableError` as
  before, but, when the codec has not run in this process yet or its last call timed out, from an asynchronous
  check without the lock: a PowerShell that never answers no longer blocks the event loop and the lock (up to
  40 s), and no account-switch question is asked for a sign-in that cannot be saved. An aborted `signal` of
  `commitAgentLogin` ends that check. PowerShell can still fail after it: the write then throws as before.
- A PowerShell that a policy or an antivirus blocks (`EPERM`, `UNKNOWN`) is that same error too; a login
  commit used to throw Node's own spawn error.
- A PowerShell that exits without output fails the write; it used to leave an empty credential file.
- How the file is protected is unchanged (DPAPI, CurrentUser, no entropy, no fallback).

## 0.13.1 — 2026-12-15

### Changed — npm update check: at most once per hour, interactive runs only (patch, DEV-362)

Default behaviour: consumers get it without opting in.

- `checkForNpmUpdate` asks the registry at most once per hour (the cached version was trusted for
  24 h) and records the attempt before the request, failed ones included: a registry that hangs or
  refuses used to cost every command up to the 3 s fetch timeout, now it costs one command per hour.
  The cache keeps the last known version across failures; a timestamp in the future (clock set back)
  counts as stale.
- It does nothing (no file, no network) when stderr is not a terminal, so agent and piped runs such
  as `run-tool` pay no update check; `interactive` overrides the detection.

## 0.13.0 — 2026-11-27

### Added — conditional plugin-family write for a re-derivation (minor)

- `derivePluginFamily` takes `expectedPluginRefreshToken` (`string | null`): a compare-and-swap on
  the store's plugin plane. Under the same cross-process lock hold as the write, the store must
  still hold that plugin refresh token (`null`: no plugin family), no `legacy` family and, when
  given, exactly `expectedSubject`'s account and `serverTarget`'s server; otherwise nothing is
  written, the result is `aborted`/`plugin-changed` (a different known account stays
  `subject-changed`) and the minted family is revoked best effort. A surface that
  re-derives a revoked plugin family no longer overwrites a fresh plugin sign-in another tool
  committed during the exchange (DEV-277).
- `requireExchangeSubject: true` refuses (revokes, never writes) a minted family whose `sub` is
  absent or not `expectedSubject`: `exchange-failed` with reason `EXCHANGE_SUBJECT_MISMATCH`
  (`"subject-mismatch"`, final: do not retry). It requires `expectedSubject` (throws without it).
- Both are opt-in: without them `derivePluginFamily` and `commitAgentLogin` behave as before. The
  type of `DerivePluginFamilyResult`'s `aborted` reason gains `"plugin-changed"`.

### Fixed — `derivePluginFamily` called directly

- It warms the Windows DPAPI codec before its write hold (as `commitAgentLogin` already did), so a
  cold PowerShell start no longer stretches the hold toward the lock's stale threshold.
- A write hold that throws without writing (`CredentialLockBusyError`,
  `MachineCredentialStoreUnwritableError`) now revokes the minted family before rethrowing.

## 0.12.0 — 2026-11-14

### Fixed — a copied project never closes the original project's editor (minor: 0.12.0)

- Copying a project folder copied its `.ai-game-dev/session.json`, and the copy's session trusted
  that lease (same machine, pid alive, same start time): `close --owned-only`, `open` with a window
  and `run-tests` in the copy closed the ORIGINAL project's editor. A lease now records the project
  folder it was written for (`SessionLease.projectRoot`); in another folder it is stale (removed,
  its editor never touched) and the copy starts its own editor. A lease written before this field
  counts only when the editor's command line opens this project (`EditorLaunchSpec.opensProject`,
  for Unity `-projectPath`, Godot `--path`, Unreal the `*.uproject` folder; symlink- and, on
  Windows and macOS, case-insensitive); when the command line cannot be read it is never closed.
- New: optional `SessionProcessOps.commandLine` (default `readProcessCommandLine`:
  `/proc/<pid>/cmdline`, `Win32_Process.CommandLine`, `ps -ww -o args=`),
  `sessionLeaseNamesProject(lease, root)` (a cheap pre-check for CLIs), and the path helpers
  `samePath`, `canonicalPath`, `commandLineFlagValues`, `commandLineFileArgs`,
  `commandLineOpensFolder` (an unquoted `ps` line is ambiguous: the longest candidate that exists
  is the editor's argument; a relative one never counts).

### Added — one RQL statement splitter and router for the engine CLIs (minor: 0.12.0)

- `splitRqlStatements(text)`: RQL request text split into its `;`-separated statements exactly as RQL splits them
  (spec §14, its `fixtures/statements/cases.json` vendored as tests): `;` separates only outside strings (either
  quote, backslash escapes), `backtick` identifiers and brackets; statements trimmed (.NET whitespace), blank ones
  dropped; text of only separators is one blank statement; no statement cap (RQL reports too many itself).
- `rqlToolFor(text)`: `rql-mutate` when any statement ends in `set` / `call`, else `rql-query`;
  `rqlTextVerb(text)` (`call` over `set`, for save receipts); `stripRqlToolNames(text)` strips a pasted
  `rql-query` / `rql-mutate` from each statement. Replaces the three engine CLIs' own copies, which already differed
  (Godot returned no statement for blank text).
- `rqlToolCall(query, options, noQueryUsage)` (`RqlCallOptions`, `RqlToolCall`): the `rql` command line's tool call
  or usage error (`--schema [type]` → `rql-schema`; `--dry-run` / `--max-targets` only with `rql-mutate`; blank
  text, RQL's rule, is the CLI's `noQueryUsage`), routed by `rqlToolFor`, a pasted tool name stripped from each
  statement. Replaces the `rqlToolCall` / `rqlCall` copies of the Unity, Godot and Unreal CLIs; `maxTargets` is a
  number the CLI has already parsed and range-checked (Unreal parses its string option first).
- `rqlStages` and `splitRqlStatements` share one lexical scan (strings, `backtick` identifiers, brackets; RQL has no
  comments), so `|` and `;` are found outside the same places.

### Deprecated

- `isRqlMutation(query)`: use `rqlToolFor` / `rqlToolCall`. It stays exported and now equals
  `rqlToolFor(query) === RQL_MUTATE_TOOL`, so a write in any statement, not only the last, counts.

## 0.11.1 — 2026-11-11

### Added — one mapping of a dropped connection to its failure reason (patch: 0.11.1)

- `networkFailureReason(err)` (`NetworkFailureReason`): `connection-refused` / `connection-reset` /
  `network-error` from a transport error's `code`, its `cause` chain (where `fetch` puts undici's
  code) and an `AggregateError`'s attempts; `undefined` otherwise. A connection the server took and
  then dropped is `connection-reset` (exit 7 `UNREACHABLE` through `classifyToolFailure`), whatever
  Node called it: `ECONNRESET` (also "socket hang up"), `EPIPE`, `ECONNABORTED`, undici's
  `UND_ERR_SOCKET` ("other side closed" before the headers, "terminated" mid-body),
  `UND_ERR_CLOSED`, `ERR_STREAM_PREMATURE_CLOSE`. The engine CLIs reported most of these as
  `unknown` (exit 1 `ERROR`), because they matched `ECONNRESET` on the first cause only.
  `ETIMEDOUT`, `ENETUNREACH`, `EHOSTUNREACH`, `ENETDOWN`, `EHOSTDOWN` and
  `UND_ERR_CONNECT_TIMEOUT` are `network-error`.
- `describeAuthNetworkError` reads the same code table: `EPIPE`, `ECONNABORTED`, `UND_ERR_CLOSED`,
  `ERR_STREAM_PREMATURE_CLOSE`, `ENETDOWN` and `EHOSTDOWN` now also read "Cannot reach the
  authorization server", like the codes it already knew.

## 0.11.0 — 2026-11-11

### Added — one mapping of a failed tool call to exit and error codes (minor: 0.11.0)

- `classifyToolFailure(failure)`: the exit code and envelope error code of a failed `run-tool`,
  `run-system-tool`, `exec`, `rql` or `tools` call, the same in all three engine CLIs. It keys on
  the MCP server's HTTP status (400 / other 4xx → 2 `USAGE`, 404 → 2 `NOT_FOUND`, 401/403 → 6
  `NOT_AUTHENTICATED`, 409/422/500 → 6 `TOOL_FAILED`, 502 → 7 `UNREACHABLE`, 408/504 → 14 `TIMEOUT`,
  429/503 → 17 `BUSY`), reads the server's error text for two cases (a 422 `[invalid_params]` is
  `USAGE`; a server text that starts with "No engine plugin is connected" or "The engine for this
  project is not connected" is `UNREACHABLE` on any status but 422), and otherwise
  classifies by why no answer came (refused / reset / network → 7, `--timeout` → 14, invalid input
  → 2, not authenticated → 6, aborted / unknown → 1 `ERROR`). Also `classifyHttpFailure`,
  `classifyEditorStartFailure` (no project at the path → 2 `NOT_FOUND`, a bad option → 2 `USAGE`, build failed → 6 `COMPILATION_FAILED`,
  start lock busy → 17 `BUSY`, else 7 `UNREACHABLE`), and `serverErrorText`.
- `TOOL_FAILURE_CODES`: that table, as data. The `commands` manifest gains `errorCodes` with it;
  `toolFailureCodeLine` prints one row for a text-mode `commands`.
- The envelope error has an optional `httpStatus` (`errors[{code, message, httpStatus}]`), and
  `CommandOutput.record(code, message, httpStatus?)` records it.
- `EXIT_CODES` descriptions name the error codes and HTTP statuses that lead to each exit code. The
  exit-code numbers do not change.

## 0.10.0 — 2026-11-11

### Added — helpers the engine CLIs each kept a copy of (minor: 0.10.0)

- `semver`: `isNumericVersion`, `isNewerVersion` — the loose
  dot-separated-digits compare `unity-mcp-cli` and `godot-cli` kept byte-identical copies of.
- `update-check` (new): `fetchLatestNpmVersion`, `checkForNpmUpdate` (24 h JSON cache, never throws),
  `npmGlobalInstallCommand`, `isRunningViaNpx`. The notice's wording and colours stay in each CLI.
- `json-parse` (new): `parseJsonStrict` and `JsonParseError` (position + pointer snippet) for
  command-line JSON input.
- `rql` (new): `RQL_QUERY_TOOL` / `RQL_MUTATE_TOOL` / `RQL_SCHEMA_TOOL`, `rqlStages`, `rqlLastVerb`,
  `isRqlMutation`, `stripToolName`, `decodeQueryFile` — which rql-* tool a command-line query goes to.
- `emitProgress` is generic over the event type, so a CLI with a narrower event union can use it
  (non-breaking: the default is `ProgressEvent`).

### Fixed — a project-key cache that cannot be written reports one actionable line

- `ProjectKeyStore.put` no longer rethrows the raw codec or file-system error (a DPAPI PowerShell
  command line and its exception text, a bare `EACCES`). It throws the new
  `ProjectKeyStoreWriteError` with a `stage` (`unreadable` / `encrypt` / `write`), the cache
  `filePath`, and a message that says what failed, which file and what to do; the original error is
  kept on `cause`. No secret ever reaches the message. The cache file is left untouched in every stage.
- `getOrMintProjectKey` / `regenerateProjectKey` (and so `setup-mcp`) report that message in their
  "minted but could not be cached" warning; the command still succeeds.

## 0.9.0 — 2026-11-10

### Added — the engine CLIs' command-line contract (minor: 0.9.0)

- **One contract for `unity-mcp-cli`, `unreal-mcp-cli` and `godot-cli`, moved here from their three
  copies** (new module `cli-contract`): `ExitCode` and `EXIT_CODES` (code, name, description),
  `UsageError`; `OUTPUT_FORMATS`, `isMachineFormat`, `parseFormat`, `formatFromArgv`; the envelope (`Envelope`, `renderEnvelope`, `writeEnvelope` — synchronous,
  once per process) and `CommandOutput` (`progress` / `warn` / `record` / `emit` / `finish`, an exit
  safety net, `console.log` / `console.info` on stderr in json/ndjson); `exitAfterFlush` / `CommandExit`;
  the entry-point helpers `classifyCliError` and `writeFailureEnvelope`; and `buildCommandManifest`
  for `commands --format json`. Library-safe: no side effect at import, `finish` sets
  `process.exitCode` and only `exitAfterFlush` exits. Differences the three copies had, resolved:
  - the manifest's `exitCodes[].name` is the `ExitCode` key (`CommandFailed`, as Unreal and Godot
    printed; Unity printed `COMMAND_FAILED`), with one engine-neutral description per code;
  - the manifest carries `globalOptions` (Unity), option `choices` (Unreal), leaves hidden commands and
    options out (Unity), and lists commands in registration order (Godot sorted them);
  - `parseFormat` trims and lower-cases (Unity) and reports `--format must be one of: …` (Unity's
    wording); it throws a `UsageError` instead of exiting;
  - `formatFromArgv` stops at `--`, trims and lower-cases (Unity), and the last `--format` wins (as in
    commander; all three took the first); a failure envelope names the first argument that is a known
    command (Unity), else the program name (Unreal, Godot; Unity used `""`); an error that reaches the
    entry point while a json/ndjson command runs goes through that command's output (its name, warnings);
  - the envelope is written synchronously, once per process, with the exit safety net (Unity); Unreal and
    Godot wrote it asynchronously and had no safety net; a Windows console still gets it through
    `process.stdout.write` (UTF-8 converted for the console); `console.debug` / `console.dir` also go
    to stderr in json/ndjson;
  - a commander error with exit code 0 is informational; every other commander error is a usage error (2).
- **`decideLocalFallback`** (new module `local-fallback`): the sign-in rule for a Cloud-mode command
  without its sign-in — `fallback` to the project's local server only when the machine store is
  `missing`, otherwise `refuse-signed-in` (`NOT_AUTHENTICATED`, exit 6); `use-cloud` when the cloud has
  what it needs. Plus `machineCredentialStatus` (a store that throws is `unreadable`, never `missing`)
  and `signedInButUnusableMessage(cli)`.
- **`killProcessTree`**, exported.

### Fixed — quiet unreadable sign-in, editor children killed with the editor

- **An unreadable or corrupted `credentials.json` no longer prints PowerShell's DPAPI exception.** The
  codec's stderr is captured instead of inherited, and `readState()` reports one line —
  `STORED_SIGN_IN_UNREADABLE_REASON`: "the stored ai-game.dev sign-in cannot be read; run login" — for
  a blob DPAPI refuses and for a document that does not parse; a PowerShell that did not answer in time
  reports `STORED_SIGN_IN_READ_TIMEOUT_REASON` (retry). The raw error stays on `cause`. When no
  PowerShell host can start at all, the reason still names that remedy.
- **A forced editor close kills the whole process tree.** `EditorSession`'s `forceKill` (and
  the internal `terminateProcess(pid, true)`) ran `taskkill /F /PID` on Windows and SIGKILL to the pid on POSIX, so
  the editor's children (shader compilers, the console wrapper, workers) survived it. It now runs
  `taskkill /PID <pid> /T /F`, and on POSIX signals the process group the detached editor leads
  (falling back to the pid alone when it leads none; never group 1 or this process).

### Changed — a branded page after browser sign-in (patch)

- **The loopback redirect page is restyled and outcome-aware.** After the browser hands the sign-in
  back, it now shows a dark, AI Game Dev–branded card instead of a bare white page, with one of three
  outcomes taken from the redirect: authorized (the app finishes the sign-in), cancelled (`access_denied`), or failed (any other
  error, or no `code`). Still
  self-contained (inline CSS and SVG, no script or remote asset) and now served with
  `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, `Referrer-Policy:
  no-referrer` and `Cache-Control: no-store`. The redirect's error text is never echoed into the page.

## 0.8.0 — 2026-11-05

### Added — the account-switch question about the surface's own account (minor: 0.8.0)

- **`fallbackStoredSubject` on `commitAgentLogin` (and `runAccountSwitchGuard`), a third
  `evaluateAccountSwitch` parameter.** The account the login surface is signed in as (the App's
  session subject). When the machine store names no account (missing, unreadable, or subject-less), a
  mint for another account asks `confirmAccountSwitch` with it as `storedSubject`, exactly as a
  store-named account is asked: a decline revokes the mint and writes nothing (`switch-declined`), no
  callback declines. A confirmed switch writes as a login to an account-less store does (merged in;
  families of an unknown account are kept, not revoked). A store naming any account other than the new
  one, the fallback account included, written while the question waited aborts the commit
  (`guard-premise-changed`): nothing is replaced and the surface asks again on retry. A store that names
  an account is compared as before and the fallback is ignored. Omitted: unchanged behaviour. Consumers
  that rely on the question must require `^0.8.0`.

## 0.7.2 — 2026-10-23

### Fixed — credential refresh robustness (production `invalid_grant` loops)

- **Client-id fallback for families that store no `clientId`.** An old engine plugin that predates
  the `families` schema rewrites `credentials.json` as pure v1 (dropping the plugin family's
  `clientId`), and enroll credentials from servers older than a6 carry none either. The CLIs read
  those as a client-less family and refreshed them with their OWN id (`unity-mcp-cli`,
  `godot-cli`), which the server refuses with `client_id does not match the refresh token` — a
  check it makes on a live token without writing anything. `MachineCredentialProvider` now presents
  the other first-party ids on exactly that answer (the CLI's sibling plugin first, then
  `agd_enroll`, then the rest of `FIRST_PARTY_REFRESH_CLIENT_IDS`), within one lock hold and a 20 s
  budget, and records the id that worked on the family. A family with a stored `clientId` is never
  re-presented under another id. A mismatch on every candidate is reported as "the saved sign-in
  was issued to another application … sign in again" — never as a family death (no `family-dead`
  telemetry, nothing persisted). New option `fallbackClientIds` (`[]` disables); the candidates
  come from the engine adapters (new optional `EngineAdapter.pluginClientId`).
- **Dead-family verdicts persist across processes.** The verdict is written as the hash-only sidecar
  `plugin-dead-family.json` next to the store (`{version, refreshTokenSha256, reason,
  declaredDeadAt}` — the same file MCP-Plugin-dotnet's `PersistedDeadFamilyMemo` uses), so the
  next CLI run no longer re-presents a token the server already declared dead. A client-id mismatch
  is never persisted, and a recorded mismatch verdict is ignored. New exports
  `PersistedDeadFamilyMemo`, `DEAD_FAMILY_MEMO_FILE_NAME`, `hashRefreshToken`; option
  `persistDeadFamilyMemo` (default `true`).
- **Transient refresh failures are retried inside the server's rotation grace window.** A network
  error, timeout, 5xx/429/408 or non-JSON body is now `transient` on `TokenRefreshResult` (a
  throwing refresher counts as transient too, and a transient response is never a dead verdict even
  when it carries `invalid_grant`). When the caller needs a new token (expired, or a reactive
  `refresh()`), the provider retries once after ~1 s — re-reading the store first, so a peer's
  rotation is adopted, and presenting the client id whose attempt failed transiently first, so the
  retry hits the server's same-client grace. Then the family is held back for
  `TRANSIENT_REFRESH_COOLDOWN_MS` (5 s) instead of the whole 60 s skew window — a lost rotation
  response no longer turns into `reuse detected; token family revoked`. New option
  `transientRetryDelayMs`.
- **Clearer sign-in messages.** `TokenRefreshResult` failures carry the server's `error_description`
  (`description`; also on the `family-dead` telemetry event). A dead family raises
  `LoginRequiredError("login required: the saved sign-in is no longer valid (invalid_grant: refresh
  token has expired); sign in again")`; an expired token whose refresh failed transiently says
  "retry shortly" instead.

## 0.7.1 — 2026-10-19

Follow-ups to `EditorSession` from the Unity, Godot and Unreal CLI integrations. New options are
opt-in, but some defaults change for every consumer on `^0.7.0` — see **Changed**.

### Added — editor-session follow-ups

- **The lease records the server.** New `EditorSessionOptions.serverUrl` / `connectionMode`, written
  into the lease as optional `SessionLease.serverUrl` / `connectionMode`, so `close --owned-only` and
  `open` reach the editor's plugin without a `--url`. Leases written by 0.7.0 (without them) still
  parse. New `readSessionLease(projectRoot)` reads the lease before any session (or connection) is
  built.
- **`beforeLaunch(projectRoot, mode, { editorBinary })`** — runs only when this call is about to
  start the editor (never when it reuses, joins or waits for one), after the binary is resolved,
  under the startup lock. Concurrent cold callers wait for it and then join the editor, so a
  pre-launch C# build (Godot) or UBT build (Unreal) runs once per project. The lock is
  **heartbeated** while held (new `MachineCredentialLock` option `heartbeat`, which runs the new
  `refresh()` — bumping the mtime peers judge staleness by — every quarter of the staleness bar; also
  new: the `onWait` option and `takeoverFileName(lockFileName)`), so a build longer than the 60 s
  staleness bar is never taken over; a crashed holder stops heartbeating and is still taken over
  after 60 s. If the lock was nevertheless taken over while the hook ran (e.g. the machine slept
  through the heartbeat), nothing is launched and the session decides again (normally joining the
  peer's editor). Waiters keep waiting for a live holder up to `startupLockWaitMs` (default
  `DEFAULT_SESSION_STARTUP_LOCK_WAIT_MS`, 30 min), reporting "Waiting for another CLI call that is
  starting the editor..." through `onStatus`. A throwing hook propagates from `ensure` unchanged (no
  editor started, lock released) — including a `CredentialLockBusyError` of another lock. The hook
  must not block the event loop.
- **`requestClose(pid, projectRoot, lease)`** — the adapter hook now receives the verified lease
  (nonce, `serverUrl`), so engines no longer re-read it.
- **Foreign editors.** `findRunningEditor` may return the editor's pid instead of `true`. While a
  foreign editor is waited for, the session notices when it exits (pid gone, or — pid unknown — the
  hook no longer finds it on two re-checks in a row; re-run every `foreignRecheckIntervalMs`,
  default 10 s) and decides again. New `foreignReadyTimeoutMs` (default `readyTimeoutMs`) fails fast
  on a foreign editor whose MCP server never answers, with a generic hint in the message.
- **`EditorSessionError.source`** (`foreign` / `owned` / `started`) on `exited` / `not-ready`: which
  editor was waited for, so CLIs can tailor their hint (new type `WaitedEditorSource`).
- **`ensureAiGameDevGitignore(projectRoot, entries)`** and `SESSION_GITIGNORE_ENTRIES`
  (`session.json`, `session.lock`, `session.lock.takeover`): makes sure
  `<project>/.ai-game-dev/.gitignore` lists the entries — created when absent, otherwise only the
  missing lines are appended in the file's line ending; user lines are never rewritten and a user's
  `!entry` negation is respected. Best-effort (returns false, never throws). Usable for the
  per-project credential files too.
- `WaitForReadyOptions.stopReason` may be async (a throw counts as "not stopped").

### Changed — default behaviour (consumers on `^0.7.0` get these without opting in)

- **A launch writes `<project>/.ai-game-dev/.gitignore`** (see above). Opt out with
  `gitignore: false`.
- **A held startup lock is waited for up to 30 min** (`startupLockWaitMs`) instead of failing with
  `lock-busy` after the 75 s acquire budget. Invalid values (NaN, negative, infinite) of
  `startupLockWaitMs`, `readyTimeoutMs`, `foreignReadyTimeoutMs` and `foreignRecheckIntervalMs` fall
  back to their defaults. Lease cleanup after a close or a failed start waits at most 5 s for the
  lock (a busy lock leaves the dead lease for the next `ensure`).
- **A foreign editor that exits while waited for no longer fails `ensure`**: the session starts its
  own editor. This fixes the Unity race where the plugin deletes the lease just before it exits and
  a parallel `exec` waited out the whole ready timeout on the dying editor. Up to three
  decide-and-wait rounds per `ensure` (0.7.0: two).
- The `not-ready` message for a foreign editor now explains that its MCP server did not answer.
- `EditorLaunchSpec.findRunningEditor` returns `Promise<boolean | number>` (implementations
  returning `boolean` still type-check; code that calls the hook and expects a `boolean` must
  handle a pid).
- **The editor binary is resolved only once a launch is decided** (no live editor of the project,
  ours or foreign), outside the startup lock, at most once per `ensure`. 0.7.0 started resolving it
  as soon as the warm probe failed, even when the call then joined an editor.

## 0.7.0 — 2026-10-19

### Added — editor sessions (`EditorSession`, Code-Exec §4.6)

- **`EditorSession`** — the shared policy behind `exec` / `open --headless` / `close --owned-only`
  for the Unity, Godot and Unreal CLIs. `ensure({ mode })` reuses any live editor of the project
  (ours or the user's, never closed by us); otherwise it starts one (headless by default, `window`
  optional) with `AIGD_SESSION_IDLE_SECONDS` / `AIGD_SESSION_OWNER=cli` / `AIGD_SESSION_NONCE` in
  its environment and waits for the readiness probe. `closeOwned({ timeoutMs, force })` closes only
  an editor named by a valid lease; `prepareWindowOpen()` stops our headless editor before a GUI
  open. Errors are `EditorSessionError` with a `reason` (`unsupported`, `no-editor-binary`,
  `launch-failed`, `exited`, `not-ready`, `lock-busy`).
- **Lease** `<project>/.ai-game-dev/session.json` (`pid`, `nonce`, `engine`, `mode`, `startedAt`,
  `ownedBy: "cli"`, `hostId`, `processStart`), written atomically. A lease is valid only on the
  same host, with the pid alive and its OS process start time unchanged (a reused pid never
  matches; an unverifiable start time is treated as not ours — never closed, but waited for rather
  than replaced by a second editor). Stale leases are removed by
  compare-and-delete on the nonce.
- **One start per project**: the decide-and-launch step runs under
  `<project>/.ai-game-dev/session.lock` (the `MachineCredentialLock` protocol); concurrent cold
  callers wait for the editor the winner started instead of launching a second one.
- **Readiness helpers**: `waitForReady` (generic poll with a stop reason), `probeMcpServer` and
  `mcpReadinessProbe` (`POST /api/system-tools/ping`, first answering URL wins, losers aborted;
  a 401/403 counts as an answering server). Process helpers:
  `isProcessAlive`, `readProcessStart`, `defaultSessionProcessOps`.
- **`EngineAdapter.editor?: EditorLaunchSpec`** (optional — adapters defined elsewhere keep
  compiling): `args(projectRoot, mode)`, optional `requestClose(pid, projectRoot)` and
  `findRunningEditor(projectRoot)`. Built in: Unity `-batchmode -projectPath` (graphics kept) /
  `-projectPath`; Godot `--headless --editor --path` / `--editor --path`; Unreal
  `<uproject> -RenderOffscreen -unattended -nosplash` / `<uproject>` (new `findUprojectFile`).
  Brutal has none. The editor binary stays with each CLI (passed as `editorBinary`).
- `MachineCredentialLockOptions.lockFileName` — reuse the lock protocol under another file name
  (intent `<name>.takeover`). The credential store keeps the default.

### Added — Brutal engine adapter

- **New engine `brutal`** (the BRUTAL C# framework, a .NET 10 project). `EngineId` and
  `ProjectKeyEngine` gain `"brutal"`; the new exported `brutalAdapter` (also in `engineAdapters`)
  mirrors Godot: client id `brutal-cli`, server entry `ai-game-developer`, http-only (stdio is
  rejected), server installed flat under `<project>/.ai-game-dev/server/`, AS-root login target.
- **New project-marker kind `csproj-ref`** (`{ kind: "csproj-ref"; packagePrefix }`): matches when a
  `*.csproj` directly in the project root (non-recursive) has an `Include="<prefix>…"` reference
  (prefix case-insensitive, single or double quotes, whitespace tolerated; XML comments ignored). The Brutal marker is
  `Ahwoo.BRUTAL.`, so a Godot C# `*.csproj` without that reference does not match.
  `probeProjectMarkers` now switches exhaustively over marker kinds. Consumers that switch over
  `ProjectMarkerSpec.kind` or exhaustively over `EngineId` must handle the new members.

### Fixed — sign-in failures are diagnosable; a cold DPAPI start no longer fails the login commit

- **Network failures keep their cause.** undici reports every transport failure as `TypeError:
  fetch failed` and keeps the errno and address only on `err.cause`; the OAuth flows read
  `err.message` alone, so the desktop's `Could not reach the client registration endpoint: fetch
  failed` (GlitchTip desktop #364) said nothing about WHY. Registration, the auth-code and device
  flows, token refresh and token exchange now append the cause chain via the new exported
  `describeErrorWithCause` — e.g. `fetch failed (cause: AggregateError ETIMEDOUT [connect ETIMEDOUT
  51.81.222.213:443; connect ENETUNREACH 2604:…:443])`. Messages that previously ended in `fetch
  failed` are now longer; nothing else about the result shapes changes.
- **A cold DPAPI PowerShell start no longer fails the login commit.** A cold PowerShell 5.1 start on
  a slow machine overran the 20 s budget and the post-approval credential write threw
  `MachineCredentialStoreUnwritableError` (`spawnSync … powershell.exe ETIMEDOUT`, GlitchTip desktop
  #1260). `commitAgentLogin` / `commitToolsOnlyLogin` now first `await store.warmUpCodec()` — an
  ASYNC, lock-free throwaway round trip with a 60 s budget (no-op off Windows and once warm) — so the
  synchronous calls under the lock run warm. No synchronous call is retried or lengthened: the event
  loop is never blocked longer than before, and the lock's stale-ordering contract
  (readState + Protect + HTTP < `LOCK_STALE_MS`) still holds. New: `MachineCredentialStore.warmUpCodec()`.

## 0.6.0 — 2026-09-24

> **Upgrading from 0.5.x:** consumers on `^0.5.0` do not receive 0.6.0 (0.x MINOR); widen the
> range to `^0.6.0` to get the `regenerateKey` fix below. Changes a consumer can observe:
> `SetupMcpPlan.configPaths` and the success result's `configPaths` are new REQUIRED fields, and
> `writeSetupMcpPlan` now writes `plan.configPaths` (not `plan.configPath`), so a hand-built plan
> must carry them. `setupMcp` now returns `failure` when a config file cannot be written, for EVERY
> agent (0.5.x reported `success`). An Antigravity install configured by 0.5.x in only one of its two
> files now reports "not configured" until Configure is re-run.

### Added — Antigravity's two config locations; regenerate keeps the other agents working

- **Antigravity is configured in BOTH of its candidate global files** —
  `~/.gemini/config/mcp_config.json` and `~/.gemini/antigravity/mcp_config.json` (which one an install
  reads differs per machine). An `AgentDefinition` may now declare several candidate files through the
  optional `getConfigPaths(projectPath)` (`configPathsOf(agent, projectPath)` resolves either shape;
  `getConfigPath` stays the first one). `setupMcp` writes every candidate, and a failure writing any of
  them is now a `failure` result naming the failed path (and the ones that were written) instead of a
  silent success. The success result gains `configPaths`; `SetupMcpPlan` gains `configPaths`;
  `writeSetupMcpPlanPaths(plan, io)` reports `{ written, failed }` per file. Antigravity's
  `configPathDisplay` lists both paths.
- **`getMcpConfigStatus(opts)`** — configured ⇔ EVERY candidate file exists AND carries a correct entry
  (a missing or stale one makes the agent "not configured", so Configure creates/repairs both). Reports
  `configPaths`, `existingPaths`, `misconfiguredPaths`.
- **`removeMcpConfig(opts)`** — removes the entry from every EXISTING candidate file (never creates or
  deletes a file); reports `removedPaths` and `failedPaths`.
- `JsonAiAgentConfig` / `TomlAiAgentConfig` gain a read-only `readServerEntry(configPath, io)`.

### Fixed — `regenerateKey` locked every other agent of the project out

- `setupMcp({ regenerateKey: true })` rewrote only the one agent's config and then revoked the previous
  key, which every other agent config of the same project still carried. It now moves every other
  config of the project (project-local and user-global) whose http entry is pinned to this project's pin
  and carries `Authorization: Bearer <previous key>` (Codex: `http_headers`) to the new key — touching
  nothing else in the file — and then checks that no existing config still contains the previous key.
  If any does (a failed write, an unpinned or renamed entry), the revoke is SKIPPED and the paths are
  reported in `warnings`. The success result gains `rewrittenConfigPaths`; the `ok` `ProjectKeyResult`
  gains `previousKey` (present exactly when `revokePrevious` is). An injected resolver that returns
  `revokePrevious` without `previousKey` keeps the old behaviour.

## 0.5.0 — 2026-09-23

> **Upgrading from 0.4.x:** breaking on the 0.x line — consumers on `^0.4.x` do not receive
> 0.5.0; widen the range to `^0.5.0` and `await setupMcp(...)`.
>
> **Known issue (fixed in 0.6.0 — widen to `^0.6.0`):** `setupMcp({ regenerateKey: true })` rewrites only the one
> agent's config and then revokes the previous key, which the project's other agent configs still
> carry — they start getting 401 until re-run. The previous key is revoked only when the new key was
> cached for the same signed-in account (`sub`) and its `keyId` differs; otherwise it stays live.

### Added — project keys (BREAKING: `setupMcp` is now async)

- **Cloud `setup-mcp` writes a per-project, non-expiring credential for EVERY agent.** A Cloud
  (non-loopback) http config now carries `Authorization: Bearer agd_pk_…` — a **project key**
  strictly bound to the project's v2 pin, minted with the machine credential via
  `POST {issuer}/api/mcp/project-keys` and reused from `~/.ai-game-dev/project-keys.json` while
  `GET …/project-keys/current` still accepts it (a transient failure also reuses). Codex gets it
  through its documented `http_headers` table and Antigravity through `headers`, so no client is
  left URL-only. An explicit `token` still wins; `oauth: true` writes the URL-only config (and
  removes a previously written header); `regenerateKey: true` mints a fresh key and — only after the cache and the config are rewritten —
  revokes the previously cached key (`DELETE /api/mcp/project-keys/{keyId}` with the mint's access
  token; a revoke failure is a warning, never fatal). The normal get-or-mint path never revokes. With no machine
  login, or when minting fails, the config falls back to URL-only with a warning. stdio and
  local-server configs are unchanged. The "access token under the project root may be committed"
  warning is gone (owner ruling).
- `setupMcp` now returns a `Promise` — callers add `await`. The result gains `credential`
  (`"token" | "project-key" | "none"`), `projectKeyId` and `projectKeySource`; the options gain
  `oauth`, `regenerateKey`, `machineName` and an injectable `projectKeyResolver`
  (`createProjectKeyResolver(adapter, provider?)` is the default).
- The project-key cache is gated by the cross-language golden vector
  `test/golden-vectors/project-keys.golden.json`, vendored byte-identical from MCP-Plugin-dotnet
  (`McpPlugin/src/AgentConfig/`, commit `2157b6c`): WHATWG-origin entry names, strict 8-hex pins,
  http(s)-only issuers, and a put that keeps the replaced entry's unknown fields.
- New public API: `ProjectKeyStore`, `getOrMintProjectKey`, `regenerateProjectKey`,
  `HttpProjectKeyTransport`, `projectKeyCacheKey`, `isCloudUrl`, and
  `AgentDefinition.httpHeadersKey`.

## 0.4.2 — 2026-09-16

### Fixed

- **Cloud `run-tool` / `run-system-tool` / `status` answered `401 invalid_token` on every call,
  even right after `login --force`.** The engine CLIs resolve the Bearer for the MCP server's
  HTTP API (`/api/tools/*`, `/api/system-tools/*`, streamable `/mcp`) through
  `MachineCredentialProvider.getAccessToken({ family: "plugin" })` (or the default plane), which
  resolved `families.plugin` → `families.legacy`. After a normal login `families.plugin` is the
  RFC 8693 exchange-derived credential with `aud=urn:agd:hub` — and the MCP server validates
  every HTTP route on its AGENT plane, which accepts only its canonical `/mcp` resource as
  audience and refuses `urn:agd:hub` outright. The reactive refresh-and-retry then rotated the
  same plugin family and retried with another hub-audienced token, so the call could never
  succeed. The `plugin` plane (and the default) now resolves **`families.agent` first**, then
  `families.plugin`, then `families.legacy` — the agent family is the `mcp:agent` credential the
  HTTP routes accept, and its refresh presents the agent family's own stored `clientId`. Stores
  with no agent family (`--tools-only`, enroll-minted, adopted v1) resolve exactly as before. No
  consumer change is needed: the shipped CLIs pick this up on their existing `^0.4.0` range.
- **`refresh()` could hand back a token other than the one it refreshed.** Callers read the
  returned document's top-level `accessToken` first; that is the v1 compat mirror of the plugin
  plane, and when the rotation could not be persisted it was the STALE on-disk token. The
  returned document's top-level `accessToken`/`refreshToken`/`expiresAt` are now always those of
  the family that was refreshed (in-memory when persisting failed); the on-disk mirror is
  unchanged.
- **Windows login was fatal on a PATH without PowerShell** (`spawnSync powershell.exe ENOENT`).
  The DPAPI codec resolved its PowerShell host through **PATH** via the bare name
  `powershell.exe`, so on a machine whose PATH has lost
  `%SystemRoot%\System32\WindowsPowerShell\v1.0` (edited/truncated PATH, hardened or
  "debloated" Windows) the spawn failed — and because `MachineCredentialStore.write()` did not
  map codec failures the way `readState()` does, the raw errno error escaped the credential
  persist that runs immediately AFTER a successful sign-in. The user could complete OAuth over
  and over and never get past login. The host is now resolved by **absolute path with
  fallbacks** (`powerShellHostCandidates`): `$AIGD_DPAPI_POWERSHELL` (only when absolute and
  existing) → `<SystemRoot>\System32\WindowsPowerShell\v1.0\powershell.exe` →
  `<SystemRoot>\SysWOW64\...` → `pwsh.exe` → `powershell.exe`, cached per environment
  fingerprint so the hot `readState()` path does not re-probe the filesystem.

### Added

- **`MachineCredentialStoreUnwritableError`** — the write-side mirror of
  `MachineCredentialStoreUnreadableError`. `write()` now maps any at-rest codec failure to this
  structured error, whose message names the remedy (add the PowerShell directory to PATH, or set
  `AIGD_DPAPI_POWERSHELL`) and never carries the raw error or any token material (the original
  error rides on `cause`). The encrypt-before-any-file-touch ordering is unchanged, so the throw
  leaves an existing `credentials.json` byte-identical with no temp sibling behind.
- **`AIGD_DPAPI_POWERSHELL`** (`DPAPI_POWERSHELL_HOST_ENV`) — a support lever to point the DPAPI
  codec at a specific PowerShell binary with no release. Honoured ONLY when it is an absolute
  path that exists; a bare/relative value is ignored rather than resolved through PATH.
- **`CredentialPlane` `"hub"`** — the plugin-plane credential proper (`families.plugin`, then
  `families.legacy`), for a caller connecting to the SignalR hub, which validates on the PLUGIN
  plane. It is what `"plugin"` resolved to before the run-tool 401 fix above.

## 0.4.1 — 2026-08-24

### Fixed

- **`invalid_target` on refresh is terminal** (defensive hardening, b1): an `invalid_target`
  OAuth error on a refresh attempt now takes the same terminal path as `invalid_grant` —
  post-failure store re-read, then the dead-family memo (never a retry loop; re-arms when
  another surface replaces the credential) — with its own raw reason preserved end-to-end in
  the dead-family telemetry and warning, never remapped. The TS refresher sends no `resource`
  on refresh, so a conformant authorization server cannot answer `invalid_target` today; the
  mapping exists so any future resource-bearing refresh inherits sane terminal behavior
  instead of retry-forever via the generic `failed` path.

## 0.4.0 — 2026-08-15

The unified-machine-auth release: credential store v2, the cross-process store lock, and
`MachineCredentialProvider` as the single credential access + refresh entry point.

### Added

- **Machine credential store v2** (`MachineCredentialStore`): per-plane token **families** schema
  (`families.plugin` / `families.tools` / `families.legacy`) with a v1 compatibility mirror
  (`applyV1CompatMirror`, `adoptToV2`, `effectiveFamilies`), schema-version passthrough,
  explicit unreadable-store state (`MachineCredentialStoreUnreadableError` — the file is never
  overwritten on read failure), and credential-loss-mitigation degradation.
- **Cross-process credential-store lock**: `MachineCredentialLock` implementing the shared lock
  protocol (`credentials.lock` + takeover file, stale-lock classification, acquire budget),
  `CredentialLockBusyError`, `parseLockContent`, `classifyLockDocument`. The C# twin implements
  the same protocol; both sides interoperate on one store directory.
- **`MachineCredentialProvider` — THE single entry point for credential access + refresh**:
  family-aware (`getAccessToken({ family })`), lock-guarded, double-checked refresh (re-reads the
  store under the lock before refreshing so concurrent processes never double-spend a refresh
  token), structured telemetry sink (`onTelemetry`), `defaultClientId` fallback for families that
  store no client id. Nothing else re-implements refresh.
- **RFC 8693 token exchange**: `HttpTokenExchangeClient`, `buildTokenExchangeForm`,
  `buildTokenExchangeResult` (frozen wire shape; hub audience).
- **Login-surface commit plumbing**: `commitAgentLogin` and friends — two-lock-hold commit,
  tools-only mint support.
- **Atomic-file hardening (Windows)**: `writeFileAtomicSync` now retries the final rename on the
  Windows transient-holder error shapes (`EPERM`/`EACCES`/`EBUSY`), `RENAME_RETRY_ATTEMPTS` (5) ×
  `RENAME_RETRY_DELAY_MS` (250 ms), so a concurrent reader holding the destination open no longer
  fails the write. `tempSiblingPathFor` exported for the lock/store temp-file convention.

### Changed (breaking)

- **`TokenRefresher.refresh` takes a single `TokenRefreshRequest` object** — previously positional
  `(refreshToken, serverTarget?, signal?)`. Implementers and callers of the seam must adopt the
  request shape.
- **`buildRefreshForm(refreshToken, clientId)`** — the refresh wire rules now send the **stored**
  `client_id` and no `scope`/`resource` parameters.
- `MachineCredentials` documents are written in the v2 families schema (v1 documents are read and
  adopted; a v1 compatibility mirror is maintained for older readers).

### Verified

- **Cross-language golden-vector parity**: committed golden vectors pin store-v2 documents,
  cohort derivation, and DPAPI round-trips byte-compatible between this TypeScript implementation
  and the C# twin — either side reads the other's store.
- **Mixed-language real-process concurrency suite**: real TS + C# processes contending on one
  store directory against a fake authorization server — single refresh under contention, no lost
  writes, no double-spend.

## 0.3.0 — 2026-07-25 and earlier

Releases before 0.4.0 (0.1.0, 0.2.0, 0.3.0) predate this changelog; see the git history.
