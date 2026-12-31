/**
 * @baizor/gamedev-cli-core — shared CLI core for the AI Game Dev engine CLIs (Unity/Unreal/Godot)
 * and the App's Brutal integration.
 *
 * The security- and correctness-critical modules the engine CLIs consume as thin adapters over ONE
 * source of truth, so every engine derives identical pins, writes identical config bytes, and follows
 * the same auth model (auth-fixes design D1/D4/T7):
 *
 *   b2 (auth core):
 *     - project identity / pin (v1 + v2), gated by the SAME golden vectors as the C# LIB;
 *     - the machine credential store (`~/.ai-game-dev/credentials.json`, DPAPI/0600, atomic writes);
 *     - the OAuth 2.1 device-grant login (RFC 8628) + the proactive/reactive refresh loop.
 *
 *   b3 (shared modules + engine-adapter contract):
 *     - the **engine-adapter contract** (`EngineAdapter`) — the single typed seam carrying every
 *       per-engine difference (serverName, project markers, stdio support, install-dir layout, login
 *       project-sink, client id); ZERO engine-specifics live anywhere else;
 *     - agent-config writers (JSON + TOML) — byte-for-byte parity with the C# `AgentConfig`, golden
 *       gated — plus the engine-neutral agents registry;
 *     - the setup-mcp policy (pinned URL default + `--no-pin` + `--token`-only credential; T4/M7/M8);
 *     - the install-plugin resolution policy (`path? → --path? → cwd` + marker probe; T5/B1);
 *     - enroll (writes the v2 pin, records the AS-root serverTarget — MED-2);
 *     - server-download (SHA256SUMS fail-closed gate + dependency-free in-process unzip);
 *     - project-marker, validation, ui/progress utilities.
 *
 *   c1/c2 + DCR (desktop browser sign-in):
 *     - `authCodeLogin` — RFC 8252 authorization-code + PKCE (S256) login over an ephemeral
 *       `127.0.0.1` loopback listener;
 *     - RFC 8414 discovery + RFC 7591 **dynamic client registration**, persisted per authorization
 *       server — `/oauth/authorize` accepts ONLY a server-minted `client_id`, so a hardcoded one can
 *       never resolve. The device grant keeps its static id on purpose (refresh-token families are
 *       bound to the id used at issue time).
 */

/** The package version, mirrored from package.json (bumped by release.yml). */
export const version = "0.0.0";

export { parseSemver, isValidSemver, isNumericVersion, isNewerVersion } from "./semver.js";
export { describeErrorWithCause, networkFailureReason } from "./network-error.js";
export type { NetworkFailureReason } from "./network-error.js";
export type { SemVer } from "./semver.js";

// ── project identity / pin (v1 + v2) ──────────────────────────────────────────────────────────
export {
  MIN_PORT,
  MAX_PORT,
  PORT_RANGE,
  PIN_LENGTH,
  toLowerInvariant,
  // v1 (legacy hash)
  normalize,
  derivePin,
  derivePort,
  deriveProjectPathHash,
  deriveProjectIdentity,
  // v2 (auth-fixes T3 / B5 fix — '\' → '/')
  normalizeV2,
  derivePinV2,
  derivePortV2,
  deriveProjectPathHashV2,
  deriveProjectIdentityV2,
} from "./project-identity.js";
export type { ProjectIdentity } from "./project-identity.js";

// ── machine credential store ──────────────────────────────────────────────────────────────────
export {
  MachineCredentialStore,
  MachineCredentialStoreUnreadableError,
  MachineCredentialStoreUnwritableError,
  CODEC_ENCRYPT_FAILURE_REASON,
  STORED_SIGN_IN_UNREADABLE_REASON,
  STORED_SIGN_IN_READ_TIMEOUT_REASON,
  DPAPI_POWERSHELL_HOST_ENV,
  powerShellHostCandidates,
  resetPowerShellHostCache,
  MACHINE_STORE_DIR_NAME,
  CREDENTIALS_FILE_NAME,
  CREDENTIALS_SCHEMA_VERSION,
  CREDENTIALS_SCHEMA_VERSION_V1,
  CREDENTIALS_SCHEMA_VERSION_V2,
  documentSchemaVersion,
  applyV1CompatMirror,
  adoptToV2,
  effectiveFamilies,
  identityCredentialCodec,
  dpapiCredentialCodec,
  defaultCredentialCodec,
} from "./machine-credentials.js";
export type {
  MachineCredentials,
  MachineCredentialFamilies,
  MachineTokenFamily,
  MachineCredentialStoreState,
  ReadStateOptions,
  CredentialCodec,
  CredentialCodecFailure,
} from "./machine-credentials.js";

// ── what to say, and how long to wait, when the saved sign-in cannot be read or written ─────────
export {
  SIGN_IN_READ_LIMIT_MS,
  SIGN_IN_RECHECK_MS,
  SIGN_IN_READ_TIMEOUT_MESSAGE,
  NO_KEY_READ_TIMEOUT_WARNING,
  isSignInReadTimeout,
  signInError,
} from "./sign-in-store.js";

// ── cross-process credential-store lock (unified-machine-auth 04 §2; C# twin = b2) ────────────
export {
  MachineCredentialLock,
  CredentialLockBusyError,
  parseLockContent,
  classifyLockDocument,
  CREDENTIALS_LOCK_FILE_NAME,
  CREDENTIALS_LOCK_TAKEOVER_FILE_NAME,
  takeoverFileName,
  REFRESH_HTTP_TIMEOUT,
  LOCK_STALE_MS,
  ACQUIRE_BUDGET,
  FOREIGN_LOCK_STALE_MS,
} from "./credential-lock.js";
export type {
  CredentialLockContent,
  MachineCredentialLockOptions,
  LockDocumentClass,
} from "./credential-lock.js";

// ── OAuth 2.1 device-grant login (RFC 8628) ───────────────────────────────────────────────────
export {
  deviceLogin,
  HttpDeviceAuthTransport,
  decodeJwtSubject,
  deviceAuthorizationUrl,
  tokenUrl,
  OAUTH_DEVICE_AUTHORIZATION_PATH,
  OAUTH_TOKEN_PATH,
  DEVICE_CODE_GRANT_TYPE,
  DEFAULT_PLUGIN_SCOPE,
  MCP_AGENT_SCOPE,
  DEFAULT_POLL_INTERVAL_MS,
  SLOW_DOWN_INCREMENT_MS,
} from "./oauth-device-flow.js";
export type {
  DeviceAuthorizeResponse,
  DeviceTokenResponse,
  DeviceAuthTransport,
  DeviceLoginOptions,
  DeviceLoginResult,
  HttpDeviceAuthTransportOptions,
} from "./oauth-device-flow.js";

// ── OAuth 2.1 discovery (RFC 8414) + dynamic client registration (RFC 7591) ─────────────────────
export {
  discoverAuthorizationServer,
  registerClient,
  resolveClientRegistration,
  ClientRegistrationStore,
  ClientRegistrationError,
  registrationStoreKey,
  registrationUrl,
  authorizationServerMetadataUrl,
  fallbackAuthorizationServerMetadata,
  OAUTH_AS_METADATA_PATH,
  OAUTH_REGISTRATION_PATH,
  CLIENT_REGISTRATIONS_FILE_NAME,
  CLIENT_REGISTRATIONS_SCHEMA_VERSION,
  DEFAULT_CLIENT_NAME,
  DEFAULT_TOKEN_ENDPOINT_AUTH_METHOD,
  DEFAULT_REGISTRATION_GRANT_TYPES,
  DEFAULT_REGISTRATION_RESPONSE_TYPES,
  DEFAULT_DCR_TIMEOUT_MS,
} from "./oauth-dcr.js";
export type {
  AuthorizationServerMetadata,
  ClientRegistration,
  ClientRegistrationStoreLike,
  DiscoverAuthorizationServerOptions,
  DiscoveredAuthorizationServer,
  RegisterClientOptions,
  ResolveClientRegistrationOptions,
  ResolvedClientRegistration,
} from "./oauth-dcr.js";

// ── crash-safe owner-only store primitives ──────────────────────────────────────────────────────
export {
  writeFileAtomicSync,
  tempSiblingPathFor,
  ensureOwnerOnlyDirectory,
  OWNER_ONLY_FILE_MODE,
  OWNER_ONLY_DIRECTORY_MODE,
  RENAME_RETRY_ATTEMPTS,
  RENAME_RETRY_DELAY_MS,
} from "./atomic-file.js";

// ── OAuth 2.1 authorization-code + PKCE + loopback login (RFC 8252) ─────────────────────────────
export {
  authCodeLogin,
  HttpAuthCodeTransport,
  createLoopbackListener,
  defaultBrowserOpener,
  buildAuthorizeUrl,
  authorizeUrl,
  generateCodeVerifier,
  deriveCodeChallenge,
  generateState,
  isLoopbackHost,
  LoopbackTimeoutError,
  OAUTH_AUTHORIZE_PATH,
  AUTHORIZATION_CODE_GRANT_TYPE,
  PKCE_CODE_CHALLENGE_METHOD,
  DEFAULT_LOOPBACK_HOST,
  DEFAULT_CALLBACK_PATH,
  DEFAULT_AUTHCODE_TIMEOUT_MS,
} from "./oauth-authcode-flow.js";
export type {
  AuthCodeLoginOptions,
  AuthCodeLoginResult,
  AuthCodeTransport,
  AuthCodeTokenResponse,
  ExchangeCodeParams,
  HttpAuthCodeTransportOptions,
  LoopbackListener,
  LoopbackListenerFactory,
  LoopbackRedirect,
  BuildAuthorizeUrlParams,
  RandomBytesFn,
} from "./oauth-authcode-flow.js";

// ── token refresh (HTTP seam; 04 §3 wire rules — stored clientId, NO scope/resource) ──────────
export {
  HttpTokenRefresher,
  normalizeServerBase,
  buildRefreshForm,
  buildRefreshResult,
  isClientIdMismatch,
  isClientIdMismatchText,
} from "./token-refresher.js";
export type {
  TokenRefresher,
  TokenRefreshRequest,
  TokenRefreshResult,
  HttpTokenRefresherOptions,
} from "./token-refresher.js";

// ── MachineCredentialProvider — THE single entry point for credential access + refresh ────────
// (unified-machine-auth c3: family-aware, lock-guarded, double-checked refresh; the engine CLIs
// adopt it in W2 — d2/e2/f2 — and the App in W3. Nothing else re-implements refresh.)
export {
  MachineCredentialProvider,
  LoginRequiredError,
  DEFAULT_REFRESH_SKEW_MS,
  DEFAULT_TRANSIENT_RETRY_DELAY_MS,
  TRANSIENT_REFRESH_COOLDOWN_MS,
  FIRST_PARTY_REFRESH_CLIENT_IDS,
} from "./credential-provider.js";
export {
  PersistedDeadFamilyMemo,
  DEAD_FAMILY_MEMO_FILE_NAME,
  hashRefreshToken,
} from "./dead-family-memo.js";
export type {
  MachineCredentialProviderOptions,
  CredentialCallOptions,
  CredentialRefreshOptions,
  CredentialPlane,
  CredentialFamilyName,
  CredentialTelemetryEvent,
} from "./credential-provider.js";

// ── RFC 8693 token exchange (04 §4; frozen a5 wire shape) ─────────────────────────────────────
export {
  HttpTokenExchangeClient,
  buildTokenExchangeForm,
  buildTokenExchangeResult,
  TOKEN_EXCHANGE_GRANT_TYPE,
  TOKEN_TYPE_ACCESS_TOKEN,
  HUB_AUDIENCE,
  TOKEN_EXCHANGE_MAX_CLIENT_ID_LENGTH,
} from "./token-exchange.js";
export type {
  TokenExchangeClient,
  TokenExchangeRequest,
  TokenExchangeResponse,
  TokenExchangeResult,
  HttpTokenExchangeClientOptions,
} from "./token-exchange.js";

// ── login-surface commit plumbing (F1/F2 two-lock-hold, D6/F7 guard, O10 tools-only, F6) ──────
export {
  commitAgentLogin,
  derivePluginFamily,
  EXCHANGE_SUBJECT_MISMATCH,
  commitToolsOnlyLogin,
  signOutMachineWide,
  evaluateAccountSwitch,
  runAccountSwitchGuard,
  commitFamilyUnderHold,
  revokeReplacedFamilies,
  revokeTokenBestEffort,
  revocationUrl,
  OAUTH_REVOCATION_PATH,
} from "./login-commit.js";
export type {
  CommitAgentLoginOptions,
  CommitAgentLoginResult,
  DerivePluginFamilyOptions,
  DerivePluginFamilyResult,
  CommitToolsOnlyLoginOptions,
  CommitToolsOnlyLoginResult,
  CommitAbortReason,
  SignOutMachineWideOptions,
  SignOutMachineWideResult,
  AccountSwitchDecision,
  AccountSwitchGuardOptions,
  AccountSwitchGuardOutcome,
  FamilyCommitParams,
  FamilyCommitOutcome,
  StoreUnreadableUnderHold,
  RevokeTokenFn,
  RevokeTokenOptions,
} from "./login-commit.js";

// ── agent-config writers (JSON + TOML; parity with C# AgentConfig, golden-vector gated) ─────────
export {
  JsonAiAgentConfig,
  TomlAiAgentConfig,
  RawTomlValue,
  ValueComparisonMode,
  nodeFs,
  bodyPathSegments,
  DEFAULT_MCP_SERVER_NAME,
  DEFAULT_DEPRECATED_MCP_SERVER_NAMES,
  DEFAULT_IDENTITY_KEYS,
  DEFAULT_BODY_PATH,
  BODY_PATH_DELIMITER,
} from "./agent-config.js";
export type { JsonNode, TomlValue, AgentConfigOptions, AgentConfigFs } from "./agent-config.js";

// ── engine-adapter contract (T7) — the single per-engine seam ───────────────────────────────────
export {
  ridForPlatform,
  serverExecutableName,
  defaultStdioArgs,
  toAuthServerRoot,
  getEngineAdapter,
  engineAdapters,
  unityAdapter,
  unrealAdapter,
  godotAdapter,
  brutalAdapter,
  SERVER_BINARY_BASENAME,
  SERVER_ARG_NAMES,
  findUprojectFile,
} from "./engine-adapter.js";
export type {
  EngineAdapter,
  EngineId,
  ProjectMarkerSpec,
  StdioArgsParams,
  EditorLaunchSpec,
  EditorSessionMode,
} from "./engine-adapter.js";

// ── editor sessions (Code-Exec §4.6): reuse / start the editor, lease, startup lock, readiness ──
export {
  EditorSession,
  EditorSessionError,
  buildSessionEnv,
  parseSessionLease,
  readSessionLease,
  sessionLeaseNamesProject,
  ensureAiGameDevGitignore,
  waitForReady,
  defaultSessionProcessOps,
  SESSION_DIR_NAME,
  SESSION_LEASE_FILE_NAME,
  SESSION_LOCK_FILE_NAME,
  SESSION_GITIGNORE_ENTRIES,
  SESSION_ENV,
  DEFAULT_SESSION_IDLE_SECONDS,
  DEFAULT_SESSION_READY_TIMEOUT_MS,
  DEFAULT_SESSION_READY_INTERVAL_MS,
  DEFAULT_SESSION_CLOSE_TIMEOUT_MS,
  DEFAULT_SESSION_STARTUP_LOCK_WAIT_MS,
  DEFAULT_SESSION_FOREIGN_RECHECK_MS,
} from "./editor-session.js";
export { isProcessAlive, readProcessStart, readProcessCommandLine, killProcessTree } from "./process.js";
export { canonicalPath, samePath, commandLineFlagValues, commandLineFileArgs, commandLineOpensFolder } from "./project-path.js";
export { probeMcpServer, mcpReadinessProbe, MCP_PING_PATH } from "./mcp-ping.js";
export type { McpProbeResult } from "./mcp-ping.js";
export type {
  SessionLease,
  SessionProcessOps,
  EditorSessionErrorReason,
  WaitedEditorSource,
  EditorSessionOptions,
  EnsureSource,
  EnsureResult,
  CloseOwnedResult,
  PrepareWindowResult,
  WaitForReadyOptions,
  WaitForReadyResult,
} from "./editor-session.js";

// ── agents registry ─────────────────────────────────────────────────────────────────────────────
export {
  agentRegistry,
  configPathsOf,
  getAgentById,
  getAgentIds,
  httpHeadersKeyOf,
  REQUIRED_PROP_KEYS,
} from "./agents-registry.js";
export type { AgentDefinition, AgentProps, AgentPropValue } from "./agents-registry.js";

// ── project-pin routing URL helpers ─────────────────────────────────────────────────────────────
export { pinUrl, stripPinFromUrl } from "./routing.js";

// ── project marker (committable per-project `.ai-game-dev/project.json`) ─────────────────────────
export {
  readProjectMarker,
  writeProjectMarker,
  projectMarkerPath,
  projectMarkerDir,
  PROJECT_MARKER_FILE,
} from "./project-marker.js";
export type { ProjectMarker } from "./project-marker.js";

// ── validation helpers ──────────────────────────────────────────────────────────────────────────
export { requireProjectPath, requireExistingPath, resolveProjectPathLadder } from "./validation.js";
export type { ValidatedPath } from "./validation.js";

// ── setup-mcp policy (T4/M8 + project keys §7) ─────────────────────────────────────────────────────────────────
export {
  setupMcp,
  resolveSetupMcpPlan,
  writeSetupMcpPlan,
  writeSetupMcpPlanPaths,
  getMcpConfigStatus,
  removeMcpConfig,
  DEFAULT_HOSTED_MCP_URL,
  PROJECT_ARG_NAME,
  isCloudUrl,
  createProjectKeyResolver,
} from "./setup-mcp.js";
export type {
  SetupMcpOptions,
  SetupMcpResult,
  SetupMcpPlan,
  SetupMcpPlanInput,
  SetupMcpCredential,
  SetupMcpWriteOutcome,
  McpConfigTargetOptions,
  McpConfigStatusResult,
  RemoveMcpConfigResult,
  McpTransport,
  ProjectKeyRequest,
  ProjectKeyResolver,
} from "./setup-mcp.js";

// ── project keys (per-project, non-expiring agent credential; project-keys contract §6/§7) ──────
export {
  ProjectKeyStore,
  ProjectKeyStoreWriteError,
  HttpProjectKeyTransport,
  getOrMintProjectKey,
  regenerateProjectKey,
  projectKeyCacheKey,
  PROJECT_KEYS_FILE_NAME,
  PROJECT_KEY_PREFIX,
} from "./project-keys.js";
export type {
  ProjectKeyStoreWriteStage,
  ProjectKeyEntry,
  ProjectKeysDocument,
  ProjectKeyEngine,
  ProjectKeyMintRequest,
  ProjectKeyMintResult,
  ProjectKeyValidation,
  ProjectKeyRevokeResult,
  ProjectKeyTransport,
  HttpProjectKeyTransportOptions,
  GetOrMintProjectKeyOptions,
  ProjectKeyResult,
} from "./project-keys.js";

// ── install-plugin resolution policy (T5/B1) ────────────────────────────────────────────────────
export { resolveInstallTarget, probeProjectMarkers } from "./install-plugin.js";
export type { ResolveInstallTargetOptions, ResolveInstallTargetResult, MarkerProbeResult } from "./install-plugin.js";

// ── enroll (v2 pin, AS-root serverTarget — MED-2) ───────────────────────────────────────────────
export {
  runEnroll,
  redeemEnrollmentCode,
  normalizeRedeemResponse,
  resolveEnrollCode,
  upsertProjectPinIntoConfigs,
  EnrollmentError,
} from "./enroll.js";
export type { RedeemedCredential, RedeemOptions, RunEnrollOptions, RunEnrollResult, PinUpsertResult } from "./enroll.js";
export { DEFAULT_CLOUD_BASE_URL } from "./server-origin.js";

// ── server download (SHA256SUMS gate + in-process unzip) ────────────────────────────────────────
export { downloadServer, findExtractedBinary, readVersionMarker } from "./server-download.js";
export type { DownloadServerOptions, DownloadServerResult } from "./server-download.js";
export {
  verifyZip,
  parseSha256Sums,
  lookupDigest,
  verifyDigest,
  checksumFailureReason,
  serverChecksumsUrl,
  serverDownloadUrl,
  serverZipAssetName,
  SERVER_RELEASE_REPO,
  SHA256SUMS_ASSET_NAME,
} from "./server-checksum.js";
export type { ChecksumVerdict } from "./server-checksum.js";
export { parseZip } from "./unzip.js";
export type { ZipEntry } from "./unzip.js";

// ── engine-CLI helpers: npm self-update check, strict JSON input, RQL command-line routing ──────
export {
  fetchLatestNpmVersion,
  checkForNpmUpdate,
  npmGlobalInstallCommand,
  isRunningViaNpx,
} from "./update-check.js";
export type { FetchLatestNpmVersionOptions, NpmUpdateCheckOptions, UpdateInfo } from "./update-check.js";
export { parseJsonStrict, JsonParseError } from "./json-parse.js";
export type { JsonParseResult } from "./json-parse.js";
export {
  RQL_QUERY_TOOL,
  RQL_MUTATE_TOOL,
  RQL_SCHEMA_TOOL,
  rqlStages,
  rqlLastVerb,
  isRqlMutation,
  stripToolName,
  decodeQueryFile,
  splitRqlStatements,
  stripRqlToolNames,
  rqlTextVerb,
  rqlToolFor,
  rqlToolCall,
} from "./rql.js";
export type { RqlCallOptions, RqlToolCall } from "./rql.js";

// ── ui / progress utilities ─────────────────────────────────────────────────────────────────────
export { renderTable, truncate } from "./ui.js";
export { emitProgress } from "./progress.js";
export type { ProgressEvent, ProgressCallback } from "./progress.js";

// ── the engine CLIs' command-line contract (exit codes, --format, envelope, manifest) ────────────
export {
  ExitCode,
  EXIT_CODES,
  UsageError,
  OUTPUT_FORMATS,
  FORMAT_OPTION_DESCRIPTION,
  isMachineFormat,
  parseFormat,
  formatFromArgv,
  renderEnvelope,
  writeEnvelope,
  CommandOutput,
  activeCommandOutput,
  CommandExit,
  exitAfterFlush,
  classifyCliError,
  writeFailureEnvelope,
  buildCommandManifest,
  classifyToolFailure,
  classifyHttpFailure,
  classifyEditorStartFailure,
  serverErrorText,
  TOOL_FAILURE_CODES,
  toolFailureCodeLine,
} from "./cli-contract.js";
export type {
  ExitCodeName,
  ExitCodeValue,
  ExitCodeInfo,
  OutputFormat,
  MachineFormat,
  EnvelopeError,
  Envelope,
  CommandOutputOptions,
  CliProgramLike,
  CliFailure,
  ManifestOptionSource,
  ManifestArgumentSource,
  ManifestCommandSource,
  ManifestArgument,
  ManifestOption,
  ManifestCommand,
  CommandManifest,
  ToolFailureCode,
  ToolFailureClass,
  ToolFailureLike,
  ToolFailureCodeInfo,
  EditorStartFailureLike,
} from "./cli-contract.js";

// ── the local-server fallback rule for Cloud-mode projects ──────────────────────────────────────
export {
  decideLocalFallback,
  machineCredentialStatus,
  savedSignInStatus,
  signedInButUnusableMessage,
} from "./local-fallback.js";
export type { CredentialStatus, LocalFallbackDecision } from "./local-fallback.js";
