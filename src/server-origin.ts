/** The hosted server: what a saved sign-in without a `serverTarget` belongs to. */
export const DEFAULT_CLOUD_BASE_URL = "https://ai-game.dev";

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

/** {@link issuerOrigin}, or undefined for an invalid URL. */
export function safeOrigin(url: string): string | undefined {
  try {
    return issuerOrigin(url);
  } catch {
    return undefined;
  }
}

/** The server the tokens of a saved sign-in belong to. */
export function serverTargetOf(document: { serverTarget?: unknown }): string {
  return typeof document.serverTarget === "string" && document.serverTarget ? document.serverTarget : DEFAULT_CLOUD_BASE_URL;
}

/**
 * Normalize a stored server target to the AS root: trim a trailing slash and a trailing `/mcp` hub
 * segment so `/oauth/token` resolves on the authorization-server root. Mirrors the C#
 * `HttpTokenRefresher.NormalizeBase`.
 */
export function normalizeServerBase(serverTarget: string | undefined | null): string | null {
  if (!serverTarget || !serverTarget.trim()) {
    return null;
  }
  let s = serverTarget.trim().replace(/\/+$/, "");
  if (/\/mcp$/i.test(s)) {
    s = s.slice(0, s.length - "/mcp".length);
  }
  return s;
}

/**
 * Reduce a connection URL to the authorization-server root (the `EngineAdapter.loginServerTarget`
 * implementation shared by all adapters). Strips a trailing `/p/<8-hex>` routing-pin segment, then a
 * trailing `/mcp` (via {@link normalizeServerBase}), then a trailing slash — so
 * `https://ai-game.dev/mcp/p/34ea75f2`, `https://ai-game.dev/mcp`, and `https://ai-game.dev` all
 * collapse to `https://ai-game.dev`. Returns the input trimmed of a trailing slash when it cannot be
 * reduced (never returns empty for a non-empty input).
 */
export function toAuthServerRoot(connectionUrl: string): string {
  const raw = (connectionUrl ?? "").trim();
  if (!raw) return raw;
  const withoutPin = raw.replace(/\/+$/, "").replace(/\/p\/[0-9a-f]{8}$/i, "");
  return normalizeServerBase(withoutPin) ?? withoutPin.replace(/\/+$/, "");
}

/** One spelling per server: its AS root with a normalized origin. */
function serverKey(serverTarget: string): string {
  const root = toAuthServerRoot(serverTarget);
  try {
    const { origin, pathname } = new URL(root);
    return origin + pathname.replace(/\/+$/, "");
  } catch {
    return root;
  }
}

/**
 * True when the tokens of `document` must not be sent to `serverTarget`: it is another server. The AS root,
 * the `/mcp` hub URL and a pinned URL of one server are the same server. Without a `serverTarget`: false.
 */
export function isOfOtherServer(document: { serverTarget?: unknown }, serverTarget: string | undefined): boolean {
  return serverTarget !== undefined && serverKey(serverTargetOf(document)) !== serverKey(serverTarget);
}
