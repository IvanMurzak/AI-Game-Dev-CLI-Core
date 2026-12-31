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
 * True when the tokens of `document` must not be sent to `serverTarget`: it has another origin. The AS root,
 * the `/mcp` hub URL and a pinned URL of one server are the same server. Without a `serverTarget`: false.
 */
export function isOfOtherServer(document: { serverTarget?: unknown }, serverTarget: string | undefined): boolean {
  if (serverTarget === undefined) return false;
  const stored = serverTargetOf(document);
  return (safeOrigin(stored) ?? stored) !== (safeOrigin(serverTarget) ?? serverTarget);
}
