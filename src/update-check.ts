import * as fs from "node:fs";

import { isNewerVersion, isNumericVersion } from "./semver.js";

/**
 * The npm self-update check of the engine CLIs: the `latest` version of a package on the npm
 * registry, asked at most once per {@link UPDATE_CHECK_INTERVAL_MS} (the attempt time is kept in a
 * small JSON file, failed attempts included) and only in interactive runs, so an agent's tool call
 * never waits on the network. Rendering the notice (colours, wording) stays in each CLI.
 */

/** Minimum time between two registry requests (1 h); a cached `latest` version is trusted that long. */
export const UPDATE_CHECK_INTERVAL_MS = 60 * 60 * 1000;

/** Network timeout of one registry request (ms). */
export const UPDATE_CHECK_FETCH_TIMEOUT_MS = 3000;

export interface FetchLatestNpmVersionOptions {
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

/** The `latest` version of `packageName` on the public npm registry. Throws on a network or registry failure. */
export async function fetchLatestNpmVersion(
  packageName: string,
  options: FetchLatestNpmVersionOptions = {},
): Promise<string> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const response = await fetchImpl(`https://registry.npmjs.org/${packageName}/latest`, {
    signal: AbortSignal.timeout(options.timeoutMs ?? UPDATE_CHECK_FETCH_TIMEOUT_MS),
    headers: { Accept: "application/json" },
  });
  if (!response.ok) throw new Error(`npm registry returned ${response.status}`);
  const data = (await response.json()) as { version?: string };
  if (!data.version) throw new Error("No version field in registry response");
  return data.version;
}

export interface UpdateInfo {
  current: string;
  latest: string;
}

export interface NpmUpdateCheckOptions extends FetchLatestNpmVersionOptions {
  packageName: string;
  /** The JSON cache file (e.g. `~/.unity-mcp-cli-update.json`). */
  cacheFile: string;
  /**
   * Whether a person can see the notice. Default: stderr (where the CLIs print it) is a terminal.
   * When false nothing is read, written or fetched: piped and agent runs pay no update check.
   */
  interactive?: boolean;
  /** Clock seam for tests. */
  now?: () => number;
}

interface UpdateCache {
  /** Absent until a request has succeeded. */
  latestVersion?: string;
  /** When the registry was last asked, whether or not it answered (ms since epoch). */
  lastChecked: number;
}

/**
 * Whether a newer version of the package than `currentVersion` is published. The registry is asked
 * only when the last attempt is older than {@link UPDATE_CHECK_INTERVAL_MS}; the attempt is recorded
 * before the request, so a failing or hanging registry (and parallel runs) cost one request per
 * interval, not one per command. Otherwise the cached version answers. `null` when the CLI is
 * current, the run is not interactive, or nothing is known. Never throws.
 */
export async function checkForNpmUpdate(
  currentVersion: string,
  options: NpmUpdateCheckOptions,
): Promise<UpdateInfo | null> {
  if (!(options.interactive ?? process.stderr.isTTY === true)) return null;
  const now = (options.now ?? Date.now)();
  try {
    const cache = readUpdateCache(options.cacheFile);
    let latest = cache?.latestVersion;
    if (!cache || cache.lastChecked > now || now - cache.lastChecked >= UPDATE_CHECK_INTERVAL_MS) {
      writeUpdateCache(options.cacheFile, { latestVersion: latest, lastChecked: now });
      latest = await fetchLatestNpmVersion(options.packageName, options);
      writeUpdateCache(options.cacheFile, { latestVersion: latest, lastChecked: now });
    }
    return latest && isNewerVersion(currentVersion, latest) ? { current: currentVersion, latest } : null;
  } catch {
    return null; // best-effort: an update check never disrupts the command
  }
}

function readUpdateCache(file: string): UpdateCache | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, "utf-8")) as UpdateCache;
    if (typeof parsed.lastChecked !== "number") return null;
    const latestVersion = typeof parsed.latestVersion === "string" && isNumericVersion(parsed.latestVersion)
      ? parsed.latestVersion
      : undefined;
    return { latestVersion, lastChecked: parsed.lastChecked };
  } catch {
    return null; // missing, unreadable or corrupt: ignore
  }
}

function writeUpdateCache(file: string, data: UpdateCache): void {
  try {
    fs.writeFileSync(file, JSON.stringify(data), "utf-8");
  } catch {
    // non-critical
  }
}

/**
 * The exact command that updates a globally installed CLI, meant to be printed ALONE on its line:
 * the old wording "Run npm i -g <cli> to update" was copied whole, so npm also installed the
 * unrelated `to` and `update` packages.
 */
export function npmGlobalInstallCommand(packageName: string): string {
  return `npm i -g ${packageName}`;
}

/** True when the CLI was most likely started through `npx` / `npm exec` (a global update does not apply). */
export function isRunningViaNpx(env: NodeJS.ProcessEnv = process.env): boolean {
  const execPath = env["npm_execpath"] ?? "";
  const npmCommand = env["npm_command"] ?? "";
  return execPath.includes("npx") || npmCommand === "exec";
}
