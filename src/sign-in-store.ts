import {
  MachineCredentialStoreUnwritableError,
  type CredentialCodecFailure,
} from "./machine-credentials.js";

/**
 * What the CLIs say, and how long they wait, when the saved ai-game.dev sign-in cannot be read or written. Windows
 * encrypts it through PowerShell, which may be slow, blocked or missing.
 */

/**
 * How long a command without a time limit of its own waits for PowerShell to read the sign-in. The first start of
 * PowerShell after a boot takes more than 20 s on some computers.
 */
export const SIGN_IN_READ_LIMIT_MS = 60_000;

/**
 * The least time for reading the sign-in once more after its token was read. The command's own time may be over by then (a
 * renewal, or the wait for the lock), and the token must not be lost for that.
 */
export const SIGN_IN_RECHECK_MS = 5_000;

/** The read ended at its time limit: this says nothing about the sign-in, so never advise to sign in again. */
export const SIGN_IN_READ_TIMEOUT_MESSAGE =
  "The saved ai-game.dev sign-in could not be read in time (PowerShell did not answer). " +
  "This does not mean that you are signed out: retry the command, with a longer --timeout if it has one.";

/** The warning of a config written without a project key for that reason. */
export const NO_KEY_READ_TIMEOUT_WARNING = `No project key written: the config is URL-only. ${SIGN_IN_READ_TIMEOUT_MESSAGE}`;

/** Whether an error, or a result such as `ProjectKeyResult`, says that the saved sign-in could not be read in time. */
export function isSignInReadTimeout(failure: unknown): boolean {
  return (
    !(failure instanceof MachineCredentialStoreUnwritableError) &&
    (failure as { codecFailure?: CredentialCodecFailure } | null | undefined)?.codecFailure === "timeout"
  );
}

const NOT_SAVED: Record<CredentialCodecFailure, string> = {
  no_host:
    "PowerShell, which Windows needs to encrypt it, could not be started. Add %SystemRoot%\\System32\\WindowsPowerShell\\v1.0 " +
    "to PATH, or set AIGD_DPAPI_POWERSHELL to the full path of powershell.exe (or pwsh.exe), then try again.",
  timeout:
    "PowerShell, which Windows needs to encrypt it, did not answer in time. Close other programs and try again. If that " +
    "does not help, restart the computer.",
  refused:
    "A security policy or an antivirus on this computer blocks PowerShell, which Windows needs to encrypt it. Allow " +
    "PowerShell (on a managed computer, ask the administrator), then try again.",
  other: "Windows could not encrypt it. Restart the computer and try again.",
};

/** The error of a failed sign-in; one that could not be saved gets the one reason and what to do about it. */
export function signInError(err: unknown): Error {
  if (err instanceof MachineCredentialStoreUnwritableError) {
    return new Error(`The sign-in could not be saved on this computer. ${NOT_SAVED[err.codecFailure]}`);
  }
  return err instanceof Error ? err : new Error(String(err));
}
