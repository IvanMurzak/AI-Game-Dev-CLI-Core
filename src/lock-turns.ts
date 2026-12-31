import { AsyncLocalStorage } from "node:async_hooks";

import type { MachineCredentialLock } from "./credential-lock.js";

/**
 * Turns on one lock object within this process. A `MachineCredentialLock` keeps other processes out, but it is
 * not reentrant: independent callers that share the object would meet its error. Those that do share a provider's
 * lock line up here first: its refreshes and the project-key cache. Anything else that takes the provider's lock
 * directly (a login commit has its own by default) still gets the error while a refresh holds it.
 */

/** A lock object is in here while a turn on it runs; the value is who waits for the next one. */
const queues = new WeakMap<object, Array<() => void>>();

/** A turn that the current asynchronous call chain runs in. */
interface Turn {
  lock: object;
  open: boolean;
  outer: Turn | undefined;
}

const currentTurn = new AsyncLocalStorage<Turn>();

/**
 * Run `fn` once every earlier turn on `lock` has ended, however it ended. This does NOT take the lock: `fn`
 * does, as often as it needs. `waited` tells that another turn was running when the call was made.
 * An aborted `signal` ends the wait with its reason and never touches the turn that runs.
 *
 * A call made from inside a turn runs at once, as a part of it: it would wait for itself. So a nested use of
 * the held lock still throws instead of deadlocking.
 */
export async function inTurn<T>(
  lock: Pick<MachineCredentialLock, "withLock">,
  fn: (waited: boolean) => Promise<T>,
  signal?: AbortSignal,
): Promise<T> {
  let outer = currentTurn.getStore();
  while (outer?.open === false) outer = outer.outer; // a timer set in a turn outlives it
  for (let turn = outer; turn !== undefined; turn = turn.outer) {
    if (turn.lock === lock && turn.open) return fn(false);
  }

  const waiting = queues.get(lock);
  if (waiting) await waitForTurn(waiting, signal);
  else queues.set(lock, []);
  const turn: Turn = { lock, open: true, outer };
  try {
    if (waiting) signal?.throwIfAborted(); // aborted between the end of the last turn and here
    return await currentTurn.run(turn, () => fn(waiting !== undefined));
  } finally {
    turn.open = false;
    const next = queues.get(lock)?.shift();
    if (next) next();
    else queues.delete(lock);
  }
}

function waitForTurn(waiting: Array<() => void>, signal: AbortSignal | undefined): Promise<void> {
  signal?.throwIfAborted();
  return new Promise((resolve, reject) => {
    const start = () => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    };
    const onAbort = () => {
      waiting.splice(waiting.indexOf(start), 1);
      reject(signal?.reason);
    };
    waiting.push(start);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
