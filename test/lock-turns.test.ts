import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MachineCredentialLock } from "../src/credential-lock.js";
import { inTurn } from "../src/lock-turns.js";

describe("inTurn: callers that share one lock object line up (DEV-1327)", () => {
  let dir: string;
  let lock: MachineCredentialLock;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "clicore-turns-"));
    lock = new MachineCredentialLock(dir);
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  it("runs them in order, whatever becomes of the one before", async () => {
    const log: string[] = [];
    const turn = (name: string, fails = false, signal?: AbortSignal) =>
      inTurn(
        lock,
        async (waited) => {
          log.push(`${name} ${waited}`);
          await lock.withLock(() => new Promise((resolve) => setTimeout(resolve, 5)));
          if (fails) throw new Error(name);
        },
        signal,
      ).catch((err: unknown) => void log.push(`${name} failed: ${(err as Error).message}`));
    const controller = new AbortController();
    const turns = [turn("a", true), turn("b", false, controller.signal), turn("c"), turn("d", false, AbortSignal.abort(new Error("late")))];
    controller.abort(new Error("gone"));
    await Promise.all(turns);
    expect(log.filter((line) => / (true|false)$/.test(line))).toEqual(["a false", "c true"]);
    expect(log.filter((line) => line.includes("failed")).sort()).toEqual(["a failed: a", "b failed: gone", "d failed: late"]);
    await turn("e"); // nobody before it any more
    expect(log.at(-1)).toBe("e false");
  });

  it("a waiter aborted at the moment its turn comes does not run, and passes the turn on", async () => {
    const controller = new AbortController();
    const reason = new Error("gone");
    let ran = false;
    let end!: () => void;
    const first = inTurn(lock, () => new Promise<void>((resolve) => (end = resolve)));
    const second = inTurn(lock, async () => void (ran = true), controller.signal).catch((err: unknown) => err);
    const third = inTurn(lock, async () => "third");
    // Abort right after the hand-over, whose first step is to remove the listener.
    controller.signal.removeEventListener = (...args: Parameters<AbortSignal["removeEventListener"]>) => {
      AbortSignal.prototype.removeEventListener.apply(controller.signal, args);
      controller.abort(reason);
    };
    end();
    await first;
    expect(await second).toBe(reason);
    expect(ran).toBe(false);
    expect(await third).toBe("third");
  });

  it("a turn inside a turn joins it, so nested use of the held lock throws instead of deadlocking", async () => {
    const nested = () => inTurn(lock, () => lock.withLock(() => "nested"));
    expect(await inTurn(lock, nested)).toBe("nested");
    await expect(inTurn(lock, () => lock.withLock(nested))).rejects.toThrow(/non-reentrant/);
    expect(await nested()).toBe("nested");
  });
});
