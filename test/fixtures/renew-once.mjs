// One CLI run that renews the saved sign-in through the PowerShell codec, then ends by `process.exit`.
//
// Usage: node renew-once.mjs <storeDir>   (AIGD_DPAPI_POWERSHELL names a stand-in host)
//        node renew-once.mjs <storeDir> exit-while-saving [ms]   (process.exit that long after a second PowerShell, the write, started)
//        node renew-once.mjs <storeDir> cannot-save   (a plain file, every write fails; ends by itself)

import * as fs from "node:fs";
import * as path from "node:path";

import { MachineCredentialProvider, MachineCredentialStore, dpapiCredentialCodec } from "../../dist/index.js";
import { setDpapiTimeoutsForTests } from "../../dist/machine-credentials.js";

setDpapiTimeoutsForTests({ call: 1500, warmUp: 60_000 });
const refresher = {
  refresh: async ({ refreshToken }) => ({
    ok: true,
    accessToken: `${refreshToken}-access`,
    refreshToken: `${refreshToken}-next`,
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
  }),
};
const cannotSave = process.argv[3] === "cannot-save";
const plain = { decrypt: (bytes) => bytes, encrypt: () => { throw new Error("cannot encrypt"); } };
const codec = cannotSave ? plain : dpapiCredentialCodec;
const provider = new MachineCredentialProvider(new MachineCredentialStore(process.argv[2], codec), refresher, {
  defaultClientId: "unity-mcp-cli",
});
if (process.argv[3] === "exit-while-saving") {
  const pids = path.join(process.argv[2], "pids");
  const timer = setInterval(() => {
    if (!fs.existsSync(pids) || fs.readFileSync(pids, "utf-8").split("\n").length <= 2) return;
    clearInterval(timer);
    setTimeout(() => process.exit(0), Number(process.argv[4] ?? 0));
  }, 5);
}
process.stdout.write(await provider.getAccessToken());
if (!cannotSave) process.exit(0);
