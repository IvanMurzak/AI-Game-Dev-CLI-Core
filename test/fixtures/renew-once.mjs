// One CLI run that renews the saved sign-in through the PowerShell codec, then ends by `process.exit`.
//
// Usage: node renew-once.mjs <storeDir>   (AIGD_DPAPI_POWERSHELL names a stand-in host)
//        node renew-once.mjs <storeDir> cannot-save   (a plain file, every write fails; ends by itself)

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
process.stdout.write(await provider.getAccessToken());
if (!cannotSave) process.exit(0);
