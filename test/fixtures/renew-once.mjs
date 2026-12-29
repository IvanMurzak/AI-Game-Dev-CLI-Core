// One CLI run that renews the saved sign-in through the PowerShell codec, then ends by `process.exit`.
//
// Usage: node renew-once.mjs <storeDir>   (AIGD_DPAPI_POWERSHELL names a stand-in host)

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
const provider = new MachineCredentialProvider(new MachineCredentialStore(process.argv[2], dpapiCredentialCodec), refresher, {
  defaultClientId: "unity-mcp-cli",
});
process.stdout.write(await provider.getAccessToken());
process.exit(0);
