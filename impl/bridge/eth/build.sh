#!/usr/bin/env bash
# Rebuild eth/artifacts.json from the Solidity sources. Needs solc 0.8.29 exactly: the
# bytecode in that file is what gets deployed, and a test checks it against these sources.
set -euo pipefail
cd "$(dirname "$0")"
solc --version | grep -q 'Version: 0.8.29' || { echo "solc 0.8.29 is required" >&2; exit 1; }
solc --optimize --optimize-runs 200 --evm-version cancun --combined-json bin \
  DepositFactory.sol BridgeVault.sol VaultProxy.sol test/Mocks.sol | python3 -c '
import json, sys
c = json.load(sys.stdin)["contracts"]
out = {"solc": "0.8.29", "flags": "--optimize --optimize-runs 200 --evm-version cancun"}
for k in sorted(c):
    name = k.rsplit(":", 1)[1]
    if c[k]["bin"]:
        out[name] = c[k]["bin"]
json.dump(out, open("artifacts.json", "w"), indent=1, sort_keys=True)
open("artifacts.json", "a").write("\n")
print("wrote artifacts.json:", ", ".join(k for k in out if k not in ("solc", "flags")))
'
