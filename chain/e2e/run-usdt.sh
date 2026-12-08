#!/usr/bin/env bash
# The zUSDT bridge, end to end: a FRESH 3-validator network, a local Ethereum node, three
# sidecar processes, and every flow of the bridge driven through them.
#
#   ZCRYPT_ETH_FORK_URL=<an Ethereum mainnet RPC> ./chain/e2e/run-usdt.sh   # real USDT, forked mainnet
#   ./chain/e2e/run-usdt.sh                                                  # a stand-in token
#   KEEP=0 ...                                                               # tear the network down after
#
# Needs Docker, the Rust toolchain, and Foundry's `anvil` on the PATH.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMPL_DIR="$(cd "$HERE/../../impl" && pwd)"
COMPOSE="docker compose -f $HERE/docker-compose.3node.yml"
N0=http://localhost:46657
N1=http://localhost:46667
N2=http://localhost:46677
say() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }

command -v anvil >/dev/null || { echo "anvil is not installed (https://getfoundry.sh)"; exit 1; }
export ZCRYPT_BROADCAST_JITTER=0
# The 3-node devnet runs on its own chain id (docker-compose.3node.yml); the drivers bind their txs to it.
export ZCRYPT_CHAIN_ID=zcrypt-devnet-1

say "Build the driver, the sidecar and the admin tool (release)"
( cd "$IMPL_DIR" && cargo build --release --locked -p zcrypt-bridge --bin usdt_bridge_3node --bin usdt_sidecar --bin usdt_admin )
BIN="$IMPL_DIR/target/release"

# zUSDT is a reserved name: the network binds a foundation key set, and the driver registers
# the asset with that set's blessing, as it will be done on mainnet.
export ZCRYPT_RESERVED_MINT_AUTH
ZCRYPT_RESERVED_MINT_AUTH="$("$BIN/usdt_bridge_3node" --reserved-auth)"
echo "  genesis reserved_mint_authority = $ZCRYPT_RESERVED_MINT_AUTH"

say "Fresh 3-node network (build if needed)"
$COMPOSE down -v >/dev/null 2>&1 || true
$COMPOSE up --build -d

say "Wait for consensus"
for n in "$N0" "$N1" "$N2"; do
  echo -n "  waiting for $n "
  for _ in $(seq 1 120); do curl -sf "$n/status" >/dev/null 2>&1 && { echo "up"; break; }; echo -n .; sleep 2; done
done
h1=$(curl -s "$N0/status" | grep -o '"latest_block_height":"[0-9]*"' | grep -o '[0-9]*'); sleep 5
h2=$(curl -s "$N0/status" | grep -o '"latest_block_height":"[0-9]*"' | grep -o '[0-9]*')
[ "$h2" -gt "$h1" ] || { echo "FAIL: no block production"; exit 1; }
echo "  producing blocks ($h1 -> $h2)"

say "The zUSDT bridge: three sidecars, deposits, redeems, attacks, halt"
ZC_URL="$N0" "$BIN/usdt_bridge_3node"

say "All 3 validators agree on the app_hash"
H=$(curl -s "$N0/status" | grep -o '"latest_block_height":"[0-9]*"' | grep -o '[0-9]*'); TH=$((H-3))
ah(){ curl -s "$1/commit?height=$2" | grep -o '"app_hash":"[^"]*"' | head -1 | cut -d'"' -f4; }
a0=$(ah "$N0" "$TH"); a1=$(ah "$N1" "$TH"); a2=$(ah "$N2" "$TH")
if [ -n "$a0" ] && [ "$a0" = "$a1" ] && [ "$a1" = "$a2" ]; then
  echo "  PASS: node0=node1=node2=$a0"
else
  echo "  FAIL: $a0 / $a1 / $a2"; exit 1
fi

if [ "${KEEP:-1}" = "0" ]; then say "Tearing down"; $COMPOSE down -v >/dev/null 2>&1 || true
else echo -e "\nNetwork left running. Tear down with: $COMPOSE down -v"; fi
echo -e "\n\033[1;32mUSDT BRIDGE LIVE E2E: GREEN\033[0m"
