#!/usr/bin/env bash
# A rehearsal of a real launch: the operator's own tools (chain/usdt-sidecar/launch.sh and
# usdt_admin), run step by step against a FRESH 3-validator network and a local Ethereum
# node. Then three sidecars are started from the folders launch.sh wrote, a deposit is made
# and minted, and the admin's tools are used: withdraw, upgrade, hand over.
#
#   ZCRYPT_ETH_FORK_URL=<an Ethereum mainnet RPC> ./chain/e2e/run-usdt-launch.sh   # real USDT, forked mainnet
#   ./chain/e2e/run-usdt-launch.sh                                                  # a stand-in token
#   KEEP=0 ...                                   tear the network down after
#
# Needs Docker, the Rust toolchain, and Foundry's `anvil` and `cast` on the PATH.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMPL_DIR="$(cd "$HERE/../../impl" && pwd)"
LAUNCH="$HERE/../usdt-sidecar/launch.sh"
COMPOSE="docker compose -f $HERE/docker-compose.3node.yml"
N=(http://localhost:46657 http://localhost:46667 http://localhost:46677)
TETHER=0xdAC17F958D2ee523a2206206994597C13D831ec7
DEV_KEY=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
ETH=http://127.0.0.1:18545
say() { printf '\n\033[1;36m== %s ==\033[0m\n' "$*"; }
fail() { echo "FAIL: $*"; exit 1; }

command -v anvil >/dev/null && command -v cast >/dev/null || fail "anvil and cast are not installed (https://getfoundry.sh)"
export ZCRYPT_BROADCAST_JITTER=0
# The 3-node devnet runs on its own chain id (docker-compose.3node.yml); the drivers bind their txs to it.
export ZCRYPT_CHAIN_ID=zcrypt-devnet-1

say "Build the tools (release)"
( cd "$IMPL_DIR" && cargo build --release --locked -p zcrypt-bridge --bin usdt_bridge_3node --bin usdt_sidecar --bin usdt_admin )
BIN="$IMPL_DIR/target/release"

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; done
  if [ "${KEEP:-1}" = "0" ]; then $COMPOSE down -v >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT

export ZCRYPT_RESERVED_MINT_AUTH
ZCRYPT_RESERVED_MINT_AUTH="$("$BIN/usdt_bridge_3node" --reserved-auth)"
say "Fresh 3-node network"
$COMPOSE down -v >/dev/null 2>&1 || true
$COMPOSE up --build -d
for n in "${N[@]}"; do
  echo -n "  waiting for $n "
  for _ in $(seq 1 120); do curl -sf "$n/status" >/dev/null 2>&1 && { echo "up"; break; }; echo -n .; sleep 2; done
done
# A node answers before the network has made its first block. The launch starts from the
# chain's height, so wait for one.
for _ in $(seq 1 120); do
  H="$(curl -sf "${N[0]}/status" | grep -o '"latest_block_height":"[0-9]*"' | grep -o '[0-9]*' || true)"
  [ "${H:-0}" -ge 1 ] && break
  sleep 1
done
[ "${H:-0}" -ge 1 ] || fail "the network made no block"

if [ -n "${ZCRYPT_ETH_FORK_URL:-}" ]; then
  say "A local Ethereum node, forked from mainnet (real USDT)"
  anvil --port 18545 --fork-url "$ZCRYPT_ETH_FORK_URL" --silent & PIDS+=($!)
else
  say "A local Ethereum node with a stand-in token (set ZCRYPT_ETH_FORK_URL for real USDT)"
  anvil --port 18545 --silent & PIDS+=($!)
fi
for _ in $(seq 1 100); do cast chain-id --rpc-url $ETH >/dev/null 2>&1 && break; sleep 0.3; done
ETH_CHAIN="$(cast chain-id --rpc-url $ETH)" || fail "anvil did not start"
mine() { cast rpc --rpc-url $ETH anvil_mine 0x60 >/dev/null; }
if [ -z "${ZCRYPT_ETH_FORK_URL:-}" ]; then
  CODE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["MockTether"])' "$IMPL_DIR/bridge/eth/artifacts.json")"
  TETHER="$(cast send --rpc-url $ETH --private-key 0x$DEV_KEY --create "0x$CODE" --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["contractAddress"])')"
  echo "  stand-in token at $TETHER"
fi

say "The operator fills in one settings file"
echo "$DEV_KEY" > "$WORK/deployer.hex"
cat > "$WORK/launch.env" <<EOF
ZC_URL=${N[0]}
ZC_CHAIN_ID=zcrypt-devnet-1
ETH_URL=$ETH
ETH_CHAIN_ID=$ETH_CHAIN
ETH_WITNESS_URLS=
# One local chain stands in for Ethereum here, so all three sidecars see the same node.
# launch.sh refuses that for a real launch; this says it is a rehearsal.
REHEARSAL_ONE_ETHEREUM_VIEW=1
DEPLOYER_KEY_FILE=$WORK/deployer.hex
DOMAIN_A=usdt-a.test
IP_A=127.0.0.1
SIDECAR_URL_A=http://127.0.0.1:18791
DOMAIN_B=usdt-b.test
IP_B=127.0.0.1
SIDECAR_URL_B=http://127.0.0.1:18792
DOMAIN_C=usdt-c.test
IP_C=127.0.0.1
SIDECAR_URL_C=http://127.0.0.1:18793
TOKEN=$TETHER
SYMBOL=USDT
TICKER=zUSDT
DECIMALS=6
MAX_SUPPLY=100000000000000000
HOT_CAP=300000000
DAILY_LIMIT=5000000000
MIN=20000000
MINT_FEE=2000000
REDEEM_FEE=5000000
WALLET_ETH_RPCS=https://eth-one.test,https://eth-two.test
EOF
export LAUNCH_ENV="$WORK/launch.env" LAUNCH_DIR="$WORK/launch" USDT_ADMIN="$BIN/usdt_admin"
L="$WORK/launch"
"$LAUNCH"

say "launch.sh keys"
"$LAUNCH" keys
"$LAUNCH" keys 2>/dev/null && fail "keys were made twice"
echo "  ok: a second run is refused"
FEE=(); for s in a b c; do
  FEE+=("$(grep '^fee_wallet=' "$L/$s/public.txt" | cut -d= -f2)")
  cast rpc --rpc-url $ETH anvil_setBalance "$(grep '^relayer=' "$L/$s/public.txt" | cut -d= -f2)" 0x8ac7230489e80000 >/dev/null
done
ZC_URL="${N[0]}" "$BIN/usdt_bridge_3node" --fund "${FEE[@]}"

say "launch.sh deploy"
"$LAUNCH" deploy
mine

say "launch.sh coin, the foundation's blessing, launch.sh register"
"$LAUNCH" coin
"$LAUNCH" register none 2>&1 | tail -2 && fail "zUSDT was registered without the foundation's blessing"
echo "  ok: without the blessing the chain refuses"
BLESS="$("$BIN/usdt_bridge_3node" --bless zUSDT 6 100000000000000000 "$(cat "$L/zUSDT-authority")")"
"$LAUNCH" register "$BLESS"

say "launch.sh enable"
echo no | "$LAUNCH" enable >/dev/null 2>&1 && fail "the token was enabled without a yes"
echo "  ok: nothing is sent without a yes"
YES=1 "$LAUNCH" enable
mine
"$LAUNCH"

say "launch.sh bundle, launch.sh pins"
"$LAUNCH" bundle
"$LAUNCH" pins | tail -1 | python3 -c 'import json,sys; d=json.load(sys.stdin)["zcrypt-1"]; assert len(d["sidecars"])==3 and len(d["eth_rpcs"])==2 and d["tokens"][0]["ticker"]=="zUSDT" and len(d["forwarder_code_hash"])==64, d; print("  ok: the wallet pins are valid JSON with every field")'

say "Three sidecars start from the folders launch.sh wrote"
i=0
for s in a b c; do
  ( # The folder's .env is for docker compose. Take its lines as they are.
    while IFS='=' read -r k v; do case "$k" in ''|'#'*) ;; *) export "$k=$v" ;; esac; done < "$L/$s/.env"
    export ZC_URL="${N[$i]}" ETH_URL=$ETH
    export USDT_MINT_SEED_FILE="$L/$s/secrets/mint-seed.hex" USDT_VAULT_KEY_FILE="$L/$s/secrets/vault-key.hex"
    export USDT_RELAYER_KEY_FILE="$L/$s/secrets/relayer-key.hex" USDT_GAS_PHRASE_FILE="$L/$s/secrets/gas-phrase.txt"
    export USDT_LISTEN="127.0.0.1:$((18791 + i))" USDT_STATE="$WORK/state-$s.json" USDT_POLL_SECS=2 USDT_TAKEOVER_SECS=25
    exec "$BIN/usdt_sidecar" > "$WORK/sidecar-$s.log" 2>&1 ) & PIDS+=($!)
  i=$((i + 1))
done
served() { "$LAUNCH" status | grep -c "0x.*  served  " || true; }
agreed() { "$LAUNCH" status | grep -c "coins 248000000  backing 250000000" || true; }
for _ in $(seq 1 90); do [ "$(served)" = "3" ] && break; sleep 2; done
"$LAUNCH" status
[ "$(served)" = "3" ] || { tail -5 "$WORK"/sidecar-*.log; fail "not every sidecar serves USDT"; }
echo "  ok: all three sidecars found USDT on the vault and serve it"

say "A real deposit: 250 USDT to a deposit address becomes 248 zUSDT"
WHO="${FEE[2]}"
ADDR=""
for u in 18791 18792 18793; do
  ADDR="$(curl -sf -X POST -H 'content-type: application/json' -d "{\"address\":\"$WHO\"}" "http://127.0.0.1:$u/register" | python3 -c 'import json,sys; print(json.load(sys.stdin)["deposit_address"])')"
done
echo "  deposit address $ADDR"
PAYER="$(cast wallet address --private-key 0x$DEV_KEY)"
if [ -n "${ZCRYPT_ETH_FORK_URL:-}" ]; then
  # Tether keeps balances in the mapping at storage slot 2.
  cast rpc --rpc-url $ETH anvil_setStorageAt $TETHER "$(cast index address "$PAYER" 2)" "$(cast to-uint256 250000000)" >/dev/null
else
  cast send --rpc-url $ETH --private-key 0x$DEV_KEY $TETHER "mint(address,uint256)" "$PAYER" 250000000 >/dev/null
fi
cast send --rpc-url $ETH --private-key 0x$DEV_KEY $TETHER "transfer(address,uint256)" "$ADDR" 250000000 >/dev/null
mine
# The same question a wallet asks: what has arrived for this address?
minted() { curl -s "http://127.0.0.1:18791/deposits/$WHO" | python3 -c '
import json, sys
try: d = json.load(sys.stdin)["deposits"]
except Exception: d = []
print(sum(1 for x in d if x["status"] == "minted" and str(x["value"]) == "248000000"))'; }
for _ in $(seq 1 120); do [ "$(minted)" = "1" ] && break; sleep 2; done
[ "$(minted)" = "1" ] || { tail -8 "$WORK"/sidecar-*.log; fail "the deposit was not minted"; }
echo "  ok: minted"
for _ in $(seq 1 60); do [ "$(agreed)" = "3" ] && break; mine; sleep 2; done
"$LAUNCH" status
[ "$(agreed)" = "3" ] || fail "the sidecars do not agree on the books"
echo "  ok: all three sidecars count 248 zUSDT against 250 USDT in the vault"

say "The admin's tools: withdraw, upgrade, hand over. The deployer is the admin."
export ETH_URL=$ETH USDT_VAULT USDT_FACTORY
USDT_VAULT="$(grep '^USDT_VAULT=' "$L/deployment.env" | cut -d= -f2)"
USDT_FACTORY="$(grep '^USDT_FACTORY=' "$L/deployment.env" | cut -d= -f2)"
bal() { cast call --rpc-url $ETH $TETHER "balanceOf(address)(uint256)" "$1" | awk '{print $1}'; }
for _ in $(seq 1 60); do [ "$(bal "$USDT_VAULT")" = "250000000" ] && break; mine; sleep 2; done
[ "$(bal "$USDT_VAULT")" = "250000000" ] || fail "the deposit was not swept into the vault"
HEIR_KEY=59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d
echo "$HEIR_KEY" > "$WORK/heir.hex"
HEIR="$(cast wallet address --private-key 0x$HEIR_KEY)"
cast rpc --rpc-url $ETH anvil_setBalance "$HEIR" 0x8ac7230489e80000 >/dev/null
A="$BIN/usdt_admin"
ADMIN_KEY_FILE="$WORK/heir.hex" "$A" withdraw $TETHER 50000000 2>/dev/null && fail "a key that is not the admin withdrew"
ADMIN_KEY_FILE="$WORK/deployer.hex" "$A" withdraw $TETHER 50000000
[ "$(bal "$USDT_VAULT") $(bal "$PAYER")" = "200000000 50000000" ] || fail "the withdrawal did not land on the admin"
echo "  ok: only the admin withdraws, and the tokens land on the admin"
NEW_RULES="$(DEPLOYER_KEY_FILE="$WORK/heir.hex" "$A" deploy-rules)"
ADMIN_KEY_FILE="$WORK/heir.hex" "$A" upgrade "$NEW_RULES" 2>/dev/null && fail "a key that is not the admin upgraded the vault"
ADMIN_KEY_FILE="$WORK/deployer.hex" "$A" upgrade "$NEW_RULES"
"$A" check | grep "vault.rules" | grep -qi "${NEW_RULES#0x}" || fail "the vault does not run the new rules"
# The sidecars stop signing under rules nobody has named to them. Name the new ones.
for s in a b c; do echo "$NEW_RULES" > "$WORK/state-$s.json.rules-ack"; done
echo "  ok: only the admin upgrades the vault"
ADMIN_KEY_FILE="$WORK/heir.hex" "$A" accept-admin 2>/dev/null && fail "an address nobody named became the admin"
ADMIN_KEY_FILE="$WORK/deployer.hex" "$A" change-admin "$HEIR"
cast send --rpc-url $ETH --private-key 0x$DEV_KEY $TETHER "transfer(address,uint256)" "$HEIR" 50000000 >/dev/null
ADMIN_KEY_FILE="$WORK/heir.hex" "$A" accept-admin
ADMIN_KEY_FILE="$WORK/deployer.hex" "$A" withdraw $TETHER 1000000 2>/dev/null && fail "the old admin still withdraws"
ADMIN_KEY_FILE="$WORK/heir.hex" "$A" withdraw $TETHER 10000000
[ "$(bal "$USDT_VAULT") $(bal "$HEIR")" = "190000000 60000000" ] || fail "the new admin's withdrawal did not land"
echo "  ok: the admin role moved to a new address, with the reserve's tokens"
mine
for _ in 1 2 3 4 5; do mine; sleep 2; done
"$LAUNCH" status
[ "$(agreed)" = "3" ] || fail "a sidecar lost track of the backing during the admin steps"
[ "$(served)" = "3" ] || fail "a sidecar stopped serving USDT during the admin steps"
echo "  ok: all three sidecars still serve USDT and count 248 zUSDT against 250 USDT"

echo -e "\n\033[1;32mUSDT LAUNCH REHEARSAL: GREEN\033[0m"
