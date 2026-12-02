#!/usr/bin/env bash
# Launch the token bridge from one machine, for a foundation that runs all three sidecars.
#
#   cp launch.env.example launch.env      fill it in once
#   ./launch.sh                           shows what is done and the next step
#
# The steps, in order. Each one is safe to look at before you run it, and none can be run twice
# by accident:
#
#   ./launch.sh keys                  make the keys of the three sidecars
#   ./launch.sh deploy                put the vault and the deposit factory on Ethereum
#   ./launch.sh coin                  work out the coin's mint keys; prints the blessing command
#   ./launch.sh register <blessing>   register the coin on ZCrypt
#   ./launch.sh enable                switch the token on at the vault (two signatures)
#   ./launch.sh bundle                write each server's folder, ready to copy over
#   ./launch.sh status                ask the three running sidecars how they are
#   ./launch.sh pins                  the settings to put in the wallet release
#
# The bridge always has three keys, and any two sign. LIVE_SERVERS in launch.env says which of
# the three run a sidecar. The default is all three. With LIVE_SERVERS="a b" the third key is
# made like the others, never copied to a server, and kept offline as a spare: both running
# sidecars then have to agree on every mint and every payout.
#
# Everything is kept in ./launch/ (never committed). It holds every key of the bridge until
# the servers have their copies: back it up offline, then delete it from this machine.
# impl/bridge/USDT.md explains each step.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
SETTINGS="${LAUNCH_ENV:-$HERE/launch.env}"
OUT="${LAUNCH_DIR:-$HERE/launch}"
ADMIN="${USDT_ADMIN:-$ROOT/impl/target/release/usdt_admin}"
SERVERS="a b c"

die() { echo "launch: $*" >&2; exit 1; }
say() { printf '\n== %s ==\n' "$*"; }
up() { echo "$1" | tr '[:lower:]' '[:upper:]'; }
# The value of a per-server setting: `per DOMAIN a` reads DOMAIN_A.
per() { local n; n="$1_$(up "$2")"; echo "${!n:-${3:-}}"; }
need() { local v; for v in "$@"; do [ -n "${!v:-}" ] || die "$v is not set in $SETTINGS"; done; }
pub() { grep "^$2=" "$OUT/$1/public.txt" | cut -d= -f2; }
dep() { grep "^$1=" "$OUT/deployment.env" | cut -d= -f2; }
done_keys() { [ -f "$OUT/c/public.txt" ]; }
done_deploy() { [ -f "$OUT/deployment.env" ]; }
done_coin() { [ -f "$OUT/$TICKER-authority" ]; }
done_register() { [ -f "$OUT/$TICKER-registered" ]; }
done_enable() { [ -f "$OUT/$TICKER-enabled" ]; }
sidecar_url() { per SIDECAR_URL "$1" "https://$(per DOMAIN "$1")"; }
# A URL as it is compared: lower case, no trailing slash.
norm() { echo "$1" | tr '[:upper:]' '[:lower:]' | sed 's:/*$::'; }
rehearsal() { [ "${REHEARSAL_ONE_ETHEREUM_VIEW:-}" = "1" ]; }
# The Ethereum node of one server, and its witnesses (comma separated).
server_eth() { if rehearsal; then per SERVER_ETH_URL "$1" "$ETH_URL"; else per SERVER_ETH_URL "$1"; fi; }
server_witnesses() { per SERVER_ETH_WITNESS_URLS "$1" "${ETH_WITNESS_URLS:-}"; }
# How many of server $1's witnesses are a node other than its own.
other_witnesses() {
  local own w n=0; own="$(norm "$(server_eth "$1")")"
  for w in $(server_witnesses "$1" | tr ',' ' '); do [ "$(norm "$w")" = "$own" ] || n=$((n + 1)); done
  echo "$n"
}

# Three sidecars that all ask the same Ethereum provider are one opinion, not three: that
# provider alone could show all of them a deposit that was never made. So a bundle for real
# use needs a different Ethereum node per server, and for each server at least one witness
# that is not its own node, all over https. REHEARSAL_ONE_ETHEREUM_VIEW=1 lifts this for a
# rehearsal on a local chain. With only two sidecars running, both have to sign everything, so
# the two different nodes are the two opinions and the witness is not required.
two_live() { [ "$(echo $LIVE | wc -w | tr -d ' ')" = "2" ]; }
check_eth_views() {
  local s o u
  if rehearsal; then
    echo "launch: REHEARSAL_ONE_ETHEREUM_VIEW=1: these folders are for a rehearsal. NEVER run them with real money." >&2
    return 0
  fi
  for s in $LIVE; do
    [ -n "$(server_eth "$s")" ] || die "SERVER_ETH_URL_$(up "$s") is not set in $SETTINGS. Each server needs an Ethereum node of its own: ETH_URL is this machine's and is not handed to the servers."
    for o in $LIVE; do
      [ "$o" \< "$s" ] || continue
      [ "$(norm "$(server_eth "$o")")" != "$(norm "$(server_eth "$s")")" ] || die "servers $(up "$o") and $(up "$s") have the same Ethereum node. Three sidecars on one node are one opinion: give each its own (SERVER_ETH_URL_A/B/C)."
    done
    # With two sidecars both sign everything, so each deposit is already seen on two
    # different nodes (checked just above). A witness is then optional.
    two_live || [ "$(other_witnesses "$s")" -ge 1 ] || die "server $(up "$s") has no witness Ethereum node other than its own. Set ETH_WITNESS_URLS (or SERVER_ETH_WITNESS_URLS_$(up "$s")) to nodes run by other providers."
    for u in "$(server_eth "$s")" $(server_witnesses "$s" | tr ',' ' '); do
      case "$(norm "$u")" in
        https://*) ;;
        *) [ "$(per PLAIN_HTTP_ETH "$s")" = "1" ] || die "server $(up "$s"): $u is not https. For a node of your own that the sidecar reaches on a private network, set PLAIN_HTTP_ETH_$(up "$s")=1." ;;
      esac
    done
  done
}

[ -f "$SETTINGS" ] || die "no $SETTINGS. Copy launch.env.example to launch.env and fill it in."
set -a; . "$SETTINGS"; set +a
need ZC_URL ETH_URL ETH_CHAIN_ID TICKER
ZC_CHAIN_ID="${ZC_CHAIN_ID:-zcrypt-1}"
# Which of the three keys run a sidecar (see the top of this file).
LIVE="${LIVE_SERVERS:-$SERVERS}"
for s in $LIVE; do
  case "$s" in a|b|c) ;; *) die "LIVE_SERVERS is '$LIVE': it lists letters out of a b c" ;; esac
done
[ "$(echo $LIVE | tr ' ' '\n' | sort -u | wc -l | tr -d ' ')" = "$(echo $LIVE | wc -w | tr -d ' ')" ] || die "LIVE_SERVERS names a server twice"
[ "$(echo $LIVE | wc -w | tr -d ' ')" -ge 2 ] || die "LIVE_SERVERS needs at least two servers: two keys sign everything"
is_live() { case " $LIVE " in *" $1 "*) return 0 ;; esac; return 1; }
if [ ! -x "$ADMIN" ]; then
  say "Building the admin tool (once, a few minutes)"
  ( cd "$ROOT/impl" && cargo build --release --locked -p zcrypt-bridge --bin usdt_admin )
fi
mkdir -p "$OUT"; chmod 700 "$OUT"

zc_height() { curl -sf "$ZC_URL/status" | grep -o '"latest_block_height":"[0-9]*"' | grep -o '[0-9]*'; }

cmd_keys() {
  done_keys && die "the keys already exist in $OUT. Keys are never made twice."
  zc_height > "$OUT/zc-start" || die "could not reach the ZCrypt node at $ZC_URL"
  for s in $SERVERS; do
    mkdir -p "$OUT/$s"
    "$ADMIN" keygen "$OUT/$s/secrets" | grep '=' > "$OUT/$s/public.txt"
  done
  say "Keys made"
  echo "Send ETH for gas to each relayer, and ZCRYPT for mint fees to each fee wallet"
  echo "(1 ZCRYPT pays for 100 mints; fee wallet A also pays to register the coin):"
  for s in $SERVERS; do
    if is_live "$s"; then
      echo "  server $(up "$s")   relayer $(pub "$s" relayer)   fee wallet $(pub "$s" fee_wallet)"
    else
      echo "  key $(up "$s") is a spare: no server runs it and it needs no funds. Keep $OUT/$s offline."
    fi
  done
  echo
  echo "Back up $OUT offline now. Next: ./launch.sh deploy"
}

cmd_deploy() {
  done_keys || die "run ./launch.sh keys first"
  done_deploy && die "the contracts are already deployed (see $OUT/deployment.env)"
  need DEPLOYER_KEY_FILE
  say "Deploying the vault and the deposit factory"
  if [ -n "${RESERVE:-}" ]; then
    echo "  reserve and admin: $RESERVE"
  else
    echo "  reserve and admin: the deployer wallet, $DEPLOYER_KEY_FILE"
    echo "  KEEP THAT KEY: only it can withdraw, upgrade the vault or hand the admin role on."
  fi
  USDT_RESERVE="${RESERVE:-}" VAULT_THRESHOLD=2 \
  VAULT_SIGNERS="$(pub a vault_signer),$(pub b vault_signer),$(pub c vault_signer)" \
    "$ADMIN" deploy > "$OUT/deployment.tmp"
  mv "$OUT/deployment.tmp" "$OUT/deployment.env"
  cat "$OUT/deployment.env"
  say "Reading the deployment back from Ethereum"
  USDT_VAULT="$(dep USDT_VAULT)" USDT_FACTORY="$(dep USDT_FACTORY)" "$ADMIN" check | tee "$OUT/check.txt"
  grep -q "matches this build" "$OUT/check.txt" || die "the factory on chain is not the one this build expects"
  echo
  echo "Check the reserve and the three signers above. Next: ./launch.sh coin"
}

cmd_coin() {
  done_keys || die "run ./launch.sh keys first"
  need DECIMALS MAX_SUPPLY
  local keys="" s
  for s in $SERVERS; do
    keys="$keys $(USDT_MINT_SEED_FILE="$OUT/$s/secrets/mint-seed.hex" "$ADMIN" mint-key "$TICKER" | cut -d= -f2)"
  done
  # shellcheck disable=SC2086
  "$ADMIN" keyset 2 "$OUT/$TICKER-keyset.json" $keys | cut -d= -f2 > "$OUT/$TICKER-authority"
  say "$TICKER will be minted by two of the three sidecars"
  echo "authority: $(cat "$OUT/$TICKER-authority")"
  echo
  echo "If $TICKER is a reserved name (zUSDT is), the foundation must approve this authority."
  echo "On the offline machine that holds the foundation phrase, run:"
  echo
  echo "  cargo run --release -p zcrypt-core --example foundation_keys -- bless <phrase-file> \\"
  echo "      $ZC_CHAIN_ID $TICKER $DECIMALS $MAX_SUPPLY $(cat "$OUT/$TICKER-authority")"
  echo
  echo "It prints the blessing. Next: ./launch.sh register <blessing>"
  echo "(for a name that is not reserved: ./launch.sh register none)"
}

cmd_register() {
  done_coin || die "run ./launch.sh coin first"
  done_register && die "$TICKER is already registered"
  need DECIMALS MAX_SUPPLY
  local blessing="${1:-}"
  [ -n "$blessing" ] || die "usage: ./launch.sh register <blessing-hex | file holding it | none>"
  [ -f "$blessing" ] && blessing="$(tr -d ' \n' < "$blessing")"
  [ "$blessing" = "none" ] && blessing=""
  say "Registering $TICKER on ZCrypt (paid by fee wallet A)"
  # shellcheck disable=SC2086
  USDT_GAS_PHRASE_FILE="$OUT/a/secrets/gas-phrase.txt" USDT_ZC_START="$(cat "$OUT/zc-start")" \
    "$ADMIN" register "$TICKER" "$DECIMALS" "$MAX_SUPPLY" "$(cat "$OUT/$TICKER-authority")" $blessing | tee "$OUT/$TICKER-registered.tmp"
  mv "$OUT/$TICKER-registered.tmp" "$OUT/$TICKER-registered"
  echo "Next: ./launch.sh enable"
}

cmd_enable() {
  done_deploy || die "run ./launch.sh deploy first"
  done_register || die "run ./launch.sh register first"
  done_enable && die "$TICKER is already enabled on the vault"
  need TOKEN HOT_CAP DAILY_LIMIT MIN MINT_FEE REDEEM_FEE DEPLOYER_KEY_FILE
  local line="$TOKEN $TICKER $HOT_CAP $DAILY_LIMIT $MIN $MINT_FEE $REDEEM_FEE" sigs="" s
  export USDT_VAULT; USDT_VAULT="$(dep USDT_VAULT)"
  say "Two sidecar keys approve the token"
  # Both keys check and sign the same line; what it says is shown once.
  for s in a b; do
    # shellcheck disable=SC2086
    sigs="$sigs $(USDT_VAULT_KEY_FILE="$OUT/$s/secrets/vault-key.hex" USDT_MINT_SEED_FILE="$OUT/$s/secrets/mint-seed.hex" \
      USDT_KEYSET_FILE="$OUT/$TICKER-keyset.json" "$ADMIN" sign enable $line 2> "$OUT/sign-$s.log")" || { cat "$OUT/sign-$s.log" >&2; die "key $(up "$s") did not approve"; }
  done
  cat "$OUT/sign-a.log"
  echo
  echo "The working balance ($HOT_CAP) and the daily limit ($DAILY_LIMIT) can be changed later"
  echo "by the admin key only. Read the lines above: the token address, the coin, the numbers."
  if [ "${YES:-}" != "1" ]; then
    printf 'Type yes to switch it on: '
    read -r answer
    [ "$answer" = "yes" ] || die "stopped; nothing was sent"
  fi
  # shellcheck disable=SC2086
  USDT_RELAYER_KEY_FILE="$DEPLOYER_KEY_FILE" "$ADMIN" enable $line $sigs 2> "$OUT/enable.log" | tee "$OUT/$TICKER-enabled.tmp" || { cat "$OUT/enable.log" >&2; die "the vault did not take it"; }
  mv "$OUT/$TICKER-enabled.tmp" "$OUT/$TICKER-enabled"
  echo "Next, on a first launch: ./launch.sh bundle"
  echo "For another token on servers that already run: copy $OUT/$TICKER-keyset.json into each"
  echo "server's key set folder (impl/bridge/USDT.md, \"Another token while two sidecars run\")."
}

cmd_bundle() {
  done_deploy || die "run ./launch.sh deploy first"
  local s o peers ips rules
  check_eth_views
  # The rules contract the vault runs, as `deploy` read it back: each sidecar is told to
  # accept exactly these, and halts if the vault ever runs others.
  rules="$(grep '^vault.rules' "$OUT/check.txt" 2>/dev/null | awk '{print $2}' | grep -o '[0-9a-fA-F]\{40\}$' || true)"
  for s in $LIVE; do
    [ -n "$(per DOMAIN "$s")" ] || die "DOMAIN_$(up "$s") is not set in $SETTINGS"
    peers=""; ips=""
    for o in $LIVE; do
      [ "$o" = "$s" ] && continue
      peers="$peers,$(sidecar_url "$o")"; ips="$ips $(per IP "$o")"
    done
    {
      echo "# Written by launch.sh for server $(up "$s"). See .env.example for what each line means."
      echo "NODE_NETWORK=$(per NODE_NETWORK "$s" validator_vnet)"
      echo "ZC_URL=$(per NODE_ZC_URL "$s" http://validator-cometbft:26657)"
      echo "CHAIN_ID=$ZC_CHAIN_ID"
      echo "ETH_URL=$(server_eth "$s")"
      echo "ETH_WITNESS_URLS=$(server_witnesses "$s")"
      [ "$(per PLAIN_HTTP_ETH "$s")" = "1" ] && echo "USDT_ALLOW_PLAIN_HTTP_ETH=1"
      if rehearsal; then
        echo "# REHEARSAL ONLY: one Ethereum view. Never with real money."
        echo "USDT_ALLOW_PLAIN_HTTP_ETH=1"
        [ "$(other_witnesses "$s")" -ge 1 ] || echo "USDT_ALLOW_NO_WITNESS=1"
      fi
      if ! rehearsal && two_live && [ "$(other_witnesses "$s")" -lt 1 ]; then
        echo "# Two sidecars, each on its own Ethereum node, and both sign everything: the other"
        echo "# sidecar is this one's second opinion, so it runs without a witness node."
        echo "USDT_ALLOW_NO_WITNESS=1"
      fi
      [ -n "$rules" ] && echo "USDT_VAULT_RULES=0x$rules"
      echo "ETH_CHAIN_ID=$ETH_CHAIN_ID"
      echo "USDT_FACTORY=$(dep USDT_FACTORY)"
      echo "USDT_VAULT=$(dep USDT_VAULT)"
      echo "USDT_PEERS=${peers#,}"
      echo "USDT_ETH_START_BLOCK=$(dep USDT_ETH_START_BLOCK)"
      echo "USDT_ZC_START=$(cat "$OUT/zc-start")"
      echo "COMPOSE_PROFILES=$(per EDGE "$s" edge)"
      echo "USDT_DOMAIN=$(per DOMAIN "$s")"
      echo "USDT_PEER_IPS=${ips# }"
    } > "$OUT/$s/.env"
  done
  say "Each server's folder is ready"
  for s in $SERVERS; do
    is_live "$s" || echo "Key $(up "$s") is a spare: nothing to copy. Keep $OUT/$s offline; it replaces a lost key."
  done
  for s in $LIVE; do
    echo "Server $(up "$s") ($(per DOMAIN "$s")): copy from $OUT/$s/"
    echo "  .env and secrets/ into chain/usdt-sidecar/ of a checkout of this repository on the server, then there:"
    echo "  sudo chown -R 10001:10001 secrets && sudo chmod 400 secrets/* && docker compose up -d --build"
    if [ "$(per EDGE "$s" edge)" != "edge" ]; then
      echo "  This server has its own Caddy: add to chain/.env  USDT_DOMAIN=$(per DOMAIN "$s")  and"
      echo "  USDT_PEER_IPS=<the other sidecars' IPs, space separated>, then restart that Caddy."
    fi
  done
  echo
  echo "When they are all up: ./launch.sh status"
}

cmd_status() {
  local s url
  for s in $LIVE; do
    url="$(sidecar_url "$s")"
    printf 'Server %s  %s\n' "$(up "$s")" "$url"
    local body; body="$(curl -sf -m 15 "$url/status" || true)"
    [ -n "$body" ] || { echo "  no answer"; continue; }
    echo "$body" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("  halted: %s   fee wallet: %.2f ZCRYPT   relayer: %.4f ETH" % (d.get("halted") or "no", d.get("gas_zcrypt_atomic", 0) / 1e6, int(d.get("relayer_wei") or 0) / 1e18))
print("  deposits: %s (%s waiting)   withdrawals open: %s" % (d.get("deposits"), d.get("deposits_waiting"), d.get("redeems_open")))
zc = d.get("zc") or {}
if zc.get("problem"): print("  ZCRYPT NODE NOT BELIEVED: %s" % zc["problem"])
if d.get("rules_problem"): print("  VAULT RULES: %s" % d["rules_problem"])
if d.get("witnesses") == 0: print("  no witness Ethereum node (right only for a rehearsal, or for two sidecars on two different nodes)")
for b in d.get("burns_pending") or []:
    print("  BURN NOT DONE for %s: failing %ss, %s left: %s" % (b["escrow_id"], b["failing_secs"], ("%ss" % b["secs_left"]) if b.get("secs_left") is not None else "unknown time", b["error"]))
for k in d.get("burns_lost") or []:
    print("  BURN LOST (paid out, coins went back to their owner): %s" % k)
for t in d.get("tokens", []):
    state = "served" if t.get("served") else "NOT SERVED: %s" % t.get("problem")
    if t.get("halted"): state = "HALTED: %s" % t["halted"]
    print("  token 0x%s  %s  coins %s  backing %s" % (t["token"], state, t.get("supply"), t.get("backing")))
if not d.get("tokens"): print("  no token is enabled yet")
'
  done
}

cmd_pins() {
  done_deploy || die "run ./launch.sh deploy first"
  need TOKEN SYMBOL WALLET_ETH_RPCS
  local hash rpcs sidecars="" s
  for s in $LIVE; do sidecars="$sidecars, \"$(sidecar_url "$s")\""; done
  sidecars="${sidecars#, }"
  hash="$(grep '^forwarder code' "$OUT/check.txt" | awk '{print $3}')"
  rpcs="$(echo "$WALLET_ETH_RPCS" | sed 's/ *, */", "/g')"
  echo "Put this in ZCRYPT_USDT_PINS (.github/workflows/wallet-release.yml), as one line:"
  echo
  cat <<EOF
{ "$ZC_CHAIN_ID": { "eth_chain_id": $ETH_CHAIN_ID, "factory": "$(dep USDT_FACTORY)", "vault": "$(dep USDT_VAULT)", "forwarder_code_hash": "$hash", "tokens": [ { "token": "$TOKEN", "ticker": "$TICKER", "symbol": "$SYMBOL" } ], "min_claim_window_secs": 3600, "settle_margin_secs": 43200, "sidecars": [$sidecars], "eth_rpcs": ["$rpcs"] } }
EOF
}

cmd_progress() {
  local next=""
  mark() { if "$1"; then echo "  done   $2"; else echo "  to do  $2"; [ -n "$next" ] || next="$3"; fi; }
  echo "Launching $TICKER on $ZC_CHAIN_ID:"
  mark done_keys "the three keys of the bridge" "./launch.sh keys"
  mark done_deploy "vault and deposit factory on Ethereum" "./launch.sh deploy"
  mark done_coin "the coin's mint keys" "./launch.sh coin"
  mark done_register "$TICKER registered on ZCrypt" "./launch.sh register <blessing>"
  mark done_enable "token switched on at the vault" "./launch.sh enable"
  if [ -n "$next" ]; then echo "Next: $next"; else echo "Next: ./launch.sh bundle, start the servers, then ./launch.sh status and ./launch.sh pins"; fi
}

case "${1:-}" in
  keys) cmd_keys ;;
  deploy) cmd_deploy ;;
  coin) cmd_coin ;;
  register) cmd_register "${2:-}" ;;
  enable) cmd_enable ;;
  bundle) cmd_bundle ;;
  status) cmd_status ;;
  pins) cmd_pins ;;
  "") cmd_progress ;;
  *) die "unknown step '$1' (keys, deploy, coin, register, enable, bundle, status, pins)" ;;
esac
