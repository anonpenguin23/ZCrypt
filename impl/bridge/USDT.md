# The token bridge (zUSDT first)

USDT on Ethereum in, zUSDT on ZCrypt out, and back. One zUSDT is one USDT held by the bridge.

The same bridge carries other Ethereum tokens too. There is one vault, one deposit address
per person and one sidecar per operator, whatever the number of tokens. A token is switched
on at the vault by two of the three operators. Nothing is installed or restarted for it. Each
token has its own coin on ZCrypt (USDC would be zUSDC) and its own books. Below, "USDT" and
"zUSDT" stand for any token the bridge carries and its coin, unless it says otherwise. The
programs and settings still have `usdt` in their names for the same reason: USDT came first.

This file is for the people who run it. It covers what the pieces are, who has to be trusted
for what, how to launch it, and what to do when something goes wrong.

## How it works

**In.** A wallet asks for its deposit address. It is an ordinary Ethereum address, so it can
be shown as a QR code and paid from any wallet or exchange. Nobody holds a key for it. It is
the address a small forwarder contract will have, and it is worked out from the recipient's
ZCrypt address, so each recipient has their own. It is the same address for every token.

When USDT arrives there, three sidecars see it. Each one waits until the Ethereum block is
final, checks the payment against its own Ethereum node, and signs. Two signatures mint one
zUSDT coin to the recipient. Then anyone can sweep the USDT from the deposit address into
the vault. The forwarder can only send to the vault.

**Out.** The owner locks zUSDT on ZCrypt under a secret, and commits to a key in that lock.
With that key they sign the Ethereum address they want paid. Two sidecars check the lock and
the signature and have the vault set the same amount of USDT aside under the same secret.
Collecting the USDT reveals the secret, and the secret burns the zUSDT. If nobody collects,
the USDT goes back to the pool and the zUSDT goes back to its owner. One never happens
without the other.

**One coin per deposit.** The value, owner and blinding of the minted coin are all worked
out from the deposit itself. A second mint for the same deposit would be the same coin, and
the chain refuses a coin that already exists. No list of "deposits already used" has to be
kept by anyone.

## The pieces

| Piece | Where | What it does |
| --- | --- | --- |
| `DepositFactory.sol`, `Forwarder` | `impl/bridge/eth/` | Deposit addresses. Sweeps USDT to the vault. Sends anything else to the reserve. |
| `BridgeVault.sol` | `impl/bridge/eth/` | Holds the working balance of every token. Keeps the list of tokens and each one's limits and fees. Pays out only on two signatures. |
| `usdt_sidecar` | `impl/bridge/src/bin/` | One signer. Watches both chains, signs, submits, burns. |
| `usdt_admin` | `impl/bridge/src/bin/` | Keys, deployment, registration, enabling a token, fees, pause, signer rotation. |
| the rules | `impl/bridge/src/usdt.rs` | Every check a sidecar makes before it signs. |
| compose file | `chain/usdt-sidecar/` | Runs one sidecar and its HTTPS front door. |
| `launch.sh` | `chain/usdt-sidecar/` | The whole launch from one machine, step by step. |

The contract bytecode that gets deployed is checked in at `impl/bridge/eth/artifacts.json`.
`impl/bridge/eth/build.sh` rebuilds it with solc 0.8.29, and a test fails if the file and the
sources disagree.

## Who is trusted for what

Three sidecars, run by three different operators. Any two act.

- **Two sidecars together** can mint zUSDT without a deposit and can pay USDT out of the
  vault, up to the daily limit and up to what the vault holds. This is the trust the bridge
  rests on. Choose operators who do not share a boss, a cloud account or a data centre.
- **Two sidecars together** also decide which tokens the bridge carries and what the fees
  are. Nobody else can, and one alone cannot.
- **One sidecar alone** cannot mint and cannot move USDT. It can refuse to sign, which does
  nothing while the other two are up. It can pause one token or the whole vault.
- **Nobody** can send a deposit anywhere but the vault, send a payout anywhere but the
  address its owner signed, or collect a payout without the secret.
- **The reserve** is an address fixed when the contracts are deployed. Everything above the
  vault's working balance is moved there, and no sidecar key can move it back. Make it a
  multisig held by people, not servers. It is most of the money.
- **Each sidecar believes its own Ethereum node.** Run your own. Three sidecars that ask
  the same provider are one opinion, not three: that provider alone could show all of them
  a deposit that was never made. So each sidecar has an Ethereum node the other two do not
  use, and at least one other provider as a witness (`ETH_WITNESS_URLS`): it signs only
  when all of them agree. A sidecar does not start without a witness, or with an endpoint
  that is not https, unless the node is on its own machine. `launch.sh bundle` refuses to
  write folders that share one node.
- **Each sidecar believes its own ZCrypt node, and only while that node is at the tip.** A
  node that is still replaying history shows the chain as it was: a lock that timed out
  long ago reads "open" there. A sidecar signs nothing, mint or payout, while its node says
  it is catching up or its latest block is more than a minute old (`USDT_ZC_MAX_LAG_SECS`).
- **The vault's admin** can replace the rules the vault runs. The sidecars watch for that
  and stop until their operators have read the new rules. See "Upgrading the vault".
- **Tether** can freeze any address. See "If Tether freezes something" below.

A wallet trusts none of this for its address: it works the deposit address out itself from
contract addresses built into the wallet release, and refuses a sidecar that answers with a
different one. Before a wallet lets a redeem's secret out, it checks on Ethereum nodes of its
own choosing that the vault has locked the right amount for the right address in a final
block.

## The numbers

**Per token, on the vault.** These are not sidecar settings. Every sidecar and every wallet
reads them from the vault, so they cannot disagree.

| Number | Meaning | Suggested for USDT | Can it change |
| --- | --- | --- | --- |
| smallest amount | Smallest deposit and smallest redeem | 20 | yes, by two signers |
| mint fee | Kept from each deposit. Pays for the sweep. | 2 | yes, by two signers |
| redeem fee | Kept from each redeem. Pays for two Ethereum transactions. | 5 | yes, by two signers |
| working balance (`hotCap`) | What the vault keeps for payouts. The rest goes to the reserve. | | yes, by the admin alone |
| daily limit | The most the vault will lock for payouts of this token in one day | | yes, by the admin alone |

The first three are written in units of the coin on ZCrypt (1 zUSDT = 1000000). The last two
are in the token's own units, which is the same thing for USDT and a much longer number for
a token with 18 decimals.

A change to the smallest amount or the fees is announced on the vault with the Ethereum
block it starts at, which must be in the future. A deposit is priced by the block it was
made in, so a change never touches a payment that is already on its way. A deposit below
the smallest amount is not minted and is not sent back. The wallet says so next to the
address. Fees stay in the vault as tokens nobody's coin is owed, and reach the reserve with
the next skim. Set them from what Ethereum gas costs. The sidecars pay that gas from their
relayer keys.

A payout that is released uncollected gives its share of the day back. Two stolen sidecar
keys can take at most the daily limit per day from at most the working balance, of each
token, until someone pauses it. A day is a calendar day in UTC, so across midnight that is
up to twice the limit within a few minutes: pick the limit with that in mind.

**Per sidecar.** These are settings, and all three sidecars must use the same values. If
they differ, the sidecars refuse to sign for each other and nothing moves.

| Setting | Meaning | Suggested |
| --- | --- | --- |
| `USDT_PAYOUT_WINDOW_SECS` | How long a locked payout waits to be collected | 6 hours |
| `USDT_MIN_CLAIM_WINDOW_SECS` | Least time a sidecar will leave the receiver | 1 hour |
| `USDT_SETTLE_MARGIN_SECS` | Time kept after a payout expires to burn the zUSDT | 12 hours |

The last number is the one that protects the bridge in an outage. Once USDT is collected,
the zUSDT behind it must be burned before its lock runs out, or the owner gets it back as
well. A sidecar will not set USDT aside unless at least this much time is left after the
payout expires. The wallet's lock lasts a day and a payout waits 6 hours, so a payout has
to be set aside within about 6 hours of the lock; later than that it is refused and the
zUSDT comes back.

The burn needs no key and no memory. Every sidecar asks the vault about every redeem it
has not finished, on every tick and on a thread that does nothing else. When the vault
says a payout was collected, the sidecar takes the secret from the vault's own event for
that payout, however long ago it was, and sends the burn. If the burn cannot be sent it
is tried again every few seconds until the lock reads burned, across restarts, and while
the sidecar is halted. A sidecar that lost its state file finds the payouts again by
reading the vault's events from `USDT_ETH_START_BLOCK`.

So a collected payout goes unburned only if this holds for all three sidecars, without a
break, from the moment of collection until the lock runs out (12 hours or more with the
settings above):

- the sidecar is not running, or
- it cannot reach an Ethereum node that shows the collection (a sidecar that already saw
  it and kept the secret does not need Ethereum again), or
- it cannot get a transaction into a ZCrypt block: its node is down, cut off, or not in
  sync.

One sidecar with one working path to each chain for a few seconds within those hours is
enough. A ZCrypt chain that stops altogether is not a risk: the lock is counted in blocks
and does not run out while no blocks are made.

While a burn is failing the sidecar says so every 30 seconds in its log (`BURN NOT DONE`,
with the seconds left), and `GET /status` lists it under `burns_pending` with the error
and the time left. Alert on that list being non-empty. `burns_lost` lists payouts whose
lock did run out first: the bridge is short by those, and the token halts on its books.

The wallet's pinned settings must list at least two Ethereum nodes run by different
parties. The wallet lets its secret out only when all of them show the payout locked.

## Which tokens can be carried

A plain ERC-20 token: a transfer moves exactly the amount it says, and a balance changes
only through transfers. USDT, USDC and DAI are like that.

Do not enable:

- **A token that takes a fee on each transfer.** Less arrives than was sent. The sidecars
  refuse to mint for such a payment, and the sweep to the vault would lose a second fee.
- **A token whose balances change by themselves** (rebasing tokens such as stETH or AMPL).
  The books would drift apart with no payment to explain it.
- **A token with fewer decimals than its coin**, or with so many units that a normal
  payment does not fit in one coin. One coin holds at most 2^52 units, so register the coin
  with 6 or 8 decimals, not 18. A deposit worth more than one coin can hold is not minted.
- **A token that answers at two addresses** (an old and a new contract over the same
  balances). The vault keeps books per address, so the second address would sidestep the
  first one's limits.
- **A token whose contract can be replaced by someone you do not trust.** Every dollar
  token is frozen or upgraded at its issuer's word. That is a trust you take on per token.

If the wrong kind of token is enabled anyway, the sidecars halt that token when its books
stop adding up. The other tokens carry on.

## Launch, the short way

When one organisation runs all three sidecars (the foundation at launch), the whole launch
is driven from one machine with one settings file. In `chain/usdt-sidecar/`:

```
cp launch.env.example launch.env     # fill it in once: nodes (one per server), reserve, the three servers, the limits
./launch.sh                          # shows what is done and the next step
./launch.sh keys                     # keys for the three sidecars; prints the six addresses to fund
./launch.sh deploy                   # the vault and the factory; reads them back for you to check
./launch.sh coin                     # the coin's mint keys; prints the blessing command to run offline
./launch.sh register <blessing>      # the coin on ZCrypt
./launch.sh enable                   # two keys approve the token; asks for a yes before sending
./launch.sh bundle                   # a folder per server: .env and secrets, ready to copy over
./launch.sh status                   # how the three running sidecars are
./launch.sh pins                     # the settings for the wallet release
```

**Two sidecars for now.** The bridge always has three keys and any two sign. Setting
`LIVE_SERVERS="a b"` in `launch.env` makes all three keys as usual but writes folders for A
and B only. Key C goes to no server: keep its folder offline as a spare that can replace a
lost key. With two sidecars running, both have to agree on every mint and every payout, so
the bridge stops while either one is down. Each uses its own Ethereum node from a different
provider, which `launch.sh bundle` checks. A witness node is optional in this setup, because
every deposit is already seen on both nodes. Starting sidecar C later means giving all three
a witness first.

**Another token while two sidecars run.** After `coin`, `register` and `enable` for the new
token, the running sidecars find it at the vault by themselves, but they cannot assemble its
key set: one of its three keys is the spare, which no server holds. Give each server the
file `launch/<TICKER>-keyset.json` (public keys only) in its key set folder, which is
`keysets` beside the state file:

```bash
docker exec zcrypt-usdt-sidecar mkdir -p /data/keysets
docker cp zUSDC-keyset.json zcrypt-usdt-sidecar:/data/keysets/
```

A sidecar uses a file only when it is the set the coin is registered with on ZCrypt, so a
wrong file is ignored. It reads the folder on its next look and then says it serves the
token. Do not run `bundle` again for this: the servers already have their folders.


On each server, the folder goes into `chain/usdt-sidecar/` and `docker compose up -d --build`
starts the sidecar and its front door. The front door (Caddy) gets the HTTPS certificate
for the server's name, limits how often one visitor may ask, and lets only the other two
sidecars' addresses reach the signing endpoints. A server that already runs the foundation
stack's Caddy uses that one: `launch.sh bundle` says what to add.

`launch.sh bundle` writes the folders only when every server has an Ethereum node of its
own (`SERVER_ETH_URL_A`, `_B`, `_C`: three different https URLs) and at least one witness
that is not its own node (`ETH_WITNESS_URLS`). Three sidecars on one provider would be one
opinion. A server that reaches its own node over plain http on a private network says so
with `PLAIN_HTTP_ETH_A=1` (or `_B`, `_C`). For a rehearsal on a local chain, and never
with real money, `REHEARSAL_ONE_ETHEREUM_VIEW=1` lifts the rule; the folders then say so.

`./launch/` holds every key of the bridge until the servers have their copies. Back it up
offline, then delete it from the machine it was made on.

`chain/e2e/run-usdt-launch.sh` rehearses exactly these steps on the 3-node test network and
a mainnet fork, starts three sidecars from the folders, and makes a real USDT deposit.

The sections below are the same launch by hand, for operators who do not share one machine,
and for adding a token later.

## Launch

1. **Keys.** Each operator, on their own machine: `usdt_admin keygen ./secrets`. This writes
   three key files and the phrase of a fresh fee wallet, and prints three public lines
   (vault signer address, relayer address, fee wallet address). Back the files up offline.
   Send the first two lines to the coordinator.
2. **Contracts.** One person deploys, everyone checks. The contracts are deployed once, for
   every token.
   ```
   ETH_URL=... DEPLOYER_KEY_FILE=... \
   VAULT_SIGNERS=<a>,<b>,<c> VAULT_THRESHOLD=2 usdt_admin deploy
   ```
   The wallet that deploys becomes the reserve and the admin of the vault, for good. It is
   the only one that can call `adminWithdraw`, so keep that key offline and never lose it.
   To name another address (a multisig) instead, add `USDT_RESERVE=<address>`.
   Then each operator runs `usdt_admin check` with the printed addresses and reads every
   line: the reserve and the three signers. Publish the verified source on Etherscan (solc
   0.8.29, optimizer on, 200 runs, EVM version cancun): the rules contract and the proxy,
   then mark the vault address as a proxy there.
3. **Fund.** Send each relayer address some ETH, and each sidecar's fee wallet some ZCRYPT
   (each mint costs 0.01). The sidecar prints its fee wallet address when it starts.
4. **Start.** In `chain/usdt-sidecar/`: copy `.env.example` to `.env`, fill it in, put the
   secrets in place, `docker compose up -d --build`. The sidecar refuses to start if the
   contracts are not the ones it was built with or if its key is not one of the vault's
   signers. It also refuses when `ETH_URL` or a witness is not https, or when there is no
   witness other than `ETH_URL`, unless `ETH_URL` is on the same machine.
   `USDT_ALLOW_PLAIN_HTTP_ETH=1` allows plain http for a node of your own on a private
   network. `USDT_ALLOW_NO_WITNESS=1` allows a single Ethereum view, for a rehearsal only.
   Set `USDT_VAULT_RULES` to the rules address `usdt_admin check` prints as `vault.rules`.
   With no token enabled yet it runs and waits.

Then add the first token, USDT, with the steps below.

## Adding a token

These steps are the same for USDT and for every token after it. The sidecars keep running.

1. **The coin's keys.** ZCrypt lets one key set mint one coin only, so each coin has its
   own. An operator does not keep a new secret for it: the key comes from the mint seed
   they already have. Each operator runs
   `USDT_MINT_SEED_FILE=... usdt_admin mint-key zUSDT` and sends the printed line to the
   coordinator. The coordinator runs
   `usdt_admin keyset 2 zUSDT-keyset.json <mint-pubkey-1> <mint-pubkey-2> <mint-pubkey-3>`
   and sends the file and the printed `authority` to all three.
2. **Blessing, for a reserved name.** zUSDT and zDAI are reserved names (the full list is
   `RESERVED_TICKERS` in `impl/core/src/asset_registry.rs`). On the air-gapped machine that
   holds the foundation phrase:
   `foundation_keys bless <phrase-file> zcrypt-1 zUSDT 6 <max-supply> <authority>`.
   Use a large cap, for example 100000000000000000 (100 billion USDT). The cap is a ceiling,
   not a mint: coins exist only for deposits. A name that is not reserved (zUSDC is not)
   needs no blessing, and for the same reason anyone can take it first: register it early.
3. **Register the coin.** With a ZCrypt wallet phrase that holds a little ZCRYPT:
   `ZC_URL=... USDT_GAS_PHRASE_FILE=... usdt_admin register zUSDT 6 <max-supply> <authority> [blessing]`.
4. **Approve the token.** Two operators each run, with the same line:
   ```
   ETH_URL=... ETH_CHAIN_ID=1 ZC_URL=... USDT_VAULT=... USDT_VAULT_KEY_FILE=... \
   USDT_MINT_SEED_FILE=... USDT_KEYSET_FILE=zUSDT-keyset.json \
   usdt_admin sign enable 0xdAC17F958D2ee523a2206206994597C13D831ec7 zUSDT \
       <working-balance> <daily-limit> <smallest> <mint-fee> <redeem-fee>
   ```
   The tool prints what is being approved and refuses if the coin is not minted by the key
   set in the file, or if that set does not hold the operator's own key. Read the token
   address against the issuer's own website. Each operator sends the printed signature to
   whoever submits.
5. **Switch it on.** One of them runs `usdt_admin enable` with the same line followed by
   the two signatures. From the next final block every sidecar finds the token on the
   vault, checks it for itself (the coin is minted by the sidecars' keys, the decimals line
   up) and starts serving it. `GET /status` on each sidecar lists it with `"served": true`.
   If a sidecar does not agree, it shows the reason there and does not serve the token.
6. **Try it small.** Deposit the smallest amount, watch it mint, redeem it.
7. **Wallet.** A wallet offers the tokens listed in its release (`ZCRYPT_USDT_PINS`, see
   below). A token the vault carries that the release does not list is simply not offered,
   so a new token reaches users with the next wallet release.

**Changing the fees or the smallest amount** of a token later: two operators each run
`usdt_admin sign terms <token> <from-block> <smallest> <mint-fee> <redeem-fee>` and one
runs `usdt_admin terms` with the same line and the two signatures. `<from-block>` is an
Ethereum block still to come. Give it a day, so wallets show the new numbers before they
apply.

**A token cannot be removed.** To stop carrying a token, pause it.

**Changing a token's limits (admin).** The working balance and the daily limit are changed
by the admin key alone, never by the signers: two stolen sidecar keys must not be able to
raise a limit.
```
ETH_URL=... USDT_VAULT=0x... ADMIN_KEY_FILE=<the admin key> usdt_admin limits <token address> <working balance> <daily limit>
```
Both numbers are in the token's smallest units, and both are always given. The change is in
force at once on the vault. A sidecar and a wallet read the limits from a final Ethereum
block, so they follow about a quarter of an hour later. After a lower working balance the
next skim moves the difference to the reserve. After a higher one the vault only fills up
from new deposits, or from a transfer you make from the reserve. A lower daily limit leaves
locked payouts alone and stops new ones for the rest of the day if the day is already over it.

### What a wallet release pins

```json
{ "zcrypt-1": {
    "eth_chain_id": 1,
    "factory": "0x...", "vault": "0x...", "forwarder_code_hash": "<64 hex>",
    "tokens": [ { "token": "0xdAC17F958D2ee523a2206206994597C13D831ec7", "ticker": "zUSDT", "symbol": "USDT" } ],
    "min_claim_window_secs": 3600, "settle_margin_secs": 43200,
    "sidecars": ["https://...", "https://...", "https://..."],
    "eth_rpcs": ["https://...", "https://..."]
} }
```

The contracts, the tokens, the sidecars and the Ethereum nodes come from the release. A
wallet does not take them from a sidecar. The smallest amount and the fees are read from
the vault through the pinned Ethereum nodes, which must all give the same answer.

## Running it

`GET /status` on a sidecar shows where it is on both chains, how many deposits and redeems
are open, the ZCRYPT left for fees, the relayer's ETH, whether it has halted, and for each
token: whether it is served, the coins in existence against the tokens behind them, and
whether that token is halted. It also shows:

- `zc`: the height and age of its ZCrypt node's latest block, and `problem` when the node
  is not believed (catching up, or its latest block is too old). While that is set the
  sidecar signs nothing.
- `burns_pending` and `burns_lost`: see "The numbers" above. The first must be empty.
- `vault_rules` and `rules_problem`: the rules contract it accepts, and why it has
  stopped if the vault runs another.
- `witnesses`: how many witness Ethereum nodes it checks deposits against. Not zero.

Watch all of those. `./launch.sh status` prints them for the three servers.

The 60 second limit on the ZCrypt node's latest block assumes the chain makes a block
every second or so, empty or not, which is how every stack in `chain/` is set up. On a
chain set to make no empty blocks, raise `USDT_ZC_MAX_LAG_SECS` to more than the longest
quiet spell, or the sidecars stop whenever nobody transacts.

**Halt.** A sidecar stops minting and stops approving payouts while its halt file exists
(`USDT_HALT_FILE`, by default the state file's name plus `.halt`). An operator creates it
by hand to stop a sidecar at once. One token is halted by a file of the same name followed
by a dot and the token's address in lower-case hex without `0x`. The sidecar creates that
file itself when the coins of a token outnumber the tokens behind them on five checks in a
row. The other tokens carry on. It keeps burning zUSDT for payouts
that were already collected, because that only ever reduces what the bridge owes. Delete the
file to resume, after finding out why.

Between a mint and the sweep the coins exist while the tokens are still at the deposit
address, so a sidecar counts the addresses of deposits it knows and has not seen swept. It
knows a deposit it scanned, one it signed a mint for, and, when its books come up short,
the ones the other sidecars tell it about: it verifies each of those on its own Ethereum
node before it counts anything. Coins that are still not covered after that are a real
shortfall, and the token halts.

**Pause.** `usdt_admin pause <token>`, by any one signer, stops new payouts of that token
on Ethereum whatever the sidecars do. `usdt_admin pause all` stops every token. Payouts
already locked can still be collected. Resuming needs two signers: each runs
`usdt_admin sign unpause <token|all>` and one of them runs
`usdt_admin unpause <token|all> <sig> <sig>`. The tool signs that only while the pause is
in force: an approval made while nothing is paused would be good for the next pause, and
whoever held it could undo an emergency stop.

**A signer that keeps pausing.** One stolen signer key cannot move money, but it can pause
again every time two signers resume. Replace that signer first (below), then resume: the
old key's pauses stop counting once it is out of the set.

**Replace a signer.** For the vault: each of two current signers runs
`usdt_admin sign rotate 2 <a> <b> <c>` with the new list, then
`usdt_admin rotate 2 <a>,<b>,<c> <sig> <sig>`. Approvals made by the old set stop working.
For the mint keys on ZCrypt, each coin has its own key set, so each coin's mint authority
is rotated with the existing rotation transaction (`0x61`, `swap::rotate_tx`) signed by two
of its current set. A sidecar learns a coin's key set by asking the other sidecars for
their keys and checking the result against the chain, and remembers it in its state file:
after a rotation, stop the sidecars and remove the `keysets` entry there. Do both rotations
in the same maintenance window.

**Emptying the vault (admin).** The reserve address is the admin of the vault. It alone can
call `adminWithdraw(token, amount)`, which sends that much of a token from the vault to the
reserve, working balance included:
```
ETH_URL=... USDT_VAULT=0x... ADMIN_KEY_FILE=<the admin key> usdt_admin withdraw <token address> <amount in smallest units>
``` Use it when signer keys are stolen or a sidecar
misbehaves: pause, withdraw, then replace the signers. It cannot touch what is already
locked for a payout, so nobody who was promised a payout loses it, and it cannot send
anywhere but the reserve. Deposits keep arriving through the factory, so sweep and
withdraw again if needed.

**Changing the admin.** Three steps, in this order:
```
ETH_URL=... USDT_VAULT=0x... ADMIN_KEY_FILE=<the admin key> usdt_admin change-admin <new address>
# send every token the old reserve holds to the new address (ordinary transfers)
ETH_URL=... USDT_VAULT=0x... ADMIN_KEY_FILE=<the new admin's key> usdt_admin accept-admin
```
Nothing changes until the new address accepts, so a mistyped address cannot take the vault.
The new admin is also the new reserve. The sidecars count the vault, the reserve and a
named admin as backing, so moving the tokens between naming and accepting keeps every coin
covered. Tokens left on the old reserve after the handover no longer count, and the
sidecars stop a token whose coins are not covered.

**Upgrading the vault (admin).** The vault's address is a small proxy contract
(`VaultProxy.sol`) that holds the tokens and the records. The rules it runs are a separate
contract (`BridgeVault.sol`) that the admin can replace, at once, with no waiting period.
The vault address, the deposit addresses and the wallet pins do not change.
```
ETH_URL=... DEPLOYER_KEY_FILE=<any wallet with ETH> usdt_admin deploy-rules     # prints the new rules address
ETH_URL=... USDT_VAULT=0x... ADMIN_KEY_FILE=<the admin key> usdt_admin upgrade <new rules address>
```
`usdt_admin check` prints the rules address the vault runs (`vault.rules`). Before an
upgrade: pause, run the tests, and publish the new source on Etherscan. New rules must keep
every storage variable of the old ones in the same order and only add after the last, or
the records are scrambled. Whoever holds the admin key can change every rule of the vault,
so that key is the one to guard above all others.

**The sidecars stop on an upgrade.** New rules can change what a deposit or a payout
means, so a sidecar does not carry on under rules its operator has not read. Each sidecar
remembers the rules address the vault ran when it first started (or `USDT_VAULT_RULES`,
which `launch.sh bundle` fills in) and the hash of the code there. On every tick and
before every signature it reads the vault's rules slot (ERC-1967) again, on its own node
and its witnesses. If the address or the code is different it mints nothing and approves
no payout, for any token, and says why in its log and in `rules_problem` on `/status`. It
keeps burning. To resume, each operator reads the new rules on Etherscan and then names
them to their own sidecar, either way:

```
echo 0x<new rules address> > <state file>.rules-ack     # taken up within a tick, no restart
USDT_VAULT_RULES=0x<new rules address>                  # in .env, then restart the sidecar
```

In the compose stack the state file is `/data/usdt-sidecar-state.json` in the `usdt-data`
volume. The answer is kept in the state file, so it is given once per upgrade. An upgrade
is therefore a planned stop: tell the other operators the new address beforehand. An
upgrade nobody announced stops the bridge, which is the point.

**Topping up the vault.** When redeems outrun deposits the working balance runs low and
payouts wait. The people who hold the reserve send USDT from it to the vault address. That
is an ordinary transfer. Top it up to the working balance and no further: anything above
that can be moved back to the reserve by anyone. For the same reason one withdrawal is
never larger than the working balance. The sidecars and the wallet refuse a larger one
and say to withdraw in parts.

**A deposit that did not show up.** A sidecar only watches addresses it has been told
about. A payment made before the wallet registered the address, or while a sidecar had lost
its state, is picked up by pointing the sidecars at the Ethereum transaction:
`POST /deposit {"tx": "<hash>", "address": "<the ZCrypt address>"}`. They check it like any
other deposit.

**How many addresses a sidecar watches.** Asking for a deposit address is free, so it is
limited. A sidecar watches at most `USDT_MAX_REGISTRATIONS` addresses (100000) and takes
at most `USDT_REGISTER_PER_WINDOW` new ones (2000) per `USDT_REGISTER_WINDOW_SECS` (an
hour); beyond that it answers "try again later" and the wallet shows that the bridge did
not answer. An address that never received a deposit and that no wallet has asked for in
`USDT_REGISTRATION_TTL_SECS` (30 days) is dropped. The wallet asks again every time it
shows the address, so an address in use stays. An address that has received a deposit is
kept for good. A payment to a dropped address is not lost: it is picked up with
`POST /deposit` as above, which has no limit because it comes with a real payment. The
addresses are kept in their own file next to the state file (`<state>.registrations`),
one line added per address. The front door also limits each visitor (an IPv6 /64 counts
as one) to 6 new addresses a minute.

**Something sent by mistake.** Another token or ETH sent to a deposit address can be moved
to the reserve by anyone (`rescue`, `rescueEth` on the factory), and so can a token sent to
the factory itself (`rescueOwn`). Returning it to its sender
is then up to the people who hold the reserve.

## If Tether freezes something

Tether and Circle can each freeze any address for their own token. The sidecars check both
kinds of freeze list. A freeze of one token does not touch the others.

- **A deposit address.** The USDT there cannot be swept. Sidecars do not mint for a frozen
  address, so no coin exists for money the bridge cannot reach.
- **The vault.** Sidecars stop minting and stop approving payouts on their own. Nothing can
  leave a frozen address, so the reserve and the working balance are split: what is in the
  reserve is still there.
- **A receiver.** The wallet checks before it lets the secret out. A payout to a frozen
  address is never collected, and the zUSDT goes back to its owner at the timeout.

If frozen USDT is not released, there are more zUSDT than reachable USDT. Decide and publish
the rule for that before launch (for example: redeems are paid pro rata from what is
reachable). The software does not decide it for you. It halts.

## What is tested, and how to run it

```bash
cd impl
cargo test --locked -p zcrypt-bridge --lib usdt::
cargo test --locked -p zcrypt-bridge --test usdt_bridge          # needs anvil; solc 0.8.29 for the bytecode check
ZCRYPT_ETH_FORK_URL=<mainnet rpc> cargo test --locked -p zcrypt-bridge --test usdt_bridge   # adds Tether's real contract
ZCRYPT_ETH_FORK_URL=<mainnet rpc> ../chain/e2e/run-usdt.sh       # 3 validators, 3 sidecar processes, forked mainnet
```

The unit tests cover the rule for believing a ZCrypt node (in sync, and not behind this
machine's clock or final Ethereum time) and the rule for Ethereum endpoints (https, and a
witness that is not the primary).

The integration tests cover: one coin per deposit however many times it is proposed; look-alike
tokens, forged events and short payments; a token that announces more than it moved; deposits
that are not final or were reorganised away; frozen addresses; a redeem paid and burned
together, or neither; a stranger naming the receiver; the vault's signatures, daily limit,
skim, pause and signer rotation; rescue of wrong tokens; and several tokens at once: an
18-decimal token and a Circle-style token on the same deposit address, each on its own
books, a payment made before its token was enabled, a mint of one coin for another token's
deposit, per-token pause and daily limit, and a fee change that leaves earlier deposits
alone. They also cover: a payout collected while ZCrypt cannot be reached, the vault's
event long gone from the blocks a sidecar re-reads, the sidecar restarted with nothing but
the escrow id, and the coins burned on the first attempt once ZCrypt is back; a ZCrypt
node that is catching up or stale getting no signature where a node at the tip gets one;
a co-signer counting the deposit it signed for before the sweep, and a real shortfall
still showing; and a sidecar seeing the vault's rules change at once.

`chain/e2e/run-all.sh` runs the same driver with a stand-in token as one of its steps.
`ZCRYPT_ETH_FORK_URL=<mainnet rpc> chain/e2e/run-usdt-launch.sh` rehearses a launch with the
operator's own tools instead of the test driver.

The live run adds real processes: three sidecars racing for the same deposit, one of them
killed and restarted, a redeem to an address with no ETH, a payout nobody collects, a second
token with 18 decimals switched on while the sidecars run, a vault upgrade that stops every
sidecar until its operator names the new rules, and USDT removed from the vault to see
every sidecar halt USDT while the second token keeps working.

## Before real money

- The contracts have not been reviewed by anyone outside the project. Get that done. They
  are about 460 lines.
- Decide the freeze rule above and publish it.
- Three operators who are really independent, each with their own Ethereum node and their
  own witness providers. An alert on each sidecar's `/status`: `burns_pending` not empty,
  `zc.problem`, `rules_problem`, `halted`.
- The wallet does not yet report a payment itself. A user who pays an address the sidecars
  have dropped (never paid to, not shown in the wallet for 30 days) has to be helped with
  `POST /deposit` until the wallet does it.
- The reserve multisig, and who holds it.
- Legal advice on running a bridge for a dollar token.
- Choose each token's working balance and daily limit with care: they are what two stolen
  sidecar keys can take. Start low and raise them with the admin key as volume grows.
- Two stolen keys can also enable a token of the thief's own making. That does not reach
  the other tokens: each has its own books, limits and coin. It is one more reason the
  operators must be independent.
