# Sale desk: "send Bitcoin, get ZCRYPT"

The sale desk is a small daemon the foundation runs next to a node. The wallet's Buy tab
asks it for a price, gets a fresh Bitcoin address for the order, and polls until the desk
has sent the ZCRYPT. The Bitcoin lands in an address derived from the desk's own seed,
the ZCRYPT comes from shielded coins the desk holds. Nothing in consensus changes.

```
buyer wallet  --POST /order-->  desk  --fresh bc1q… address-->  buyer
buyer's Bitcoin wallet  --BTC-->  that address (watched through Esplora)
desk  --0x6A shielded transfer-->  buyer's zc1… address (once confirmed)
```

## 1. Make the desk's phrase

One BIP-39 phrase gives both sides: the ZCrypt account that holds the stock and the
BIP-84 Bitcoin account the buyers pay (`m/84'/0'/0'/0/<order index>`, one address per
order). Generate it in the desktop wallet (Create wallet) or any BIP-39 tool, and keep it
like a treasury key: whoever has it can spend every Bitcoin ever paid and every ZCRYPT in
stock.

The daemon makes one for you, straight into a 0400 file, and never prints it:

```
mkdir -p secrets && chown 10001:10001 secrets && chmod 700 secrets   # the container's uid
docker compose run --rm --no-deps -v $PWD/secrets:/secrets abci \
  zcrypt_sale --new-phrase /secrets/sale-phrase.txt
# or, with the binary on any machine:  zcrypt_sale --new-phrase secrets/sale-phrase.txt
cat secrets/sale-phrase.txt      # once: copy the 24 words to paper, two places
```

(It runs through the `abci` service only because the `sale` service cannot start until
this file exists; the image is the same.)

It refuses to overwrite an existing file. The paper copy is the backup; the file is
what the daemon reads. If you already have a phrase, put it in that file yourself:

```
install -m 0400 /dev/stdin secrets/sale-phrase.txt <<< "word word … word"
```

Print the funding address and the Bitcoin xpub:

```
SALE_MNEMONIC_FILE=/srv/zcrypt-sale/phrase.txt zcrypt_sale --address
```

## 2. Stock it

Send ZCRYPT from the foundation wallet to the desk's ZCrypt address: the liquid
allocation to start, then validator rewards as they are claimed. The desk scans the chain
on each pass and picks the coins up on its own. Two or three coins of different sizes are
better than one: a payout spends at most two coins and returns one change coin, so a
single huge coin means every sale is serialized behind the previous change coin landing.

## 3. Price and limits

```
SALE_PRICE_SATS=2500        # satoshis per whole ZCRYPT; 0 closes the desk
SALE_PRICE_FILE=/srv/zcrypt-sale/price.txt   # optional: the same number in a file,
                                             # re-read on every quote, change it any time
SALE_MIN_SATS=20000         # 0.0002 BTC
SALE_MAX_SATS=100000000     # 1 BTC
SALE_MIN_CONF=2             # Bitcoin confirmations before paying, for every order
SALE_CONF3_SATS=1000000     # a payment of 0.01 BTC or more needs 3 confirmations
SALE_CONF6_SATS=10000000    # a payment of 0.1 BTC or more needs 6
SALE_TTL_SECS=86400         # an order's price is good this long
```

Confirmations grow with the amount. `SALE_MIN_CONF` is the floor (the daemon's own
default is 1, the compose file sets 2: with one confirmation a single stale block is
enough to take back a payment the desk already paid for, and many small orders can sit in
that one block). A threshold of 0 switches its tier off. On regtest the tiers are off and
`SALE_MIN_CONF` alone decides, 0 included. The order the wallet polls carries the number
that applies to it in `min_conf`.

The desk sells in sats. The dollar figure wallets show next to it comes from a price feed
the desk polls every five minutes (`SALE_BTC_USD_URL`, default mempool.space; or a fixed
`SALE_BTC_USD`), so wallets never call a price service themselves. At $80,815 per BTC a
$0.50 ZCRYPT is 619 sats; since the posted price is in sats, re-post it when Bitcoin moves
more than you care about.

A buyer's order locks the price it was quoted at, for the amount ordered and until the
order expires. What the buyer actually sends is converted like this, rounded down:

- Up to the ordered amount, confirmed (in a block) before the order expired: the locked
  price. Sending less is fine, it converts the same way.
- The part of the ordered amount that confirmed after expiry: the locked price or the
  desk's current price, whichever gives the buyer less. A late payer never gets a better
  price than a new order would. While the desk is closed (price 0) the locked price stands.
- Anything above the ordered amount: that same worse-of-the-two price, only while the desk
  is open, and only until the whole payment reaches `SALE_MAX_SATS`.
- Whatever is left (above the maximum, extra sent while the desk is closed, or an output
  still unconfirmed when the payout went out) is never paid automatically. It is stored on
  the order as `excess_sats`, shown in `GET /order/<id>`, and logged as `EXCESS` when the
  order is paid and again at every start. Settle it with the buyer by hand.

An expired order is watched for one more `SALE_TTL_SECS`; a payment after that is not
seen by the desk at all (the Bitcoin is still yours, at the order's address).

Each output at the address counts once it has enough confirmations of its own, so an
unconfirmed output somebody else sends there does not hold back a payment that already
covers the order. An underpayment is paid when everything at the address is confirmed.

## 4. Run it

### On the foundation VPS (docker compose, the normal way)

The desk is a `sale` profile in `chain/docker-compose.yml`, built from the same image as
the node, with Caddy terminating TLS at `https://$SALE_DOMAIN`.

```
# DNS first: A record  buy.zcrypt.network -> the VPS public IP (same as rpc.*)
ssh root@<vps>
cd zcrypt-v2 && git pull && cd chain

mkdir -p secrets && chown 10001:10001 secrets && chmod 700 secrets
docker compose run --rm --no-deps -v $PWD/secrets:/secrets abci \
  zcrypt_sale --new-phrase /secrets/sale-phrase.txt     # prints the desk's ZCrypt address
cat secrets/sale-phrase.txt                             # copy the 24 words to paper, two places

# .env: add
#   SALE_DOMAIN=buy.zcrypt.network
#   SALE_PRICE_SATS=2500            (0 keeps it closed while you fund it)
docker compose --profile sale up -d --build      # builds the image, (re)starts caddy + sale
docker compose logs -f sale                      # prints the desk's ZCrypt address: fund it
curl -s https://buy.zcrypt.network/quote         # from anywhere: the posted terms
```

Change the price: edit `SALE_PRICE_SATS` in `.env`, then `docker compose --profile sale
up -d` (a restart, no rebuild). The state file lives in the `sale-data` volume; back it up
with the other volumes, it holds the desk's coin secrets.

The wallet's default desk is `https://buy.zcrypt.network`, so once this answers, every
wallet's Buy tab works with no setting changed.

### By hand (any machine)

```
ZC_URL=http://localhost:36657            # a node you run
ESPLORA_URL=https://blockstream.info/api # or your own Esplora; it only ever sees addresses
ESPLORA_URL_2=https://mempool.space/api  # optional second source, see below
BTC_NETWORK=bitcoin
SALE_LISTEN=127.0.0.1:8787
SALE_STATE=/srv/zcrypt-sale/state.json   # written 0600: holds the desk's coin secrets
zcrypt_sale
```

Put a TLS reverse proxy in front (the daemon speaks plain HTTP) and point the wallet at
it: Settings, "Sale desk URL". The wallet refuses a remote desk that is not `https://` or
`.onion`. The routes are `GET /quote`, `POST /order` (`{"address":"zc1…","sats":N}`) and
`GET /order/<id>`.

Logs are one line per event: a received coin, an order opened, a payment confirmed, a
payout sent. Secrets are never printed.

### Two Bitcoin sources

The desk pays on what Esplora tells it, so one lying or broken Esplora could make it pay
for Bitcoin that never arrived. With a second URL set (`ESPLORA_URL_2` for the daemon,
`SALE_ESPLORA_URL_2` in the compose `.env`, default `https://mempool.space/api` there) a
payment counts only while both sources report the same confirmed outputs at the address,
and each output takes the lower of the two confirmation counts. While they disagree
nothing is paid and the log says `DISAGREE` on every pass; a line or two right after a new
block is normal, one source simply saw the block first. If either source is down, nothing
is paid until it is back. Both must serve the network in `BTC_NETWORK`: for signet point
both at signet, or empty the second (`SALE_ESPLORA_URL_2=`) to run on one source. The
daemon run by hand uses one source unless `ESPLORA_URL_2` is set.

## 5. Take the Bitcoin out

The desk never spends Bitcoin. Restore the phrase in the desktop wallet (self-custody
Bitcoin mode) to sweep it, or watch the balance in any wallet with the xpub. If many
orders in a row stay unpaid, raise the wallet's gap limit when restoring, since each order
used one receive index.

## Operational notes

- One daemon per state file. A second copy on the same state would pay the same order
  twice.
- A payout that fails (node down, stock short) is retried on the next pass; the order
  stays `seen` until it succeeds.
- A payout is written to the state file as pending (transaction hash, input coins, change
  coin) before it is broadcast. If the broadcast times out, the desk does not pay again
  from other coins: on each pass it asks the node for that hash (`/tx`, which needs the
  node's default `indexer = "kv"`). Found with code 0, the order is paid. Not in a block
  after 20 minutes, the desk signs a replacement that spends the same coins, so the two
  can never both land. The pending payout's coins and its change are out of the stock
  until it resolves; `GET /order/<id>` shows `payout_pending: true` meanwhile.
- A coin is taken into the stock only if its commitment is an output of the transaction
  that carried its note. At every start the recorded coins are also checked against the
  commitment tree, and one that is not there is dropped from the stock and logged.
- "Sold out" is the quote's `stock_atomic`: the two largest unspent coins minus gas. Top
  up and it reopens by itself.
- Selling tokens for Bitcoin is a regulated activity in many places. Get the legal view
  before opening the desk to the public.
