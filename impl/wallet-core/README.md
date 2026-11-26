# ZCrypt wallet core

`zcrypt-wallet-core` is a wallet library with no I/O: the account of a recovery phrase, the
`zc1…` address, node request paths and reply parsers, the trial-decrypting scanner, the coin
store, and a private ZCRYPT transfer that is planned, proved and checked before it is released.
It does no networking, no file access, no threading and reads no clock. The caller does the
HTTP, stores the bytes and picks the thread. That keeps it the same on a desktop, a phone or a
server, and easy to test.

It builds on the nightly pinned in `rust-toolchain.toml` and on stable Rust (CI job
"Wallet core (stable Rust)"). It links `zcrypt-core` without its RocksDB feature, so it
cross-compiles for phones.

## Not audited

The circuit and the note encryption under this crate have had no external audit
([running.md](../../running.md), "Security & privacy"). A soundness bug there can
create coins that nobody can see, the explorer included. This crate cannot detect that.

## API

Every function is synchronous. Types are `serde`-serializable where a native bridge needs them
as JSON.

| Item | What it does |
|---|---|
| `keys::Keys::from_mnemonic(phrase, passphrase)` | The account of a BIP-39 phrase (12 to 24 words): `seed_from_mnemonic`, then `Account::from_seed`. This is the derivation `wallet/src-tauri` uses, so the same phrase opens the same coins (pinned in `tests/known_answers.rs`). |
| `keys::Keys::from_bip39_seed(&[u8; 64])` | The same, from the 64-byte BIP-39 seed. |
| `Keys::address()` | The reusable receive address, `zc1…`, 2,008 characters. |
| `Keys::change_address(i)` | The one-time address of change sub-account `i` (`Account::stealth(i)`). |
| `address::parse(text)` / `address::describe(text)` | Checks an address: whitespace ignored, then length, bech32m checksum and key check. `AddressInfo { address, kind, short, fingerprint }`: the `fingerprint` (`XXXX-XXXX-XXXX`, SHA3-256 of the address bytes) is what two people compare. |
| `amount::{format, parse, ATOMIC, DECIMALS, FEE}` | 6 decimals. `FEE` = 0.01 ZCRYPT, which every transfer burns. |
| `node::STATUS_PATH`, `parse_status` | `NodeStatus { chain_id, genesis_hash, latest_height }`. `chain_tag()` = `chain_id:genesis_hash`, which names one chain generation. |
| `node::abci_query_path(q)`, `parse_abci_query` | ABCI queries: `CHAIN_ID_QUERY`, `LEAF_PAGE_QUERY` (`parse_leaf_page`), `leaves_query(from)` (`parse_leaves`). |
| `node::chain_id(app_answer, &status)` | The chain id that proofs bind: the app's answer, or the status network when the app gives none. It is never hardcoded. |
| `node::tx_search_path(from, to, page)`, `parse_tx_search` | Pages of `TX_SEARCH_PER_PAGE` (10) transactions. Stop `INDEX_LAG_BLOCKS` (2) below the tip. |
| `node::broadcast_body(tx)`, `parse_broadcast` | `POST` the JSON-RPC body to the node. You get `Broadcast { hash, height }` only when both the mempool check and the block accepted it. |
| `scan::compact_tx(raw)` / `scan::compact_blocks(&[IndexedTx])` | Cut transactions down to `CompactShield { nullifiers, commitments, notes }` (no proof, about 4.5 KB per spend) and group them as `CompactBlock { height, shields }`. Every tag that carries a shield spend is read, the same way `shield_txs_in_tx` in the wallet reads them. |
| `scan::scan(&keys, &mut store, &[CompactBlock], covered_to)` | Trial-decrypts every note with the receive key and the change keys. The change window is `CHANGE_GAP` = 20, widened until a pass finds nothing past it. A coin is kept only when its note opens the commitment beside it. Own coins are marked spent by nullifier, and the store moves to `covered_to`. |
| `store::CoinStore::new(&status, chain_id)` / `check_node` | One store per chain generation. A node that serves another generation is refused with `Error::ChainMismatch`. |
| `CoinStore::{to_bytes, from_bytes}` | Versioned JSON (`STORE_VERSION`). It holds no spend secret, but it does hold values and blinds, so encrypt it at rest. |
| `CoinStore::{balance, history}` | `Balance { spendable, coins }` in atomic units. History is newest first (`Received`, `Sent`). |
| `send::plan_transfer(&store, to, amount)` | `TransferPlan { to, amount, fee, change, inputs }`, largest coins first, at most two. Errors: `InsufficientFunds`, or `NeedsConsolidation { consolidate }` when the balance is spread over more coins than one spend takes. |
| `send::prove_transfer(&keys, &mut store, &plan, &leaves, chain_id)` | Proves the `0x6A` transfer (burn, payment, change to a fresh change key). It then checks that the proof's outputs are exactly the plan and that the proof verifies under `chain_id`. Takes seconds of CPU and about 35 MB, so run it off the UI thread. It uses up a change key, so persist the store afterwards. |
| `send::record_broadcast(&mut store, &proved, &broadcast)` | Call once the node has accepted the transfer: it marks the inputs spent, records the change and adds a `Sent` history line. |
| `Error::kind()` | A stable kebab-case name per error, for a bridge or UI to branch on. The message is for people. |

## Sync and send, in order

1. `GET <node>/status` and `GET <node>/abci_query?path="/chain_id"`, then
   `chain_id = node::chain_id(..)`. Open the store for `status.chain_tag()` (or create one with
   `CoinStore::new`) and call `check_node`.
2. Run `tx_search` from `store.scan_height + 1` to `latest_height - INDEX_LAG_BLOCKS`, page by
   page. Pass the rows to `compact_blocks`, then call `scan(.., covered_to)`.
3. To send, fetch every leaf (in `leaves_query` pages), `plan_transfer` and show the plan. Then
   `prove_transfer`, `POST broadcast_body`, `parse_broadcast`, `record_broadcast`, and save.

## Not in this crate (yet)

Bearer coin files, view keys, one-time stealth receive, staking and delegation, the bridge,
swaps, reward claims (`0x58`), other assets than ZCRYPT, and spends of more than two coins.
There is one account per phrase.

## Test

```sh
cd impl
cargo test --locked -p zcrypt-wallet-core            # pinned nightly
cargo +stable test --locked -p zcrypt-wallet-core    # stable
```

`tests/transfer.rs` proves real transfers offline (seconds each). `tests/known_answers.rs` pins
the derivation of three phrases.
