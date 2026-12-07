//! The native half of `react-native-zcrypt`: `zcrypt-wallet-core` exported through uniffi to the
//! iOS and Android module (`../ios`, `../android`), which the TypeScript layer (`../src`) calls.
//!
//! Wallet logic lives in `zcrypt-wallet-core`. This crate adds only what must outlive one call
//! from JavaScript, in a [`Session`] object per open account:
//!
//! * the account's [`Keys`] (spend secret included), opened from the recovery phrase or its
//!   64-byte BIP-39 seed and wiped when the session closes. Scanning needs the spend secret,
//!   because a coin's nullifier is derived from it;
//! * the account's [`CoinStore`], loaded from the bytes the app saved and handed back as bytes
//!   after every step that changes it, so the app persists it (encrypted) where it likes;
//! * the **compact rows** of a sync in progress: each `tx_search` page is cut to its nullifiers,
//!   commitments and notes as it arrives, so the 2 to 4 MB proofs are dropped at once;
//! * the **leaves** of the commitment tree, fetched once per session and grown;
//! * the **plan** the person approved, so the proof is built from exactly what was shown, never
//!   from a plan JavaScript hands back, and the **proved transfer** until the node answers.
//!
//! Values cross the bridge as strings: node replies as the text the node sent, results as JSON,
//! amounts in as atomic units and out as ZCRYPT text, so JavaScript does no amount arithmetic and
//! the Swift and Kotlin glue is one line per function. Nothing here does I/O: JavaScript fetches,
//! broadcasts and stores.

use std::sync::{Arc, Mutex, MutexGuard};

use serde_json::{json, Value};
use zcrypt_wallet_core::keys::Keys;
use zcrypt_wallet_core::node::{self, NodeStatus};
use zcrypt_wallet_core::scan::{self, CompactBlock, CompactShield};
use zcrypt_wallet_core::send::{self, ProvedTransfer, TransferPlan};
use zcrypt_wallet_core::store::{self, Birthday, CoinStore, HistoryEntry};
use zcrypt_wallet_core::{address, amount, Commitment};
use zeroize::Zeroize;

uniffi::setup_scaffolding!();

/// Bytes of a BIP-39 seed (PBKDF2 output).
const SEED_BYTES: usize = 64;

/// Every failure. `kind` is stable (kebab-case) for code to branch on: the kinds of
/// `zcrypt_wallet_core::Error::kind`, plus this crate's own (`closed`, `no-store`, `no-plan`,
/// `no-proved`, `seed`, `input`). `detail` is for people and may change.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ZcryptError {
    #[error("{detail}")]
    Failed { kind: String, detail: String },
}

impl ZcryptError {
    fn new(kind: &str, detail: impl Into<String>) -> Self {
        ZcryptError::Failed {
            kind: kind.to_string(),
            detail: detail.into(),
        }
    }

    fn closed() -> Self {
        Self::new(
            "closed",
            "the ZCrypt session is closed: open it again from the recovery phrase",
        )
    }

    fn no_store() -> Self {
        Self::new(
            "no-store",
            "no coin store is open: call openStore with the node's status first",
        )
    }

    fn no_proved() -> Self {
        Self::new(
            "no-proved",
            "there is no proved transfer waiting for the node's answer",
        )
    }

    fn input(detail: impl Into<String>) -> Self {
        Self::new("input", detail)
    }

    /// The stable kind, for tests and for callers in Rust.
    pub fn kind(&self) -> &str {
        match self {
            ZcryptError::Failed { kind, .. } => kind,
        }
    }
}

impl From<zcrypt_wallet_core::Error> for ZcryptError {
    fn from(e: zcrypt_wallet_core::Error) -> Self {
        Self::new(e.kind(), e.to_string())
    }
}

type Result<T> = std::result::Result<T, ZcryptError>;

/// One compacted `tx_search` row: height, position in the block, its shield spends.
type CompactRow = (u64, u32, Vec<CompactShield>);

struct State {
    keys: Keys,
    store: Option<CoinStore>,
    leaves: Vec<Commitment>,
    rows: Vec<CompactRow>,
    plan: Option<TransferPlan>,
    proved: Option<ProvedTransfer>,
}

impl State {
    fn store(&mut self) -> Result<&mut CoinStore> {
        self.store.as_mut().ok_or_else(ZcryptError::no_store)
    }
}

/// One open account. Every method is safe to call from any thread; calls on one session run one
/// after another.
#[derive(uniffi::Object)]
pub struct Session {
    state: Mutex<Option<State>>,
}

/// A poisoned lock only means another call panicked (uniffi turned that into an error); the
/// state behind it is still consistent, because every mutation below completes or is not made.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn status_and_chain(status_json: &str, chain_id_json: &str) -> Result<(NodeStatus, String)> {
    let status = node::parse_status(status_json)?;
    let app_answer = node::parse_abci_query(chain_id_json)?;
    let chain_id = node::chain_id(&app_answer, &status);
    Ok((status, chain_id))
}

fn node_info_json(status: &NodeStatus, chain_id: &str) -> String {
    json!({
        "chainId": chain_id,
        "genesisHash": status.genesis_hash,
        "latestHeight": status.latest_height,
        "chainTag": format!("{chain_id}:{}", status.genesis_hash),
        "indexLag": node::INDEX_LAG_BLOCKS,
        "birthMargin": store::BIRTH_MARGIN_BLOCKS,
    })
    .to_string()
}

fn summary_json(store: &CoinStore) -> String {
    let balance = store.balance();
    let history: Vec<Value> = store
        .history()
        .into_iter()
        .map(|h| match h {
            HistoryEntry::Received {
                height,
                amount,
                commitment,
            } => json!({
                "type": "received", "height": height, "amount": amount::format(amount),
                "commitment": commitment,
            }),
            HistoryEntry::Sent {
                height,
                amount,
                fee,
                to,
                fingerprint,
                hash,
            } => json!({
                "type": "sent", "height": height, "amount": amount::format(amount),
                "fee": amount::format(fee), "to": to, "fingerprint": fingerprint, "hash": hash,
            }),
        })
        .collect();
    json!({
        "chainTag": format!("{}:{}", store.chain_id, store.genesis_hash),
        "scanHeight": store.scan_height,
        "birthday": store.birthday,
        "earlierUnscanned": store.earlier_unscanned,
        "spendable": amount::format(balance.spendable),
        "spendableAtomic": balance.spendable.to_string(),
        "coins": balance.coins,
        "history": history,
    })
    .to_string()
}

fn atomic(text: &str) -> Result<u64> {
    text.parse::<u64>()
        .map_err(|_| ZcryptError::input(format!("not an amount in atomic units: {text}")))
}

impl Session {
    fn open(keys: Keys) -> Arc<Self> {
        Arc::new(Session {
            state: Mutex::new(Some(State {
                keys,
                store: None,
                leaves: Vec::new(),
                rows: Vec::new(),
                plan: None,
                proved: None,
            })),
        })
    }

    fn with<R>(&self, f: impl FnOnce(&mut State) -> Result<R>) -> Result<R> {
        let mut guard = lock(&self.state);
        let state = guard.as_mut().ok_or_else(ZcryptError::closed)?;
        f(state)
    }
}

#[uniffi::export]
impl Session {
    /// Opens the account of the 64-byte BIP-39 seed (PBKDF2 of the phrase and passphrase). The
    /// seed is wiped before returning.
    #[uniffi::constructor]
    pub fn from_seed(seed: Vec<u8>) -> Result<Arc<Self>> {
        let mut seed = seed;
        let result = <[u8; SEED_BYTES]>::try_from(seed.as_slice())
            .map_err(|_| {
                ZcryptError::new(
                    "seed",
                    format!("the seed must be {SEED_BYTES} bytes, got {}", seed.len()),
                )
            })
            .map(|mut fixed| {
                let keys = Keys::from_bip39_seed(&fixed);
                fixed.zeroize();
                keys
            });
        seed.zeroize();
        Ok(Self::open(result?))
    }

    /// Opens the account of a BIP-39 recovery phrase (12 to 24 words) and its passphrase (`""`
    /// for none): the derivation the ZCrypt wallet uses, so the same phrase opens the same coins.
    #[uniffi::constructor]
    pub fn from_mnemonic(phrase: String, passphrase: String) -> Result<Arc<Self>> {
        let (mut phrase, mut passphrase) = (phrase, passphrase);
        let keys = Keys::from_mnemonic(&phrase, &passphrase);
        phrase.zeroize();
        passphrase.zeroize();
        Ok(Self::open(keys?))
    }

    /// The reusable receive address, `zc1…`.
    pub fn address(&self) -> Result<String> {
        self.with(|s| Ok(s.keys.address()))
    }

    /// Wipes the keys and drops the store, rows, leaves, plan and proved transfer. Every later
    /// call fails with kind `closed`. Wiping twice is harmless. (Not `close`: that name is
    /// taken by Kotlin's `AutoCloseable`, which frees the native object.)
    pub fn wipe(&self) {
        *lock(&self.state) = None;
    }

    pub fn is_open(&self) -> bool {
        lock(&self.state).is_some()
    }

    /// Opens the coin store for the chain the node serves (the replies to the `status` and
    /// `chainId` paths of [`node_paths`]). With `saved`, the bytes from an earlier
    /// [`Session::store_json`], refused (kind `chain-mismatch`) when the node serves another
    /// chain or generation. Without, a new store; `birth_height` makes it start scanning at that
    /// block instead of genesis (a new wallet: the tip; a restored one: none), and a store that starts
    /// above block 1 has `earlier_unscanned` set. Returns the node's
    /// `{chainId, genesisHash, latestHeight, chainTag, indexLag}`.
    pub fn open_store(
        &self,
        status_json: String,
        chain_id_json: String,
        saved: Option<Vec<u8>>,
        birth_height: Option<u64>,
    ) -> Result<String> {
        let (status, chain_id) = status_and_chain(&status_json, &chain_id_json)?;
        let store = match saved {
            Some(bytes) => {
                let store = CoinStore::from_bytes(&bytes)?;
                store.check_node(&status, &chain_id)?;
                store
            }
            None => {
                // A new wallet starts at the tip; the store keeps it as its birthday, so a later
                // scan again can tell what was never scanned.
                let birth =
                    birth_height.map_or(1, |b| b.min(status.latest_height.saturating_add(1)));
                let mut store = CoinStore::starting_at(&status, &chain_id, birth);
                // Blocks before a late start were never scanned: the person answers
                // ([`Session::restart`] or [`Session::confirm_nothing_earlier`]).
                store.earlier_unscanned = birth > 1;
                store
            }
        };
        self.with(|s| {
            // A store belongs to the account that first used it: another phrase's session must
            // not open it (kind `account-mismatch`).
            let mut store = store;
            store.check_account(&s.keys)?;
            let same_chain = s.store.as_ref().is_some_and(|old| {
                old.chain_id == store.chain_id && old.genesis_hash == store.genesis_hash
            });
            if !same_chain {
                s.leaves.clear();
            }
            s.rows.clear();
            s.plan = None;
            s.proved = None;
            s.store = Some(store);
            Ok(node_info_json(&status, &chain_id))
        })
    }

    /// The open store's versioned bytes, which are UTF-8 JSON, as text: the iOS bridge returns
    /// strings to JavaScript but not byte arrays, so the TypeScript layer encodes them. It holds
    /// no spend secret, but it does hold values and blinds: encrypt it at rest.
    pub fn store_json(&self) -> Result<String> {
        self.with(|s| Ok(String::from_utf8_lossy(&s.store()?.to_bytes()).into_owned()))
    }

    /// `{chainTag, scanHeight, spendable, spendableAtomic, coins, history}` of the open store;
    /// amounts as ZCRYPT text, history newest first.
    pub fn summary(&self) -> Result<String> {
        self.with(|s| Ok(summary_json(s.store()?)))
    }

    /// The starts the open store can scan again from, on a chain whose tip is `latest_height`:
    /// `[{birthday, height}]`, nearest first, where `birthday` is the text [`Session::restart`]
    /// takes (`days:1`, `days:7`, `days:30`, `genesis`) and `height` its first block. Only starts
    /// that keep everything the store knows are listed (see the core's `restart_offers`).
    pub fn restart_offers(&self, latest_height: u64) -> Result<String> {
        self.with(|s| {
            let offers: Vec<Value> = s
                .store()?
                .restart_offers(latest_height)
                .into_iter()
                .map(|(birthday, height)| json!({"birthday": birthday.text(), "height": height}))
                .collect();
            Ok(Value::Array(offers).to_string())
        })
    }

    /// Scans again from `birthday` (`now`, `days:N` or `genesis`, as offered by
    /// [`Session::restart_offers`]) on a chain whose tip is `latest_height`: the store keeps the
    /// transfers it sent and its change keys, and finds its coins again by the next sync. Refused
    /// (kind `restart-later`) when the start would skip a block that held something it knew.
    /// Returns the summary of the restarted store.
    pub fn restart(&self, birthday: String, latest_height: u64) -> Result<String> {
        let start = store::birthday_height(Birthday::parse(&birthday)?, latest_height);
        self.with(|s| {
            let restarted = s.store()?.restarted_at(start)?;
            s.rows.clear();
            s.store = Some(restarted);
            Ok(summary_json(s.store()?))
        })
    }

    /// The person answered that nothing was received before the store's first block: clears
    /// `earlierUnscanned`. Returns the summary.
    pub fn confirm_nothing_earlier(&self) -> Result<String> {
        self.with(|s| {
            let store = s.store()?;
            store.earlier_unscanned = false;
            Ok(summary_json(store))
        })
    }

    /// Starts a sync pass: forgets the rows of any earlier one.
    pub fn scan_begin(&self) -> Result<()> {
        self.with(|s| {
            s.rows.clear();
            Ok(())
        })
    }

    /// Cuts one `tx_search` page to its compact rows and keeps them for
    /// [`Session::scan_commit`]. `{total, count, maxHeight}`: transactions in the whole range, in
    /// this page, and the highest height in it (`null` for an empty page).
    pub fn scan_add_page(&self, page_json: String) -> Result<String> {
        let page = node::parse_tx_search(&page_json)?;
        drop(page_json);
        let max_height = page.txs.iter().map(|t| t.height).max();
        let count = page.txs.len();
        let total = page.total;
        let rows: Vec<CompactRow> = page
            .txs
            .into_iter()
            .map(|t| {
                let shields = t.shields();
                (t.height, t.index, shields)
            })
            .collect();
        self.with(|s| {
            s.rows.extend(rows);
            Ok(json!({ "total": total, "count": count, "maxHeight": max_height }).to_string())
        })
    }

    /// Scans the kept rows into the store and moves it to `covered_to`. With `partial`, the pass
    /// was cut short by a failed page: the highest height seen may be split across pages, so its
    /// rows are dropped and the store moves only to just below it (and not at all when nothing
    /// came). `{received: [{height, amount}], spent, height}`. Persist [`Session::store_json`]
    /// afterwards.
    pub fn scan_commit(&self, covered_to: u64, partial: bool) -> Result<String> {
        self.with(|s| {
            let mut rows = std::mem::take(&mut s.rows);
            let keys = &s.keys;
            let store = s.store.as_mut().ok_or_else(ZcryptError::no_store)?;
            let covered_to = if partial {
                match rows.iter().map(|r| r.0).max() {
                    Some(cut) => {
                        rows.retain(|r| r.0 < cut);
                        cut - 1
                    }
                    None => store.scan_height,
                }
            } else {
                covered_to
            };
            if covered_to < store.scan_height {
                return Err(ZcryptError::input(format!(
                    "cannot scan back to {covered_to}: the store is already at {}",
                    store.scan_height
                )));
            }
            rows.sort_by_key(|r| (r.0, r.1));
            let mut blocks: Vec<CompactBlock> = Vec::new();
            for (height, _, shields) in rows {
                match blocks.last_mut() {
                    Some(b) if b.height == height => b.shields.extend(shields),
                    _ => blocks.push(CompactBlock { height, shields }),
                }
            }
            let outcome = scan::scan(keys, store, &blocks, covered_to)?;
            let received: Vec<Value> = outcome
                .received
                .iter()
                .map(
                    |(height, value)| json!({ "height": height, "amount": amount::format(*value) }),
                )
                .collect();
            Ok(
                json!({ "received": received, "spent": outcome.spent, "height": outcome.height })
                    .to_string(),
            )
        })
    }

    /// Leaves the session holds: the index of the next one to fetch.
    pub fn leaves_count(&self) -> Result<u64> {
        self.with(|s| Ok(s.leaves.len() as u64))
    }

    /// Appends a reply to [`leaves_path`] to the session's leaves; returns how many it held.
    pub fn leaves_append(&self, json: String) -> Result<u64> {
        let leaves = node::parse_leaves(&node::parse_abci_query(&json)?)?;
        self.with(|s| {
            let n = leaves.len() as u64;
            s.leaves.extend(leaves);
            Ok(n)
        })
    }

    /// Whether the node still has the session's last leaf at its index (the reply to
    /// `leaves_path(count - 1)`). The tree only grows, so a mismatch means the node serves
    /// another chain generation, and the leaves are dropped. True when the session holds none.
    pub fn leaves_still_valid(&self, json: String) -> Result<bool> {
        let node_leaves = node::parse_leaves(&node::parse_abci_query(&json)?)?;
        self.with(|s| {
            let valid = match s.leaves.last() {
                None => true,
                Some(last) => node_leaves.first() == Some(last),
            };
            if !valid {
                s.leaves.clear();
            }
            Ok(valid)
        })
    }

    /// Plans a transfer of `amount_atomic` to `to` from the open store and keeps it as the one
    /// the person reviews: `{to: {address, short, fingerprint}, amount, fee, change, inputs}`.
    pub fn plan_transfer(&self, to: String, amount_atomic: String) -> Result<String> {
        let value = atomic(&amount_atomic)?;
        self.with(|s| {
            let plan = send::plan_transfer(s.store()?, &to, value)?;
            let shown = json!({
                "to": { "address": plan.to.address, "short": plan.to.short, "fingerprint": plan.to.fingerprint },
                "amount": amount::format(plan.amount),
                "fee": amount::format(plan.fee),
                "change": amount::format(plan.change),
                "inputs": plan.inputs.len(),
            });
            s.plan = Some(plan);
            s.proved = None;
            Ok(shown.to_string())
        })
    }

    /// Forgets the reviewed plan and any proved transfer (the person went back).
    pub fn discard_plan(&self) -> Result<()> {
        self.with(|s| {
            s.plan = None;
            s.proved = None;
            Ok(())
        })
    }

    /// Proves the reviewed plan against the session's leaves under the store's chain id, checks
    /// it, and keeps it for [`Session::record_broadcast`]. Seconds of CPU and about 35 MB: the
    /// module runs it off the JavaScript thread. Returns the JSON-RPC body to POST to the node.
    /// The store took a change key: persist [`Session::store_json`] whatever happens next.
    pub fn prove_transfer(&self) -> Result<String> {
        self.with(|s| {
            let plan = s.plan.as_ref().ok_or_else(|| {
                ZcryptError::new(
                    "no-plan",
                    "there is no reviewed transfer to prove; plan the send again",
                )
            })?;
            let store = s.store.as_mut().ok_or_else(ZcryptError::no_store)?;
            let chain_id = store.chain_id.clone();
            let proved = send::prove_transfer(&s.keys, store, plan, &s.leaves, &chain_id)?;
            let body = node::broadcast_body(&proved.tx);
            s.proved = Some(proved);
            Ok(body)
        })
    }

    /// Reads the node's answer to the broadcast. When it accepted, records the transfer in the
    /// store and forgets the plan: `{hash, height}`. A refusal is an error (kind
    /// `node-refused`) and keeps the proved transfer. A refusal that is only a timeout (the node
    /// did not answer before its deadline) may still be included in a block: the next sync shows
    /// it, and the chain refuses the same inputs twice.
    pub fn record_broadcast(&self, answer_json: String) -> Result<String> {
        let accepted = node::parse_broadcast(&answer_json);
        self.with(|s| {
            if s.proved.is_none() {
                return Err(ZcryptError::no_proved());
            }
            let accepted = accepted?;
            let proved = s.proved.take().ok_or_else(ZcryptError::no_proved)?;
            send::record_broadcast(s.store()?, &proved, &accepted);
            s.plan = None;
            Ok(json!({ "hash": accepted.hash, "height": accepted.height }).to_string())
        })
    }
}

/// This crate's version, which is the SDK's.
#[uniffi::export]
pub fn sdk_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// `{address, kind, short, fingerprint}` of a typed or pasted address (whitespace ignored).
#[uniffi::export]
pub fn describe_address(text: String) -> Result<String> {
    let info = address::describe(&text)?;
    Ok(json!({
        "address": info.address,
        "kind": info.kind,
        "short": info.short,
        "fingerprint": info.fingerprint,
    })
    .to_string())
}

/// Decimal ZCRYPT text (`"1.25"`) to atomic units, as a decimal string.
#[uniffi::export]
pub fn parse_amount(text: String) -> Result<String> {
    Ok(amount::parse(&text)?.to_string())
}

/// Atomic units (a decimal string) to ZCRYPT text.
#[uniffi::export]
pub fn format_amount(atomic_units: String) -> Result<String> {
    Ok(amount::format(atomic(&atomic_units)?))
}

/// The fee every transfer burns, as ZCRYPT text.
#[uniffi::export]
pub fn fee() -> String {
    amount::format(amount::FEE)
}

/// The fixed request paths and paging constants: `{status, chainId, leafPage, txSearchPerPage,
/// indexLag}`. Paths are appended to the node URL.
#[uniffi::export]
pub fn node_paths() -> String {
    json!({
        "status": node::STATUS_PATH,
        "chainId": node::abci_query_path(node::CHAIN_ID_QUERY),
        "leafPage": node::abci_query_path(node::LEAF_PAGE_QUERY),
        "txSearchPerPage": node::TX_SEARCH_PER_PAGE,
        "indexLag": node::INDEX_LAG_BLOCKS,
    })
    .to_string()
}

/// Path of `tx_search` page `page` (from 1) of the transactions with `from <= height <= to`.
#[uniffi::export]
pub fn tx_search_path(from: u64, to: u64, page: u32) -> String {
    node::tx_search_path(from, to, page)
}

/// Path of the ABCI query of the commitment-tree leaves from index `from` on.
#[uniffi::export]
pub fn leaves_path(from: u64) -> String {
    node::abci_query_path(&node::leaves_query(from))
}

/// The leaf page size from the reply to the `leafPage` path.
#[uniffi::export]
pub fn parse_leaf_page(json: String) -> Result<u64> {
    Ok(node::parse_leaf_page(&node::parse_abci_query(&json)?)?)
}

/// `{chainId, genesisHash, latestHeight, chainTag, indexLag}` from the replies to the `status`
/// and `chainId` paths: what a node serves, asked before the app trusts its URL.
#[uniffi::export]
pub fn node_info(status_json: String, chain_id_json: String) -> Result<String> {
    let (status, chain_id) = status_and_chain(&status_json, &chain_id_json)?;
    Ok(node_info_json(&status, &chain_id))
}

/// The summary of saved store bytes, with no session and no keys: a balance to show while the
/// wallet is locked or offline.
#[uniffi::export]
pub fn store_summary(store: Vec<u8>) -> Result<String> {
    Ok(summary_json(&CoinStore::from_bytes(&store)?))
}
