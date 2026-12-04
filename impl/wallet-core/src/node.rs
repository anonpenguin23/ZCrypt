//! A ZCrypt node's replies, and the request paths that produce them.
//!
//! A ZCrypt node is CometBFT 0.38 in front of the ABCI app (`zcrypt-abci-node`). This module only
//! builds paths and parses JSON text: the caller does the HTTP, against the node URL the user
//! chose, with no key. Every path is relative to that URL.
//!
//! Sync, in order:
//! 1. `GET` [`STATUS_PATH`] -> [`parse_status`]; `GET` [`abci_query_path`]`(`[`CHAIN_ID_QUERY`]`)`
//!    -> [`parse_abci_query`] (the app's own chain id; when empty, the status network is it).
//!    The chain id binds every proof and is never hardcoded.
//! 2. `GET` [`abci_query_path`]`(`[`leaves_query`]`(from))` until a page comes back shorter
//!    than [`parse_leaf_page`] -> the commitment tree, for spends.
//! 3. `GET` [`tx_search_path`] page by page for the blocks after the store's height.
//! 4. `POST` [`broadcast_body`] to the node URL -> [`parse_broadcast`].

use base64::Engine;
use serde::Serialize;
use serde_json::Value;
use zcrypt_shield::Commitment;

use crate::Error;

const B64: base64::engine::general_purpose::GeneralPurpose =
    base64::engine::general_purpose::STANDARD;

/// CometBFT status: chain id (`node_info.network`), genesis block hash, tip height.
pub const STATUS_PATH: &str = "/status";
/// ABCI query of the chain id the app binds proofs to.
pub const CHAIN_ID_QUERY: &str = "/chain_id";
/// ABCI query of the number of leaves one `/commit/leaves` reply holds at most.
pub const LEAF_PAGE_QUERY: &str = "/commit/leaf_page";
/// Bytes of one commitment-tree leaf on the wire (8 little-endian u64 limbs).
pub const LEAF_BYTES: usize = 64;
/// Transactions per `tx_search` page. A mainnet ZCRYPT transfer is 2.1 to 4.3 MB with its proof
/// (2.9 to 5.8 MB as JSON), so one transaction keeps a page under 6 MB; a page of ten was about
/// 34 MB and ran a phone out of memory (a page of 100 broke the node's edge proxy).
pub const TX_SEARCH_PER_PAGE: u32 = 1;
/// Blocks below the tip a sync leaves for the next pass: the node indexes a block just after
/// committing it, so the newest one or two may not be searchable yet.
pub const INDEX_LAG_BLOCKS: u64 = 2;

/// What `/status` says about the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NodeStatus {
    pub chain_id: String,
    /// Hash of the earliest block the node holds. A devnet re-genesis keeps the chain id and
    /// changes this, so the pair names one chain generation.
    pub genesis_hash: String,
    pub latest_height: u64,
}

impl NodeStatus {
    /// `chain_id:genesis_hash`, the key of the coin store for this chain generation.
    pub fn chain_tag(&self) -> String {
        format!("{}:{}", self.chain_id, self.genesis_hash)
    }
}

/// One transaction of a `tx_search` page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndexedTx {
    pub height: u64,
    pub index: u32,
    /// The result code of the transaction's execution in its block: 0 when it applied. The node
    /// does not filter transactions that fail at delivery, so they sit in their block beside the
    /// ones that landed, and none of what they carry (outputs, spends) happened.
    pub code: u32,
    pub tx: Vec<u8>,
}

impl IndexedTx {
    /// Whether the transaction applied (`code` 0).
    pub fn landed(&self) -> bool {
        self.code == 0
    }

    /// The compact spends of a transaction that landed; none for one that failed at delivery.
    pub fn shields(&self) -> Vec<crate::scan::CompactShield> {
        if self.landed() {
            crate::scan::compact_tx(&self.tx)
        } else {
            Vec::new()
        }
    }
}

/// A `tx_search` page.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxSearchPage {
    /// Transactions in the whole range (every page).
    pub total: u64,
    pub txs: Vec<IndexedTx>,
}

/// An accepted broadcast.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Broadcast {
    /// CometBFT's transaction hash, upper-case hex.
    pub hash: String,
    pub height: u64,
}

pub fn parse_status(json: &str) -> Result<NodeStatus, Error> {
    let v = parse_json(json)?;
    let r = &v["result"];
    let chain_id = r["node_info"]["network"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let genesis_hash = r["sync_info"]["earliest_block_hash"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let latest_height = num(&r["sync_info"]["latest_block_height"])
        .ok_or_else(|| node("status: no latest_block_height"))?;
    if chain_id.is_empty() || genesis_hash.is_empty() {
        return Err(node("status: no chain id or genesis hash"));
    }
    Ok(NodeStatus {
        chain_id,
        genesis_hash,
        latest_height,
    })
}

/// `/abci_query?path="<path>"`. `path` must be ASCII without quotes (the paths of this module are).
pub fn abci_query_path(path: &str) -> String {
    format!("/abci_query?path=%22{path}%22")
}

/// The value of an ABCI query. A query that succeeded with nothing to say is empty.
pub fn parse_abci_query(json: &str) -> Result<Vec<u8>, Error> {
    let v = parse_json(json)?;
    let resp = &v["result"]["response"];
    if resp["code"].as_i64().unwrap_or(0) != 0 {
        return Err(Error::NodeRefused(
            resp["log"].as_str().unwrap_or("query rejected").to_string(),
        ));
    }
    match resp["value"].as_str() {
        None => Ok(Vec::new()),
        Some(b64) => B64
            .decode(b64)
            .map_err(|e| node(&format!("query value: {e}"))),
    }
}

/// The chain id to bind proofs to: the app's answer to [`CHAIN_ID_QUERY`] when it gave one,
/// otherwise the status network (what wallet/src-tauri does).
pub fn chain_id(app_answer: &[u8], status: &NodeStatus) -> String {
    let app = String::from_utf8_lossy(app_answer).trim().to_string();
    if app.is_empty() {
        status.chain_id.clone()
    } else {
        app
    }
}

/// ABCI path of the leaves from index `from` on.
pub fn leaves_query(from: u64) -> String {
    if from == 0 {
        "/commit/leaves".to_string()
    } else {
        format!("/commit/leaves/{from}")
    }
}

/// The page size the node answers [`LEAF_PAGE_QUERY`] with (the value of the ABCI query).
pub fn parse_leaf_page(value: &[u8]) -> Result<u64, Error> {
    let s = std::str::from_utf8(value).map_err(|_| node("leaf page: not text"))?;
    s.trim()
        .parse()
        .map_err(|_| node("leaf page: not a number"))
}

/// Leaves from the value of a `/commit/leaves` query: hex of 64-byte little-endian leaves.
pub fn parse_leaves(value: &[u8]) -> Result<Vec<Commitment>, Error> {
    let text = std::str::from_utf8(value).map_err(|_| node("leaves: not text"))?;
    let raw = hex::decode(text.trim()).map_err(|e| node(&format!("leaves: {e}")))?;
    if raw.len() % LEAF_BYTES != 0 {
        return Err(node("leaves: not a whole number of leaves"));
    }
    Ok(raw.chunks(LEAF_BYTES).map(leaf_from_bytes).collect())
}

pub(crate) fn leaf_from_bytes(b: &[u8]) -> Commitment {
    core::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap_or_default()))
}

pub(crate) fn leaf_to_bytes(c: &Commitment) -> [u8; LEAF_BYTES] {
    let mut out = [0u8; LEAF_BYTES];
    for (i, limb) in c.iter().enumerate() {
        out[i * 8..i * 8 + 8].copy_from_slice(&limb.to_le_bytes());
    }
    out
}

/// `tx_search` of every transaction with `from <= height <= to`, ascending, `page` from 1, of
/// [`TX_SEARCH_PER_PAGE`] transactions.
pub fn tx_search_path(from: u64, to: u64, page: u32) -> String {
    tx_search_page_path(from, to, page, TX_SEARCH_PER_PAGE)
}

/// [`tx_search_path`] with pages of `per_page` transactions (at least 1): a host with little
/// memory, such as a phone, asks for smaller pages.
pub fn tx_search_page_path(from: u64, to: u64, page: u32, per_page: u32) -> String {
    let per_page = per_page.max(1);
    format!(
        "/tx_search?query=%22tx.height%3E%3D{from}%20AND%20tx.height%3C%3D{to}%22&per_page={per_page}&page={page}&order_by=%22asc%22"
    )
}

pub fn parse_tx_search(json: &str) -> Result<TxSearchPage, Error> {
    let v = parse_json(json)?;
    if let Some(err) = v.get("error") {
        let msg = format!(
            "{} {}",
            err["message"].as_str().unwrap_or("error"),
            err["data"].as_str().unwrap_or("")
        );
        return Err(Error::NodeRefused(msg.trim().to_string()));
    }
    let r = &v["result"];
    let total = num(&r["total_count"]).ok_or_else(|| node("tx_search: no total_count"))?;
    let mut txs = Vec::new();
    for t in r["txs"].as_array().map(Vec::as_slice).unwrap_or_default() {
        let height = num(&t["height"]).ok_or_else(|| node("tx_search: a tx without height"))?;
        let index = t["index"].as_u64().unwrap_or_default() as u32;
        let tx = t["tx"]
            .as_str()
            .ok_or_else(|| node("tx_search: a tx without bytes"))?;
        let tx = B64
            .decode(tx)
            .map_err(|e| node(&format!("tx_search: {e}")))?;
        // CometBFT always carries the execution result; a missing `code` is proto3's 0.
        let result = t["tx_result"]
            .as_object()
            .ok_or_else(|| node("tx_search: a tx without result"))?;
        let code = result
            .get("code")
            .map_or(Some(0), Value::as_u64)
            .and_then(|c| u32::try_from(c).ok())
            .ok_or_else(|| node("tx_search: a tx with a bad result code"))?;
        txs.push(IndexedTx {
            height,
            index,
            code,
            tx,
        });
    }
    Ok(TxSearchPage { total, txs })
}

/// JSON-RPC body that submits `tx` and waits for its block (`broadcast_tx_commit`).
pub fn broadcast_body(tx: &[u8]) -> String {
    serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "broadcast_tx_commit",
        "params": { "tx": B64.encode(tx) }
    })
    .to_string()
}

/// Accepted only when both the mempool check and the block's execution passed.
pub fn parse_broadcast(json: &str) -> Result<Broadcast, Error> {
    let v = parse_json(json)?;
    if let Some(err) = v.get("error") {
        let msg = err["data"]
            .as_str()
            .or_else(|| err["message"].as_str())
            .unwrap_or("error");
        return Err(Error::NodeRefused(msg.to_string()));
    }
    let r = &v["result"];
    if r["check_tx"]["code"].as_i64().unwrap_or(1) != 0 {
        return Err(Error::NodeRefused(format!(
            "mempool: {}",
            r["check_tx"]["log"].as_str().unwrap_or_default()
        )));
    }
    if r["tx_result"]["code"].as_i64().unwrap_or(1) != 0 {
        return Err(Error::NodeRefused(format!(
            "block: {}",
            r["tx_result"]["log"].as_str().unwrap_or_default()
        )));
    }
    let hash = r["hash"].as_str().unwrap_or_default().to_ascii_uppercase();
    let height = num(&r["height"]).ok_or_else(|| node("broadcast: no height"))?;
    Ok(Broadcast { hash, height })
}

fn parse_json(json: &str) -> Result<Value, Error> {
    serde_json::from_str(json).map_err(|e| node(&format!("not JSON: {e}")))
}

/// CometBFT writes 64-bit numbers as strings; accept both.
fn num(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| s.parse().ok())
        .or_else(|| v.as_u64())
}

fn node(msg: &str) -> Error {
    Error::Node(msg.to_string())
}
