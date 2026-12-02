//! Tokens on Ethereum in, their coins out, and back (USDT as zUSDT first): the wallet's
//! side of the token bridge.
//!
//! The bridge's contracts, the tokens this wallet offers, the sidecars and the Ethereum
//! nodes are PINNED in the build, per ZCrypt chain id (`ZCRYPT_USDT_PINS`). Nothing a sidecar
//! says can change them: the deposit address is computed here, and a withdrawal's secret
//! leaves the wallet only after the wallet's own Ethereum nodes show the payout locked in a
//! final block. A token's minimum and fees are read from the pinned vault through those same
//! nodes, which must agree.
//!
//! Deposits need no scanning of their own. The coin arrives through a mint escrow claimed to
//! this wallet's address, which the block scan already credits.

use super::*;
use zcrypt_bridge::usdt as zu;

/// `{"<chain id>": {..pin..}, ...}`, compiled in by the release workflow.
const BUILTIN_PINS: Option<&str> = option_env!("ZCRYPT_USDT_PINS");
/// A withdrawal's burn escrow lives a day: long enough for the payout, short enough that a
/// withdrawal nobody served is back in the wallet the next day.
const REDEEM_TIMEOUT_BLOCKS: u64 = 86_400;
/// How far back the deposit screen looks on Ethereum for payments the bridge has not listed
/// yet: about two hours of blocks.
const DEPOSIT_LOOKBACK_BLOCKS: u64 = 600;
/// The same for a node that only answers short ranges (some free plans stop at 100 blocks):
/// still longer than a payment takes to become final.
const DEPOSIT_LOOKBACK_SHORT: u64 = 90;
/// Seconds between two Ethereum blocks, for the time a payment still needs to become final.
const ETH_BLOCK_SECS: u64 = 12;
const NOT_AVAILABLE: &str = "USDT is not available on this network";

/// One token of the bridge: the contract on Ethereum, the ticker of its coin on ZCrypt,
/// and what people call the token ("USDT").
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct PinToken {
    token: zu::EthAddress,
    ticker: String,
    symbol: String,
}

/// Everything the wallet trusts about the bridge on one chain.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Pin {
    eth_chain_id: u64,
    factory: zu::EthAddress,
    vault: zu::EthAddress,
    forwarder_code_hash: [u8; 32],
    /// The tokens this wallet offers, the first one by default. A token the vault carries
    /// that is not listed here is not offered until a release lists it.
    tokens: Vec<PinToken>,
    min_claim_window_secs: u64,
    settle_margin_secs: u64,
    sidecars: Vec<String>,
    eth_rpcs: Vec<String>,
}

fn parse_pin(v: &serde_json::Value) -> Result<Pin, String> {
    let num = |k: &str| v[k].as_u64().ok_or_else(|| format!("USDT pin: `{k}` is missing or not a number"));
    let addr = |k: &str| -> Result<zu::EthAddress, String> {
        let s = v[k].as_str().ok_or_else(|| format!("USDT pin: `{k}` is missing"))?;
        let a = zu::parse_eth_address(s).map_err(|_| format!("USDT pin: `{k}` is not an Ethereum address"))?;
        if a == [0u8; 20] {
            return Err(format!("USDT pin: `{k}` is the zero address"));
        }
        Ok(a)
    };
    let urls = |k: &str| -> Result<Vec<String>, String> {
        let list = v[k].as_array().ok_or_else(|| format!("USDT pin: `{k}` is missing"))?;
        let mut out = vec![];
        for u in list {
            let u = u.as_str().ok_or_else(|| format!("USDT pin: `{k}` holds something that is not a URL"))?.trim().to_string();
            // Same rule as the node URL: https, a .onion, or this machine.
            chain::check_node_url(&u).map_err(|e| format!("USDT pin: `{k}`: {e}"))?;
            out.push(u);
        }
        if out.is_empty() {
            return Err(format!("USDT pin: `{k}` is empty"));
        }
        Ok(out)
    };
    // One Ethereum node could lie about the vault on its own. Two that must agree cannot,
    // unless both do. A node on this machine (a test network) is the one exception.
    let rpcs = urls("eth_rpcs")?;
    let local = |u: &String| ["http://127.0.0.1", "http://localhost", "http://[::1]"].iter().any(|p| u.starts_with(p));
    if rpcs.len() < 2 && !rpcs.iter().all(local) {
        return Err("USDT pin: `eth_rpcs` needs at least two independent Ethereum nodes".into());
    }
    let hash = v["forwarder_code_hash"]
        .as_str()
        .and_then(|s| hex::decode(s.trim_start_matches("0x")).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or("USDT pin: `forwarder_code_hash` is missing or not 32 bytes of hex")?;
    let mut tokens: Vec<PinToken> = vec![];
    for t in v["tokens"].as_array().ok_or("USDT pin: `tokens` is missing")? {
        let token = t["token"].as_str().and_then(|s| zu::parse_eth_address(s).ok()).filter(|a| *a != [0u8; 20]).ok_or("USDT pin: a token's `token` is not an Ethereum address")?;
        let ticker = t["ticker"].as_str().ok_or("USDT pin: a token's `ticker` is missing")?.to_string();
        if !zcrypt_core::asset_registry::valid_ticker(&ticker) {
            return Err("USDT pin: a token's `ticker` is not a valid ticker".into());
        }
        let symbol = t["symbol"].as_str().ok_or("USDT pin: a token's `symbol` is missing")?.to_string();
        if symbol.is_empty() || symbol.len() > 12 || !symbol.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err("USDT pin: a token's `symbol` must be 1 to 12 letters or digits".into());
        }
        if tokens.iter().any(|x| x.token == token || x.ticker.eq_ignore_ascii_case(&ticker)) {
            return Err("USDT pin: a token is listed twice".into());
        }
        tokens.push(PinToken { token, ticker, symbol });
    }
    if tokens.is_empty() {
        return Err("USDT pin: `tokens` is empty".into());
    }
    let pin = Pin {
        eth_chain_id: num("eth_chain_id")?,
        factory: addr("factory")?,
        vault: addr("vault")?,
        forwarder_code_hash: hash,
        tokens,
        min_claim_window_secs: num("min_claim_window_secs")?,
        settle_margin_secs: num("settle_margin_secs")?,
        sidecars: urls("sidecars")?,
        eth_rpcs: urls("eth_rpcs")?,
    };
    Ok(pin)
}

/// The pin for `chain_id` in a `ZCRYPT_USDT_PINS` document. `Ok(None)` when the document
/// does not list the chain; `Err` when it lists it and the entry is unusable (fail closed).
fn pin_in(pins: Option<&str>, chain_id: &str) -> Result<Option<Pin>, String> {
    let Some(raw) = pins.map(str::trim).filter(|s| !s.is_empty()) else { return Ok(None) };
    let doc: serde_json::Value = serde_json::from_str(raw).map_err(|e| format!("USDT pins are not valid JSON: {e}"))?;
    match doc.get(chain_id) {
        Some(entry) => parse_pin(entry).map(Some),
        None => Ok(None),
    }
}

/// The bridge this wallet trusts on `chain_id`. A test build may also take it from the
/// environment (`ZCRYPT_USDT_CONFIG`, one pin object for the current chain); a release
/// build never does.
fn pin_for(chain_id: &str) -> Result<Option<Pin>, String> {
    if let Some(p) = pin_in(BUILTIN_PINS, chain_id)? {
        return Ok(Some(p));
    }
    #[cfg(feature = "devnet")]
    if let Ok(raw) = std::env::var("ZCRYPT_USDT_CONFIG") {
        if !raw.trim().is_empty() {
            let v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| format!("ZCRYPT_USDT_CONFIG is not valid JSON: {e}"))?;
            return parse_pin(&v).map(Some);
        }
    }
    Ok(None)
}

/// A withdrawal in flight. Written and SAVED before the burn is broadcast, so a crash at any
/// later point can resume: finish the payout with the stored secret, or take the zUSDT back
/// when the escrow times out.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct UsdtRedeemRec {
    index: u32,
    preimage_hex: String,
    pub(crate) hashlock_hex: String,
    #[serde(with = "super::u64_str")]
    value: u64,
    #[serde(with = "super::u64_str")]
    asset_id: u64,
    /// The Ethereum address that gets the USDT (40 hex, no prefix).
    to: String,
    #[serde(default)]
    pub(crate) escrow_id_hex: Option<String>,
    #[serde(default)]
    zc_timeout: u64,
    #[serde(default)]
    started_at: u64,
    /// The secret has been handed to the sidecars (only after the payout was seen locked).
    #[serde(default)]
    collected: bool,
    /// "burning", "waiting", "locked", "collecting", "paid", "released", "refunded".
    #[serde(default)]
    pub(crate) status: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    hist_id: String,
    /// The token paid out (40 hex), its coin's ticker, its own name, the coin's decimals,
    /// the fee and the token units behind one coin unit, all as they were at the lock.
    #[serde(default)]
    token: String,
    #[serde(default)]
    ticker: String,
    #[serde(default)]
    symbol: String,
    #[serde(default)]
    decimals: u32,
    #[serde(default)]
    fee: u64,
    #[serde(default)]
    unit: String,
    /// The Ethereum transaction that paid it out (64 hex), once found, and how often it
    /// has been looked for.
    #[serde(default)]
    eth_tx: Option<String>,
    /// The Ethereum transaction that set the payout aside at the vault (64 hex), once found.
    #[serde(default)]
    eth_lock_tx: Option<String>,
    #[serde(default)]
    eth_tx_tries: u32,
}

/// How often a paid withdrawal's Ethereum transaction is looked for before giving up.
const ETH_TX_TRIES: u32 = 4;

impl UsdtRedeemRec {
    fn wants_eth_tx(&self) -> bool {
        match self.status.as_str() {
            "paid" => self.eth_tx.is_none() && self.eth_tx_tries < ETH_TX_TRIES,
            // Set aside at the vault and not paid yet: that transaction exists and is final.
            "locked" | "collecting" => self.eth_lock_tx.is_none(),
            _ => false,
        }
    }

    fn done(&self) -> bool {
        matches!(self.status.as_str(), "paid" | "refunded")
    }
}

#[derive(Serialize)]
pub(crate) struct UsdtRedeemView {
    index: u32,
    /// zUSDT burned, base units.
    amount: u64,
    /// USDT the address receives (the amount less the fee).
    receive: u64,
    to: String,
    status: String,
    note: String,
    escrow: String,
    timeout_height: u64,
    started_at: u64,
    done: bool,
    ticker: String,
    symbol: String,
    decimals: u32,
    /// The Ethereum transaction that paid it out (64 hex), or empty while it is not known.
    eth_tx: String,
    /// The Ethereum transaction that set the payout aside (64 hex), or empty.
    eth_lock_tx: String,
    /// It is paid and its Ethereum transaction is still being looked for.
    eth_tx_pending: bool,
}

fn view(r: &UsdtRedeemRec) -> UsdtRedeemView {
    UsdtRedeemView {
        ticker: r.ticker.clone(),
        symbol: r.symbol.clone(),
        decimals: r.decimals,
        index: r.index,
        amount: r.value,
        receive: r.value.saturating_sub(r.fee),
        to: format!("0x{}", r.to),
        status: r.status.clone(),
        note: r.note.clone(),
        escrow: r.escrow_id_hex.clone().unwrap_or_default(),
        timeout_height: r.zc_timeout,
        started_at: r.started_at,
        done: r.done(),
        eth_tx: r.eth_tx.clone().unwrap_or_default(),
        eth_lock_tx: r.eth_lock_tx.clone().unwrap_or_default(),
        eth_tx_pending: r.status == "paid" && r.wants_eth_tx(),
    }
}

struct Bridge {
    pin: Pin,
    client: zu::Client,
    zc: Zcrypt,
    url: String,
}

/// One pinned token, resolved: its coin on this ZCrypt network, and its terms on the vault.
struct Tok {
    pin: PinToken,
    asset: u64,
    /// Decimals of the coin on ZCrypt; amounts on screen use these.
    decimals: u32,
    /// Token units behind one unit of the coin.
    unit: u128,
    /// The most the vault keeps for payouts, in token units: the largest single withdrawal.
    hot_cap: u128,
    terms: zu::Terms,
}

impl Bridge {
    fn pinned(&self, ticker: Option<&str>) -> Result<&PinToken, String> {
        match ticker.map(str::trim).filter(|t| !t.is_empty()) {
            Some(t) => self.pin.tokens.iter().find(|x| x.ticker.eq_ignore_ascii_case(t)).ok_or_else(|| "this wallet does not offer that coin".to_string()),
            None => Ok(&self.pin.tokens[0]),
        }
    }

    /// Resolve a pinned token (the first when `ticker` is `None`). The coin is looked up on
    /// the ZCrypt node; the record and the terms come from the pinned vault, read on every
    /// one of the wallet's Ethereum nodes.
    fn tok(&self, ticker: Option<&str>) -> Result<Tok, String> {
        let pin = self.pinned(ticker)?.clone();
        let asset: u64 = self.zc.query(&format!("/asset/by_ticker/{}", pin.ticker)).ok().and_then(|s| s.trim().parse().ok()).ok_or_else(|| format!("{} is not live on this network yet", pin.ticker))?;
        let meta: serde_json::Value = serde_json::from_str(&self.zc.query(&format!("/asset/id/{asset}"))?).map_err(|e| e.to_string())?;
        let decimals = meta["decimals"].as_u64().filter(|d| *d <= 18).ok_or("the node reports no decimals for that coin")? as u32;
        let rec = self.client.token(&pin.token).map_err(|e| format!("could not read the bridge on Ethereum: {e}"))?;
        if rec.asset_id != asset {
            return Err(format!("the bridge does not back {} with {}", pin.ticker, pin.symbol));
        }
        let terms = self.client.terms(&pin.token).map_err(|e| format!("could not read the bridge on Ethereum: {e}"))?;
        Ok(Tok { pin, asset, decimals, unit: rec.unit, hot_cap: rec.hot_cap, terms })
    }
}

/// Public Ethereum mainnet nodes run by different operators, asked after the release's own
/// when one of those does not answer (a free endpoint refuses when it is busy). The wallet
/// still needs two nodes that answer alike, and stops at any that disagrees.
/// Checked on 2026-12-01 against every kind of request the wallet makes (code, calls, logs,
/// storage, the finalized block): a node that refuses one of those does not belong here.
const ETH_MAINNET_FALLBACKS: [&str; 5] = [
    "https://ethereum-rpc.publicnode.com",
    "https://mainnet.gateway.tenderly.co",
    "https://rpc.mevblocker.io",
    "https://eth.blockrazor.xyz",
    "https://eth-mainnet.public.blastapi.io",
];

/// The Ethereum nodes this wallet asks, in order: the owner's list from Settings when there
/// is one, and nothing else; otherwise the release's nodes followed by the public fallbacks
/// (mainnet only).
fn eth_rpcs_for(pin: &Pin, chosen: &[String]) -> Vec<String> {
    if !chosen.is_empty() {
        return chosen.to_vec();
    }
    let mut list = pin.eth_rpcs.clone();
    if pin.eth_chain_id == 1 {
        for f in ETH_MAINNET_FALLBACKS {
            if !list.iter().any(|u| u.trim_end_matches('/') == f) {
                list.push(f.to_string());
            }
        }
    }
    list
}

/// The tokens this build can take in from Ethereum, as `(ticker, symbol)`, read from the
/// build's own settings with no request to any server. A screen draws their tile at once
/// with this and fills in the address when the chain has answered.
#[tauri::command]
pub(crate) async fn usdt_pinned_tokens() -> R<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let doc = BUILTIN_PINS.map(str::trim).filter(|s| !s.is_empty()).and_then(|raw| serde_json::from_str::<serde_json::Value>(raw).ok());
    for entry in doc.as_ref().and_then(|d| d.as_object()).into_iter().flat_map(|m| m.values()) {
        for t in parse_pin(entry).map(|p| p.tokens).unwrap_or_default() {
            if !out.iter().any(|(k, _)| *k == t.ticker) {
                out.push((t.ticker, t.symbol));
            }
        }
    }
    ok(out)
}

/// The Ethereum nodes in use, for the Settings screen: `(the list, whether it is the owner's own)`.
#[tauri::command]
pub(crate) async fn eth_rpcs_in_use(state: State<'_, AppState>) -> R<(Vec<String>, bool)> {
    let dir = state.data_dir.lock().unwrap().clone();
    let chosen = load_settings(&dir).eth_rpcs;
    let url = node_url(&state)?;
    let chain_id = chain_id_for(&url)?;
    let pin = pin_for(&String::from_utf8_lossy(&chain_id))?.ok_or(NOT_AVAILABLE)?;
    ok((eth_rpcs_for(&pin, &chosen), !chosen.is_empty()))
}

/// The pinned bridge for the chain this wallet is on, with the asset looked up on the node.
/// Also pushes the Tor setting into the bridge crate: its sidecar and Ethereum requests go
/// through the same proxy as the rest of the bridge, and reach a local address directly.
fn bridge(state: &State<AppState>) -> Result<Bridge, String> {
    let dir = state.data_dir.lock().unwrap().clone();
    apply_transport(&load_settings(&dir));
    let url = node_url(state)?;
    let chain_id = chain_id_for(&url)?;
    let pin = pin_for(&String::from_utf8_lossy(&chain_id))?.ok_or(NOT_AVAILABLE)?;
    let zc = Zcrypt::new(&url);
    let cfg = zu::Config {
        eth_chain_id: pin.eth_chain_id,
        factory: pin.factory,
        vault: pin.vault,
        forwarder_code_hash: pin.forwarder_code_hash,
        zc_chain_id: chain_id,
        max_mint_timeout_blocks: 0,
        zc_block_secs: 1,
        min_claim_window_secs: pin.min_claim_window_secs,
        settle_margin_secs: pin.settle_margin_secs,
        max_payout_window_secs: 0, // a sidecar's rule; the wallet signs no payouts
    };
    let client = zu::Client { cfg, sidecars: pin.sidecars.clone(), eth: eth_rpcs_for(&pin, &load_settings(&dir).eth_rpcs).iter().map(|u| zu::Eth::new(u)).collect() };
    Ok(Bridge { pin, client, zc, url })
}

/// Sidecars that must be watching before the wallet shows a deposit address: two when the
/// bridge has that many (two of them act), so one that is down or lying cannot strand a payment.
fn watchers_needed(sidecars: usize) -> usize {
    sidecars.min(2)
}

fn parse_receiver(pin: &Pin, to: &str) -> Result<zu::EthAddress, String> {
    let t = to.trim();
    if !(t.starts_with("0x") || t.starts_with("0X")) || t.len() != 42 {
        return Err("enter an Ethereum address: 0x followed by 40 characters".into());
    }
    let a = zu::parse_eth_address(t).map_err(|_| "that is not an Ethereum address".to_string())?;
    if a == [0u8; 20] {
        return Err("that is the zero address; anything sent there is gone".into());
    }
    if a == pin.vault || a == pin.factory || pin.tokens.iter().any(|t| t.token == a) {
        return Err("that address is one of the bridge's own contracts; enter the address you want paid".into());
    }
    Ok(a)
}

/// `base` units of a coin with `decimals` decimals, as people write it.
fn units(base: u64, decimals: u32) -> String {
    if decimals == 0 {
        return base.to_string();
    }
    let one = 10u64.pow(decimals);
    let s = format!("{}.{:0width$}", base / one, base % one, width = decimals as usize);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

#[derive(Serialize, Clone)]
pub(crate) struct TokenName {
    ticker: String,
    symbol: String,
}

#[derive(Serialize, Default)]
pub(crate) struct UsdtInfo {
    available: bool,
    /// Why not, when `available` is false.
    reason: String,
    /// Every token this wallet offers; the rest of this is about the one asked for.
    tokens: Vec<TokenName>,
    ticker: String,
    symbol: String,
    decimals: u32,
    asset_id: String,
    min_amount: u64,
    mint_fee: u64,
    redeem_fee: u64,
    /// Spendable coins of this token in this wallet, base units.
    balance: u64,
    /// The Ethereum network the bridge is on (1 is mainnet), for links to a transaction.
    eth_chain_id: u64,
}

/// Whether the bridge exists on this network, the tokens it offers, and the terms of one
/// of them (`token` is a coin's ticker; the first token when it is left out).
#[tauri::command]
pub(crate) async fn usdt_info(token: Option<String>, state: State<'_, AppState>) -> R<UsdtInfo> {
    let b = match bridge(&state) {
        Ok(b) => b,
        Err(e) => return ok(UsdtInfo { reason: e, ..Default::default() }),
    };
    let tokens: Vec<TokenName> = b.pin.tokens.iter().map(|t| TokenName { ticker: t.ticker.clone(), symbol: t.symbol.clone() }).collect();
    let t = match b.tok(token.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            let name = b.pinned(token.as_deref()).ok().cloned();
            return ok(UsdtInfo { reason: e, tokens, ticker: name.as_ref().map(|n| n.ticker.clone()).unwrap_or_default(), symbol: name.map(|n| n.symbol).unwrap_or_default(), ..Default::default() });
        }
    };
    let balance = with_wallet(&state, |w| Ok(w.coins.iter().filter(|c| !c.spent && c.coin.asset_id == t.asset).map(|c| c.value).sum::<u64>())).unwrap_or(0);
    ok(UsdtInfo {
        available: true,
        reason: String::new(),
        tokens,
        ticker: t.pin.ticker.clone(),
        symbol: t.pin.symbol.clone(),
        decimals: t.decimals,
        asset_id: t.asset.to_string(),
        min_amount: t.terms.min_amount,
        mint_fee: t.terms.mint_fee,
        redeem_fee: t.terms.redeem_fee,
        balance,
        eth_chain_id: b.pin.eth_chain_id,
    })
}

#[derive(Serialize)]
pub(crate) struct UsdtDeposit {
    /// The Ethereum address to pay any offered token to, computed by this wallet.
    address: String,
    watching: usize,
    sidecars: usize,
    /// Payments there: `{tx, log_index, token, symbol, ticker, value, block, status, note,
    /// eta_secs}`. `status` is "confirming" (on Ethereum, not final yet; `eta_secs` is about
    /// how long that still takes), "final" (final, the bridge has not listed it yet), "seen"
    /// (the bridge has it and is minting), "minted", or "too_small" (below the smallest
    /// deposit: it will not arrive). The first two and the last come from this wallet's own
    /// Ethereum node, the others from the bridge.
    deposits: serde_json::Value,
    /// The newest Ethereum block that is final, when the wallet's node could be asked: a
    /// payment's age is counted from it.
    finalized_block: Option<u64>,
}

/// The rows for payments the bridge does not list yet. `listed` holds the `(tx, log index)`
/// of the ones it does; `terms_of` gives a token's `(ticker, symbol, unit, smallest deposit,
/// mint fee)`, or `None` for a token this wallet cannot price right now (its payments are
/// left out and show up once the bridge lists them).
fn unlisted_rows(
    seen: &[zu::SeenTransfer],
    fin: u64,
    listed: &std::collections::HashSet<(String, u64)>,
    terms_of: &mut dyn FnMut(&zu::EthAddress) -> Option<(String, String, u128, u64, u64)>,
) -> Vec<serde_json::Value> {
    let mut rows = vec![];
    for t in seen {
        let tx = hex::encode(t.tx);
        if listed.contains(&(tx.clone(), t.log_index)) {
            continue;
        }
        let Some((ticker, symbol, unit, min_amount, mint_fee)) = terms_of(&t.token) else { continue };
        let units = t.raw / unit.max(1);
        let credit = units.saturating_sub(mint_fee as u128);
        let status = if units < min_amount as u128 || credit == 0 {
            "too_small"
        } else if t.block <= fin {
            "final"
        } else {
            "confirming"
        };
        rows.push(serde_json::json!({
            "tx": tx, "log_index": t.log_index, "token": hex::encode(t.token), "ticker": ticker, "symbol": symbol,
            "value": credit.min(u64::MAX as u128) as u64, "block": t.block, "status": status, "note": "",
            "eta_secs": t.block.saturating_sub(fin) * ETH_BLOCK_SECS,
        }));
    }
    rows
}

/// This wallet's deposit address. It is shown only once enough sidecars confirm they watch
/// it: a payment to an address nobody watches would sit there unminted.
#[tauri::command]
pub(crate) async fn usdt_deposit_address(state: State<'_, AppState>) -> R<UsdtDeposit> {
    let b = bridge(&state)?;
    let recipient = with_wallet(&state, |w| Ok(w.account.normal_address()))?;
    let (addr, watching) = b.client.register(&recipient).map_err(|e| format!("could not reach the bridge: {e}"))?;
    let need = watchers_needed(b.pin.sidecars.len());
    if watching < need {
        return Err(format!("only {watching} of the bridge's {} servers answered. Try again in a minute; do not deposit yet.", b.pin.sidecars.len()));
    }
    let mut deposits = b.client.deposits(&recipient).ok().filter(|d| d.is_array()).unwrap_or_else(|| serde_json::json!([]));
    // Name each payment's token from the pins; one this wallet does not offer is left out.
    if let Some(list) = deposits.as_array_mut() {
        list.retain_mut(|d| {
            let known = d["token"].as_str().and_then(|t| zu::parse_eth_address(t).ok()).and_then(|a| b.pin.tokens.iter().find(|x| x.token == a));
            match known {
                Some(t) => {
                    d["ticker"] = t.ticker.clone().into();
                    d["symbol"] = t.symbol.clone().into();
                    true
                }
                None => false,
            }
        });
    }
    // Payments the bridge has not listed yet, as this wallet's own Ethereum node reports
    // them, so a payment shows up when it is made and not a quarter of an hour later. This
    // is a progress display only; if the node cannot be asked the list is just shorter.
    let mut finalized_block = None;
    if let Some(list) = deposits.as_array_mut() {
        let tokens: Vec<zu::EthAddress> = b.pin.tokens.iter().map(|t| t.token).collect();
        let recent = b.client.recent_transfers(&addr, &tokens, DEPOSIT_LOOKBACK_BLOCKS).or_else(|_| b.client.recent_transfers(&addr, &tokens, DEPOSIT_LOOKBACK_SHORT));
        if let Ok((fin, seen)) = recent {
            finalized_block = Some(fin);
            let listed: std::collections::HashSet<(String, u64)> =
                list.iter().filter_map(|d| Some((d["tx"].as_str()?.trim_start_matches("0x").to_ascii_lowercase(), d["log_index"].as_u64()?))).collect();
            let mut cache: std::collections::HashMap<zu::EthAddress, Option<(String, String, u128, u64, u64)>> = Default::default();
            let mut terms_of = |token: &zu::EthAddress| {
                cache
                    .entry(*token)
                    .or_insert_with(|| {
                        let pin = b.pin.tokens.iter().find(|x| x.token == *token)?;
                        let rec = b.client.token(token).ok()?;
                        let terms = b.client.terms(token).ok()?;
                        Some((pin.ticker.clone(), pin.symbol.clone(), rec.unit, terms.min_amount, terms.mint_fee))
                    })
                    .clone()
            };
            list.extend(unlisted_rows(&seen, fin, &listed, &mut terms_of));
        }
    }
    ok(UsdtDeposit { address: format!("0x{}", hex::encode(addr)), watching, sidecars: b.pin.sidecars.len(), deposits, finalized_block })
}

/// A coin back to its token: burn-lock `amount` of the coin and ask the bridge to pay `to`
/// on Ethereum. `token` is the coin's ticker (the first offered token when left out).
/// Returns once the lock is on chain and the request is made; `usdt_redeem_progress`
/// carries it to the end.
#[tauri::command]
pub(crate) async fn usdt_redeem(amount: String, to: String, token: Option<String>, state: State<'_, AppState>) -> R<UsdtRedeemView> {
    usdt_redeem_impl(&amount, &to, token.as_deref(), &state).and_then(ok)
}

pub(crate) fn usdt_redeem_impl(amount: &str, to: &str, token: Option<&str>, state: &State<AppState>) -> Result<UsdtRedeemView, String> {
    // Everything that could leave coins locked with nobody to pay for them is checked first.
    let b = bridge(state)?;
    let t = b.tok(token)?;
    let receiver = parse_receiver(&b.pin, to)?;
    let want = parse_decimal_units(amount, t.decimals)?;
    if want < t.terms.min_amount {
        return Err(format!("the smallest withdrawal is {} {}", units(t.terms.min_amount, t.decimals), t.pin.symbol));
    }
    if want <= t.terms.redeem_fee {
        return Err(format!("the fee is {} {}; withdraw more than that", units(t.terms.redeem_fee, t.decimals), t.pin.symbol));
    }
    // The bridge refuses a payout above the vault's working balance; asking would only lock
    // the coins for a day.
    let most = (t.hot_cap / t.unit.max(1)).min(u64::MAX as u128) as u64;
    if (want - t.terms.redeem_fee) as u128 * t.unit > t.hot_cap {
        return Err(format!("the most the bridge pays in one withdrawal is {} {}. Withdraw {} or less, then the rest.", units(most, t.decimals), t.pin.symbol, units(most.saturating_add(t.terms.redeem_fee), t.decimals)));
    }
    if want > MAX_COIN {
        return Err("amount too large for one withdrawal".into());
    }
    let _op = BridgeOpGuard::enter();
    let asset = t.asset;
    // A withdrawal spends at most two coins. When the amount is spread over more, the wallet
    // merges them first, the way a send does, so an amount within the balance is never
    // refused for how the coins happen to be cut. Nothing is merged when two already cover it.
    ensure_spendable(asset, want, state)?;
    let leaves = chain::fetch_leaves(&b.url)?;
    let tip = b.zc.height()?;
    let (idx, refund_acct, coins, chosen, gas_i, gas_coin, lock, payout_key) = with_wallet(state, |w| {
        let mut sel: Vec<usize> = w
            .coins
            .iter()
            .enumerate()
            .filter(|(_, c)| !c.spent && c.coin.asset_id == asset && chain::find_index(&leaves, &c.coin.commitment()).is_some())
            .map(|(i, _)| i)
            .collect();
        sel.sort_by_key(|&i| std::cmp::Reverse(w.coins[i].value));
        if sel.is_empty() {
            return Err(format!("this wallet holds no {} that is on chain yet", t.pin.ticker));
        }
        let chosen: Vec<usize> = sel.iter().take(zcrypt_shield::N_IN).copied().collect();
        let sum: u64 = chosen.iter().map(|&i| w.coins[i].value).sum();
        if sum < want {
            return Err(format!(
                "one withdrawal spends at most {} coins, and your largest total {} {}. Withdraw that much or less, then the rest.",
                zcrypt_shield::N_IN,
                units(sum, t.decimals),
                t.pin.ticker
            ));
        }
        let gas_i = pick_gas_coin(w, &leaves, &[])?;
        let gas_coin = w.coins[gas_i].coin;
        let idx = w.alloc_index();
        w.note_action(idx, "usdt-redeem", "");
        // Seed-derived per index, so a restored wallet can rebuild both from the escrow's hashlock.
        let (preimage, payout_key) = zu::redeem_secrets(&Zeroizing::new(w.account.seed()), idx);
        let lock = zcrypt_core::nullifier::htlc_hashlock(&preimage);
        w.usdt_redeems.push(UsdtRedeemRec {
            index: idx,
            preimage_hex: hex::encode(preimage),
            hashlock_hex: hex::encode(lock),
            value: want,
            asset_id: asset,
            to: hex::encode(receiver),
            escrow_id_hex: None,
            zc_timeout: 0,
            started_at: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            collected: false,
            status: "burning".into(),
            note: String::new(),
            hist_id: String::new(),
            token: hex::encode(t.pin.token),
            ticker: t.pin.ticker.clone(),
            symbol: t.pin.symbol.clone(),
            decimals: t.decimals,
            fee: t.terms.redeem_fee,
            unit: t.unit.to_string(),
            eth_tx: None,
            eth_lock_tx: None,
            eth_tx_tries: 0,
        });
        // The secret is what releases the payout: it must be on disk BEFORE the burn.
        save_now(state, w, "withdraw USDT")?;
        let coins: Vec<Coin> = chosen.iter().map(|&i| w.coins[i].coin).collect();
        Ok((idx, w.key_at(idx), coins, chosen, gas_i, gas_coin, lock, payout_key))
    })?;
    let payout_pk = bitcoin::PublicKey::new(payout_key.public_key(&bitcoin::secp256k1::Secp256k1::new()));
    let burn = match bswap::redeem_user_burn_for(&b.zc, &refund_acct, &coins, &gas_coin, asset, &lock, want, &payout_pk, REDEEM_TIMEOUT_BLOCKS) {
        Ok(r) => r,
        Err(e) => {
            // A broadcast error is not proof the burn did not commit. The record and its
            // secret stay; the progress pass finds the escrow by its hashlock if it landed.
            let _ = with_wallet(state, |w| {
                if let Some(r) = w.usdt_redeems.iter_mut().find(|r| r.index == idx) {
                    r.note = e.clone();
                }
                Ok(())
            });
            return Err(format!("the node did not confirm the lock: {e}. The withdrawal stays in the list and is picked up again if the lock did go through."));
        }
    };
    // Everything the broadcast taught us is saved in one step before any further request.
    with_wallet(state, |w| {
        for &i in &chosen {
            w.coins[i].spent = true;
        }
        w.coins[gas_i].spent = true;
        let born = w.scan_height;
        if burn.change_value > 0 {
            w.coins.push(CoinRec::new(refund_acct.own_asset_coin(burn.change_value, burn.change_blind, asset), born));
        }
        if burn.gas_change_value > 0 {
            w.coins.push(CoinRec::new(refund_acct.own_coin(burn.gas_change_value, burn.gas_change_blind), born));
        }
        let hist_id = w.push_hist_id("redeem", -(want as i64), format!("{} to {}, 0x{}", t.pin.ticker, t.pin.symbol, hex::encode(receiver)), asset);
        w.push_hist("fee", -(GAS_FEE as i64), "withdrawal gas".into(), zcrypt_shield::ASSET_ZCRYPT);
        if let Some(r) = w.usdt_redeems.iter_mut().find(|r| r.index == idx) {
            r.escrow_id_hex = Some(hex::encode(burn.escrow_id));
            r.hist_id = hist_id;
            r.status = "waiting".into();
            r.note.clear();
        }
        Ok(())
    })?;
    // The refund coin's blind, so the scan can credit the zUSDT if the escrow times out.
    if let Ok(Some(info)) = bswap::query_escrow(&b.zc, &burn.escrow_id) {
        let _ = with_wallet(state, |w| {
            if let Some(r) = w.usdt_redeems.iter_mut().find(|r| r.index == idx) {
                r.zc_timeout = info.timeout_height;
            }
            let acct = w.key_at(idx);
            if let Some(c) = coin_from_note(&acct, &info.refund_enc_note) {
                upsert_escrow_blind(w, idx, &burn.escrow_id, "refund", "burn", want, asset, &hex::encode(lock), info.timeout_height, false, c.blind);
            }
            Ok(())
        });
    } else {
        let _ = with_wallet(state, |w| {
            if let Some(r) = w.usdt_redeems.iter_mut().find(|r| r.index == idx) {
                r.zc_timeout = tip.max(0) as u64 + REDEEM_TIMEOUT_BLOCKS;
            }
            Ok(())
        });
    }
    // Ask now; the progress pass asks again until the vault has locked the payout.
    if let Err(e) = b.client.request_redeem(&burn.escrow_id, &receiver, &payout_key) {
        let _ = with_wallet(state, |w| {
            if let Some(r) = w.usdt_redeems.iter_mut().find(|r| r.index == idx) {
                r.note = format!("the bridge has not taken the request yet: {e}");
            }
            Ok(())
        });
    }
    with_wallet(state, |w| w.usdt_redeems.iter().find(|r| r.index == idx).map(view).ok_or("the withdrawal record is missing".into()))
}

/// Withdrawals, newest first.
#[tauri::command]
pub(crate) async fn usdt_redeems(state: State<'_, AppState>) -> R<Vec<UsdtRedeemView>> {
    with_wallet(&state, |w| Ok(w.usdt_redeems.iter().rev().map(view).collect())).and_then(ok)
}

/// Move every unfinished withdrawal one step forward, and return the list.
#[tauri::command]
pub(crate) async fn usdt_redeem_progress(state: State<'_, AppState>) -> R<Vec<UsdtRedeemView>> {
    usdt_redeem_progress_impl(&state).and_then(ok)
}

pub(crate) fn usdt_redeem_progress_impl(state: &State<AppState>) -> Result<Vec<UsdtRedeemView>, String> {
    let b = bridge(state)?;
    let open: Vec<UsdtRedeemRec> = with_wallet(state, |w| Ok(w.usdt_redeems.iter().filter(|r| !r.done()).cloned().collect()))?;
    if !open.is_empty() {
        let _op = BridgeOpGuard::enter();
        let tip = b.zc.height()?.max(0) as u64;
        for r in open {
            let (status, note, collected, escrow, timeout) = step(&b, state, &r, tip);
            with_wallet(state, |w| {
                let hist = w.usdt_redeems.iter().find(|x| x.index == r.index).map(|x| (x.hist_id.clone(), x.status.clone()));
                if let Some(x) = w.usdt_redeems.iter_mut().find(|x| x.index == r.index) {
                    x.status = status.clone();
                    x.note = note.clone();
                    x.collected = collected;
                    if escrow.is_some() {
                        x.escrow_id_hex = escrow.clone();
                    }
                    if timeout > 0 {
                        x.zc_timeout = timeout;
                    }
                }
                if let Some((hist_id, before)) = hist {
                    if status == "paid" && before != "paid" && !hist_id.is_empty() {
                        if let Some(h) = w.history.iter_mut().find(|h| h.tx_id == hist_id) {
                            h.counterparty = format!("{} to {}, paid to 0x{}", r.ticker, r.symbol, r.to);
                        }
                    }
                }
                Ok(())
            })?;
        }
    }
    // The Ethereum transactions of a withdrawal, for the links in History: the one that set
    // the payout aside while it waits, and the one that paid it.
    let paid: Vec<UsdtRedeemRec> = with_wallet(state, |w| Ok(w.usdt_redeems.iter().filter(|r| r.wants_eth_tx()).cloned().collect()))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    for r in paid {
        let Some(id) = r.escrow_id_hex.as_deref().and_then(parse_hex32) else { continue };
        // From when it was started to now, and at most a week back.
        let lookback = (now.saturating_sub(r.started_at) / ETH_BLOCK_SECS + 600).min(50_400);
        let (lock_tx, paid_tx) = b.client.payout_txs(&id, lookback, 1_000).unwrap_or((None, None));
        with_wallet(state, |w| {
            if let Some(x) = w.usdt_redeems.iter_mut().find(|x| x.index == r.index) {
                if x.status == "paid" {
                    x.eth_tx_tries += 1;
                }
                if let Some(tx) = lock_tx {
                    x.eth_lock_tx = Some(hex::encode(tx));
                }
                if let Some(tx) = paid_tx {
                    x.eth_tx = Some(hex::encode(tx));
                }
            }
            Ok(())
        })?;
    }
    with_wallet(state, |w| Ok(w.usdt_redeems.iter().rev().map(view).collect()))
}

/// One step for one withdrawal: `(status, note, collected, escrow id if just found, timeout)`.
fn step(b: &Bridge, state: &State<AppState>, r: &UsdtRedeemRec, tip: u64) -> (String, String, bool, Option<String>, u64) {
    let keep = |note: String| (r.status.clone(), note, r.collected, None, 0);
    // A lock whose broadcast errored may still have landed: the scan records every escrow
    // that refunds to one of this wallet's keys, with its hashlock.
    let found = match &r.escrow_id_hex {
        Some(_) => None,
        None => with_wallet(state, |w| Ok(w.escrows.iter().find(|e| e.kind == "burn" && e.hashlock_hex == r.hashlock_hex).map(|e| e.id_hex.clone()))).ok().flatten(),
    };
    let Some(id_hex) = r.escrow_id_hex.clone().or(found.clone()) else {
        return keep(if r.note.is_empty() { "the lock is not on chain".into() } else { r.note.clone() });
    };
    let (Some(id), Some(preimage), Ok(to), Ok(token), Ok(unit)) = (parse_hex32(&id_hex), parse_hex32(&r.preimage_hex), zu::parse_eth_address(&r.to), zu::parse_eth_address(&r.token), r.unit.parse::<u128>()) else {
        return keep("this withdrawal's record is damaged".into());
    };
    let info = match bswap::query_escrow(&b.zc, &id) {
        Ok(Some(i)) => i,
        Ok(None) => return keep("the node does not show the lock yet".into()),
        Err(e) => return keep(e),
    };
    let out = |status: &str, note: String, collected: bool| (status.to_string(), note, collected, found.clone(), info.timeout_height);
    match info.state.as_str() {
        // Burned: only the secret does that, and the secret only left this wallet for a locked payout.
        "claimed" => return out("paid", String::new(), true),
        "expired" => return out("refunded", String::new(), r.collected),
        _ => {}
    }
    if hex::encode(zcrypt_core::nullifier::htlc_hashlock(&preimage)) != r.hashlock_hex || hex::encode(info.hashlock) != r.hashlock_hex {
        return out(&r.status, "this withdrawal's record does not match its lock".into(), r.collected);
    }
    // What the address was promised when the coins were locked. The vault may hold more
    // (a fee lowered since) but never less.
    let amount = r.value.saturating_sub(r.fee) as u128 * unit;
    let payout = match b.client.payout_state(&id) {
        Ok(p) => p,
        Err(e) => return out(&r.status, format!("could not read the vault: {e}"), r.collected),
    };
    match payout.state {
        2 => out("paid", String::new(), true),
        3 => {
            if tip >= info.timeout_height {
                let _ = b.zc.broadcast(&bswap::expire_tx(&id));
            }
            let note = if r.collected {
                // The secret already left this wallet, so the refund is not certain.
                format!("the payout was released after this wallet sent its secret; your {} should come back at block {}. If it does not, contact the bridge operators", r.ticker, info.timeout_height)
            } else {
                format!("the payout was not collected in time; your {} comes back at block {}", r.ticker, info.timeout_height)
            };
            out("released", note, r.collected)
        }
        1 => match b.client.collect(&id, &preimage, &token, &to, amount) {
            // `collect` checks, on this wallet's own Ethereum nodes, that the vault locked
            // exactly this payout in a final block, and only then hands the secret over.
            Ok(_) => out("collecting", String::new(), true),
            Err(e) => out(if r.collected { "collecting" } else { "locked" }, e, r.collected),
        },
        _ => {
            if tip >= info.timeout_height {
                let _ = b.zc.broadcast(&bswap::expire_tx(&id));
                return out("released", format!("the bridge did not pay; your {} is coming back", r.ticker), r.collected);
            }
            let (_, payout_key) = match with_wallet(state, |w| Ok(zu::redeem_secrets(&Zeroizing::new(w.account.seed()), r.index))) {
                Ok(k) => k,
                Err(e) => return out(&r.status, e, r.collected),
            };
            match b.client.request_redeem(&id, &to, &payout_key) {
                Ok(_) => out("waiting", String::new(), r.collected),
                Err(e) => out("waiting", format!("the bridge has not taken the request yet: {e}"), r.collected),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> serde_json::Value {
        serde_json::json!({
            "eth_chain_id": 1,
            "tokens": [
                { "token": "0xdac17f958d2ee523a2206206994597c13d831ec7", "ticker": "zUSDT", "symbol": "USDT" },
                { "token": "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", "ticker": "zUSDC", "symbol": "USDC" },
            ],
            "factory": "0x1111111111111111111111111111111111111111",
            "vault": "0x2222222222222222222222222222222222222222",
            "forwarder_code_hash": "ab".repeat(32),
            "min_claim_window_secs": 3600,
            "settle_margin_secs": 43200,
            "sidecars": ["https://a.example", "https://b.example", "http://127.0.0.1:8790"],
            "eth_rpcs": ["https://eth.example", "https://eth2.example"],
        })
    }

    #[test]
    fn a_complete_pin_parses() {
        let p = parse_pin(&good()).unwrap();
        assert_eq!((p.eth_chain_id, p.sidecars.len(), p.tokens.len()), (1, 3, 2));
        assert_eq!((p.tokens[0].ticker.as_str(), p.tokens[0].symbol.as_str(), p.tokens[1].ticker.as_str()), ("zUSDT", "USDT", "zUSDC"));
        assert_eq!(hex::encode(p.tokens[0].token), "dac17f958d2ee523a2206206994597c13d831ec7");
    }

    #[test]
    fn a_pin_with_anything_wrong_is_refused() {
        let broken = |f: &dyn Fn(&mut serde_json::Value)| {
            let mut v = good();
            f(&mut v);
            parse_pin(&v)
        };
        assert!(broken(&|v| v["vault"] = "0x1234".into()).unwrap_err().contains("`vault`"));
        assert!(broken(&|v| v["vault"] = "0x0000000000000000000000000000000000000000".into()).unwrap_err().contains("zero address"));
        assert!(broken(&|v| v["tokens"][0]["token"] = "not hex at all, forty characters long.....".into()).is_err());
        assert!(broken(&|v| v["tokens"] = serde_json::json!([])).unwrap_err().contains("`tokens` is empty"));
        assert!(broken(&|v| { v.as_object_mut().unwrap().remove("tokens"); }).unwrap_err().contains("`tokens`"));
        assert!(broken(&|v| v["tokens"][1]["token"] = v["tokens"][0]["token"].clone()).unwrap_err().contains("listed twice"));
        assert!(broken(&|v| v["tokens"][1]["ticker"] = "zusdt".into()).unwrap_err().contains("listed twice"));
        assert!(broken(&|v| v["tokens"][0]["symbol"] = "US DT".into()).unwrap_err().contains("`symbol`"));
        assert!(broken(&|v| { v.as_object_mut().unwrap().remove("factory"); }).unwrap_err().contains("`factory`"));
        assert!(broken(&|v| v["forwarder_code_hash"] = "abcd".into()).is_err());
        assert!(broken(&|v| v["sidecars"] = serde_json::json!([])).unwrap_err().contains("empty"));
        // A sidecar or an Ethereum node over plain http on another machine is refused.
        assert!(broken(&|v| v["sidecars"] = serde_json::json!(["http://a.example"])).is_err());
        assert!(broken(&|v| v["eth_rpcs"] = serde_json::json!(["http://eth.example"])).is_err());
        assert!(broken(&|v| v["tokens"][0]["ticker"] = "z".into()).is_err());
    }

    #[test]
    fn pins_are_per_chain_and_an_unknown_chain_has_none() {
        let doc = serde_json::json!({ "zcrypt-1": good() }).to_string();
        assert!(pin_in(Some(&doc), "zcrypt-1").unwrap().is_some());
        assert!(pin_in(Some(&doc), "zcrypt-test").unwrap().is_none());
        assert!(pin_in(None, "zcrypt-1").unwrap().is_none());
        assert!(pin_in(Some("  "), "zcrypt-1").unwrap().is_none());
        assert!(pin_in(Some("not json"), "zcrypt-1").is_err());
        // A chain that is listed with a broken entry fails closed instead of reading as absent.
        let mut bad = good();
        bad["vault"] = "nope".into();
        let doc = serde_json::json!({ "zcrypt-1": bad }).to_string();
        assert!(pin_in(Some(&doc), "zcrypt-1").is_err());
    }

    #[test]
    fn the_receiver_must_be_a_real_address_that_is_not_the_bridge() {
        let p = parse_pin(&good()).unwrap();
        assert!(parse_receiver(&p, "0xbEbEbebEbebEbEbEbEbEbEbEbEbEbEbEbEbEbEbE").is_ok());
        assert!(parse_receiver(&p, "bebebebebebebebebebebebebebebebebebebebe").is_err());
        assert!(parse_receiver(&p, "0x1234").is_err());
        assert!(parse_receiver(&p, "0x0000000000000000000000000000000000000000").is_err());
        assert!(parse_receiver(&p, "0x2222222222222222222222222222222222222222").is_err());
        assert!(parse_receiver(&p, "0xdac17f958d2ee523a2206206994597c13d831ec7").is_err());
        assert!(parse_receiver(&p, "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48").is_err(), "nor any other token's contract");
    }

    /// What the deposit screen shows before the bridge lists a payment: it is waiting to be
    /// final, final, or too small to ever arrive; one the bridge already lists is not doubled.
    #[test]
    fn payments_the_bridge_has_not_listed_show_their_stage() {
        let usdt = [0x11u8; 20];
        let other = [0x22u8; 20];
        let t = |n: u8, token, raw: u128, block| zu::SeenTransfer { tx: [n; 32], log_index: n as u64, token, raw, block };
        let seen = [
            t(1, usdt, 25_000_000, 1_010), // 10 blocks from final
            t(2, usdt, 25_000_000, 1_000), // final
            t(3, usdt, 5_000_000, 990),    // below the smallest deposit
            t(4, usdt, 25_000_000, 980),   // the bridge lists it already
            t(5, other, 25_000_000, 1_005), // a token that cannot be priced now
            t(6, usdt, 20_000_000, 1_001), // exactly the smallest deposit
        ];
        let listed = [(hex::encode([4u8; 32]), 4u64)].into_iter().collect();
        let mut terms_of = |token: &zu::EthAddress| (*token == usdt).then(|| ("zUSDT".to_string(), "USDT".to_string(), 1u128, 20_000_000u64, 2_000_000u64));
        let rows = unlisted_rows(&seen, 1_000, &listed, &mut terms_of);
        let got: Vec<(u64, &str, u64, u64)> = rows.iter().map(|r| (r["log_index"].as_u64().unwrap(), r["status"].as_str().unwrap(), r["value"].as_u64().unwrap(), r["eta_secs"].as_u64().unwrap())).collect();
        assert_eq!(got, vec![(1, "confirming", 23_000_000, 120), (2, "final", 23_000_000, 0), (3, "too_small", 3_000_000, 0), (6, "confirming", 18_000_000, 12)]);
        assert_eq!(rows[0]["ticker"], "zUSDT");
        // With no fee the whole payment is credited.
        let mut free = |_: &zu::EthAddress| Some(("zUSDT".to_string(), "USDT".to_string(), 1u128, 20_000_000u64, 0u64));
        assert_eq!(unlisted_rows(&seen[..1], 1_000, &listed, &mut free)[0]["value"], 25_000_000u64);
    }

    #[test]
    fn amounts_and_watchers() {
        assert_eq!(units(47_000_000, 6), "47");
        assert_eq!(units(2_500_000, 6), "2.5");
        assert_eq!(units(1, 6), "0.000001");
        assert_eq!((units(150_000_000, 8), units(7, 0)), ("1.5".to_string(), "7".to_string()));
        assert_eq!((watchers_needed(3), watchers_needed(1), watchers_needed(2)), (2, 1, 2));
    }
}
