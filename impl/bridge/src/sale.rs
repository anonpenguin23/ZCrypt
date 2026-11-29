//! The foundation's BITCOIN SALE DESK: "send Bitcoin, get ZCRYPT".
//!
//! A buyer asks the desk for an order, pays Bitcoin to the fresh address the desk hands
//! back, and the desk pays ZCRYPT to the buyer's `zc1…` address once the payment confirms.
//! The Bitcoin lands directly in an address derived from the desk's own BIP-84 seed (the
//! same mnemonic restores the Bitcoin and the ZCRYPT side in the desktop wallet), so no
//! bridge, no zBTC and no consensus change sit in the path. The ZCRYPT comes from coins the
//! desk holds: the foundation funds it from its liquid allocation and validator rewards.
//!
//! This module is the pure, offline-testable part: the price arithmetic, the order record
//! and its state machine, the JSON wire shapes the wallet reads, and the tiny HTTP request
//! parser the daemon serves them with. `bin/zcrypt_sale.rs` adds the network side (Esplora
//! polling, shielded payout, persistence).
//!
//! Order lifecycle:
//!
//! ```text
//!   waiting ──payment seen (0-conf)──► seen ──confirmations reached──► paid
//!      │                                 │
//!      └──────── expiry, nothing paid ───┘──► expired
//!                                         (a payment that lands after expiry is still
//!                                          honoured, but not at a price better than
//!                                          the desk's current one)
//! ```
//!
//! What a payment is worth is decided by [`settle`]: the ordered amount, confirmed before
//! the order expired, converts at the order's locked price. Anything late or above the
//! ordered amount converts at the worse (for the buyer) of the locked and the current
//! price, the total never exceeds the desk's maximum order, and what is left over is
//! recorded as `excess_sats` for the operator to settle by hand.
//!
//! Nothing here is consensus; the desk is an ordinary wallet that automates its own sends.

use serde::{Deserialize, Serialize};
use zcrypt_core::emission::{ATOMIC, MIN_FEE};
use zcrypt_core::keys::Address;

/// Hard floor on an order so a payout is never swallowed by the gas burn: the ZCRYPT a
/// buyer gets must exceed the 0.01 ZCRYPT the transfer burns many times over.
pub const MIN_PAYOUT_ATOMIC: u64 = 100 * MIN_FEE; // 1 ZCRYPT

/// What the buyer is owed for `sats` at `price_sats` (satoshis per whole ZCRYPT), in atomic
/// units, rounded down. `None` when the price is zero (desk closed) or the result overflows.
pub fn zcrypt_for_sats(sats: u64, price_sats: u64) -> Option<u64> {
    if price_sats == 0 {
        return None;
    }
    let atomic = (sats as u128) * (ATOMIC as u128) / (price_sats as u128);
    u64::try_from(atomic).ok()
}

/// The satoshis that buy exactly `atomic` ZCRYPT at `price_sats`, rounded UP so the buyer
/// always receives at least what they asked for. `None` when the price is zero or on overflow.
pub fn sats_for_zcrypt(atomic: u64, price_sats: u64) -> Option<u64> {
    if price_sats == 0 {
        return None;
    }
    let num = (atomic as u128) * (price_sats as u128);
    let sats = num.div_ceil(ATOMIC as u128);
    u64::try_from(sats).ok()
}

/// The desk's posted terms, as `GET /quote` returns them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Quote {
    /// Satoshis per whole ZCRYPT. `0` means the desk is closed.
    pub price_sats: u64,
    /// Smallest and largest order the desk accepts, in satoshis.
    pub min_sats: u64,
    pub max_sats: u64,
    /// ZCRYPT the desk can pay out right now (atomic units), after reserving gas.
    pub stock_atomic: u64,
    /// Bitcoin confirmations before the desk pays. `0` credits on first sight (mempool).
    pub min_conf: u32,
    /// `bitcoin`, `signet` or `regtest`: the buyer's wallet must pay on this network.
    pub network: String,
    /// Seconds an unpaid order stays open.
    pub ttl_secs: u64,
    /// US dollars per bitcoin, as the desk last saw it (so wallets can show an implied
    /// dollar price without calling a price service themselves). `0` = unknown.
    #[serde(default)]
    pub btc_usd: f64,
}

/// Where an order is in its life.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OrderStatus {
    /// No payment at the order's address yet.
    Waiting,
    /// Payment in the mempool or below `min_conf`.
    Seen,
    /// ZCRYPT sent.
    Paid,
    /// Nothing arrived before the deadline. A late payment still flips it to `seen`.
    Expired,
}

/// One buyer's order. Persisted by the daemon; the public view is [`OrderView`].
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Order {
    /// 32 hex characters, random; the handle the wallet polls with.
    pub id: String,
    /// The buyer's `zc1…` address, validated at creation.
    pub zc_address: String,
    /// BIP-84 receive index of `btc_address` under the desk's seed (one address per order).
    pub btc_index: u32,
    pub btc_address: String,
    /// Satoshis the buyer said they would send (the quote they saw). The locked price
    /// covers at most this much; see [`settle`] for what a different amount is worth.
    pub sats: u64,
    /// Price locked at creation (satoshis per ZCRYPT), so a later repricing never changes
    /// what a buyer who paid the ordered amount in time receives.
    pub price_sats: u64,
    /// Unix seconds.
    pub created: u64,
    pub expires: u64,
    pub status: OrderStatus,
    /// Satoshis received at `btc_address` (sum of every output there).
    pub paid_sats: u64,
    /// Confirmations the payment has, last time the desk looked: the deepest level at
    /// which the outputs at the address cover what the desk is waiting for (see [`tally`]).
    pub confirmations: u32,
    /// ZCRYPT paid out (atomic), and the ZCrypt transaction hash, once `Paid`.
    pub zcrypt_atomic: u64,
    pub zc_txhash: String,
    /// Confirmations this order needs before the desk pays: the desk's floor, raised for
    /// larger amounts ([`ConfPolicy`]). `0` on a record written before this field existed.
    #[serde(default)]
    pub need_conf: u32,
    /// Satoshis the desk saw confirmed at the address before `expires`. Only this much of
    /// the ordered amount is paid at the locked price.
    #[serde(default)]
    pub ontime_sats: u64,
    /// Satoshis received that the desk did NOT convert (above the desk's maximum, extra
    /// while the desk was closed, or not yet confirmed when the payout went out). Never
    /// paid automatically: the operator settles these by hand.
    #[serde(default)]
    pub excess_sats: u64,
    /// A payout that was handed to the node and is not resolved yet. While this is set the
    /// order is never paid from other coins.
    #[serde(default)]
    pub pending: Option<PendingPayout>,
}

/// One broadcast attempt of a payout.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayoutAttempt {
    /// The CometBFT hash of the transaction ([`tx_hash`]).
    pub txhash: String,
    /// Index of this attempt's change coin in the desk's coin list, if it has one. The
    /// coin is held back until the attempt is seen on chain.
    pub change: Option<usize>,
    /// Unix seconds when the attempt was recorded (just before the broadcast).
    pub at: u64,
}

/// A payout in flight, written to the state file BEFORE the broadcast, so a broadcast
/// whose outcome is unknown (a timeout while the transaction still lands) can never be
/// followed by a second payout from other coins.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingPayout {
    /// Indices of the input coins in the desk's coin list. Reserved while pending, and
    /// every retry spends these SAME coins, so at most one attempt can ever be delivered.
    pub inputs: Vec<usize>,
    pub zcrypt_atomic: u64,
    pub excess_sats: u64,
    pub attempts: Vec<PayoutAttempt>,
}

/// How long the newest attempt of a pending payout may stay unseen on chain before the
/// desk signs a replacement. A shielded transfer is anchored to a commitment-tree root the
/// node accepts for `BLOCK_ROOT_WINDOW` = 1,000 blocks (about 17 minutes at one-second
/// blocks); past that the mempool recheck drops it, so after 20 minutes an attempt that is
/// not in a block is normally gone. The desk does not rely on that: a replacement spends
/// the same input coins, so if the old attempt lands after all, consensus rejects one of
/// the two as a double spend and the buyer is paid exactly once.
pub const PENDING_RETRY_SECS: u64 = 20 * 60;

/// What to do with a pending payout, given what the node says about each attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PendingStep {
    /// Attempt `i` was delivered with code 0: the order is paid by it.
    Finalize(usize),
    /// Nothing decided yet; look again on the next pass.
    Wait,
    /// Sign and broadcast a replacement that spends the same inputs.
    Retry,
    /// Every attempt was delivered and failed, so none can pay any more: drop the record
    /// and release the inputs, the order is paid afresh.
    Clear,
}

/// Decide the next step for a pending payout. `lookups[i]` is the node's answer for
/// `attempts[i]`: `Some(code)` when the transaction is in a block with that delivery code,
/// `None` when the node does not know it. Pure, so every transition is unit-tested.
pub fn resolve_pending(p: &PendingPayout, lookups: &[Option<i64>], now: u64) -> PendingStep {
    if lookups.len() != p.attempts.len() {
        return PendingStep::Wait;
    }
    if let Some(i) = lookups.iter().position(|l| *l == Some(0)) {
        return PendingStep::Finalize(i);
    }
    let Some(last) = p.attempts.last() else {
        // Recorded but never signed (cannot be broadcast): nothing can land.
        return PendingStep::Clear;
    };
    if lookups.iter().all(|l| l.is_some()) {
        return PendingStep::Clear;
    }
    if lookups.last() == Some(&None) && now < last.at.saturating_add(PENDING_RETRY_SECS) {
        return PendingStep::Wait;
    }
    PendingStep::Retry
}

/// The hash CometBFT knows a transaction by: SHA-256 of the raw bytes, upper-case hex.
pub fn tx_hash(tx: &[u8]) -> String {
    use sha2::Digest;
    hex::encode_upper(sha2::Sha256::digest(tx))
}

/// Whether a broadcast error means the node REFUSED the transaction at CheckTx (so it is
/// in no mempool and can never land), as opposed to a timeout or transport failure whose
/// outcome is unknown. Matches the error text of `Zcrypt::broadcast`; an empty reject log
/// is treated as unknown.
pub fn broadcast_refused(err: &str) -> bool {
    err.strip_prefix("check_tx: ").is_some_and(|log| !log.trim().is_empty())
}

/// How many Bitcoin confirmations a payment needs. `min_conf` is the floor; a payment of
/// at least `conf3_sats` needs 3 and one of at least `conf6_sats` needs 6. A threshold of
/// `0` switches that tier off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfPolicy {
    pub min_conf: u32,
    pub conf3_sats: u64,
    pub conf6_sats: u64,
}

impl ConfPolicy {
    /// The same confirmation count for every size (regtest).
    pub fn flat(min_conf: u32) -> Self {
        ConfPolicy { min_conf, conf3_sats: 0, conf6_sats: 0 }
    }

    pub fn required(&self, sats: u64) -> u32 {
        let mut need = self.min_conf;
        if self.conf3_sats > 0 && sats >= self.conf3_sats {
            need = need.max(3);
        }
        if self.conf6_sats > 0 && sats >= self.conf6_sats {
            need = need.max(6);
        }
        need
    }
}

/// One unspent output at an order's address as one Esplora reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeenUtxo {
    /// `txid:vout`.
    pub outpoint: String,
    pub value: u64,
    /// `0` while unconfirmed.
    pub confs: u32,
}

/// Combine what the Bitcoin sources say about one address into `(value, confirmations)`
/// per output, plus whether the sources agree. With one source that is its own view. With
/// two, the sources agree when both report the same CONFIRMED outputs (so the same
/// confirmed total); each output then takes the lower of its two confirmation counts (an
/// unconfirmed output only one source knows has 0).
/// When they disagree every output is returned with 0 confirmations, so nothing is paid on
/// the word of one source.
pub fn merge_sources(a: &[SeenUtxo], b: Option<&[SeenUtxo]>) -> (Vec<(u64, u32)>, bool) {
    let Some(b) = b else {
        return (a.iter().map(|u| (u.value, u.confs)).collect(), true);
    };
    fn confirmed(l: &[SeenUtxo]) -> Vec<(&str, u64)> {
        let mut set: Vec<(&str, u64)> = l.iter().filter(|u| u.confs > 0).map(|u| (u.outpoint.as_str(), u.value)).collect();
        set.sort_unstable();
        set
    }
    let mut agree = confirmed(a) == confirmed(b);
    let mut out = Vec::new();
    for u in a {
        match b.iter().find(|x| x.outpoint == u.outpoint) {
            Some(x) => {
                agree &= x.value == u.value;
                out.push((u.value.min(x.value), u.confs.min(x.confs)));
            }
            None => out.push((u.value, 0)),
        }
    }
    for x in b {
        if !a.iter().any(|u| u.outpoint == x.outpoint) {
            out.push((x.value, 0));
        }
    }
    if !agree {
        for o in &mut out {
            o.1 = 0;
        }
    }
    (out, agree)
}

/// A look at an order's Bitcoin address, reduced to what the order needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Payment {
    /// Everything sitting at the address, confirmed or not.
    pub total_sats: u64,
    /// The outputs that each have `need_conf` confirmations: what the desk may pay for.
    pub ready_sats: u64,
    /// The outputs that are in a block (or all of them when the desk pays on first sight).
    pub confirmed_sats: u64,
    /// Progress towards the payout: the deepest confirmation level at which the outputs
    /// cover the ordered amount (or everything at the address, when that is less). The
    /// order is payable exactly when this reaches `need_conf`.
    pub confirmations: u32,
    pub need_conf: u32,
}

impl Payment {
    /// Whether the desk pays now: the sufficiently confirmed outputs cover the ordered
    /// amount, or, for an underpayment, everything at the address.
    pub fn payable(&self) -> bool {
        self.total_sats > 0 && self.confirmations >= self.need_conf
    }
}

/// Reduce the outputs at an order's address, `(value, confirmations)` each, to a
/// [`Payment`]. The paid amount is the sum of the outputs that INDIVIDUALLY have enough
/// confirmations, so an unconfirmed output a third party sends to the address (dust) does
/// not hold back a payment that already covers the order. The confirmations needed follow
/// the total at the address.
pub fn tally(utxos: &[(u64, u32)], order_sats: u64, policy: &ConfPolicy) -> Payment {
    let total = utxos.iter().fold(0u64, |t, u| t.saturating_add(u.0));
    if total == 0 {
        return Payment { need_conf: policy.required(order_sats), ..Payment::default() };
    }
    let need = policy.required(total);
    let sum_at = |c: u32| utxos.iter().filter(|u| u.1 >= c).fold(0u64, |t, u| t.saturating_add(u.0));
    let target = order_sats.min(total);
    let mut by_depth: Vec<(u64, u32)> = utxos.to_vec();
    by_depth.sort_by_key(|u| std::cmp::Reverse(u.1));
    let mut acc = 0u64;
    let mut confirmations = 0;
    for (v, c) in by_depth {
        acc = acc.saturating_add(v);
        confirmations = c;
        if acc >= target {
            break;
        }
    }
    Payment { total_sats: total, ready_sats: sum_at(need), confirmed_sats: sum_at(need.min(1)), confirmations, need_conf: need }
}

/// What a payout is: the ZCRYPT to send and the satoshis left unconverted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settlement {
    pub zcrypt_atomic: u64,
    pub excess_sats: u64,
}

/// Price a payment of `ready_sats` (sufficiently confirmed) out of `total_sats` at the
/// address of an order for `order_sats` at `order_price`.
///
/// * The part within the ordered amount that was confirmed before the order expired
///   (`ontime_sats`) converts at the order's locked price.
/// * The rest of the ordered amount (it came late) converts at the worse for the buyer of
///   the locked price and `current_price`, or at the locked price while the desk is closed
///   (`current_price == 0`).
/// * Anything above the ordered amount converts at that same worse price, only while the
///   desk is open and only up to `max_sats` in total.
/// * What remains (above the maximum, extra while closed, or not confirmed yet) is the
///   returned `excess_sats`: never paid automatically.
///
/// `None` when nothing is payable.
pub fn settle(
    order_sats: u64,
    order_price: u64,
    ontime_sats: u64,
    ready_sats: u64,
    total_sats: u64,
    current_price: u64,
    max_sats: u64,
) -> Option<Settlement> {
    let within = ready_sats.min(order_sats);
    let on_time = within.min(ontime_sats);
    let late = within - on_time;
    let extra = ready_sats - within;
    // A higher price in sats per ZCRYPT buys less: that is the worse one for the buyer.
    let worse_price = if current_price == 0 { order_price } else { order_price.max(current_price) };
    let extra_paid = if current_price == 0 { 0 } else { extra.min(max_sats.saturating_sub(within)) };
    let at_locked = zcrypt_for_sats(on_time, order_price)?;
    let at_worse = zcrypt_for_sats(late + extra_paid, worse_price)?;
    let zcrypt_atomic = at_locked.checked_add(at_worse)?;
    if zcrypt_atomic == 0 {
        return None;
    }
    let excess_sats = (extra - extra_paid).saturating_add(total_sats.saturating_sub(ready_sats));
    Some(Settlement { zcrypt_atomic, excess_sats })
}

/// The order as `GET /order/<id>` returns it: everything the buyer needs, nothing about
/// the desk's keys or indices.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrderView {
    pub id: String,
    pub btc_address: String,
    pub sats: u64,
    pub price_sats: u64,
    pub created: u64,
    pub expires: u64,
    pub status: OrderStatus,
    pub paid_sats: u64,
    pub confirmations: u32,
    pub min_conf: u32,
    pub zcrypt_atomic: u64,
    pub zc_txhash: String,
    /// Satoshis received but not converted; the operator settles them by hand.
    #[serde(default)]
    pub excess_sats: u64,
    /// The payout was handed to the node and is waiting to be seen in a block.
    #[serde(default)]
    pub payout_pending: bool,
}

impl Order {
    /// The public view. `min_conf` is the desk's floor, used for a record that predates
    /// `need_conf`; otherwise the view's `min_conf` is what THIS order needs, so the
    /// wallet's "n of m confirmations" is right for a large order too.
    pub fn view(&self, min_conf: u32) -> OrderView {
        OrderView {
            id: self.id.clone(),
            btc_address: self.btc_address.clone(),
            sats: self.sats,
            price_sats: self.price_sats,
            created: self.created,
            expires: self.expires,
            status: self.status,
            paid_sats: self.paid_sats,
            confirmations: self.confirmations,
            min_conf: self.need_conf.max(min_conf),
            zcrypt_atomic: self.zcrypt_atomic,
            zc_txhash: self.zc_txhash.clone(),
            excess_sats: self.excess_sats,
            payout_pending: self.pending.is_some(),
        }
    }

    /// Whether the desk should still poll Bitcoin for this order. Expired orders are
    /// polled for a grace period of one more TTL so a slow payment is not lost.
    pub fn needs_watch(&self, now: u64, ttl_secs: u64) -> bool {
        match self.status {
            OrderStatus::Paid => false,
            OrderStatus::Waiting | OrderStatus::Seen => true,
            OrderStatus::Expired => now < self.expires.saturating_add(ttl_secs),
        }
    }

    /// Fold a fresh look at the Bitcoin address into the order: `pay` is [`tally`] over
    /// the outputs there and `quote` the desk's terms right now. Returns the payout when
    /// the order is payable, else `None`. The caller pays, then calls [`Order::mark_paid`].
    /// Deterministic in `(self, now, pay, quote)`.
    pub fn observe(&mut self, now: u64, pay: &Payment, quote: &Quote) -> Option<Settlement> {
        if self.status == OrderStatus::Paid {
            return None;
        }
        self.need_conf = pay.need_conf;
        if pay.total_sats == 0 {
            // Nothing there (yet, or any more: an unconfirmed payment can be replaced).
            self.paid_sats = 0;
            self.confirmations = 0;
            self.status = if now >= self.expires { OrderStatus::Expired } else { OrderStatus::Waiting };
            return None;
        }
        self.paid_sats = pay.total_sats;
        self.confirmations = pay.confirmations;
        self.status = OrderStatus::Seen;
        if now < self.expires {
            self.ontime_sats = self.ontime_sats.max(pay.confirmed_sats);
        }
        if self.pending.is_some() || !pay.payable() {
            return None;
        }
        settle(self.sats, self.price_sats, self.ontime_sats, pay.ready_sats, pay.total_sats, quote.price_sats, quote.max_sats)
    }

    pub fn mark_paid(&mut self, zcrypt_atomic: u64, excess_sats: u64, zc_txhash: String) {
        self.status = OrderStatus::Paid;
        self.zcrypt_atomic = zcrypt_atomic;
        self.excess_sats = excess_sats;
        self.zc_txhash = zc_txhash;
        self.pending = None;
    }
}

/// Validate a new-order request against the posted terms. Returns the parsed address.
pub fn validate_order(quote: &Quote, zc_address: &str, sats: u64) -> Result<Address, String> {
    if quote.price_sats == 0 {
        return Err("the desk is closed".to_string());
    }
    let addr = Address::from_bech32(zc_address.trim()).ok_or("invalid ZCrypt address (expected zc1…)")?;
    if sats < quote.min_sats {
        return Err(format!("minimum order is {} sats", quote.min_sats));
    }
    if sats > quote.max_sats {
        return Err(format!("maximum order is {} sats", quote.max_sats));
    }
    let atomic = zcrypt_for_sats(sats, quote.price_sats).ok_or("amount too large")?;
    if atomic < MIN_PAYOUT_ATOMIC {
        return Err("order too small: it would pay less than 1 ZCRYPT".to_string());
    }
    if atomic > quote.stock_atomic {
        return Err(format!(
            "sold out: only {} ZCRYPT available right now",
            quote.stock_atomic / ATOMIC
        ));
    }
    Ok(addr)
}

/// Pick the fewest unspent ZCRYPT coins (largest first, at most `max_inputs`) whose values
/// cover `need`. Returns their indices into `coins`, or `None` when no such subset exists.
/// `coins` is `(value, spent)`.
pub fn select_inputs(coins: &[(u64, bool)], need: u64, max_inputs: usize) -> Option<Vec<usize>> {
    let mut idx: Vec<usize> = coins.iter().enumerate().filter(|(_, c)| !c.1).map(|(i, _)| i).collect();
    idx.sort_by_key(|&i| std::cmp::Reverse(coins[i].0));
    let mut chosen = Vec::new();
    let mut total: u64 = 0;
    for i in idx.into_iter().take(max_inputs) {
        chosen.push(i);
        total = total.saturating_add(coins[i].0);
        if total >= need {
            return Some(chosen);
        }
    }
    None
}

/// What the desk can pay out in one transfer right now: the best `max_inputs` coins minus
/// the gas burn. This is the `stock_atomic` a quote advertises.
pub fn stock(coins: &[(u64, bool)], max_inputs: usize) -> u64 {
    let mut vals: Vec<u64> = coins.iter().filter(|c| !c.1).map(|c| c.0).collect();
    vals.sort_unstable_by(|a, b| b.cmp(a));
    let total: u64 = vals.iter().take(max_inputs).fold(0u64, |a, v| a.saturating_add(*v));
    total.saturating_sub(MIN_FEE)
}

/// A parsed HTTP/1.1 request: enough for the desk's three routes.
#[derive(Debug, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Parse the head of an HTTP request (request line + headers). Returns the request and the
/// declared `Content-Length`, with `body` still empty: the caller reads the body bytes
/// after the blank line. Rejects anything that is not a clean request line.
pub fn parse_http_head(head: &str) -> Result<(HttpRequest, usize), String> {
    let mut lines = head.split("\r\n");
    let req_line = lines.next().ok_or("empty request")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("no method")?.to_ascii_uppercase();
    let path = parts.next().ok_or("no path")?.to_string();
    if !path.starts_with('/') || path.len() > 512 {
        return Err("bad path".to_string());
    }
    let mut len = 0usize;
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().map_err(|_| "bad content-length")?;
            }
        }
    }
    if len > 64 * 1024 {
        return Err("body too large".to_string());
    }
    Ok((HttpRequest { method, path, body: Vec::new() }, len))
}

/// Serialize one HTTP response with a JSON body.
pub fn http_response(status: u16, body: &str) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Error",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: content-type\r\n\
         Access-Control-Allow-Methods: GET, POST, OPTIONS\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcrypt_core::keys;

    fn err(r: Result<Address, String>) -> String {
        r.err().expect("expected an error")
    }

    fn quote() -> Quote {
        Quote {
            price_sats: 2_500,
            min_sats: 10_000,
            max_sats: 50_000_000,
            stock_atomic: 1_000 * ATOMIC,
            min_conf: 1,
            network: "bitcoin".into(),
            ttl_secs: 86_400,
            btc_usd: 80_000.0,
        }
    }

    #[test]
    fn price_math_round_trips() {
        // 0.01 BTC at 2,500 sats/ZCRYPT = 400 ZCRYPT.
        assert_eq!(zcrypt_for_sats(1_000_000, 2_500), Some(400 * ATOMIC));
        // Rounds down: 2,499 sats buys 0.9996 ZCRYPT.
        assert_eq!(zcrypt_for_sats(2_499, 2_500), Some(999_600));
        // Closed desk.
        assert_eq!(zcrypt_for_sats(1, 0), None);
        // Inverse rounds up so the buyer is never short.
        assert_eq!(sats_for_zcrypt(400 * ATOMIC, 2_500), Some(1_000_000));
        assert_eq!(sats_for_zcrypt(1, 2_500), Some(1));
        let s = sats_for_zcrypt(999_600, 2_500).unwrap();
        assert!(zcrypt_for_sats(s, 2_500).unwrap() >= 999_600);
    }

    #[test]
    fn validation_enforces_terms() {
        let (acct, _) = keys::new_account();
        let zc = acct.normal_address().to_bech32();
        let q = quote();
        assert!(validate_order(&q, &zc, 1_000_000).is_ok());
        assert!(validate_order(&q, "zc1notanaddress", 1_000_000).is_err());
        assert!(err(validate_order(&q, &zc, 9_999)).contains("minimum"));
        assert!(err(validate_order(&q, &zc, 50_000_001)).contains("maximum"));
        // Stock: 1,000 ZCRYPT; 0.03 BTC would be 1,200.
        assert!(err(validate_order(&q, &zc, 3_000_000)).contains("sold out"));
        let closed = Quote { price_sats: 0, ..q.clone() };
        assert!(err(validate_order(&closed, &zc, 1_000_000)).contains("closed"));
        // A price so high the order rounds below 1 ZCRYPT is refused.
        let pricey = Quote { price_sats: 1_000_000_000, min_sats: 1, ..q };
        assert!(err(validate_order(&pricey, &zc, 10)).contains("too small"));
    }

    fn order() -> Order {
        Order {
            id: "ab".repeat(16),
            zc_address: "zc1x".into(),
            btc_index: 7,
            btc_address: "bc1qx".into(),
            sats: 1_000_000,
            price_sats: 2_500,
            created: 1_000,
            expires: 1_000 + 86_400,
            status: OrderStatus::Waiting,
            paid_sats: 0,
            confirmations: 0,
            zcrypt_atomic: 0,
            zc_txhash: String::new(),
            need_conf: 1,
            ontime_sats: 0,
            excess_sats: 0,
            pending: None,
        }
    }

    /// One output of `sats` with `confs` confirmations, under a flat `min_conf` policy.
    fn look(o: &Order, sats: u64, confs: u32, min_conf: u32) -> Payment {
        let utxos: Vec<(u64, u32)> = if sats == 0 { vec![] } else { vec![(sats, confs)] };
        tally(&utxos, o.sats, &ConfPolicy::flat(min_conf))
    }

    fn atomic(s: Option<Settlement>) -> Option<u64> {
        s.map(|s| s.zcrypt_atomic)
    }

    #[test]
    fn lifecycle_waiting_seen_paid() {
        let mut o = order();
        let q = quote();
        assert_eq!(o.observe(2_000, &look(&o, 0, 0, 1), &q), None);
        assert_eq!(o.status, OrderStatus::Waiting);
        // Mempool payment: seen, not yet payable.
        assert_eq!(o.observe(2_100, &look(&o, 1_000_000, 0, 1), &q), None);
        assert_eq!(o.status, OrderStatus::Seen);
        assert_eq!(o.paid_sats, 1_000_000);
        // First confirmation: payable at the LOCKED price, even after a repricing.
        let dearer = Quote { price_sats: 5_000, ..q.clone() };
        let due = o.observe(2_700, &look(&o, 1_000_000, 1, 1), &dearer).unwrap();
        assert_eq!(due, Settlement { zcrypt_atomic: 400 * ATOMIC, excess_sats: 0 });
        o.mark_paid(due.zcrypt_atomic, due.excess_sats, "DEADBEEF".into());
        assert_eq!(o.status, OrderStatus::Paid);
        // Never pays twice.
        assert_eq!(o.observe(3_000, &look(&o, 1_000_000, 6, 1), &q), None);
        assert!(!o.needs_watch(3_000, 86_400));
    }

    #[test]
    fn zero_conf_pays_on_sight() {
        let mut o = order();
        assert_eq!(atomic(o.observe(2_100, &look(&o, 250_000, 0, 0), &quote())), Some(100 * ATOMIC));
    }

    #[test]
    fn expiry_and_late_payment() {
        let mut o = order();
        let ttl = 86_400;
        let q = quote();
        assert_eq!(o.observe(o.expires, &look(&o, 0, 0, 1), &q), None);
        assert_eq!(o.status, OrderStatus::Expired);
        // Still watched for one more TTL, then dropped.
        assert!(o.needs_watch(o.expires + 10, ttl));
        assert!(!o.needs_watch(o.expires + ttl + 1, ttl));
        // A late payment is honoured (same price here, so the same amount).
        assert_eq!(atomic(o.observe(o.expires + 100, &look(&o, 1_000_000, 2, 1), &q)), Some(400 * ATOMIC));
        assert_eq!(o.status, OrderStatus::Seen);
        assert_eq!(o.ontime_sats, 0);
    }

    #[test]
    fn on_time_overpay_converts_the_extra_at_the_worse_price() {
        // Ordered 0.01 BTC at 2,500; sends 0.015 in time.
        let pay = |o: &Order| look(o, 1_500_000, 1, 1);
        // Price unchanged: all of it at 2,500.
        let mut o = order();
        assert_eq!(o.observe(2_000, &pay(&o), &quote()), Some(Settlement { zcrypt_atomic: 600 * ATOMIC, excess_sats: 0 }));
        // Price doubled since: the ordered part keeps 2,500, the extra pays 5,000.
        let mut o = order();
        let dearer = Quote { price_sats: 5_000, ..quote() };
        assert_eq!(atomic(o.observe(2_000, &pay(&o), &dearer)), Some(400 * ATOMIC + 100 * ATOMIC));
        // Price halved since: the extra gets no better than the order's price.
        let mut o = order();
        let cheaper = Quote { price_sats: 1_250, ..quote() };
        assert_eq!(atomic(o.observe(2_000, &pay(&o), &cheaper)), Some(600 * ATOMIC));
    }

    #[test]
    fn late_payment_gets_the_worse_of_the_two_prices() {
        // After a price rise the old price is gone.
        let mut o = order();
        let dearer = Quote { price_sats: 5_000, ..quote() };
        assert_eq!(atomic(o.observe(o.expires + 5, &look(&o, 1_000_000, 1, 1), &dearer)), Some(200 * ATOMIC));
        // After a price drop the buyer still gets the order's price, not the better one.
        let mut o = order();
        let cheaper = Quote { price_sats: 1_250, ..quote() };
        assert_eq!(atomic(o.observe(o.expires + 5, &look(&o, 1_000_000, 1, 1), &cheaper)), Some(400 * ATOMIC));
        // In the mempool before expiry but confirmed after it: late. The lock needs a
        // confirmation, or an unconfirmed payment would stretch the option for free.
        let mut o = order();
        assert_eq!(o.observe(o.expires - 5, &look(&o, 1_000_000, 0, 1), &dearer), None);
        assert_eq!(atomic(o.observe(o.expires + 600, &look(&o, 1_000_000, 1, 1), &dearer)), Some(200 * ATOMIC));
        // Confirmed in time, paid out after expiry (a deeper confirmation tier): on time.
        let mut o = order();
        assert_eq!(o.observe(o.expires - 5, &look(&o, 1_000_000, 1, 3), &dearer), None);
        assert_eq!(o.ontime_sats, 1_000_000);
        assert_eq!(atomic(o.observe(o.expires + 1_200, &look(&o, 1_000_000, 3, 3), &dearer)), Some(400 * ATOMIC));
        // A small on-time payment does not lock the price for a late top-up.
        let mut o = order();
        let p1 = tally(&[(100_000, 1)], o.sats, &ConfPolicy::flat(3));
        assert_eq!(o.observe(o.expires - 5, &p1, &dearer), None);
        let p2 = tally(&[(100_000, 9), (900_000, 3)], o.sats, &ConfPolicy::flat(3));
        assert_eq!(atomic(o.observe(o.expires + 9_000, &p2, &dearer)), Some(40 * ATOMIC + 180 * ATOMIC));
    }

    #[test]
    fn closed_desk_pays_the_order_and_nothing_more() {
        let closed = Quote { price_sats: 0, ..quote() };
        // On time, overpaid: the ordered amount at the locked price, the extra is excess.
        let mut o = order();
        assert_eq!(
            o.observe(2_000, &look(&o, 1_500_000, 1, 1), &closed),
            Some(Settlement { zcrypt_atomic: 400 * ATOMIC, excess_sats: 500_000 })
        );
        // Late while closed: there is no current price, the order's price stands.
        let mut o = order();
        assert_eq!(
            o.observe(o.expires + 5, &look(&o, 1_500_000, 1, 1), &closed),
            Some(Settlement { zcrypt_atomic: 400 * ATOMIC, excess_sats: 500_000 })
        );
    }

    #[test]
    fn payout_never_exceeds_the_desk_maximum() {
        // Maximum 0.5 BTC; ordered 0.01, sends 2 BTC: 0.5 BTC converts, 1.5 BTC is excess.
        let mut o = order();
        let due = o.observe(2_000, &look(&o, 200_000_000, 6, 1), &quote()).unwrap();
        assert_eq!(due, Settlement { zcrypt_atomic: 20_000 * ATOMIC, excess_sats: 150_000_000 });
        o.mark_paid(due.zcrypt_atomic, due.excess_sats, "AB".into());
        let v = o.view(1);
        assert_eq!((v.zcrypt_atomic, v.excess_sats, v.payout_pending), (20_000 * ATOMIC, 150_000_000, false));
        // A maximum lowered below the order never cuts the ordered amount itself.
        let low = Quote { max_sats: 500_000, ..quote() };
        let mut o = order();
        assert_eq!(
            o.observe(2_000, &look(&o, 1_200_000, 1, 1), &low),
            Some(Settlement { zcrypt_atomic: 400 * ATOMIC, excess_sats: 200_000 })
        );
        // Too little to buy a single atomic unit: nothing to pay.
        assert_eq!(settle(1_000_000, u64::MAX, 0, 1, 1, u64::MAX, 50_000_000), None);
    }

    #[test]
    fn confirmations_scale_with_size() {
        let p = ConfPolicy { min_conf: 1, conf3_sats: 1_000_000, conf6_sats: 10_000_000 };
        assert_eq!(p.required(999_999), 1);
        assert_eq!(p.required(1_000_000), 3);
        assert_eq!(p.required(9_999_999), 3);
        assert_eq!(p.required(10_000_000), 6);
        // The floor wins when it is higher; a zero threshold switches a tier off.
        assert_eq!(ConfPolicy { min_conf: 4, ..p }.required(1_000_000), 4);
        assert_eq!(ConfPolicy::flat(0).required(u64::MAX), 0);
        // An order of 0.01 BTC is not paid at two confirmations, and is at three.
        let mut o = order();
        assert_eq!(o.observe(2_000, &tally(&[(1_000_000, 2)], o.sats, &p), &quote()), None);
        assert_eq!((o.confirmations, o.need_conf, o.view(1).min_conf), (2, 3, 3));
        assert_eq!(atomic(o.observe(2_600, &tally(&[(1_000_000, 3)], o.sats, &p), &quote())), Some(400 * ATOMIC));
        // Paying more than ordered raises the bar with the amount.
        assert_eq!(tally(&[(10_000_000, 3)], 500_000, &p).need_conf, 6);
        assert!(!tally(&[(10_000_000, 3)], 500_000, &p).payable());
    }

    #[test]
    fn unconfirmed_dust_does_not_delay_a_payout() {
        let p = ConfPolicy::flat(1);
        // The order is covered by a confirmed output; a stranger's unconfirmed dust waits
        // for nobody and is not paid for.
        let pay = tally(&[(1_000_000, 2), (600, 0)], 1_000_000, &p);
        assert_eq!(pay, Payment { total_sats: 1_000_600, ready_sats: 1_000_000, confirmed_sats: 1_000_000, confirmations: 2, need_conf: 1 });
        let mut o = order();
        assert_eq!(o.observe(2_000, &pay, &quote()), Some(Settlement { zcrypt_atomic: 400 * ATOMIC, excess_sats: 600 }));
        // Paid in two parts: the desk waits for the part that completes the order.
        let pay = tally(&[(600_000, 4), (400_000, 0)], 1_000_000, &p);
        assert_eq!((pay.ready_sats, pay.confirmations, pay.payable()), (600_000, 0, false));
        // An underpayment is paid once everything at the address is confirmed.
        let pay = tally(&[(300_000, 5), (200_000, 1)], 1_000_000, &p);
        assert_eq!((pay.ready_sats, pay.confirmations, pay.payable()), (500_000, 1, true));
        // Nothing there: the order's own size sets the confirmations shown.
        assert_eq!(tally(&[], 1_000_000, &ConfPolicy { min_conf: 1, conf3_sats: 1_000_000, conf6_sats: 0 }).need_conf, 3);
    }

    #[test]
    fn a_vanished_payment_resets_the_order() {
        let mut o = order();
        assert_eq!(o.observe(2_000, &look(&o, 1_000_000, 0, 1), &quote()), None);
        assert_eq!(o.status, OrderStatus::Seen);
        // Replaced in the mempool: back to waiting, nothing shown as received.
        assert_eq!(o.observe(2_100, &look(&o, 0, 0, 1), &quote()), None);
        assert_eq!((o.status, o.paid_sats), (OrderStatus::Waiting, 0));
    }

    fn utxo(op: &str, value: u64, confs: u32) -> SeenUtxo {
        SeenUtxo { outpoint: op.into(), value, confs }
    }

    #[test]
    fn two_sources_must_agree() {
        let a = [utxo("aa:0", 1_000_000, 3), utxo("bb:1", 600, 0)];
        // One source: its own view.
        assert_eq!(merge_sources(&a, None), (vec![(1_000_000, 3), (600, 0)], true));
        // Same confirmed total: the lower confirmation count per output.
        let b = [utxo("aa:0", 1_000_000, 2)];
        assert_eq!(merge_sources(&a, Some(&b)), (vec![(1_000_000, 2), (600, 0)], true));
        // The second source has not seen it confirm (or was never shown it): not counted.
        let (m, agree) = merge_sources(&a, Some(&[utxo("aa:0", 1_000_000, 0)]));
        assert!(!agree);
        assert!(m.iter().all(|u| u.1 == 0));
        let (m, agree) = merge_sources(&a, Some(&[]));
        assert!(!agree);
        assert!(!tally(&m, 1_000_000, &ConfPolicy::flat(1)).payable());
        // Same total from different outputs, or a different value for one output: no.
        assert!(!merge_sources(&a, Some(&[utxo("cc:0", 1_000_000, 3)])).1);
        assert!(merge_sources(&a, Some(&[utxo("cc:0", 1_000_000, 3)])).0.iter().all(|u| u.1 == 0));
        assert!(!merge_sources(&[utxo("aa:0", 5, 0)], Some(&[utxo("aa:0", 6, 0)])).1);
        // An output only the second source reports is listed, unconfirmed.
        assert_eq!(merge_sources(&[], Some(&[utxo("dd:0", 7, 0)])), (vec![(7, 0)], true));
    }

    fn pending(ats: &[u64]) -> PendingPayout {
        PendingPayout {
            inputs: vec![0, 2],
            zcrypt_atomic: 400 * ATOMIC,
            excess_sats: 0,
            attempts: ats.iter().enumerate().map(|(i, &at)| PayoutAttempt { txhash: format!("{i:064X}"), change: Some(5 + i), at }).collect(),
        }
    }

    #[test]
    fn pending_payout_transitions() {
        let p = pending(&[1_000]);
        // Not in a block yet: wait, right up to the retry window.
        assert_eq!(resolve_pending(&p, &[None], 1_010), PendingStep::Wait);
        assert_eq!(resolve_pending(&p, &[None], 1_000 + PENDING_RETRY_SECS - 1), PendingStep::Wait);
        // Delivered with code 0, however late it is seen: the order is paid by it.
        assert_eq!(resolve_pending(&p, &[Some(0)], 1_010), PendingStep::Finalize(0));
        assert_eq!(resolve_pending(&p, &[Some(0)], 1_000_000), PendingStep::Finalize(0));
        // Still unseen after the window: a replacement on the same inputs.
        assert_eq!(resolve_pending(&p, &[None], 1_000 + PENDING_RETRY_SECS), PendingStep::Retry);
        // Delivered and failed, the only attempt: nothing can pay any more, start afresh.
        assert_eq!(resolve_pending(&p, &[Some(7)], 1_010), PendingStep::Clear);

        let p = pending(&[1_000, 3_000]);
        // The FIRST attempt landed after the replacement went out: it is the payment.
        assert_eq!(resolve_pending(&p, &[Some(0), None], 3_010), PendingStep::Finalize(0));
        assert_eq!(resolve_pending(&p, &[None, Some(0)], 3_010), PendingStep::Finalize(1));
        assert_eq!(resolve_pending(&p, &[Some(0), Some(9)], 3_010), PendingStep::Finalize(0));
        // The replacement failed while the first is still unaccounted for: the inputs
        // stay reserved and the next attempt spends them again.
        assert_eq!(resolve_pending(&p, &[None, Some(9)], 3_010), PendingStep::Retry);
        assert_eq!(resolve_pending(&p, &[Some(9), None], 3_010), PendingStep::Wait);
        assert_eq!(resolve_pending(&p, &[Some(9), None], 3_000 + PENDING_RETRY_SECS), PendingStep::Retry);
        assert_eq!(resolve_pending(&p, &[Some(9), Some(9)], 3_010), PendingStep::Clear);
        // A lookup list that does not line up decides nothing.
        assert_eq!(resolve_pending(&p, &[Some(9)], 9_999_999), PendingStep::Wait);
        // No attempt was ever signed: nothing to wait for.
        assert_eq!(resolve_pending(&pending(&[]), &[], 5), PendingStep::Clear);
    }

    #[test]
    fn pending_order_is_never_paid_again_and_survives_the_state_file() {
        let mut o = order();
        let q = quote();
        let due = o.observe(2_000, &look(&o, 1_000_000, 1, 1), &q).unwrap();
        o.pending = Some(PendingPayout { zcrypt_atomic: due.zcrypt_atomic, ..pending(&[2_000]) });
        // Payable on Bitcoin, but a payout is in flight: no second one.
        assert_eq!(o.observe(2_020, &look(&o, 1_000_000, 2, 1), &q), None);
        assert!(o.needs_watch(o.expires + 10 * 86_400, 86_400));
        assert!(o.view(1).payout_pending);
        // The record round-trips, and a state file from before these fields still loads.
        let back: Order = serde_json::from_str(&serde_json::to_string(&o).unwrap()).unwrap();
        assert_eq!(back, o);
        let mut old = serde_json::to_value(order()).unwrap();
        for k in ["need_conf", "ontime_sats", "excess_sats", "pending"] {
            old.as_object_mut().unwrap().remove(k);
        }
        let old: Order = serde_json::from_value(old).unwrap();
        assert_eq!((old.pending.clone(), old.need_conf, old.view(2).min_conf), (None, 0, 2));
        // Resolved: paid once, with the hash of the attempt that landed.
        o.mark_paid(due.zcrypt_atomic, 0, o.pending.as_ref().unwrap().attempts[0].txhash.clone());
        assert_eq!((o.status, o.pending.is_none(), o.zcrypt_atomic), (OrderStatus::Paid, true, 400 * ATOMIC));
    }

    #[test]
    fn tx_hash_and_refusal_classification() {
        // SHA-256 of the raw bytes, upper hex, as CometBFT prints it.
        assert_eq!(tx_hash(b""), "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855");
        assert_eq!(tx_hash(b"abc"), "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD");
        // Only a CheckTx refusal with a reason is final; everything else is unknown.
        assert!(broadcast_refused("check_tx: nullifier already spent"));
        assert!(!broadcast_refused("check_tx: "));
        assert!(!broadcast_refused("node error: timed out waiting for tx to be included in a block"));
        assert!(!broadcast_refused("rejected: bad anchor"));
        assert!(!broadcast_refused("http://node: Connection refused"));
    }

    #[test]
    fn view_hides_the_index_and_address() {
        let o = order();
        let v = o.view(1);
        let j = serde_json::to_string(&v).unwrap();
        assert!(!j.contains("btc_index"));
        assert!(!j.contains("zc_address"));
        assert!(j.contains("\"status\":\"waiting\""));
    }

    #[test]
    fn coin_selection_and_stock() {
        let coins = [(5 * ATOMIC, false), (50 * ATOMIC, true), (20 * ATOMIC, false), (ATOMIC, false)];
        assert_eq!(select_inputs(&coins, 24 * ATOMIC, 2), Some(vec![2, 0]));
        assert_eq!(select_inputs(&coins, 20 * ATOMIC, 2), Some(vec![2]));
        assert_eq!(select_inputs(&coins, 26 * ATOMIC, 2), None); // spent coin not usable, 3rd coin not allowed
        assert_eq!(stock(&coins, 2), 25 * ATOMIC - MIN_FEE);
        assert_eq!(stock(&[], 2), 0);
    }

    #[test]
    fn http_head_parses() {
        let (r, len) = parse_http_head("POST /order HTTP/1.1\r\nHost: x\r\nContent-Length: 12\r\n").unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/order");
        assert_eq!(len, 12);
        assert!(parse_http_head("GET noslash HTTP/1.1\r\n").is_err());
        assert!(parse_http_head("POST / HTTP/1.1\r\nContent-Length: 999999999\r\n").is_err());
        let resp = String::from_utf8(http_response(404, "{}")).unwrap();
        assert!(resp.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(resp.ends_with("\r\n\r\n{}"));
    }
}
