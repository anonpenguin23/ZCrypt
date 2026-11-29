//! The foundation's SALE DESK daemon: "send Bitcoin, get ZCRYPT".
//!
//! Serves three routes the wallet's Buy tab talks to, watches Bitcoin for the payments,
//! and pays ZCRYPT from its own shielded coins. See `zcrypt_bridge::sale` for the order
//! model; this file is the plumbing (HTTP, Esplora, ZCrypt node, state file).
//!
//!   GET  /quote            posted price, limits, stock, confirmations, network
//!   POST /order            {"address": "zc1…", "sats": N}  ->  the order (with its BTC address)
//!   GET  /order/<id>       the order's current status
//!
//! Config (env):
//!   SALE_MNEMONIC_FILE   file holding the desk's BIP-39 phrase. ONE phrase gives both sides:
//!                        the ZCrypt account that holds the ZCRYPT stock and the BIP-84
//!                        Bitcoin addresses buyers pay (m/84'/coin'/0'/0/<order index>). Import
//!                        the same phrase into the desktop wallet to spend the Bitcoin.
//!   SALE_PRICE_SATS      satoshis per whole ZCRYPT (0 closes the desk)
//!   SALE_PRICE_FILE      optional: a file with that one number, re-read on every quote, so
//!                        the price changes without a restart (overrides SALE_PRICE_SATS)
//!   SALE_MIN_SATS        smallest order              (default 20000 = 0.0002 BTC)
//!   SALE_MAX_SATS        largest order               (default 100000000 = 1 BTC)
//!   SALE_MIN_CONF        confirmations before paying (default 1; the floor for every order.
//!                        0, pay on first sight, is honoured on regtest only)
//!   SALE_CONF3_SATS      a payment of at least this many sats needs 3 confirmations
//!                        (default 1000000 = 0.01 BTC; 0 switches the tier off)
//!   SALE_CONF6_SATS      a payment of at least this many sats needs 6 confirmations
//!                        (default 10000000 = 0.1 BTC; 0 switches the tier off)
//!                        On regtest both tiers are off: SALE_MIN_CONF alone decides.
//!   SALE_TTL_SECS        how long an unpaid order stays open (default 86400)
//!   SALE_LISTEN          bind address                (default 0.0.0.0:8787)
//!   SALE_STATE           state file                  (default ./zcrypt-sale-state.json)
//!   SALE_POLL_SECS       seconds between passes      (default 20)
//!   ZC_URL               ZCrypt CometBFT RPC         (default http://localhost:36657)
//!   ESPLORA_URL          Esplora REST base           (default https://blockstream.info/api)
//!   ESPLORA_URL_2        optional second, independent Esplora (default empty = one source).
//!                        When set, a payment counts only while BOTH report the same
//!                        confirmed outputs at the address, at the lower confirmation count;
//!                        while they disagree nothing is paid. Must be on the same network.
//!   SALE_BTC_USD_URL     JSON price feed with a "USD" field, polled every 5 minutes so the
//!                        quote carries an implied dollar price
//!                        (default https://mempool.space/api/v1/prices; empty disables)
//!   SALE_BTC_USD         fixed dollars-per-bitcoin instead of a feed (overrides the URL)
//!   BTC_NETWORK          bitcoin|signet|testnet|regtest (default bitcoin)
//!   ZCRYPT_CHAIN_ID      chain id to bind txs to     (default zcrypt-1)
//!
//!   zcrypt_sale --new-phrase <file>   write a fresh 24-word phrase to <file> (0400, refuses to
//!                           overwrite), print its ZCrypt address and Bitcoin xpub, and exit.
//!                           The phrase itself is never printed: read the file once, copy it
//!                           to paper, keep the file as the daemon's secret.
//!   zcrypt_sale --address   print the desk's ZCrypt address (fund it here) and its Bitcoin
//!                           account xpub (watch the sales in any wallet), then exit.
//!
//! Put the daemon behind TLS (a reverse proxy) when it faces the internet; it speaks plain
//! HTTP. The state file holds the desk's coin secrets and is written 0600.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::Network;
use serde::{Deserialize, Serialize};
use zcrypt_bridge::esplora::Esplora;
use zcrypt_bridge::hdwallet::HdWallet;
use zcrypt_bridge::sale::{self, ConfPolicy, Order, OrderStatus, PayoutAttempt, PendingPayout, PendingStep, Quote, SeenUtxo, Settlement};
use zcrypt_bridge::swap;
use zcrypt_bridge::zcrypt::Zcrypt;
use zcrypt_core::emission::MIN_FEE;
use zcrypt_core::keys::{self, Account, Coin};
use zcrypt_core::kem;
use zcrypt_shield::{Blind, SpendSecret, N_IN};

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A coin the desk owns, as persisted. The secrets are what make the coin spendable, so
/// the state file is private (0600); the phrase can rebuild them by rescanning anyway.
#[derive(Clone, Serialize, Deserialize)]
struct CoinRec {
    value: u64,
    blind: Blind,
    spend_secret: SpendSecret,
    asset_id: u64,
    spent: bool,
    /// The change coin of a payout attempt that is not resolved yet: it exists only once
    /// that attempt is in a block, so it is not spendable (and not stock) until then.
    #[serde(default)]
    held: bool,
    /// Not in the commitment tree: a note that named a coin its transaction never created,
    /// or the change of an attempt that never landed. Kept for the record, never spent.
    #[serde(default)]
    dropped: bool,
}

impl CoinRec {
    fn from_coin(c: &Coin) -> Self {
        CoinRec { value: c.value, blind: c.blind, spend_secret: c.spend_secret, asset_id: c.asset_id, spent: false, held: false, dropped: false }
    }
    fn coin(&self) -> Coin {
        Coin { value: self.value, blind: self.blind, spend_secret: self.spend_secret, asset_id: self.asset_id }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    /// Next BIP-84 receive index to hand out.
    next_btc_index: u32,
    /// ZCrypt height scanned up to (inclusive).
    scan_height: i64,
    coins: Vec<CoinRec>,
    orders: Vec<Order>,
}

struct Desk {
    cfg: Config,
    account: Account,
    hd: HdWallet,
    state: State,
    /// Dollars per bitcoin from the feed, and when it was fetched (unix secs).
    btc_usd: (f64, u64),
    /// Whether the recorded coins were checked against the commitment tree this run.
    leaves_checked: bool,
}

struct Config {
    btc_usd_url: String,
    btc_usd_fixed: f64,
    price_sats: u64,
    price_file: Option<PathBuf>,
    min_sats: u64,
    max_sats: u64,
    conf: ConfPolicy,
    ttl_secs: u64,
    state_path: PathBuf,
    network: Network,
}

impl Desk {
    fn price(&self) -> u64 {
        if let Some(p) = &self.cfg.price_file {
            if let Ok(s) = std::fs::read_to_string(p) {
                if let Ok(v) = s.trim().parse::<u64>() {
                    return v;
                }
                eprintln!("[sale] price file {} is not a number; desk closed until it is", p.display());
                return 0;
            }
        }
        self.cfg.price_sats
    }

    /// `(value, unavailable)` per coin. A coin is unavailable when it is spent, held,
    /// dropped, not ZCRYPT, or an input of some order's pending payout.
    fn coin_table(&self) -> Vec<(u64, bool)> {
        let reserved: HashSet<usize> =
            self.state.orders.iter().filter_map(|o| o.pending.as_ref()).flat_map(|p| p.inputs.iter().copied()).collect();
        self.state
            .coins
            .iter()
            .enumerate()
            .map(|(i, c)| (c.value, c.spent || c.held || c.dropped || c.asset_id != zcrypt_shield::ASSET_ZCRYPT || reserved.contains(&i)))
            .collect()
    }

    fn quote(&self) -> Quote {
        Quote {
            price_sats: self.price(),
            min_sats: self.cfg.min_sats,
            max_sats: self.cfg.max_sats,
            stock_atomic: sale::stock(&self.coin_table(), N_IN),
            min_conf: self.cfg.conf.min_conf,
            network: network_name(self.cfg.network).to_string(),
            ttl_secs: self.cfg.ttl_secs,
            btc_usd: if self.cfg.btc_usd_fixed > 0.0 { self.cfg.btc_usd_fixed } else { self.btc_usd.0 },
        }
    }

    /// Refresh the dollar price from the feed when it is older than five minutes. A feed
    /// failure keeps the last value; the quote never blocks on it.
    fn refresh_btc_usd(&mut self) {
        if self.cfg.btc_usd_fixed > 0.0 || self.cfg.btc_usd_url.is_empty() || now() < self.btc_usd.1 + 300 {
            return;
        }
        self.btc_usd.1 = now();
        let agent = ureq::AgentBuilder::new().timeout(Duration::from_secs(10)).build();
        // String errors: ureq::Error is large enough that returning it from the closure
        // trips the Clippy ratchet, and the only consumer is this log line.
        let fetched = agent
            .get(&self.cfg.btc_usd_url)
            .call()
            .map_err(|e| e.to_string())
            .and_then(|r| r.into_json::<serde_json::Value>().map_err(|e| e.to_string()));
        match fetched {
            Ok(v) => match v["USD"].as_f64() {
                Some(p) if p.is_finite() && p > 0.0 => self.btc_usd.0 = p,
                _ => eprintln!("[sale] price feed: no USD field"),
            },
            Err(e) => eprintln!("[sale] price feed: {e}"),
        }
    }

    fn new_order(&mut self, zc_address: &str, sats: u64) -> Result<Order, String> {
        let q = self.quote();
        let addr = sale::validate_order(&q, zc_address, sats)?;
        let idx = self.state.next_btc_index;
        let btc = self.hd.receive_address(idx)?.to_string();
        let id: String = rand::random::<[u8; 16]>().iter().map(|b| format!("{b:02x}")).collect();
        let t = now();
        let o = Order {
            id,
            zc_address: addr.to_bech32(),
            btc_index: idx,
            btc_address: btc,
            sats,
            price_sats: q.price_sats,
            created: t,
            expires: t + self.cfg.ttl_secs,
            status: OrderStatus::Waiting,
            paid_sats: 0,
            confirmations: 0,
            zcrypt_atomic: 0,
            zc_txhash: String::new(),
            need_conf: self.cfg.conf.required(sats),
            ontime_sats: 0,
            excess_sats: 0,
            pending: None,
        };
        self.state.next_btc_index += 1;
        self.state.orders.push(o.clone());
        self.persist()?;
        Ok(o)
    }

    fn persist(&self) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(&self.state).map_err(|e| e.to_string())?;
        let tmp = self.cfg.state_path.with_extension("json.tmp");
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("state write: {e}"))?;
            f.write_all(&json).map_err(|e| format!("state write: {e}"))?;
            f.sync_all().map_err(|e| format!("state sync: {e}"))?;
        }
        std::fs::rename(&tmp, &self.cfg.state_path).map_err(|e| format!("state rename: {e}"))
    }

    /// Check every recorded coin against the commitment tree, once per run: a coin whose
    /// commitment is not a leaf does not exist and is dropped from the stock (and one that
    /// was dropped but is a leaf after all comes back). The node has no single-leaf query,
    /// so this reads the whole leaf list, the same read every payout already makes.
    fn check_coins_on_chain(&mut self, zc: &Zcrypt) -> Result<(), String> {
        if zc.height()? < self.state.scan_height {
            return Err("the node is behind this desk's scan height; coin check postponed".to_string());
        }
        let leaves: HashSet<[u64; 8]> = zc.leaves()?.into_iter().collect();
        let mut changed = false;
        for c in self.state.coins.iter_mut().filter(|c| !c.spent && !c.held) {
            let on_chain = leaves.contains(&c.coin().commitment());
            if on_chain == c.dropped {
                c.dropped = !on_chain;
                changed = true;
                if on_chain {
                    println!("[sale] coin of {} atomic is in the commitment tree after all: restored", c.value);
                } else {
                    eprintln!("[sale] DROPPED a recorded coin of {} atomic: it is not in the commitment tree (a note for a coin that does not exist)", c.value);
                }
            }
        }
        self.leaves_checked = true;
        if changed {
            self.persist()?;
        }
        Ok(())
    }

    /// Scan new ZCrypt blocks for coins paid to the desk (funding from the foundation
    /// wallet, and this desk's own change). Bounded per pass so a long gap catches up in
    /// steps while orders keep being served.
    fn scan(&mut self, zc: &Zcrypt) -> Result<(), String> {
        let tip = zc.height()?;
        let from = self.state.scan_height + 1;
        let to = tip.min(from + 2_000);
        if from > to {
            return Ok(());
        }
        let mut known: HashSet<[u64; 8]> = self.state.coins.iter().map(|c| c.coin().commitment()).collect();
        let mut found = Vec::new();
        for h in from..=to {
            for raw in zc.block_txs(h)? {
                let Some((&tag, body)) = raw.split_first() else { continue };
                let stxs = match tag {
                    0x55 => swap::parse_transfer_payload(body).map(|(g, m)| vec![g, m]).unwrap_or_default(),
                    0x6A => swap::parse_zcrypt_transfer_payload(body).map(|(_, _, s)| vec![s]).unwrap_or_default(),
                    _ => Vec::new(),
                };
                for stx in &stxs {
                    for n in &stx.enc_notes {
                        let Some(ct) = kem::ciphertext_from_bytes(n) else { continue };
                        let Some(coin) = self.account.receive(&ct) else { continue };
                        if coin.value == 0 {
                            continue;
                        }
                        // A note is only a claim. The coin exists when its commitment is
                        // one of the outputs this very transaction added to the tree;
                        // anyone can encrypt a note that names a value under a made-up blind.
                        let com = coin.commitment();
                        if !stx.output_commitments.contains(&com) {
                            eprintln!(
                                "[sale] ignored a note at height {h} claiming {} atomic: its coin is not an output of the transaction",
                                coin.value
                            );
                            continue;
                        }
                        if known.insert(com) {
                            found.push(coin);
                        }
                    }
                }
            }
        }
        for c in &found {
            println!("[sale] received {} ZCRYPT (atomic {})", c.value / zcrypt_core::emission::ATOMIC, c.value);
            self.state.coins.push(CoinRec::from_coin(c));
        }
        self.state.scan_height = to;
        self.persist()
    }

    /// Pay `due` to `order` from the desk's coins. The payout is written to the state file
    /// as PENDING (its tx hash, its inputs, its change coin) before the broadcast, so a
    /// broadcast that times out while the transaction still lands is resolved from the
    /// chain ([`Desk::resolve_pending`]) instead of being paid a second time. An order
    /// that already has a pending payout is re-signed over the SAME inputs.
    fn pay(&mut self, zc: &Zcrypt, order_idx: usize, due: Settlement) -> Result<(), String> {
        let atomic = due.zcrypt_atomic;
        let need = atomic.checked_add(MIN_FEE).ok_or("amount overflow")?;
        let chosen = match &self.state.orders[order_idx].pending {
            Some(p) => p.inputs.clone(),
            None => sale::select_inputs(&self.coin_table(), need, N_IN).ok_or("insufficient stock")?,
        };
        let inputs: Vec<Coin> = chosen.iter().map(|&i| self.state.coins[i].coin()).collect();
        let to = keys::Address::from_bech32(&self.state.orders[order_idx].zc_address).ok_or("bad order address")?;
        let blind = keys::random_blind();
        let out = keys::out_coin(&to, atomic, blind);
        let note = kem::ciphertext_to_bytes(&keys::encrypt_note(&to, atomic, blind));
        let (tx, change) = swap::build_zcrypt_transfer(zc, &inputs, out, note, &self.account, MIN_FEE)?;
        let txhash = sale::tx_hash(&tx);
        let change_idx = (change.value > 0).then(|| {
            self.state.coins.push(CoinRec { held: true, ..CoinRec::from_coin(&change) });
            self.state.coins.len() - 1
        });
        let attempt = PayoutAttempt { txhash: txhash.clone(), change: change_idx, at: now() };
        let order = &mut self.state.orders[order_idx];
        match &mut order.pending {
            Some(p) => p.attempts.push(attempt),
            None => {
                order.pending =
                    Some(PendingPayout { inputs: chosen, zcrypt_atomic: atomic, excess_sats: due.excess_sats, attempts: vec![attempt] })
            }
        }
        if let Err(e) = self.persist() {
            // Not on disk, so not broadcast: a crash right after would forget the payout.
            self.drop_attempt(order_idx, &txhash);
            return Err(e);
        }
        match zc.broadcast(&tx) {
            Ok(_) => self.finalize(order_idx, &txhash),
            Err(e) if sale::broadcast_refused(&e) => {
                // CheckTx said no: the transaction is in no mempool and cannot land.
                self.drop_attempt(order_idx, &txhash);
                self.persist()?;
                Err(e)
            }
            Err(e) => Err(format!("broadcast outcome unknown ({e}); payout {txhash} stays pending until the chain shows what happened")),
        }
    }

    /// Forget one attempt that provably never reached a mempool. Its change coin never
    /// existed; the pending record goes with its last attempt.
    fn drop_attempt(&mut self, order_idx: usize, txhash: &str) {
        let Some(p) = &mut self.state.orders[order_idx].pending else { return };
        let Some(k) = p.attempts.iter().position(|a| a.txhash == txhash) else { return };
        let gone = p.attempts.remove(k);
        if p.attempts.is_empty() {
            self.state.orders[order_idx].pending = None;
        }
        if let Some(c) = gone.change.and_then(|i| self.state.coins.get_mut(i)) {
            c.held = false;
            c.dropped = true;
        }
    }

    /// The attempt `txhash` of the order's pending payout is in a block with code 0: spend
    /// the inputs, release its change coin, drop the change of every other attempt (they
    /// spend the same inputs, so they can no longer land) and mark the order paid.
    fn finalize(&mut self, order_idx: usize, txhash: &str) -> Result<(), String> {
        let Some(p) = self.state.orders[order_idx].pending.clone() else {
            return Err("no pending payout to finalize".to_string());
        };
        for &i in &p.inputs {
            if let Some(c) = self.state.coins.get_mut(i) {
                c.spent = true;
            }
        }
        for a in &p.attempts {
            if let Some(c) = a.change.and_then(|i| self.state.coins.get_mut(i)) {
                c.held = false;
                c.dropped = a.txhash != txhash;
            }
        }
        let order = &mut self.state.orders[order_idx];
        order.mark_paid(p.zcrypt_atomic, p.excess_sats, txhash.to_string());
        if p.excess_sats > 0 {
            eprintln!(
                "[sale] order {}: EXCESS {} sats received at {} and NOT paid for. Settle it by hand.",
                order.id, p.excess_sats, order.btc_address
            );
        }
        self.persist()
    }

    /// Bring an order's pending payout forward: ask the node about every attempt and act
    /// on [`sale::resolve_pending`]. A node that cannot answer decides nothing.
    fn resolve_pending(&mut self, zc: &Zcrypt, order_idx: usize) -> Result<(), String> {
        let Some(p) = self.state.orders[order_idx].pending.clone() else { return Ok(()) };
        let id = self.state.orders[order_idx].id.clone();
        let mut lookups = Vec::with_capacity(p.attempts.len());
        for a in &p.attempts {
            lookups.push(zc.tx_result_code(&a.txhash)?);
        }
        match sale::resolve_pending(&p, &lookups, now()) {
            PendingStep::Wait => Ok(()),
            PendingStep::Finalize(k) => {
                let txhash = p.attempts[k].txhash.clone();
                println!("[sale] order {id}: pending payout {txhash} is in a block; paid");
                self.finalize(order_idx, &txhash)
            }
            PendingStep::Clear => {
                eprintln!("[sale] order {id}: every payout attempt failed at delivery ({lookups:?}); releasing its coins and paying afresh");
                for a in &p.attempts {
                    if let Some(c) = a.change.and_then(|i| self.state.coins.get_mut(i)) {
                        c.held = false;
                        c.dropped = true;
                    }
                }
                self.state.orders[order_idx].pending = None;
                self.persist()
            }
            PendingStep::Retry => {
                eprintln!(
                    "[sale] order {id}: payout not in a block after {} attempt(s); signing a replacement over the same coins",
                    p.attempts.len()
                );
                self.pay(zc, order_idx, Settlement { zcrypt_atomic: p.zcrypt_atomic, excess_sats: p.excess_sats })
            }
        }
    }
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Bitcoin => "bitcoin",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        _ => "testnet",
    }
}

fn parse_network(s: &str) -> Result<Network, String> {
    Ok(match s {
        "bitcoin" | "mainnet" => Network::Bitcoin,
        "signet" => Network::Signet,
        "testnet" | "testnet4" => Network::Testnet,
        "regtest" => Network::Regtest,
        o => return Err(format!("unknown BTC_NETWORK {o}")),
    })
}

/// The unspent outputs at `addr` as one Esplora sees them, with confirmations counted
/// against that same Esplora's tip.
fn seen_utxos(esplora: &Esplora, addr: &str, tip: u64) -> Result<Vec<SeenUtxo>, String> {
    Ok(esplora
        .address_utxos(addr)?
        .into_iter()
        .map(|u| SeenUtxo {
            outpoint: format!("{}:{}", u.txid, u.vout),
            value: u.value,
            confs: match (u.confirmed, u.block_height) {
                (true, Some(h)) if tip >= h => (tip - h + 1).min(u32::MAX as u64) as u32,
                _ => 0,
            },
        })
        .collect())
}

/// One pass: new coins, pending payouts, then every open order. `esplora2` is the optional
/// second Bitcoin source.
fn tick(desk: &Arc<Mutex<Desk>>, zc: &Zcrypt, esplora: &Esplora, esplora2: Option<&Esplora>) {
    desk.lock().unwrap().refresh_btc_usd();
    {
        let mut d = desk.lock().unwrap();
        if !d.leaves_checked {
            if let Err(e) = d.check_coins_on_chain(zc) {
                eprintln!("[sale] coin check: {e}");
            }
        }
    }
    if let Err(e) = desk.lock().unwrap().scan(zc) {
        eprintln!("[sale] scan: {e}");
    }
    // Payouts in flight come first: an order with one is never paid from other coins.
    let pending: Vec<usize> = {
        let d = desk.lock().unwrap();
        d.state.orders.iter().enumerate().filter(|(_, o)| o.pending.is_some()).map(|(i, _)| i).collect()
    };
    for i in pending {
        let mut d = desk.lock().unwrap();
        if let Err(e) = d.resolve_pending(zc, i) {
            eprintln!("[sale] order {}: pending payout: {e}", d.state.orders[i].id);
        }
    }
    let open: Vec<(usize, String)> = {
        let d = desk.lock().unwrap();
        let t = now();
        d.state
            .orders
            .iter()
            .enumerate()
            .filter(|(_, o)| o.needs_watch(t, d.cfg.ttl_secs))
            .map(|(i, o)| (i, o.btc_address.clone()))
            .collect()
    };
    if open.is_empty() {
        return;
    }
    let tip = match esplora.tip_height() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[sale] esplora tip: {e}");
            return;
        }
    };
    let second = match esplora2.map(|e| e.tip_height().map(|t| (e, t))) {
        Some(Ok(x)) => Some(x),
        Some(Err(e)) => {
            // Two sources are configured: without the second nothing can be confirmed.
            eprintln!("[sale] second esplora tip: {e}");
            return;
        }
        None => None,
    };
    for (i, addr) in open {
        let seen = seen_utxos(esplora, &addr, tip).and_then(|a| match second {
            Some((e2, tip2)) => seen_utxos(e2, &addr, tip2).map(|b| (a, Some(b))),
            None => Ok((a, None)),
        });
        let (a, b) = match seen {
            Ok(x) => x,
            Err(e) => {
                eprintln!("[sale] esplora {addr}: {e}");
                continue;
            }
        };
        let (utxos, agree) = sale::merge_sources(&a, b.as_deref());
        let mut d = desk.lock().unwrap();
        let id = d.state.orders[i].id.clone();
        if !agree {
            eprintln!("[sale] order {id}: the two Bitcoin sources DISAGREE about {addr}; nothing is paid until they agree");
        }
        let pay = sale::tally(&utxos, d.state.orders[i].sats, &d.cfg.conf);
        let quote = d.quote();
        let due = d.state.orders[i].observe(now(), &pay, &quote);
        if let Err(e) = d.persist() {
            eprintln!("[sale] persist: {e}");
        }
        if let Some(due) = due {
            println!(
                "[sale] order {id}: {} of {} sats confirmed ({}/{}); paying {} atomic ZCRYPT, {} sats excess",
                pay.ready_sats, pay.total_sats, pay.confirmations, pay.need_conf, due.zcrypt_atomic, due.excess_sats
            );
            match d.pay(zc, i, due) {
                Ok(()) => println!("[sale] order {id}: paid, tx {}", d.state.orders[i].zc_txhash),
                Err(e) => eprintln!("[sale] order {id}: payout not completed, will retry: {e}"),
            }
        }
    }
}

fn handle(mut stream: TcpStream, desk: &Arc<Mutex<Desk>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p + 4;
        }
        if buf.len() > 16 * 1024 {
            return;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let (mut req, len) = match sale::parse_http_head(&head) {
        Ok(x) => x,
        Err(e) => {
            let _ = stream.write_all(&sale::http_response(400, &format!("{{\"error\":\"{e}\"}}")));
            return;
        }
    };
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    req.body = body;

    let (status, out) = route(&req, desk);
    let _ = stream.write_all(&sale::http_response(status, &out));
}

fn route(req: &sale::HttpRequest, desk: &Arc<Mutex<Desk>>) -> (u16, String) {
    let path = req.path.split('?').next().unwrap_or("/");
    match (req.method.as_str(), path) {
        ("OPTIONS", _) => (200, "{}".into()),
        ("GET", "/quote") => (200, serde_json::to_string(&desk.lock().unwrap().quote()).unwrap()),
        ("POST", "/order") => {
            let v: serde_json::Value = match serde_json::from_slice(&req.body) {
                Ok(v) => v,
                Err(_) => return (400, "{\"error\":\"body must be JSON\"}".into()),
            };
            let address = v["address"].as_str().unwrap_or("");
            let sats = v["sats"].as_u64().unwrap_or(0);
            let mut d = desk.lock().unwrap();
            match d.new_order(address, sats) {
                Ok(o) => {
                    println!("[sale] order {}: {} sats, pay to {}", o.id, sats, o.btc_address);
                    let mc = d.cfg.conf.min_conf;
                    (200, serde_json::to_string(&o.view(mc)).unwrap())
                }
                Err(e) => (400, serde_json::json!({ "error": e }).to_string()),
            }
        }
        ("GET", p) if p.starts_with("/order/") => {
            let id = &p["/order/".len()..];
            let d = desk.lock().unwrap();
            match d.state.orders.iter().find(|o| o.id == id) {
                Some(o) => (200, serde_json::to_string(&o.view(d.cfg.conf.min_conf)).unwrap()),
                None => (404, "{\"error\":\"no such order\"}".into()),
            }
        }
        ("GET", _) | ("POST", _) => (404, "{\"error\":\"not found\"}".into()),
        _ => (405, "{\"error\":\"method not allowed\"}".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let network = parse_network(&env("BTC_NETWORK", "bitcoin")).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2)
    });
    if let Some(i) = args.iter().position(|a| a == "--new-phrase") {
        let Some(out) = args.get(i + 1) else {
            eprintln!("usage: zcrypt_sale --new-phrase <file>");
            std::process::exit(2)
        };
        let phrase = zeroize::Zeroizing::new(keys::generate_mnemonic());
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(out)
                .unwrap_or_else(|e| {
                    eprintln!("cannot create {out}: {e} (an existing file is never overwritten)");
                    std::process::exit(2)
                });
            writeln!(f, "{}", phrase.as_str()).expect("write phrase");
        }
        let account = Account::from_mnemonic(&phrase, "").expect("fresh phrase is valid");
        let hd = HdWallet::from_mnemonic(&phrase, "", network).expect("fresh phrase is valid");
        println!("Phrase written to {out} (24 words, mode 0400). Copy it to paper now; it is the desk's only key.");
        println!("ZCrypt address (send the ZCRYPT stock here):\n{}", account.normal_address().to_bech32());
        println!("Bitcoin account xpub (BIP-84, buyers pay m/84'/coin'/0'/0/<n>):\n{}", hd.account_xpub());
        return;
    }
    let phrase_path = env("SALE_MNEMONIC_FILE", "");
    if phrase_path.is_empty() {
        eprintln!("SALE_MNEMONIC_FILE is required (the desk's BIP-39 phrase)");
        std::process::exit(2);
    }
    let phrase = zeroize::Zeroizing::new(std::fs::read_to_string(&phrase_path).unwrap_or_else(|e| {
        eprintln!("read {phrase_path}: {e}");
        std::process::exit(2)
    }));
    let account = Account::from_mnemonic(phrase.trim(), "").unwrap_or_else(|| {
        eprintln!("the phrase in {phrase_path} is not a valid BIP-39 mnemonic");
        std::process::exit(2)
    });
    let hd = HdWallet::from_mnemonic(phrase.trim(), "", network).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(2)
    });
    drop(phrase);

    if args.iter().any(|a| a == "--address") {
        println!("ZCrypt address (send the ZCRYPT stock here):\n{}", account.normal_address().to_bech32());
        println!("Bitcoin account xpub (BIP-84, buyers pay m/84'/coin'/0'/0/<n>):\n{}", hd.account_xpub());
        return;
    }

    let cfg = Config {
        btc_usd_url: env("SALE_BTC_USD_URL", "https://mempool.space/api/v1/prices"),
        btc_usd_fixed: env("SALE_BTC_USD", "0").parse().unwrap_or(0.0),
        price_sats: env("SALE_PRICE_SATS", "0").parse().unwrap_or(0),
        price_file: std::env::var("SALE_PRICE_FILE").ok().filter(|s| !s.is_empty()).map(PathBuf::from),
        min_sats: env("SALE_MIN_SATS", "20000").parse().unwrap_or(20_000),
        max_sats: env("SALE_MAX_SATS", "100000000").parse().unwrap_or(100_000_000),
        // Off regtest a payment needs at least one confirmation before the payout, and
        // more as it gets larger. Regtest keeps the one flat number it is given.
        conf: {
            let c: u32 = env("SALE_MIN_CONF", "1").parse().unwrap_or(1);
            if network == bitcoin::Network::Regtest {
                ConfPolicy::flat(c)
            } else {
                ConfPolicy {
                    min_conf: c.max(1),
                    conf3_sats: env("SALE_CONF3_SATS", "1000000").parse().unwrap_or(1_000_000),
                    conf6_sats: env("SALE_CONF6_SATS", "10000000").parse().unwrap_or(10_000_000),
                }
            }
        },
        ttl_secs: env("SALE_TTL_SECS", "86400").parse().unwrap_or(86_400),
        state_path: PathBuf::from(env("SALE_STATE", "./zcrypt-sale-state.json")),
        network,
    };
    let state: State = match std::fs::read(&cfg.state_path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            eprintln!("state file {} is corrupt: {e}", cfg.state_path.display());
            std::process::exit(2)
        }),
        // Only a file that does not exist yet is a first run. Any other read failure
        // (permissions, a moved volume, an I/O error) stops the desk, so it never restarts
        // its address index over existing orders.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!(
                "[sale] no state file at {}: starting a NEW desk at address index 0. If this desk has sold before, stop now and restore the file.",
                cfg.state_path.display()
            );
            State::default()
        }
        Err(e) => {
            eprintln!("state file {} cannot be read: {e}", cfg.state_path.display());
            std::process::exit(2)
        }
    };
    let listen = env("SALE_LISTEN", "0.0.0.0:8787");
    let poll = Duration::from_secs(env("SALE_POLL_SECS", "20").parse().unwrap_or(20));
    let zc = Zcrypt::new(&env("ZC_URL", "http://localhost:36657"));
    let esplora = Esplora::new(&env("ESPLORA_URL", "https://blockstream.info/api"));
    let esplora2_url = env("ESPLORA_URL_2", "").trim().to_string();
    let esplora2 = (!esplora2_url.is_empty()).then(|| Esplora::new(&esplora2_url));

    let desk = Arc::new(Mutex::new(Desk { cfg, account, hd, state, btc_usd: (0.0, 0), leaves_checked: false }));
    desk.lock().unwrap().refresh_btc_usd();
    {
        let d = desk.lock().unwrap();
        let q = d.quote();
        println!("[sale] desk address {}", d.account.normal_address().to_bech32());
        println!(
            "[sale] price {} sats/ZCRYPT (BTC at ${:.0}), stock {} ZCRYPT, {} coin(s), {} order(s), min_conf {}, network {}",
            q.price_sats,
            q.btc_usd,
            q.stock_atomic / zcrypt_core::emission::ATOMIC,
            d.state.coins.iter().filter(|c| !c.spent && !c.dropped).count(),
            d.state.orders.len(),
            q.min_conf,
            q.network
        );
        if q.price_sats == 0 {
            println!("[sale] price is 0: the desk is CLOSED until SALE_PRICE_SATS or the price file is set");
        }
        println!(
            "[sale] confirmations: {} (3 from {} sats, 6 from {} sats; 0 = tier off), Bitcoin sources: {}",
            d.cfg.conf.min_conf,
            d.cfg.conf.conf3_sats,
            d.cfg.conf.conf6_sats,
            if esplora2.is_some() { "two, both must agree" } else { "one" }
        );
        for o in d.state.orders.iter().filter(|o| o.excess_sats > 0) {
            eprintln!("[sale] order {}: EXCESS {} sats at {} was not paid for. Settle it by hand.", o.id, o.excess_sats, o.btc_address);
        }
        for o in d.state.orders.iter().filter(|o| o.pending.is_some()) {
            println!("[sale] order {}: a payout is pending and will be resolved from the chain", o.id);
        }
    }

    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| {
        eprintln!("bind {listen}: {e}");
        std::process::exit(2)
    });
    println!("[sale] listening on {listen}");
    let d2 = desk.clone();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let d = d2.clone();
            std::thread::spawn(move || handle(s, &d));
        }
    });

    loop {
        tick(&desk, &zc, &esplora, esplora2.as_ref());
        std::thread::sleep(poll);
    }
}
