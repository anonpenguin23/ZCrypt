//! The token bridge sidecar: one of the independent signers between tokens on Ethereum
//! (USDT first) and their coins on ZCrypt. Run three, by three different operators; any two
//! of them act. One sidecar serves every token the vault carries.
//!
//! In: a recipient registers and gets an ordinary Ethereum address. A carried token sent
//! there is seen once its block is final, checked against this sidecar's own Ethereum nodes,
//! and minted as one coin of the token's asset to that recipient. The token is then swept
//! into the vault.
//!
//! Out: the owner of a burn lock names an Ethereum address, signed by the key the lock
//! committed to. The sidecars lock the tokens in the vault under the same hashlock.
//! Collecting them reveals the secret, and the secret burns the coins.
//!
//! Which tokens are carried, the asset each one backs, its limits, minimum and fees are read
//! from the vault. A new token needs no setting here: once two signers enable it on the
//! vault, this sidecar checks it and starts serving it.
//!
//! Every decision is made in `zcrypt_bridge::usdt`; this file is configuration, storage,
//! the HTTP endpoints and the loop. See `impl/bridge/USDT.md` for how to run it.
//!
//! Environment (all required unless a default is shown):
//!   ZC_URL                    a ZCrypt node RPC this operator runs
//!   ETH_URL                   an Ethereum node RPC this operator runs. https, unless it is on
//!                             this machine (USDT_ALLOW_PLAIN_HTTP_ETH=1 for a node of the
//!                             operator's own on a private network).
//!   ETH_WITNESS_URLS          more Ethereum RPCs, comma separated; all must agree. At least
//!                             one that is not ETH_URL is required unless ETH_URL is on this
//!                             machine (USDT_ALLOW_NO_WITNESS=1 for a rehearsal with one view, or
//!                             for two sidecars on two different nodes that both sign everything).
//!   ETH_CHAIN_ID              1 for mainnet
//!   USDT_FACTORY, USDT_VAULT  the bridge contracts
//!   USDT_MINT_SEED_FILE       this sidecar's mint seed, 64 hex. Its mint key for each asset
//!                             is derived from it; the other sidecars' keys are asked of them
//!                             and accepted only if together they are the asset's key set.
//!   USDT_MINT_THRESHOLD       how many sidecars sign a mint (default 2)
//!   USDT_KEYSET_DIR           default <folder of the state>/keysets. A coin whose key set
//!                             holds a key no running sidecar has (a spare kept offline) is
//!                             learned from a file here: `{"threshold": 2, "pubkeys": [hex…]}`,
//!                             any name ending in .json. A file is used only when it is the
//!                             set the coin is registered with on ZCrypt.
//!   USDT_VAULT_KEY_FILE       this sidecar's vault signing key, 64 hex
//!   USDT_RELAYER_KEY_FILE     an Ethereum key with a little ETH: it pays for sweeps and payouts
//!   USDT_GAS_PHRASE_FILE      a ZCrypt wallet phrase holding a little ZCRYPT: it pays mint fees
//!   USDT_PEERS                the other sidecars' URLs, comma separated
//!   USDT_LISTEN               default 0.0.0.0:8790
//!   USDT_STATE                default ./usdt-sidecar-state.json
//!   USDT_HALT_FILE            default <state>.halt; while it exists this sidecar signs nothing.
//!                             <that name>.<token address, hex> halts one token only.
//!   USDT_PAYOUT_WINDOW_SECS (21600), USDT_MIN_CLAIM_WINDOW_SECS (3600), USDT_SETTLE_MARGIN_SECS (43200)
//!   USDT_MINT_TIMEOUT_BLOCKS (259200), USDT_TAKEOVER_SECS (90), USDT_POLL_SECS (5)
//!   USDT_ETH_START_BLOCK      first Ethereum block to scan on a fresh state (default: now)
//!   USDT_LOG_CHUNK (500)      Ethereum blocks per log query
//!   USDT_ZC_MAX_LAG_SECS (60) the oldest latest block the ZCrypt node may report; while it is
//!                             older, or the node says it is catching up, nothing is signed
//!   USDT_ETH_CLOCK_CHECK      1 also holds the ZCrypt node's latest block against final
//!                             Ethereum time, 0 does not. Default 1, and 0 when ETH_URL is on
//!                             this machine (a rehearsal chain keeps no real time).
//!   USDT_CLAIM_SEARCH_BLOCKS (60000)  how far back a collected payout's secret is looked for
//!                             when this sidecar never saw the payout locked
//!   USDT_VAULT_RULES          the vault rules contract (address) the operator has read and
//!                             accepts. Not needed on a first start. After an upgrade the
//!                             sidecar halts until it is given the new address: here and a
//!                             restart, or written into the file below while it runs.
//!   USDT_VAULT_RULES_CODE     the same for a change of the code at an unchanged rules address
//!   USDT_RULES_ACK_FILE       default <state>.rules-ack: holds the rules address (or, for a
//!                             change of code alone, the code hash) the operator accepts
//!   USDT_MAX_REGISTRATIONS (100000), USDT_REGISTER_PER_WINDOW (2000) new deposit addresses per
//!   USDT_REGISTER_WINDOW_SECS (3600), USDT_REGISTRATION_TTL_SECS (2592000): an address nobody
//!                             paid to and no wallet asked for in that long is dropped
//!   USDT_REGISTRATIONS        default <state>.registrations: the watched addresses, append-only

use bitcoin::secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zcrypt_bridge::sale::http_response;
use zcrypt_bridge::swap;
use zcrypt_bridge::usdt::*;
use zcrypt_bridge::zcrypt::Zcrypt;
use zcrypt_core::htlc_shield::{escrow_id, EscrowKind};
use zcrypt_core::keys::{Account, Address, Coin};
use zcrypt_core::mint_auth::{encode_auth, MintKeySet, SignerSig};
use zcrypt_core::nullifier::htlc_hashlock;
use zcrypt_shield::{Blind, SpendSecret};

/// An environment variable; set but empty counts as not set (compose passes those).
fn var(k: &str) -> Option<String> {
    std::env::var(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn env(k: &str, d: &str) -> String {
    var(k).unwrap_or_else(|| d.to_string())
}

fn need(k: &str) -> String {
    var(k).unwrap_or_else(|| die(&format!("{k} is not set")))
}

fn num(k: &str, d: u64) -> u64 {
    match var(k) {
        Some(v) => v.parse().unwrap_or_else(|_| die(&format!("{k} is not a number"))),
        None => d,
    }
}

fn die(msg: &str) -> ! {
    eprintln!("usdt_sidecar: {msg}");
    std::process::exit(2)
}

/// A switch: set to 1, true or yes.
fn flag(k: &str) -> bool {
    var(k).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn secret_hex(k: &str) -> [u8; 32] {
    let path = need(k);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| die(&format!("{k}: cannot read {path}: {e}")));
    hex::decode(raw.trim().trim_start_matches("0x")).ok().and_then(|b| b.try_into().ok()).unwrap_or_else(|| die(&format!("{k}: {path} must hold 64 hex characters")))
}

fn h32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s.trim_start_matches("0x")).ok()?.try_into().ok()
}

#[derive(Clone, Serialize, Deserialize)]
struct CoinRec {
    value: u64,
    blind: Blind,
    spend_secret: SpendSecret,
    spent: bool,
}

impl CoinRec {
    fn coin(&self) -> Coin {
        Coin { value: self.value, blind: self.blind, spend_secret: self.spend_secret, asset_id: zcrypt_shield::ASSET_ZCRYPT }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct DepositRec {
    tx: String,
    log_index: u64,
    /// The token contract, hex.
    token: String,
    to: String,
    /// What arrived, in the token's own units.
    raw: String,
    /// The coin it mints, in units of the asset.
    credit: u64,
    block: u64,
    first_seen: u64,
    /// "seen", then "minted". A deposit that cannot be minted stays "seen" with `note` set.
    status: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    swept: bool,
    /// When this sidecar saw it minted (unix seconds). The turn to sweep is counted from here.
    #[serde(default)]
    minted_at: u64,
    /// Not found by this sidecar's own scan: verified when another sidecar asked for a
    /// signature, or when the books needed it. It is minted, swept and counted like any other.
    #[serde(default)]
    cosigned: bool,
}

impl DepositRec {
    fn seen(d: &Deposit) -> Self {
        DepositRec {
            tx: hex::encode(d.id.tx),
            log_index: d.id.log_index,
            token: hex::encode(d.token),
            to: hex::encode(d.to),
            raw: d.value.to_string(),
            credit: d.credit,
            block: d.block,
            first_seen: now(),
            status: "seen".into(),
            note: String::new(),
            swept: false,
            minted_at: 0,
            cosigned: false,
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct RedeemRec {
    to: String,
    auth: String,
    requested: u64,
    /// "requested", "locked", "paid", "burned", "cancelled" or "refused". "paid" is collected
    /// on Ethereum and not burned yet: it is retried until it is "burned". "lost" is a payout
    /// whose burn escrow timed out first: the bridge is short by it.
    status: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    expiry: u64,
    /// The token paid out, hex, and how much of it in its own units.
    #[serde(default)]
    token: String,
    #[serde(default)]
    amount: String,
    #[serde(default)]
    preimage: String,
    /// When a wallet handed this sidecar the secret (unix seconds). The turn to collect the
    /// payout is counted from here.
    #[serde(default)]
    preimage_at: u64,
    /// An Ethereum block in which the payout was not collected yet (the block it was locked
    /// in, or one in which it still read locked). Its claim event is searched from here.
    #[serde(default)]
    seen_block: u64,
    /// About when the burn escrow times out (unix seconds), as last worked out.
    #[serde(default)]
    burn_by: u64,
    /// Since when the burn of a collected payout has been failing, or 0.
    #[serde(default)]
    burn_failing_since: u64,
}

impl RedeemRec {
    fn new(status: &str) -> Self {
        RedeemRec { requested: now(), status: status.into(), ..Default::default() }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    /// Where registrations used to be kept. Read once and moved to the registrations file.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    registrations: BTreeMap<String, String>,
    /// Ethereum block scanned for deposits, inclusive.
    eth_block: u64,
    /// Ethereum block the vault's events were read from last time.
    vault_block: u64,
    /// ZCrypt height scanned for this sidecar's gas coins, inclusive.
    zc_height: i64,
    gas: Vec<CoinRec>,
    /// "<tx>:<log index>" -> deposit.
    deposits: BTreeMap<String, DepositRec>,
    /// Burn escrow id (hex) -> redeem.
    redeems: BTreeMap<String, RedeemRec>,
    /// Asset id -> the public keys (hex) of the key set that mints it, once verified.
    #[serde(default)]
    keysets: BTreeMap<String, Vec<String>>,
    /// The vault rules contract (hex) this sidecar accepts, and the hash of its code.
    #[serde(default)]
    vault_rules: String,
    #[serde(default)]
    vault_rules_code: String,
}

/// One watched deposit address.
struct Reg {
    /// The recipient's ZCrypt address (bech32).
    recipient: String,
    /// When a wallet last asked for it.
    seen: u64,
}

/// The deposit addresses this sidecar watches, by address (hex). They are kept apart from
/// the rest of the state, in a file that is only appended to: a registration costs one short
/// write however many addresses there are, and never holds the lock the burn thread needs.
#[derive(Default)]
struct Regs {
    list: HashMap<String, Reg>,
    file: Option<std::fs::File>,
    /// When each of the latest new registrations was made.
    recent: VecDeque<u64>,
    /// Lines in the file that a later line or an expiry has made useless.
    stale_lines: usize,
}

impl Regs {
    fn line(addr: &str, r: &Reg) -> String {
        format!("{}\n", json!({ "a": addr, "r": r.recipient, "t": r.seen }))
    }

    /// Read the file: one registration per line, a later line for the same address wins.
    fn load(path: &std::path::Path) -> Regs {
        let mut regs = Regs::default();
        let raw = match std::fs::read_to_string(path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return regs,
            Err(e) => die(&format!("registrations file {} is unreadable: {e}", path.display())),
        };
        for l in raw.lines().filter(|l| !l.trim().is_empty()) {
            // A last line cut short by a crash is dropped; the wallet registers again.
            let Ok(v) = serde_json::from_str::<Value>(l) else { continue };
            let (Some(a), Some(r)) = (v["a"].as_str(), v["r"].as_str()) else { continue };
            if regs.list.insert(a.to_string(), Reg { recipient: r.to_string(), seen: v["t"].as_u64().unwrap_or(0) }).is_some() {
                regs.stale_lines += 1;
            }
        }
        regs
    }

    fn append(&mut self, addr: &str) {
        let (Some(f), Some(r)) = (self.file.as_mut(), self.list.get(addr)) else { return };
        if let Err(e) = f.write_all(Self::line(addr, r).as_bytes()).and_then(|_| f.sync_data()) {
            eprintln!("[usdt] cannot save a registration: {e}");
        }
    }

    /// Write the file afresh with one line per address, and keep it open for appending.
    fn compact(&mut self, path: &std::path::Path) {
        let tmp = path.with_extension("tmp");
        let write = || -> std::io::Result<std::fs::File> {
            let mut o = std::fs::OpenOptions::new();
            o.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = std::io::BufWriter::new(o.open(&tmp)?);
            for (a, r) in &self.list {
                f.write_all(Self::line(a, r).as_bytes())?;
            }
            f.into_inner().map_err(|e| e.into_error())?.sync_all()?;
            std::fs::rename(&tmp, path)?;
            std::fs::OpenOptions::new().append(true).open(path)
        };
        match write() {
            Ok(f) => {
                self.file = Some(f);
                self.stale_lines = 0;
            }
            Err(e) => eprintln!("[usdt] cannot save registrations: {e}"),
        }
    }
}

struct Settings {
    peers: Vec<String>,
    state_path: PathBuf,
    halt_path: PathBuf,
    payout_window: u64,
    takeover_secs: u64,
    /// The same wait for an Ethereum transaction (a lock, a payout, a sweep, a release). It
    /// is longer, so the first sidecar's transaction is mined before the next one's turn.
    eth_takeover_secs: u64,
    log_chunk: u64,
    reserve: EthAddress,
    claim_search_blocks: u64,
    /// Registrations: the file, the most at once, the most new ones per window, and how
    /// long one that never saw a deposit is kept after a wallet last asked for it.
    reg_path: PathBuf,
    reg_max: u64,
    reg_per_window: u64,
    reg_window_secs: u64,
    reg_ttl_secs: u64,
    /// What the operator has acknowledged: the vault rules address, and the code hash there.
    /// From the environment, and from a file that is read while the sidecar runs.
    rules_ack: Option<EthAddress>,
    rules_code_ack: Option<[u8; 32]>,
    rules_ack_path: PathBuf,
    /// Key sets given as files, for a coin whose set the running sidecars cannot assemble.
    keyset_dir: PathBuf,
}

/// Why nothing is signed because of the rules the vault runs, while that is so.
type RulesHalt = Arc<Mutex<Option<String>>>;

/// What this sidecar found when it checked each carried token: `Ok` to serve it, or why not.
type Vetted = Arc<Mutex<HashMap<EthAddress, Result<(), String>>>>;

fn halt_reason(path: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| if s.trim().is_empty() { "halted by the operator".to_string() } else { s.trim().to_string() })
}

fn token_halt_path(halt_path: &std::path::Path, token: &EthAddress) -> PathBuf {
    PathBuf::from(format!("{}.{}", halt_path.display(), hex::encode(token)))
}

/// Why nothing may be signed for `token` now: a halt of everything, vault rules nobody has
/// acknowledged, a halt of this token, or a token this sidecar has not been able to check.
fn refusal(halt_path: &std::path::Path, rules: &RulesHalt, vetted: &Vetted, token: &EthAddress) -> Option<String> {
    if let Some(why) = halt_reason(halt_path).or_else(|| rules.lock().unwrap().clone()).or_else(|| halt_reason(&token_halt_path(halt_path, token))) {
        return Some(format!("halted: {why}"));
    }
    match vetted.lock().unwrap().get(token) {
        Some(Ok(())) => None,
        Some(Err(e)) => Some(format!("this sidecar does not serve that token: {e}")),
        None => Some("this sidecar has not checked that token yet".into()),
    }
}

struct App {
    side: Sidecar,
    state: Mutex<State>,
    set: Settings,
    zc: Zcrypt,
    /// How many sidecars sign a mint.
    threshold: u32,
    /// This sidecar's place among the vault's signers and how many there are: who goes first.
    place: u64,
    signers: u64,
    gas: Account,
    relayer: SecretKey,
    /// Per token: ticks in a row on which the coins outnumbered the tokens behind them.
    short_ticks: Mutex<HashMap<EthAddress, u32>>,
    vetted: Vetted,
    /// When this sidecar first saw each payout past its expiry (for taking turns to cancel).
    expired_seen: Mutex<std::collections::HashMap<String, u64>>,
    /// When this sidecar first found each payout ready to be locked, by escrow id.
    lock_ready: Mutex<std::collections::HashMap<String, u64>>,
    /// The watched deposit addresses. Never taken while `state` is held.
    regs: Mutex<Regs>,
    /// When registrations are next looked through for ones to drop.
    reg_sweep_at: Mutex<u64>,
    rules_halt: RulesHalt,
    /// One burn pass at a time: the burn thread and the main loop both make them.
    burning: Mutex<()>,
    /// When a failing burn was last reported, per redeem.
    burn_logged: Mutex<HashMap<String, u64>>,
}

impl App {
    fn persist(&self, st: &State) {
        let tmp = self.set.state_path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            let mut o = std::fs::OpenOptions::new();
            o.create(true).write(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            let mut f = o.open(&tmp)?;
            f.write_all(&serde_json::to_vec(st).unwrap())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.set.state_path)
        };
        if let Err(e) = write() {
            eprintln!("[usdt] cannot save state: {e}");
        }
    }

    fn halted(&self) -> Option<String> {
        halt_reason(&self.set.halt_path).or_else(|| self.rules_halt.lock().unwrap().clone())
    }

    /// Compare the rules contract the vault runs with the one this sidecar accepts. The
    /// vault's admin can replace its rules at once, and new rules can change what a deposit
    /// or a payout means. So on any change nothing is minted and nothing is paid out, for
    /// any token, until an operator has read the new rules and named them
    /// (`USDT_VAULT_RULES`). Returns why nothing is signed, if so. Burning goes on.
    fn check_rules(&self) -> Option<String> {
        let verdict = match self.side.vault_rules() {
            // Not knowing is not signing: it clears by itself when the nodes answer again.
            Err(e) => Some(format!("the rules the vault runs could not be read: {e}")),
            Ok((rules, code)) => {
                let (rules_hex, code_hex) = (hex::encode(rules), hex::encode(code));
                // What the operator has written down since this sidecar started, if anything.
                let noted = std::fs::read_to_string(&self.set.rules_ack_path).unwrap_or_default();
                let (noted_rules, noted_code) = (parse_eth_address(&noted).ok(), h32(noted.trim()));
                let mut st = self.state.lock().unwrap();
                let first = st.vault_rules.is_empty();
                let same_address = st.vault_rules == rules_hex;
                let rules_acked = self.set.rules_ack == Some(rules) || noted_rules == Some(rules);
                let code_acked = self.set.rules_code_ack == Some(code) || noted_code == Some(code);
                if same_address && st.vault_rules_code == code_hex {
                    None
                } else if (!same_address && (rules_acked || (first && self.set.rules_ack.is_none()))) || (same_address && code_acked) {
                    println!("[usdt] vault rules accepted: 0x{rules_hex} (code hash {code_hex})");
                    st.vault_rules = rules_hex;
                    st.vault_rules_code = code_hex;
                    self.persist(&st);
                    None
                } else if first {
                    Some(format!("USDT_VAULT_RULES names 0x{} but the vault runs 0x{rules_hex}", self.set.rules_ack.map(hex::encode).unwrap_or_default()))
                } else if same_address {
                    Some(format!(
                        "THE CODE OF THE VAULT'S RULES CHANGED at 0x{rules_hex} (code hash {} before, {code_hex} now). Nothing is minted or paid out until an operator writes {code_hex} into {} (or restarts this sidecar with USDT_VAULT_RULES_CODE={code_hex})",
                        st.vault_rules_code,
                        self.set.rules_ack_path.display()
                    ))
                } else {
                    Some(format!(
                        "THE VAULT'S RULES CHANGED: it ran 0x{} and now runs 0x{rules_hex}. Nothing is minted or paid out until an operator has read the new rules and writes 0x{rules_hex} into {} (or restarts this sidecar with USDT_VAULT_RULES=0x{rules_hex})",
                        st.vault_rules,
                        self.set.rules_ack_path.display()
                    ))
                }
            }
        };
        *self.rules_halt.lock().unwrap() = verdict.clone();
        verdict
    }

    /// The deposit addresses (hex) that have ever received a deposit this sidecar knows of.
    fn funded(&self) -> HashSet<String> {
        self.state.lock().unwrap().deposits.values().map(|d| d.to.clone()).collect()
    }

    /// Watch `recipient`'s deposit address. A registration is free to make, so new ones are
    /// limited: so many at once and so many per window. `proven` is one that comes with a
    /// deposit this sidecar has verified, which no limit applies to. `Err` is the HTTP
    /// status and the reason.
    fn register(&self, recipient: &Address, proven: bool) -> Result<EthAddress, (u16, String)> {
        let a = self.side.deposit_address(recipient);
        let key = hex::encode(a);
        let t = now();
        let mut g = self.regs.lock().unwrap();
        if let Some(r) = g.list.get_mut(&key) {
            // Asked for again: it stays watched. That is written down at most once a day.
            if t > r.seen + 86_400 {
                r.seen = t;
                g.stale_lines += 1;
                g.append(&key);
            }
            return Ok(a);
        }
        if !proven {
            let since = t.saturating_sub(self.set.reg_window_secs);
            while g.recent.front().is_some_and(|x| *x < since) {
                g.recent.pop_front();
            }
            if g.recent.len() as u64 >= self.set.reg_per_window {
                return Err((429, "too many new deposit addresses are being registered right now; try again later".into()));
            }
            if g.list.len() as u64 >= self.set.reg_max {
                return Err((503, "this sidecar is watching as many deposit addresses as it can; try again later".into()));
            }
            g.recent.push_back(t);
        }
        self.side.register(recipient);
        g.list.insert(key.clone(), Reg { recipient: recipient.to_bech32(), seen: t });
        g.append(&key);
        Ok(a)
    }

    /// Stop watching addresses nobody ever paid to and no wallet has asked for in a long
    /// time. A wallet registers its address again every time it shows it.
    fn expire_registrations(&self) {
        {
            let mut next = self.reg_sweep_at.lock().unwrap();
            if now() < *next {
                return;
            }
            *next = now() + 3_600;
        }
        let mut g = self.regs.lock().unwrap();
        let funded = self.funded();
        let t = now();
        let old: Vec<String> = g.list.iter().filter(|(a, r)| r.seen + self.set.reg_ttl_secs < t && !funded.contains(*a)).map(|(a, _)| a.clone()).collect();
        for a in &old {
            g.list.remove(a);
            if let Ok(addr) = parse_eth_address(a) {
                self.side.forget(&addr);
            }
        }
        if !old.is_empty() {
            println!("[usdt] {} deposit addresses that were never paid to are no longer watched", old.len());
        }
        if !old.is_empty() || g.stale_lines > 1_000 {
            g.compact(&self.set.reg_path);
        }
    }

    /// Stop signing for one token. The other tokens carry on.
    fn halt_token(&self, token: &EthAddress, why: &str) {
        eprintln!("[usdt] HALT of token 0x{}: {why}", hex::encode(token));
        let _ = std::fs::write(token_halt_path(&self.set.halt_path, token), why);
    }

    /// Check every carried token this sidecar has not checked yet: its asset must be minted
    /// by this sidecar's key set, and the vault's unit must be exactly the difference between
    /// the token's decimals and the asset's. A token that fails is not served; the check is
    /// repeated, since the asset may be registered after the token is enabled.
    fn vet_tokens(&self) {
        let tokens = match self.side.refresh_tokens() {
            Ok(t) => t,
            Err(e) => return eprintln!("[usdt] token list: {e}"),
        };
        for t in tokens {
            if matches!(self.vetted.lock().unwrap().get(&t.token), Some(Ok(()))) {
                continue;
            }
            let verdict = (|| -> Result<(), String> {
                let meta: Value = serde_json::from_str(&self.zc.query(&format!("/asset/id/{}", t.asset_id))?).map_err(|_| format!("asset {} is not registered on ZCrypt", t.asset_id))?;
                self.learn_keyset(t.asset_id, meta["authority"].as_str().unwrap_or(""))?;
                let asset_decimals = meta["decimals"].as_u64().ok_or("the asset reports no decimals")?;
                let token_decimals = self.side.eth.decimals(&t.token)?;
                let shift = token_decimals.checked_sub(asset_decimals).filter(|s| *s <= 30).ok_or("the asset has more decimals than the token")?;
                if t.unit != 10u128.pow(shift as u32) {
                    return Err(format!("the vault's unit does not match {token_decimals} token decimals against {asset_decimals} asset decimals"));
                }
                Ok(())
            })();
            let mut v = self.vetted.lock().unwrap();
            if v.get(&t.token) != Some(&verdict) {
                match &verdict {
                    Ok(()) => println!("[usdt] serving token 0x{} as asset {} ({} token units per coin unit)", hex::encode(t.token), t.asset_id, t.unit),
                    Err(e) => eprintln!("[usdt] NOT serving token 0x{}: {e}", hex::encode(t.token)),
                }
            }
            v.insert(t.token, verdict);
        }
    }

    /// Find the key set that mints `asset_id`: this sidecar's own key for the asset plus the
    /// key each other sidecar reports. Nothing a peer says is believed: the set is accepted
    /// only if it hashes to the authority the asset is registered with on ZCrypt.
    fn learn_keyset(&self, asset_id: u64, authority: &str) -> Result<(), String> {
        if self.side.keyset(asset_id).is_some() {
            return Ok(());
        }
        let saved = self.state.lock().unwrap().keysets.get(&asset_id.to_string()).cloned();
        let assembled: Result<Vec<Vec<u8>>, String> = match saved {
            Some(list) => Ok(list.iter().filter_map(|k| hex::decode(k).ok()).collect()),
            None => (|| {
                let mut keys = vec![self.side.mint_pubkey(asset_id)];
                for p in &self.set.peers {
                    let url = format!("{}/mint-key/{asset_id}", p.trim_end_matches('/'));
                    let v: Value = ureq::get(&url).timeout(Duration::from_secs(20)).call().map_err(|e| format!("waiting for {p} to report its key for asset {asset_id}: {e}"))?.into_json().map_err(|e| e.to_string())?;
                    keys.push(v["pubkey"].as_str().and_then(|k| hex::decode(k).ok()).ok_or("a peer reported a malformed key")?);
                }
                Ok(keys)
            })(),
        };
        let fits = |k: &MintKeySet| hex::encode(k.commitment()) == authority;
        let keyset = match assembled.map(|pubkeys| MintKeySet::new(self.threshold, pubkeys)) {
            Ok(k) if fits(&k) => k,
            // The set may hold a key no running sidecar has (a spare kept offline), so it
            // cannot be asked for. Then it is read from a file, and believed on the same
            // terms: only if it is the set the asset is registered with.
            first => match self.keyset_from_files().into_iter().find(|k| k.threshold == self.threshold && fits(k)) {
                Some(k) => k,
                None => return Err(first.err().unwrap_or_else(|| format!("asset {asset_id} is not minted by the sidecars' keys for it, and no file in {} is its key set", self.set.keyset_dir.display()))),
            },
        };
        self.side.set_keyset(asset_id, keyset.clone())?;
        let mut st = self.state.lock().unwrap();
        st.keysets.insert(asset_id.to_string(), keyset.pubkeys.iter().map(hex::encode).collect());
        self.persist(&st);
        Ok(())
    }

    /// Every well-formed key set in the key set folder. None of them is trusted by itself.
    fn keyset_from_files(&self) -> Vec<MintKeySet> {
        let Ok(dir) = std::fs::read_dir(&self.set.keyset_dir) else { return Vec::new() };
        dir.flatten()
            .filter(|f| f.path().extension().is_some_and(|x| x == "json"))
            .filter_map(|f| {
                let v: Value = serde_json::from_str(&std::fs::read_to_string(f.path()).ok()?).ok()?;
                let pubkeys = v["pubkeys"].as_array()?.iter().map(|k| k.as_str().and_then(|k| hex::decode(k).ok())).collect::<Option<Vec<_>>>()?;
                Some(MintKeySet::new(v["threshold"].as_u64()? as u32, pubkeys))
            })
            .collect()
    }

    /// The carried tokens this sidecar serves.
    fn served(&self) -> Vec<Token> {
        let v = self.vetted.lock().unwrap();
        self.side.tokens().into_iter().filter(|t| matches!(v.get(&t.token), Some(Ok(())))).collect()
    }

    /// Whether this sidecar should act on `key` now. Each sidecar gets a different head start
    /// per item, so they do not all pay for the same transaction, and any of them takes over
    /// when the first does nothing.
    fn my_turn(&self, key: &[u8], since: u64) -> bool {
        now() >= since + turn_slot(key, self.place, self.signers) * self.set.takeover_secs
    }

    /// The same for an Ethereum transaction. `since` has to be the moment the transaction
    /// became possible, as this sidecar saw it: counted from any earlier moment, every
    /// sidecar's wait is already over when the work appears, and they all send at once.
    fn my_turn_eth(&self, key: &[u8], since: u64) -> bool {
        now() >= since + turn_slot(key, self.place, self.signers) * self.set.eth_takeover_secs
    }

    fn post_peers(&self, path: &str, body: &Value, want: usize) -> Vec<Value> {
        let mut got = vec![];
        for p in &self.set.peers {
            if got.len() >= want {
                break;
            }
            let url = format!("{}{}", p.trim_end_matches('/'), path);
            match ureq::post(&url).timeout(Duration::from_secs(90)).send_json(body.clone()) {
                Ok(r) => match r.into_json::<Value>() {
                    Ok(v) => got.push(v),
                    Err(e) => eprintln!("[usdt] peer {p}{path}: {e}"),
                },
                Err(ureq::Error::Status(code, r)) => eprintln!("[usdt] peer {p}{path}: {code} {}", r.into_string().unwrap_or_default()),
                Err(e) => eprintln!("[usdt] peer {p}{path}: {e}"),
            }
        }
        got
    }

    // ---- ZCrypt gas ----------------------------------------------------------------------

    fn scan_gas(&self) -> Result<(), String> {
        let tip = self.zc.height()?;
        let from = self.state.lock().unwrap().zc_height + 1;
        let to = tip.min(from + 2_000);
        if from > to {
            return Ok(());
        }
        let found = zcrypt_coins_received(&self.zc, &self.gas, from, to)?;
        let mut st = self.state.lock().unwrap();
        for c in found {
            if !st.gas.iter().any(|g| g.coin().commitment() == c.commitment()) {
                println!("[usdt] gas wallet received {} atomic ZCRYPT", c.value);
                st.gas.push(CoinRec { value: c.value, blind: c.blind, spend_secret: c.spend_secret, spent: false });
            }
        }
        st.zc_height = to;
        self.persist(&st);
        Ok(())
    }

    fn gas_balance(&self) -> u64 {
        self.state.lock().unwrap().gas.iter().filter(|g| !g.spent).map(|g| g.value).sum()
    }

    // ---- deposits in ---------------------------------------------------------------------

    fn scan_deposits(&self) -> Result<(), String> {
        let side = &self.side;
        let (fin, _) = side.eth.finalized()?;
        let from = self.state.lock().unwrap().eth_block + 1;
        if from > fin {
            return Ok(());
        }
        let to = fin.min(from + self.set.log_chunk - 1);
        let found = side.deposits_in(from, to)?;
        let mut st = self.state.lock().unwrap();
        for d in found {
            let key = format!("{}:{}", hex::encode(d.id.tx), d.id.log_index);
            if let std::collections::btree_map::Entry::Vacant(slot) = st.deposits.entry(key) {
                println!("[usdt] deposit {}: {} units of token 0x{} to 0x{}", slot.key(), d.value, hex::encode(d.token), hex::encode(d.to));
                slot.insert(DepositRec::seen(&d));
            }
        }
        st.eth_block = to;
        self.persist(&st);
        Ok(())
    }

    fn mint_all(&self) {
        let todo: Vec<(String, DepositRec)> = self.state.lock().unwrap().deposits.iter().filter(|(_, d)| d.status == "seen").map(|(k, d)| (k.clone(), d.clone())).collect();
        if todo.is_empty() {
            return;
        }
        let leaves: std::collections::HashSet<zcrypt_shield::Commitment> = match self.zc.leaves() {
            Ok(l) => l.into_iter().collect(),
            Err(e) => return eprintln!("[usdt] leaves: {e}"),
        };
        for (key, d) in todo {
            let Some(tx) = h32(&d.tx) else { continue };
            let id = DepositId { tx, log_index: d.log_index };
            let outcome = self.mint_one(&key, &id, d.first_seen, &leaves);
            let mut st = self.state.lock().unwrap();
            if let Some(rec) = st.deposits.get_mut(&key) {
                match outcome {
                    Ok(true) => {
                        rec.status = "minted".into();
                        rec.minted_at = now();
                        rec.note.clear();
                        println!("[usdt] deposit {key}: minted");
                    }
                    Ok(false) => {}
                    Err(e) => {
                        if rec.note != e {
                            eprintln!("[usdt] deposit {key}: {e}");
                        }
                        rec.note = e;
                    }
                }
            }
            self.persist(&st);
        }
    }

    /// `Ok(true)` once the deposit's coin exists, `Ok(false)` while it is another sidecar's turn.
    fn mint_one(&self, _key: &str, id: &DepositId, first_seen: u64, leaves: &std::collections::HashSet<zcrypt_shield::Commitment>) -> Result<bool, String> {
        let side = &self.side;
        let dep = side.verify_deposit(id)?;
        let recipient = side.recipient_of(&dep.to).ok_or("no recipient is registered for that deposit address")?;
        let terms = side.mint_terms(&dep, &recipient);
        if leaves.contains(&terms.commitment) {
            return Ok(true);
        }
        let pk = recipient.pubkey();
        // An escrow somebody opened for this deposit but never claimed: finish it. The timeout
        // is one of a fixed few, so this finds it whoever opened it.
        // Only from a node at the tip: nothing is proposed or finished on old state.
        let height = side.zc_height(&self.zc, side.eth.finalized().ok().map(|f| f.1))?;
        for timeout in side.open_mint_timeouts(height) {
            let eid = escrow_id(EscrowKind::Mint, terms.asset_id, terms.value, &terms.hashlock, timeout, &pk, &pk);
            if swap::query_escrow(&self.zc, &eid)?.is_some_and(|e| e.state == "open") {
                self.zc.broadcast(&swap::claim_tx(&eid, &terms.preimage))?;
                return Ok(true);
            }
        }
        if !self.my_turn(&id.tx, first_seen) {
            return Ok(false);
        }
        let req = side.propose_mint(&dep, &recipient, height)?;
        let (mine, hashlock) = side.approve_mint(&req, height)?;
        let keyset = side.keyset(terms.asset_id).ok_or("no key set for that asset")?;
        let mut sigs = vec![mine];
        let want = (keyset.threshold as usize).saturating_sub(1);
        for v in self.post_peers("/sign/mint", &req.to_json(), want) {
            if let (Some(i), Some(sig)) = (v["key_index"].as_u64(), v["sig"].as_str().and_then(|s| hex::decode(s).ok())) {
                if !sigs.iter().any(|s| s.key_index == i as u32) {
                    sigs.push(SignerSig { key_index: i as u32, sig });
                }
            }
        }
        if sigs.len() < keyset.threshold as usize {
            return Err(format!("only {} of {} signatures; waiting for the other sidecars", sigs.len(), keyset.threshold));
        }
        let auth = encode_auth(&keyset, &sigs);
        let body = swap::open_body(terms.asset_id, terms.value, &hashlock, req.timeout_height, &pk, &req.opening, &auth);
        let (slot, coin) = {
            let st = self.state.lock().unwrap();
            st.gas.iter().enumerate().find(|(_, g)| !g.spent && g.value >= zcrypt_core::emission::MIN_FEE && leaves.contains(&g.coin().commitment())).map(|(i, g)| (i, g.coin())).ok_or("the gas wallet has no spendable ZCRYPT coin")?
        };
        let (prefix, change) = swap::build_gas_prefix_change(&self.zc, &self.gas, &coin, &body)?;
        let data = self.zc.broadcast(&swap::open_tx(terms.asset_id, terms.value, &hashlock, req.timeout_height, &pk, &req.opening, &auth, &prefix))?;
        {
            let mut st = self.state.lock().unwrap();
            st.gas[slot].spent = true;
            if change.value > 0 {
                st.gas.push(CoinRec { value: change.value, blind: change.blind, spend_secret: change.spend_secret, spent: false });
            }
            self.persist(&st);
        }
        let eid = swap::escrow_id_from(&data)?;
        self.zc.broadcast(&swap::claim_tx(&eid, &terms.preimage))?;
        Ok(true)
    }

    fn sweep_all(&self) {
        let todo: Vec<(String, DepositRec)> = self.state.lock().unwrap().deposits.iter().filter(|(_, d)| d.status == "minted" && !d.swept).map(|(k, d)| (k.clone(), d.clone())).collect();
        let side = &self.side;
        for (key, d) in todo {
            let (Some(tx), Ok(addr), Ok(token)) = (h32(&d.tx), parse_eth_address(&d.to), parse_eth_address(&d.token)) else { continue };
            let done = (|| -> Result<bool, String> {
                let latest = side.eth.latest_block()?;
                if side.eth.balance_of(&token, &addr, latest)?.iter().all(|b| *b == 0) {
                    return Ok(true);
                }
                // Counted from the mint: the sweep was not possible before it.
                if !self.my_turn_eth(&tx, d.minted_at) {
                    return Ok(false);
                }
                let recipient = side.recipient_of(&addr).ok_or("no recipient for that deposit address")?;
                side.eth.send(&self.relayer, Some(&side.cfg.factory), &sweep_calldata(&deposit_salt(&recipient), &token))?;
                println!("[usdt] deposit {key}: swept into the vault");
                Ok(true)
            })();
            match done {
                Ok(true) => {
                    let mut st = self.state.lock().unwrap();
                    if let Some(r) = st.deposits.get_mut(&key) {
                        r.swept = true;
                    }
                    self.persist(&st);
                }
                Ok(false) => {}
                Err(e) => eprintln!("[usdt] sweep {key}: {e}"),
            }
        }
    }

    // ---- redeems out ---------------------------------------------------------------------

    fn lock_payouts(&self) {
        let todo: Vec<(String, RedeemRec)> = self.state.lock().unwrap().redeems.iter().filter(|(_, r)| r.status == "requested").map(|(k, r)| (k.clone(), r.clone())).collect();
        for (key, r) in todo {
            let outcome = self.lock_one(&key, &r);
            let mut st = self.state.lock().unwrap();
            if let Some(rec) = st.redeems.get_mut(&key) {
                match outcome {
                    Ok(Some((expiry, token, amount))) => {
                        rec.status = "locked".into();
                        rec.expiry = expiry;
                        rec.token = hex::encode(token);
                        rec.amount = amount.to_string();
                        rec.note.clear();
                        println!("[usdt] redeem {key}: {amount} units of token 0x{} locked in the vault until {expiry}", hex::encode(token));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        eprintln!("[usdt] redeem {key}: {e}");
                        rec.note = e;
                        // A request nobody could ever honour is dropped after a day.
                        if now() > rec.requested + 86_400 {
                            rec.status = "refused".into();
                        }
                    }
                }
            }
            self.persist(&st);
        }
    }

    fn lock_one(&self, key: &str, r: &RedeemRec) -> Result<Option<(u64, EthAddress, u128)>, String> {
        let side = &self.side;
        let id = h32(key).ok_or("bad escrow id")?;
        let to = parse_eth_address(&r.to)?;
        let auth: [u8; 65] = hex::decode(&r.auth).ok().and_then(|b| b.try_into().ok()).ok_or("bad signature")?;
        let vault = Vault { eth: &side.eth, at: side.cfg.vault };
        let existing = vault.payout(&id)?;
        if existing.state != 0 {
            return Ok(Some((existing.expiry, existing.token, existing.amount)));
        }
        let (_, fin_time) = side.eth.finalized()?;
        let expiry = fin_time + self.set.payout_window;
        let ap = side.approve_payout(&self.zc, &id, &to, expiry, &auth)?;
        // One sidecar sends the lock. The turn is counted from when this one first found
        // the payout approvable, which can be long after it was requested.
        let ready = *self.lock_ready.lock().unwrap().entry(key.to_string()).or_insert_with(now);
        if !self.my_turn_eth(&id, ready) {
            return Ok(None);
        }
        let (amount, hashlock) = (ap.amount, ap.hashlock);
        let mut sigs = vec![ap.sig];
        let signers = vault.signers()?;
        let want = (vault.threshold()? as usize).saturating_sub(1);
        let body = json!({ "escrow_id": key, "to": r.to, "expiry": expiry, "auth": r.auth });
        let digest = side.payout_digest(vault.epoch()?, &id, &ap.token, &hashlock, &to, amount, expiry);
        for v in self.post_peers("/sign/payout", &body, want) {
            let Some(sig) = v["sig"].as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| <[u8; 65]>::try_from(b).ok()) else { continue };
            // Only signatures the vault will accept, each signer once.
            let ok = is_low_s(&sig) && recover_address(&digest, &sig).is_some_and(|a| signers.contains(&a) && a != side.vault_signer());
            if ok && !sigs.contains(&sig) {
                sigs.push(sig);
            }
        }
        if sigs.len() <= want {
            return Err(format!("only {} of {} vault signatures; waiting for the other sidecars", sigs.len(), want + 1));
        }
        side.eth.send(&self.relayer, Some(&side.cfg.vault), &lock_payout_calldata(&id, &ap.token, &hashlock, &to, amount, expiry, &sigs))?;
        Ok(Some((expiry, ap.token, amount)))
    }

    /// Take the vault's payout events into the redeem records. Returns whether anything changed.
    fn note_events(&self, st: &mut State, ev: &VaultEvents) -> bool {
        let mut changed = false;
        // Payouts another sidecar locked are tracked too.
        for (id, expiry, block) in &ev.locked {
            let rec = st.redeems.entry(hex::encode(id)).or_insert_with(|| RedeemRec::new("locked"));
            let before = (rec.status.clone(), rec.expiry, rec.seen_block);
            if rec.status == "requested" {
                rec.status = "locked".into();
            }
            rec.expiry = *expiry;
            if rec.seen_block == 0 || rec.seen_block > *block {
                rec.seen_block = *block;
            }
            changed |= before != (rec.status.clone(), rec.expiry, rec.seen_block);
        }
        for (id, pre, block) in &ev.claimed {
            let rec = st.redeems.entry(hex::encode(id)).or_insert_with(|| RedeemRec::new("paid"));
            if matches!(rec.status.as_str(), "burned" | "lost") {
                continue;
            }
            let pre = hex::encode(pre);
            if rec.status != "paid" || rec.preimage != pre {
                rec.status = "paid".into();
                rec.preimage = pre;
                if rec.seen_block == 0 {
                    rec.seen_block = *block;
                }
                changed = true;
            }
        }
        changed
    }

    /// Read the vault's payout events since the last look, however long ago that was, a
    /// piece at a time. `vault_block` only moves past a piece that was read: after an outage
    /// or a failed query the same blocks are asked for again.
    fn follow_vault(&self) -> Result<(), String> {
        let side = &self.side;
        let latest = side.eth.latest_block()?;
        let mut from = self.state.lock().unwrap().vault_block.saturating_sub(64);
        // A long way behind, the rest waits for the next tick: the loop must keep turning.
        for _ in 0..200 {
            if from > latest {
                break;
            }
            let to = latest.min(from.saturating_add(self.set.log_chunk - 1));
            let ev = side.vault_events(from, to)?;
            let mut st = self.state.lock().unwrap();
            let changed = self.note_events(&mut st, &ev);
            if changed || st.vault_block != to {
                st.vault_block = to;
                self.persist(&st);
            }
            from = to + 1;
        }
        Ok(())
    }

    /// Follow the vault: collect payouts whose secret a wallet handed over, burn the zUSDT of
    /// every payout that was collected, and release payouts nobody collected in time.
    fn settle(&self) -> Result<(), String> {
        let side = &self.side;
        // Not being able to read the events stops nothing below: every open redeem is also
        // looked up on the vault by its id.
        if let Err(e) = self.follow_vault() {
            eprintln!("[usdt] vault events: {e}");
        }
        // Collected payouts first, before anything here waits on an Ethereum transaction.
        self.burn_collected();
        let latest = side.eth.latest_block()?;
        let vault = Vault { eth: &side.eth, at: side.cfg.vault };
        let (_, fin_time) = side.eth.finalized()?;
        let open: Vec<(String, RedeemRec)> = self.state.lock().unwrap().redeems.iter().filter(|(_, r)| r.status == "locked").map(|(k, r)| (k.clone(), r.clone())).collect();
        let mut dirty = false;
        for (key, r) in open {
            let Some(id) = h32(&key) else { continue };
            // Seen locked now: its claim, if one comes, is in a later block than `latest`.
            let mut locked_now = false;
            let mut burn_by = 0;
            let step = (|| -> Result<Option<&str>, String> {
                let p = vault.payout(&id)?;
                let pre = h32(&r.preimage);
                match p.state {
                    // Locked: collect it if a wallet gave us the secret, release it once expired.
                    1 => {
                        locked_now = true;
                        if r.burn_by == 0 {
                            // When the coins must be burned by, for the day that is urgent.
                            if let (Ok(Some(e)), Ok(tip)) = (self.zc.escrow(&id), self.zc.tip()) {
                                burn_by = now() + e.timeout_height.saturating_sub(tip.height) * side.cfg.zc_block_secs;
                            }
                        }
                        if let Some(pre) = pre.filter(|pre| htlc_hashlock(pre) == p.hashlock) {
                            // One sidecar collects: a second claim of the same payout only
                            // reverts and costs gas. Close to the expiry nobody waits.
                            let urgent = fin_time + 2 * self.set.eth_takeover_secs * self.signers.max(1) >= p.expiry;
                            if fin_time < p.expiry && !urgent && !self.my_turn_eth(&id, r.preimage_at) {
                                return Ok(None);
                            }
                            if fin_time < p.expiry {
                                side.eth.send(&self.relayer, Some(&side.cfg.vault), &claim_calldata(&id, &pre))?;
                                println!("[usdt] redeem {key}: paid out on Ethereum");
                                return Ok(Some("paid"));
                            }
                        }
                        if fin_time >= p.expiry {
                            // One sidecar at a time: three cancelling the same payout would
                            // each wait a block, and two of them for nothing.
                            let seen = *self.expired_seen.lock().unwrap().entry(key.clone()).or_insert_with(now);
                            if !self.my_turn_eth(&id, seen) {
                                return Ok(None);
                            }
                            side.eth.send(&self.relayer, Some(&side.cfg.vault), &cancel_calldata(&id))?;
                            println!("[usdt] redeem {key}: not collected in time, released");
                            return Ok(Some("cancelled"));
                        }
                        Ok(None)
                    }
                    // Collected: from here `burn_collected` owns it, on every tick and on its
                    // own thread, until the coins are burned.
                    2 => Ok(Some("paid")),
                    3 => Ok(Some("cancelled")),
                    _ => Ok(None),
                }
            })();
            let mut st = self.state.lock().unwrap();
            // Only a record that is still as it was read: the burn thread may have moved it on.
            if let Some(rec) = st.redeems.get_mut(&key).filter(|rec| rec.status == "locked") {
                if locked_now && rec.seen_block == 0 {
                    rec.seen_block = latest;
                    dirty = true;
                }
                if burn_by != 0 {
                    rec.burn_by = burn_by;
                    dirty = true;
                }
                match step {
                    Ok(Some(s)) => {
                        rec.status = s.into();
                        rec.note.clear();
                        dirty = true;
                    }
                    Ok(None) => {}
                    Err(e) => {
                        if rec.note != e {
                            eprintln!("[usdt] redeem {key}: {e}");
                            dirty = true;
                        }
                        rec.note = e;
                    }
                }
            }
        }
        if dirty {
            let st = self.state.lock().unwrap();
            self.persist(&st);
        }
        // A payout collected just now is burned without waiting for the next tick.
        self.burn_collected();
        Ok(())
    }

    /// Burn the zUSDT behind every payout that was collected from the vault. This is the
    /// one step that must never be late: once the burn escrow times out the zUSDT goes back
    /// to its owner, who already has the USDT. So it runs on its own thread as well as in
    /// `settle`, never waits for an Ethereum transaction, and does not depend on having
    /// seen the vault's event in time: every redeem that is not finished is looked up on the
    /// vault by its id, and one that was collected is retried until its coins are burned,
    /// whether that takes a minute or a day, and across restarts.
    fn burn_collected(&self) {
        let _one = match self.burning.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        };
        let side = &self.side;
        let latest = side.eth.latest_block();
        // The quickest way to hear of a collected payout this sidecar has no record of yet.
        // What this misses, `follow_vault` and the lookups below catch.
        if let Ok(latest) = latest {
            match side.vault_events(latest.saturating_sub(64.min(self.set.log_chunk - 1)), latest) {
                Ok(ev) => {
                    let mut st = self.state.lock().unwrap();
                    if self.note_events(&mut st, &ev) {
                        self.persist(&st);
                    }
                }
                Err(e) => eprintln!("[usdt] burn: the vault's latest events could not be read: {e}"),
            }
        }
        let todo: Vec<(String, RedeemRec)> = self.state.lock().unwrap().redeems.iter().filter(|(_, r)| matches!(r.status.as_str(), "requested" | "locked" | "paid")).map(|(k, r)| (k.clone(), r.clone())).collect();
        for (key, r) in todo {
            let Some(id) = h32(&key) else { continue };
            // Where to look for the claim event when the secret is not known: from the block
            // the payout was last seen locked in, or else a fixed way back.
            let search_from = match (r.seen_block, &latest) {
                (0, Ok(l)) => l.saturating_sub(self.set.claim_search_blocks),
                (b, _) => b,
            };
            let at = side.burn_collected(&self.zc, &id, h32(&r.preimage), r.status == "paid", search_from);
            self.note_burn(&key, &at);
        }
    }

    /// Keep what a burn attempt found, and say so loudly while a collected payout is not burned.
    fn note_burn(&self, key: &str, at: &BurnAttempt) {
        let mut st = self.state.lock().unwrap();
        let Some(rec) = st.redeems.get_mut(key).filter(|rec| matches!(rec.status.as_str(), "requested" | "locked" | "paid")) else { return };
        let before = (rec.status.clone(), rec.preimage.clone(), rec.note.clone(), rec.burn_by, rec.burn_failing_since);
        if let Some(pre) = at.preimage {
            rec.preimage = hex::encode(pre);
        }
        if let Some(left) = at.blocks_left {
            let by = now() + left * self.side.cfg.zc_block_secs;
            // Worked out afresh each time; kept when it moved by more than the clocks wobble.
            if rec.burn_by.abs_diff(by) > 120 {
                rec.burn_by = by;
            }
        }
        // Collected, by the vault's word now or by what this sidecar saw before.
        let collected = at.vault_state == Some(2) || (at.vault_state.is_none() && rec.status == "paid");
        match &at.outcome {
            Ok(Burn::NotCollected) => {
                // A collection this sidecar saw was reorganised away: the payout is locked again.
                if rec.status == "paid" && at.vault_state == Some(1) {
                    rec.status = "locked".into();
                    rec.burn_failing_since = 0;
                }
            }
            Ok(done) => {
                rec.status = "burned".into();
                rec.burn_failing_since = 0;
                rec.note = if *done == Burn::Gone { "the burn escrow is no longer on ZCrypt: it was settled long ago".into() } else { String::new() };
                println!("[usdt] redeem {key}: coins burned");
            }
            Err(e) if collected => {
                rec.status = if at.lost { "lost" } else { "paid" }.into();
                if rec.burn_failing_since == 0 {
                    rec.burn_failing_since = now();
                }
                rec.note = e.clone();
                let mut logged = self.burn_logged.lock().unwrap();
                let last = logged.entry(key.to_string()).or_insert(0);
                if at.lost || now() >= *last + 30 {
                    *last = now();
                    let left = match rec.burn_by {
                        0 => "time left unknown".to_string(),
                        by => format!("about {} seconds left before the coins go back to their owner", by.saturating_sub(now())),
                    };
                    eprintln!("[usdt] BURN NOT DONE: redeem {key} was paid out on Ethereum and its coins are not burned ({left}; failing for {} seconds): {e}", now() - rec.burn_failing_since);
                }
            }
            // The vault could not be read and nothing says this payout was collected: the
            // Ethereum error is reported by whoever needed Ethereum.
            Err(_) => {}
        }
        if before != (rec.status.clone(), rec.preimage.clone(), rec.note.clone(), rec.burn_by, rec.burn_failing_since) {
            self.persist(&st);
        }
    }

    // ---- housekeeping --------------------------------------------------------------------

    fn skim(&self) {
        let side = &self.side;
        for t in self.served() {
            let done = (|| -> Result<(), String> {
                let latest = side.eth.latest_block()?;
                let bal = wide(&side.eth.balance_of(&t.token, &side.cfg.vault, latest)?)?;
                let reserved = Vault { eth: &side.eth, at: side.cfg.vault }.token(&t.token, None)?.map(|x| x.reserved).unwrap_or(0);
                // Wait for a tenth over the cap, so this is not a transaction per deposit.
                if bal.saturating_sub(reserved) > t.hot_cap + t.hot_cap / 10 && turn_slot(&(latest / 50).to_le_bytes(), self.place, self.signers) == 0 {
                    side.eth.send(&self.relayer, Some(&side.cfg.vault), &skim_calldata(&t.token))?;
                    println!("[usdt] token 0x{}: vault skimmed to the reserve", hex::encode(t.token));
                }
                Ok(())
            })();
            if let Err(e) = done {
                eprintln!("[usdt] skim 0x{}: {e}", hex::encode(t.token));
            }
        }
    }

    /// `(coins in existence, tokens behind them)` for one token, both in the token's own
    /// units. The backing is the vault, the reserve, deposits minted (or signed for) but not
    /// swept yet, and payouts already collected whose coins are not burned yet.
    fn books(&self, t: &Token) -> Result<(u128, u128), String> {
        let meta: Value = serde_json::from_str(&self.zc.query(&format!("/asset/id/{}", t.asset_id))?).map_err(|e| e.to_string())?;
        let supply = meta["minted"].as_u64().ok_or("asset has no minted figure")? as u128 * t.unit;
        let token_hex = hex::encode(t.token);
        let (unswept, paid): (Vec<EthAddress>, Vec<String>) = {
            let st = self.state.lock().unwrap();
            (
                st.deposits.values().filter(|d| !d.swept && d.token == token_hex).filter_map(|d| parse_eth_address(&d.to).ok()).collect(),
                st.redeems.iter().filter(|(_, r)| r.status == "paid").map(|(k, _)| k.clone()).collect(),
            )
        };
        let mut backing = self.side.backing(&t.token, &unswept)?;
        for k in paid {
            if let Some(e) = h32(&k).and_then(|id| swap::query_escrow(&self.zc, &id).ok().flatten()) {
                if e.state == "open" && e.asset_id == t.asset_id {
                    backing += e.value as u128 * t.unit;
                }
            }
        }
        Ok((supply, backing))
    }

    /// Deposits of `t` the other sidecars hold unswept and this one has no record of: two
    /// of them can mint for a deposit to an address this sidecar was never told about, and
    /// until the sweep lands those coins would look uncovered here. Nothing a peer says is
    /// believed: each deposit is verified on this sidecar's own Ethereum nodes, and what is
    /// counted is the balance read there. Returns how many were learned.
    fn learn_unswept(&self, t: &Token) -> usize {
        let mut learned = 0;
        for p in &self.set.peers {
            let url = format!("{}/peer/unswept/{}", p.trim_end_matches('/'), hex::encode(t.token));
            let v: Value = match ureq::get(&url).timeout(Duration::from_secs(20)).call().map_err(|e| e.to_string()).and_then(|r| r.into_json().map_err(|e| e.to_string())) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[usdt] peer {url}: {e}");
                    continue;
                }
            };
            for d in v["deposits"].as_array().into_iter().flatten().take(500) {
                let (Some(tx), Some(log_index), Some(recipient)) = (d["tx"].as_str().and_then(h32), d["log_index"].as_u64(), d["address"].as_str().and_then(Address::from_bech32)) else { continue };
                if self.state.lock().unwrap().deposits.contains_key(&format!("{}:{log_index}", hex::encode(tx))) {
                    continue;
                }
                match self.side.deposits_in_tx(&tx, &recipient) {
                    Ok(found) if !found.is_empty() => {
                        let _ = self.register(&recipient, true);
                        let mut st = self.state.lock().unwrap();
                        for d in &found {
                            let key = format!("{}:{}", hex::encode(d.id.tx), d.id.log_index);
                            if let std::collections::btree_map::Entry::Vacant(slot) = st.deposits.entry(key) {
                                println!("[usdt] deposit {}: learned from another sidecar and verified here", slot.key());
                                slot.insert(DepositRec { cosigned: true, ..DepositRec::seen(d) });
                                learned += 1;
                            }
                        }
                        self.persist(&st);
                    }
                    Ok(_) => {}
                    Err(e) => eprintln!("[usdt] a deposit another sidecar reports does not verify here ({}): {e}", hex::encode(tx)),
                }
            }
        }
        learned
    }

    fn check_books(&self) {
        // The coins are counted on ZCrypt and the tokens on Ethereum. A node that is behind
        // would set an old count against today's tokens.
        if let Err(e) = self.side.zc_height(&self.zc, None) {
            return eprintln!("[usdt] books not checked: {e}");
        }
        for t in self.served() {
            let mut read = self.books(&t);
            // Short: before that counts, find out whether the coins are for deposits this
            // sidecar has not heard of. Not once the token is halted: then an operator looks.
            if matches!(read, Ok((supply, backing)) if supply > backing) && halt_reason(&token_halt_path(&self.set.halt_path, &t.token)).is_none() && self.learn_unswept(&t) > 0 {
                read = self.books(&t);
            }
            match read {
                Ok((supply, backing)) => {
                    let mut all = self.short_ticks.lock().unwrap();
                    let short = all.entry(t.token).or_insert(0);
                    if supply > backing {
                        *short += 1;
                        eprintln!("[usdt] WARNING: token 0x{}: coins worth {supply} exist against {backing} ({} checks in a row)", hex::encode(t.token), *short);
                        if *short >= 5 {
                            self.halt_token(&t.token, &format!("coins worth {supply} exist against {backing}"));
                        }
                    } else {
                        *short = 0;
                    }
                }
                Err(e) => eprintln!("[usdt] books 0x{}: {e}", hex::encode(t.token)),
            }
        }
    }

    fn tick(&self) {
        if let Some(why) = self.check_rules() {
            eprintln!("[usdt] {why}");
        }
        self.expire_registrations();
        self.vet_tokens();
        if let Err(e) = self.scan_gas() {
            eprintln!("[usdt] gas scan: {e}");
        }
        if let Err(e) = self.scan_deposits() {
            eprintln!("[usdt] deposit scan: {e}");
        }
        // Settling never stops: a payout that was collected must always be burned.
        if let Err(e) = self.settle() {
            eprintln!("[usdt] settle: {e}");
            // Whatever stopped it, the burns are tried.
            self.burn_collected();
        }
        self.check_books();
        if let Some(why) = self.halted() {
            eprintln!("[usdt] halted ({why}); not minting and not paying out");
            return;
        }
        self.mint_all();
        self.sweep_all();
        self.lock_payouts();
        self.skim();
    }

    // ---- HTTP ----------------------------------------------------------------------------

    fn route(&self, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
        let bad = |e: String| (400, json!({ "error": e }));
        let parsed = || serde_json::from_slice::<Value>(body).map_err(|_| "body must be JSON".to_string());
        match (method, path) {
            ("GET", "/info") => {
                let side = &self.side;
                let c = &side.cfg;
                let vault = Vault { eth: &side.eth, at: c.vault };
                let fin = side.eth.finalized().map(|f| f.0).unwrap_or(0);
                let tokens: Vec<Value> = self.served().iter().map(|t| {
                    let terms = vault.terms_at(&t.token, fin, Some(fin)).ok();
                    json!({
                        "token": hex::encode(t.token), "asset_id": t.asset_id, "unit": t.unit.to_string(),
                        "hot_cap": t.hot_cap.to_string(), "daily_limit": t.daily_limit.to_string(),
                        "min_amount": terms.map(|x| x.min_amount), "mint_fee": terms.map(|x| x.mint_fee), "redeem_fee": terms.map(|x| x.redeem_fee),
                    })
                }).collect();
                (200, json!({
                    "eth_chain_id": c.eth_chain_id, "factory": hex::encode(c.factory), "vault": hex::encode(c.vault),
                    "forwarder_code_hash": hex::encode(c.forwarder_code_hash), "zc_chain_id": String::from_utf8_lossy(&c.zc_chain_id),
                    "tokens": tokens,
                    "min_claim_window_secs": c.min_claim_window_secs, "settle_margin_secs": c.settle_margin_secs, "payout_window_secs": self.set.payout_window,
                    "vault_signer": hex::encode(side.vault_signer()),
                }))
            }
            ("GET", "/status") => {
                let relayer_wei = self.side.eth.eth_balance(&eth_address(&self.relayer)).ok().map(|w| w.to_string());
                let vetted = self.vetted.lock().unwrap().clone();
                let tokens: Vec<Value> = self.side.tokens().iter().map(|t| {
                    let served = vetted.get(&t.token).cloned().unwrap_or_else(|| Err("not checked yet".into()));
                    let books = if served.is_ok() { self.books(t).ok() } else { None };
                    json!({
                        "token": hex::encode(t.token), "asset_id": t.asset_id,
                        "served": served.is_ok(), "problem": served.err(),
                        "halted": halt_reason(&token_halt_path(&self.set.halt_path, &t.token)),
                        "supply": books.map(|b| b.0.to_string()), "backing": books.map(|b| b.1.to_string()),
                    })
                }).collect();
                // The ZCrypt node this sidecar believes: where it is, and why it is not believed if so.
                let zc = match self.zc.tip() {
                    Ok(tip) => json!({
                        "height": tip.height, "block_age_secs": now().saturating_sub(tip.time), "catching_up": tip.catching_up,
                        "problem": zc_fresh(&tip, now(), None, self.side.zc_max_lag_secs).err(),
                    }),
                    Err(e) => json!({ "problem": e }),
                };
                let registrations = self.regs.lock().unwrap().list.len();
                let halted = self.halted();
                let rules_problem = self.rules_halt.lock().unwrap().clone();
                let st = self.state.lock().unwrap();
                // Payouts collected on Ethereum whose coins are not burned: the one list
                // that must be empty. Each with how long it has failed and the time left.
                let burns_pending: Vec<Value> = st.redeems.iter().filter(|(_, r)| r.status == "paid" && r.burn_failing_since != 0).map(|(k, r)| json!({
                    "escrow_id": k, "failing_secs": now().saturating_sub(r.burn_failing_since),
                    "secs_left": if r.burn_by == 0 { Value::Null } else { json!(r.burn_by.saturating_sub(now())) },
                    "error": r.note,
                })).collect();
                (200, json!({
                    "halted": halted,
                    "zc": zc,
                    "vault_rules": st.vault_rules, "rules_problem": rules_problem,
                    "witnesses": self.side.witnesses.len(),
                    "burns_pending": burns_pending,
                    "burns_lost": st.redeems.iter().filter(|(_, r)| r.status == "lost").map(|(k, _)| k.clone()).collect::<Vec<_>>(),
                    "eth_block": st.eth_block, "vault_block": st.vault_block, "zc_height": st.zc_height,
                    "registrations": registrations,
                    "deposits": st.deposits.len(), "deposits_waiting": st.deposits.values().filter(|d| d.status != "minted").count(),
                    "redeems_open": st.redeems.values().filter(|r| matches!(r.status.as_str(), "requested" | "locked" | "paid")).count(),
                    "tokens": tokens,
                    "gas_zcrypt_atomic": st.gas.iter().filter(|g| !g.spent).map(|g| g.value).sum::<u64>(),
                    "relayer": hex::encode(eth_address(&self.relayer)),
                    "relayer_wei": relayer_wei,
                }))
            }
            // This sidecar's mint key for the asset of a carried token. Public: the other
            // sidecars put the asset's key set together from these and check it against ZCrypt.
            ("GET", p) if p.starts_with("/mint-key/") => {
                let Ok(asset_id) = p["/mint-key/".len()..].parse::<u64>() else { return bad("not an asset id".into()) };
                if self.side.token_of_asset(asset_id).is_none() {
                    return (404, json!({ "error": "the bridge carries no token for that asset" }));
                }
                (200, json!({ "pubkey": hex::encode(self.side.mint_pubkey(asset_id)) }))
            }
            ("POST", "/register") => {
                let v = match parsed() { Ok(v) => v, Err(e) => return bad(e) };
                let Some(recipient) = v["address"].as_str().and_then(Address::from_bech32) else { return bad("address must be a ZCrypt address".into()) };
                match self.register(&recipient, false) {
                    Ok(addr) => (200, json!({ "deposit_address": format!("0x{}", hex::encode(addr)) })),
                    Err((code, e)) => (code, json!({ "error": e })),
                }
            }
            // For the other sidecars: the deposits of one token this sidecar holds unswept,
            // each with the recipient its address belongs to, so a sidecar that was never
            // told of the address can verify the deposit and count it (`learn_unswept`).
            ("GET", p) if p.starts_with("/peer/unswept/") => {
                let Ok(token) = parse_eth_address(&p["/peer/unswept/".len()..]) else { return bad("not a token address".into()) };
                let token_hex = hex::encode(token);
                let list: Vec<(String, u64, String)> = self.state.lock().unwrap().deposits.values().filter(|d| !d.swept && d.token == token_hex).take(500).map(|d| (d.tx.clone(), d.log_index, d.to.clone())).collect();
                let regs = self.regs.lock().unwrap();
                let deposits: Vec<Value> = list.iter().filter_map(|(tx, log_index, to)| regs.list.get(to).map(|r| json!({ "tx": tx, "log_index": log_index, "address": r.recipient }))).collect();
                (200, json!({ "deposits": deposits }))
            }
            ("POST", "/deposit") => {
                let v = match parsed() { Ok(v) => v, Err(e) => return bad(e) };
                let (Some(tx), Some(recipient)) = (v["tx"].as_str().and_then(h32), v["address"].as_str().and_then(Address::from_bech32)) else { return bad("tx and address are required".into()) };
                let found = match self.side.deposits_in_tx(&tx, &recipient) { Ok(f) => f, Err(e) => return (409, json!({ "error": e })) };
                // An address is watched for a deposit that verified, not for a transaction
                // that merely exists: that would be registration without its limits.
                if !found.is_empty() {
                    let _ = self.register(&recipient, true);
                    let mut st = self.state.lock().unwrap();
                    for d in &found {
                        let key = format!("{}:{}", hex::encode(d.id.tx), d.id.log_index);
                        st.deposits.entry(key).or_insert_with(|| DepositRec::seen(d));
                    }
                    self.persist(&st);
                }
                (200, json!({ "deposits": found.len() }))
            }
            ("POST", "/sign/mint") => {
                if let Some(why) = self.check_rules().or_else(|| self.halted()) {
                    return (503, json!({ "error": format!("halted: {why}") }));
                }
                let req = match parsed().and_then(|v| MintRequest::from_json(&v).map_err(|e| format!("bad mint request: {e}"))) { Ok(r) => r, Err(e) => return bad(e) };
                let side = &self.side;
                // Nothing is signed on what a ZCrypt node that is behind says.
                let height = match side.zc_height(&self.zc, side.eth.finalized().ok().map(|f| f.1)) { Ok(h) => h, Err(e) => return (503, json!({ "error": e })) };
                match side.approve_mint_deposit(&req, height) {
                    Ok((sig, _, d)) => {
                        // Know the recipient and the deposit from now on: this sidecar can
                        // finish the mint itself, and its books count the tokens at the
                        // deposit address until they are swept, like the proposer's do.
                        let _ = self.register(&req.recipient, true);
                        let mut st = self.state.lock().unwrap();
                        st.deposits.entry(format!("{}:{}", hex::encode(d.id.tx), d.id.log_index)).or_insert_with(|| DepositRec { cosigned: true, ..DepositRec::seen(&d) });
                        self.persist(&st);
                        (200, json!({ "key_index": sig.key_index, "sig": hex::encode(sig.sig) }))
                    }
                    Err(e) => (409, json!({ "error": e })),
                }
            }
            ("POST", "/sign/payout") | ("POST", "/redeem") => {
                if let Some(why) = self.check_rules().or_else(|| self.halted()) {
                    return (503, json!({ "error": format!("halted: {why}") }));
                }
                let v = match parsed() { Ok(v) => v, Err(e) => return bad(e) };
                let (Some(id), Some(to_s), Some(auth_s)) = (v["escrow_id"].as_str().and_then(h32), v["to"].as_str(), v["auth"].as_str()) else { return bad("escrow_id, to and auth are required".into()) };
                let Ok(to) = parse_eth_address(to_s) else { return bad("to must be an Ethereum address".into()) };
                let Some(auth) = hex::decode(auth_s).ok().and_then(|b| <[u8; 65]>::try_from(b).ok()) else { return bad("auth must be a 65-byte signature".into()) };
                let side = &self.side;
                let expiry = match v["expiry"].as_u64() {
                    Some(e) if path == "/sign/payout" => e,
                    _ => match side.eth.finalized() { Ok((_, t)) => t + self.set.payout_window, Err(e) => return (503, json!({ "error": e })) },
                };
                match side.approve_payout(&self.zc, &id, &to, expiry, &auth) {
                    Ok(ap) if path == "/sign/payout" => (200, json!({ "sig": hex::encode(ap.sig), "token": hex::encode(ap.token), "amount": ap.amount.to_string() })),
                    Ok(ap) => {
                        let mut st = self.state.lock().unwrap();
                        st.redeems.entry(hex::encode(id)).or_insert_with(|| RedeemRec { to: hex::encode(to), auth: hex::encode(auth), token: hex::encode(ap.token), amount: ap.amount.to_string(), ..RedeemRec::new("requested") });
                        self.persist(&st);
                        (200, json!({ "accepted": true, "token": hex::encode(ap.token), "amount": ap.amount.to_string() }))
                    }
                    Err(e) => (409, json!({ "error": e })),
                }
            }
            ("POST", "/claim") => {
                let v = match parsed() { Ok(v) => v, Err(e) => return bad(e) };
                let (Some(id), Some(pre)) = (v["escrow_id"].as_str().and_then(h32), v["preimage"].as_str().and_then(h32)) else { return bad("escrow_id and preimage are required".into()) };
                let side = &self.side;
                let p = match (Vault { eth: &side.eth, at: side.cfg.vault }).payout(&id) { Ok(p) => p, Err(e) => return (503, json!({ "error": e })) };
                if p.state == 0 || htlc_hashlock(&pre) != p.hashlock {
                    return (409, json!({ "error": "the vault holds no payout that this secret opens" }));
                }
                let mut st = self.state.lock().unwrap();
                let rec = st.redeems.entry(hex::encode(id)).or_insert_with(|| RedeemRec { to: hex::encode(p.to), token: hex::encode(p.token), amount: p.amount.to_string(), expiry: p.expiry, ..RedeemRec::new("locked") });
                if rec.preimage != hex::encode(pre) || rec.preimage_at == 0 {
                    rec.preimage_at = now();
                }
                rec.preimage = hex::encode(pre);
                if rec.status == "requested" {
                    rec.status = "locked".into();
                }
                self.persist(&st);
                (200, json!({ "accepted": true }))
            }
            ("GET", p) if p.starts_with("/redeem/") => {
                let key = p["/redeem/".len()..].to_lowercase();
                let st = self.state.lock().unwrap();
                match st.redeems.get(&key) {
                    Some(r) => (200, json!({ "status": r.status, "note": r.note, "to": r.to, "token": r.token, "amount": r.amount, "expiry": r.expiry })),
                    None => (404, json!({ "error": "no such redeem" })),
                }
            }
            ("GET", p) if p.starts_with("/deposits/") => {
                let Some(recipient) = Address::from_bech32(&p["/deposits/".len()..]) else { return bad("not a ZCrypt address".into()) };
                let addr = hex::encode(self.side.deposit_address(&recipient));
                let st = self.state.lock().unwrap();
                let list: Vec<Value> = st.deposits.values().filter(|d| d.to == addr).map(|d| json!({ "tx": d.tx, "log_index": d.log_index, "token": d.token, "raw": d.raw, "value": d.credit, "block": d.block, "status": d.status, "note": d.note })).collect();
                drop(st);
                (200, json!({ "deposit_address": format!("0x{addr}"), "registered": self.regs.lock().unwrap().list.contains_key(&addr), "deposits": list }))
            }
            _ => (404, json!({ "error": "not found" })),
        }
    }
}

/// How many waits sidecar `place` of `signers` sits out before it acts on `key`: 0 for the
/// one that goes first, then 1, 2, and so on. Every sidecar gets a different number.
fn turn_slot(key: &[u8], place: u64, signers: u64) -> u64 {
    let n = signers.max(1);
    let first = key.first().copied().unwrap_or(0) as u64 % n;
    (place % n + n - first) % n
}

fn recover_address(digest: &[u8; 32], sig: &[u8; 65]) -> Option<EthAddress> {
    let pk = bitcoin::secp256k1::PublicKey::from_slice(&recover_compressed(digest, sig)?).ok()?;
    keccak(&pk.serialize_uncompressed()[1..])[12..].try_into().ok()
}

fn wide(word: &[u8]) -> Result<u128, String> {
    if word.len() != 32 || word[..16].iter().any(|b| *b != 0) {
        return Err("balance does not fit in 128 bits".into());
    }
    Ok(u128::from_be_bytes(word[16..].try_into().unwrap()))
}

/// Largest request body accepted. An opening proof is the biggest thing a peer sends.
const MAX_BODY: usize = zcrypt_core::htlc_shield::OPENING_PROOF_MAX * 2 + 64 * 1024;

fn handle(mut stream: TcpStream, app: &App) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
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
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let (method, target) = (first.next().unwrap_or("").to_ascii_uppercase(), first.next().unwrap_or("").to_string());
    let len = lines.filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse::<usize>());
    let len = match len {
        None => 0,
        // A mint request carries an opening proof; nothing here is larger than that.
        Some(Ok(n)) if n <= MAX_BODY => n,
        Some(_) => {
            let _ = stream.write_all(&http_response(400, "{\"error\":\"bad or oversized content-length\"}"));
            return;
        }
    };
    if !target.starts_with('/') || target.len() > 4096 {
        let _ = stream.write_all(&http_response(400, "{\"error\":\"bad path\"}"));
        return;
    }
    let mut body = buf[head_end..].to_vec();
    while body.len() < len {
        let n = match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(len);
    let path = target.split('?').next().unwrap_or("/").to_string();
    let (status, out) = app.route(&method, &path, &body);
    let _ = stream.write_all(&http_response(status, &out.to_string()));
}

fn main() {
    let zc = Zcrypt::new(&need("ZC_URL"));
    let eth_url = need("ETH_URL");
    // Which Ethereum nodes are believed is settled before one of them is asked anything.
    let witness_urls: Vec<String> = env("ETH_WITNESS_URLS", "").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let witnesses = check_eth_endpoints(&eth_url, &witness_urls, flag("USDT_ALLOW_PLAIN_HTTP_ETH"), flag("USDT_ALLOW_NO_WITNESS")).unwrap_or_else(|e| {
        die(&format!("{e}. A node of your own on a private network: USDT_ALLOW_PLAIN_HTTP_ETH=1. A rehearsal with one Ethereum view, or exactly two sidecars on two different Ethereum nodes that both sign everything: USDT_ALLOW_NO_WITNESS=1."))
    });
    if witnesses.len() < witness_urls.len() {
        eprintln!("[usdt] WARNING: a witness that is ETH_URL again is not a witness and is left out");
    }
    if witnesses.is_empty() {
        eprintln!("[usdt] WARNING: NO WITNESS ETHEREUM NODE. This sidecar signs on the word of {eth_url} alone. That is right for a rehearsal, or when exactly two sidecars run on two different Ethereum nodes and both sign everything. It is wrong for anything else.");
    }
    let eth = Eth::new(&eth_url);
    let eth_chain_id = num("ETH_CHAIN_ID", 0);
    match eth.chain_id() {
        Ok(id) if id == eth_chain_id => {}
        Ok(id) => die(&format!("ETH_URL is chain {id} but ETH_CHAIN_ID is {eth_chain_id}")),
        Err(e) => die(&format!("ETH_URL: {e}")),
    }
    let addr = |k: &str| parse_eth_address(&need(k)).unwrap_or_else(|e| die(&format!("{k}: {e}")));
    let (factory, vault_at) = (addr("USDT_FACTORY"), addr("USDT_VAULT"));

    // The contracts must be the ones this binary was built with, wired to each other.
    let word = |to: &EthAddress, sig: &str| eth.call_latest(to, &calldata(sig, &[])).unwrap_or_else(|e| die(&format!("{sig}: {e}")));
    let as_addr = |w: Vec<u8>| -> EthAddress { w.get(12..32).and_then(|b| b.try_into().ok()).unwrap_or_else(|| die("a contract returned a malformed address")) };
    let code_hash: [u8; 32] = word(&factory, "forwarderCodeHash()").try_into().unwrap_or_else(|_| die("forwarderCodeHash() is malformed"));
    if code_hash != keccak(&artifact("Forwarder").unwrap_or_else(|e| die(&e))) {
        die("USDT_FACTORY does not deploy the forwarder this sidecar was built with");
    }
    if as_addr(word(&factory, "vault()")) != vault_at {
        die("USDT_FACTORY does not sweep into USDT_VAULT");
    }
    let reserve = as_addr(word(&vault_at, "reserve()"));
    if as_addr(word(&factory, "reserve()")) != reserve {
        die("the factory and the vault name different reserves");
    }

    let vault_key = SecretKey::from_slice(&secret_hex("USDT_VAULT_KEY_FILE")).unwrap_or_else(|_| die("USDT_VAULT_KEY_FILE is not a valid key"));
    let relayer = SecretKey::from_slice(&secret_hex("USDT_RELAYER_KEY_FILE")).unwrap_or_else(|_| die("USDT_RELAYER_KEY_FILE is not a valid key"));
    let on_chain = Vault { eth: &eth, at: vault_at }.signers().unwrap_or_else(|e| die(&format!("vault signers: {e}")));
    let place = on_chain.iter().position(|a| *a == eth_address(&vault_key)).unwrap_or_else(|| die("USDT_VAULT_KEY_FILE is not one of the vault's signers")) as u64;
    let phrase = std::fs::read_to_string(need("USDT_GAS_PHRASE_FILE")).unwrap_or_else(|e| die(&format!("USDT_GAS_PHRASE_FILE: {e}")));
    let gas = Account::from_mnemonic(phrase.trim(), "").unwrap_or_else(|| die("USDT_GAS_PHRASE_FILE does not hold a valid phrase"));

    let cfg = Config {
        eth_chain_id,
        factory,
        vault: vault_at,
        forwarder_code_hash: code_hash,
        zc_chain_id: swap::chain_id().to_vec(),
        max_mint_timeout_blocks: num("USDT_MINT_TIMEOUT_BLOCKS", 259_200),
        zc_block_secs: 1,
        min_claim_window_secs: num("USDT_MIN_CLAIM_WINDOW_SECS", 3_600),
        settle_margin_secs: num("USDT_SETTLE_MARGIN_SECS", 43_200),
        // Half an hour over the window: sidecars read "now" from final blocks, which differ a little.
        max_payout_window_secs: num("USDT_PAYOUT_WINDOW_SECS", 21_600) + 1_800,
    };
    let mut side = Sidecar::new(cfg.clone(), &eth_url, secret_hex("USDT_MINT_SEED_FILE"), vault_key);
    side.zc_max_lag_secs = num("USDT_ZC_MAX_LAG_SECS", 60);
    side.log_chunk = num("USDT_LOG_CHUNK", 500).max(1);
    side.eth_clock_check = match var("USDT_ETH_CLOCK_CHECK") {
        Some(v) => v != "0",
        None => !is_loopback_url(&eth_url),
    };
    for w in witnesses.iter().map(String::as_str) {
        match Eth::new(w).chain_id() {
            Ok(id) if id == eth_chain_id => side.add_witness(w),
            other => die(&format!("witness {w}: wrong chain or unreachable ({other:?})")),
        }
    }

    let state_path = PathBuf::from(env("USDT_STATE", "./usdt-sidecar-state.json"));
    let halt_path = PathBuf::from(env("USDT_HALT_FILE", &format!("{}.halt", state_path.display())));
    let vetted: Vetted = Default::default();
    let rules_halt: RulesHalt = Default::default();
    {
        let (halt_path, rules_halt, vetted) = (halt_path.clone(), rules_halt.clone(), vetted.clone());
        side.refuse = Box::new(move |token| refusal(&halt_path, &rules_halt, &vetted, token));
    }
    let mut state: State = match std::fs::read(&state_path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| die(&format!("state file {} is unreadable: {e}", state_path.display()))),
        Err(_) => {
            let start = match var("USDT_ETH_START_BLOCK") {
                Some(v) => v.parse().unwrap_or_else(|_| die("USDT_ETH_START_BLOCK is not a number")),
                None => eth.finalized().map(|f| f.0).unwrap_or_else(|e| die(&format!("finalized block: {e}"))),
            };
            State { eth_block: start.saturating_sub(1), vault_block: start, zc_height: num("USDT_ZC_START", 0) as i64, ..Default::default() }
        }
    };
    // The watched addresses: their own file, plus any an older state file still carries.
    let reg_path = PathBuf::from(env("USDT_REGISTRATIONS", &format!("{}.registrations", state_path.display())));
    let mut regs = Regs::load(&reg_path);
    for (a, r) in std::mem::take(&mut state.registrations) {
        regs.list.entry(a).or_insert(Reg { recipient: r, seen: now() });
    }
    for (a, r) in &regs.list {
        match Address::from_bech32(&r.recipient) {
            Some(addr) if hex::encode(side.register(&addr)) == *a => {}
            _ => die("the registrations file holds a registration that does not match its address"),
        }
    }
    regs.compact(&reg_path);
    if regs.file.is_none() {
        die(&format!("cannot write the registrations file {}", reg_path.display()));
    }
    state.gas.retain(|g| !g.spent);
    let rules_ack = var("USDT_VAULT_RULES").map(|v| parse_eth_address(&v).unwrap_or_else(|e| die(&format!("USDT_VAULT_RULES: {e}"))));
    let rules_ack_path = PathBuf::from(env("USDT_RULES_ACK_FILE", &format!("{}.rules-ack", state_path.display())));
    let rules_code_ack = var("USDT_VAULT_RULES_CODE").map(|v| h32(&v).unwrap_or_else(|| die("USDT_VAULT_RULES_CODE must be 64 hex characters")));

    let keyset_dir = PathBuf::from(env("USDT_KEYSET_DIR", &state_path.parent().unwrap_or(std::path::Path::new(".")).join("keysets").display().to_string()));

    let app = Arc::new(App {
        set: Settings {
            peers: env("USDT_PEERS", "").split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
            halt_path,
            state_path,
            payout_window: num("USDT_PAYOUT_WINDOW_SECS", 21_600),
            takeover_secs: num("USDT_TAKEOVER_SECS", 90),
            eth_takeover_secs: num("USDT_ETH_TAKEOVER_SECS", num("USDT_TAKEOVER_SECS", 90) * 2),
            log_chunk: num("USDT_LOG_CHUNK", 500).max(1),
            reserve,
            claim_search_blocks: num("USDT_CLAIM_SEARCH_BLOCKS", 60_000),
            reg_path,
            reg_max: num("USDT_MAX_REGISTRATIONS", 100_000),
            reg_per_window: num("USDT_REGISTER_PER_WINDOW", 2_000),
            reg_window_secs: num("USDT_REGISTER_WINDOW_SECS", 3_600),
            reg_ttl_secs: num("USDT_REGISTRATION_TTL_SECS", 2_592_000),
            rules_ack,
            rules_code_ack,
            rules_ack_path,
            keyset_dir,
        },
        side,
        state: Mutex::new(state),
        zc,
        threshold: num("USDT_MINT_THRESHOLD", 2) as u32,
        place,
        signers: on_chain.len() as u64,
        gas,
        relayer,
        short_ticks: Mutex::new(Default::default()),
        vetted,
        expired_seen: Mutex::new(Default::default()),
        lock_ready: Mutex::new(Default::default()),
        regs: Mutex::new(regs),
        reg_sweep_at: Mutex::new(0),
        rules_halt,
        burning: Mutex::new(()),
        burn_logged: Mutex::new(Default::default()),
    });
    // The state file no longer carries the registrations.
    app.persist(&app.state.lock().unwrap());
    match app.check_rules() {
        Some(why) => eprintln!("[usdt] {why}"),
        None => println!("[usdt] vault rules 0x{}", app.state.lock().unwrap().vault_rules),
    }
    app.vet_tokens();
    println!(
        "[usdt] sidecar {} of {}: vault 0x{}, factory 0x{}, {} tokens served, {} peers, {} witness nodes",
        app.place + 1,
        app.signers,
        hex::encode(vault_at),
        hex::encode(factory),
        app.served().len(),
        app.set.peers.len(),
        app.side.witnesses.len()
    );
    println!("[usdt] gas wallet {} (holds {} atomic ZCRYPT), relayer 0x{}", app.gas.normal_address().to_bech32(), app.gas_balance(), hex::encode(eth_address(&app.relayer)));

    let listen = env("USDT_LISTEN", "0.0.0.0:8790");
    let listener = TcpListener::bind(&listen).unwrap_or_else(|e| die(&format!("bind {listen}: {e}")));
    println!("[usdt] listening on {listen}");
    let a2 = app.clone();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let a = a2.clone();
            std::thread::spawn(move || handle(s, &a));
        }
    });
    let poll = Duration::from_secs(num("USDT_POLL_SECS", 5).max(1));
    // Burning collected payouts has its own thread, so nothing the main loop waits on
    // (an Ethereum transaction, a slow peer, a proof) can hold it up.
    let a3 = app.clone();
    std::thread::spawn(move || loop {
        a3.burn_collected();
        std::thread::sleep(poll);
    });
    loop {
        app.tick();
        std::thread::sleep(poll);
    }
}

#[cfg(test)]
mod tests {
    use super::turn_slot;

    #[test]
    fn every_sidecar_gets_a_different_turn() {
        for signers in 1..=5u64 {
            for first_byte in 0..=255u8 {
                let key = [first_byte, 7, 7];
                let mut slots: Vec<u64> = (0..signers).map(|place| turn_slot(&key, place, signers)).collect();
                // Exactly one goes first, and no two share a wait.
                assert_eq!(slots.iter().filter(|s| **s == 0).count(), 1, "signers {signers}, key {first_byte}");
                slots.sort_unstable();
                assert_eq!(slots, (0..signers).collect::<Vec<_>>(), "signers {signers}, key {first_byte}");
            }
        }
    }

    #[test]
    fn the_turn_moves_with_the_item() {
        // With three signers, each of them goes first for some item.
        let firsts: std::collections::BTreeSet<u64> = (0..=255u8).map(|b| (0..3).find(|p| turn_slot(&[b], *p, 3) == 0).unwrap()).collect();
        assert_eq!(firsts.len(), 3);
        // An empty key and no signers do not panic.
        assert_eq!(turn_slot(&[], 0, 0), 0);
    }
}
