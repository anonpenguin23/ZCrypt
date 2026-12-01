//! Tokens on Ethereum in, their coins on ZCrypt out, and back: USDT as zUSDT first, and any
//! other ordinary ERC-20 the vault's signers enable. This module is the rules and the
//! Ethereum plumbing; `bin/usdt_sidecar.rs` is the daemon around it. `tests/usdt_bridge.rs`
//! runs it against a local Ethereum node and an in-process ZCrypt node, and
//! `bin/usdt_bridge_3node.rs` against a mainnet fork and the 3-validator network.
//!
//! One [`Sidecar`] is one operator. It holds an ML-DSA key (its share of the mint authority
//! of every bridged asset) and a secp256k1 key (its share of the vault on Ethereum). It never
//! holds tokens or coins. It answers two questions, each from its own view of both chains:
//!
//! Which tokens are carried, which asset each one backs, and its minimum and fees are all
//! read from the vault on Ethereum, so every sidecar and every wallet sees the same list.
//! A token with more decimals than its asset is scaled: `unit` token units stand behind one
//! unit of the asset, and whatever is left below one unit stays in the vault unminted.
//!
//! * [`Sidecar::approve_mint`]: did real USDT, final on Ethereum, arrive at the deposit address
//!   that belongs to this ZCrypt recipient, and does the proposed mint create exactly the coin
//!   that deposit is allowed to create?
//! * [`Sidecar::approve_payout`]: is there an open burn escrow of zUSDT on ZCrypt for exactly
//!   this amount and hashlock, with enough time left to settle?
//!
//! A deposit address is the CREATE2 address of a forwarder whose salt is a hash of the
//! recipient's ZCrypt address, so nobody holds a key for it and nobody can re-point it.
//!
//! **One mint per deposit, without a new consensus rule.** Every parameter of the minted coin
//! is a function of the deposit: the value is what arrived, the owner is the recipient the
//! address was derived from, and the blind is a public hash of the deposit id. A second mint
//! for the same deposit would have to create the same commitment, and the commitment tree
//! refuses a duplicate. So even a sidecar that signs twice cannot mint twice.

use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sha3::Keccak256;
use std::collections::HashMap;
use zcrypt_core::hash::Hash;
use zcrypt_core::htlc_shield::CoinOpening;
use zcrypt_core::keys::Address;
use zcrypt_core::mint_auth::{self, MintKeySet, MintSigner, SignerSig};
use zcrypt_shield::{Blind, Commitment};

pub type EthAddress = [u8; 20];

pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// `keccak256("Transfer(address,address,uint256)")`.
pub fn transfer_topic() -> [u8; 32] {
    keccak(b"Transfer(address,address,uint256)")
}

fn selector(signature: &str) -> [u8; 4] {
    keccak(signature.as_bytes())[..4].try_into().unwrap()
}

fn word_addr(a: &EthAddress) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn word_u64(x: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&x.to_be_bytes());
    w
}

fn word_u128(x: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&x.to_be_bytes());
    w
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn unhex(v: &Value) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or("expected a hex string")?;
    hex::decode(s.trim_start_matches("0x")).map_err(|e| format!("bad hex: {e}"))
}

fn hex_u64(v: &Value) -> Result<u64, String> {
    let s = v.as_str().ok_or("expected a hex number")?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| format!("bad number: {e}"))
}

/// A 32-byte word that must fit a `u64`. A larger amount is refused, never truncated.
fn word_to_u64(w: &[u8]) -> Result<u64, String> {
    if w.len() != 32 || w[..24].iter().any(|b| *b != 0) {
        return Err("amount does not fit 64 bits".into());
    }
    Ok(u64::from_be_bytes(w[24..].try_into().unwrap()))
}

/// The salt of a recipient's deposit address.
pub fn deposit_salt(recipient: &Address) -> [u8; 32] {
    let mut m = b"ZC-USDT-DEPOSIT-v1".to_vec();
    m.extend_from_slice(&recipient.to_bytes());
    keccak(&m)
}

/// The CREATE2 address `factory` would deploy `salt`'s forwarder at.
pub fn create2_address(factory: &EthAddress, salt: &[u8; 32], init_code_hash: &[u8; 32]) -> EthAddress {
    let mut m = vec![0xff];
    m.extend_from_slice(factory);
    m.extend_from_slice(salt);
    m.extend_from_slice(init_code_hash);
    keccak(&m)[12..].try_into().unwrap()
}

/// One USDT transfer log: the transaction and the position of the log in its block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DepositId {
    pub tx: [u8; 32],
    pub log_index: u64,
}

fn deposit_tagged(tag: &[u8], eth_chain_id: u64, id: &DepositId) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag);
    h.update(eth_chain_id.to_be_bytes());
    h.update(id.tx);
    h.update(id.log_index.to_be_bytes());
    h.finalize().into()
}

/// The preimage of a deposit's mint escrow. It is public on purpose: anyone may complete the
/// mint, and the coin can only go to the recipient fixed when the escrow was opened.
pub fn deposit_preimage(eth_chain_id: u64, id: &DepositId) -> [u8; 32] {
    deposit_tagged(b"ZC-USDT-MINT-PREIMAGE-v1", eth_chain_id, id)
}

/// The blind of a deposit's coin. Public and deterministic, like a staking reward coin's:
/// the mint is public anyway, and spending the coin still needs the recipient's spend key.
pub fn deposit_blind(eth_chain_id: u64, id: &DepositId) -> Blind {
    let d0 = deposit_tagged(b"ZC-USDT-MINT-BLIND-0-v1", eth_chain_id, id);
    let d1 = deposit_tagged(b"ZC-USDT-MINT-BLIND-1-v1", eth_chain_id, id);
    core::array::from_fn(|i| {
        let d = if i < 4 { &d0 } else { &d1 };
        let o = (i % 4) * 8;
        zcrypt_shield::field_limb(u64::from_le_bytes(d[o..o + 8].try_into().unwrap()))
    })
}

/// The randomness of the note in a deposit's coin. Public, like the blind: the note only
/// repeats what the deposit already shows. Being fixed, every sidecar can rebuild the exact
/// note and refuse to sign a mint whose note the recipient's wallet could not read.
pub fn deposit_note_seed(eth_chain_id: u64, id: &DepositId) -> [u8; 32] {
    deposit_tagged(b"ZC-USDT-MINT-NOTE-v1", eth_chain_id, id)
}

/// A sidecar's mint key for one asset. ZCrypt lets a key set mint one asset only, so every
/// bridged asset has its own key set: each operator's key for it is derived from the one
/// seed that operator keeps, and the asset's id.
pub fn asset_mint_signer(master: &[u8; 32], asset_id: u64) -> MintSigner {
    let mut h = Sha256::new();
    h.update(b"ZC-BRIDGE-MINT-KEY-v1");
    h.update(master);
    h.update(asset_id.to_be_bytes());
    MintSigner::from_seed(&h.finalize().into())
}

/// Minimal Ethereum JSON-RPC client.
pub struct Eth {
    url: String,
}

impl Eth {
    pub fn new(url: &str) -> Self {
        Self { url: url.to_string() }
    }

    pub fn rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        // Through Tor when the wallet has it on; a local node is reached directly.
        let reply: Value = crate::proxied_agent(&self.url, 30)
            .post(&self.url)
            .send_json(json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }))
            .map_err(|e| format!("{method}: {e}"))?
            .into_json()
            .map_err(|e| format!("{method}: {e}"))?;
        if let Some(e) = reply.get("error") {
            return Err(format!("{method}: {e}"));
        }
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn chain_id(&self) -> Result<u64, String> {
        hex_u64(&self.rpc("eth_chainId", json!([]))?)
    }

    /// Number and timestamp of the latest block Ethereum treats as final.
    pub fn finalized(&self) -> Result<(u64, u64), String> {
        let b = self.rpc("eth_getBlockByNumber", json!(["finalized", false]))?;
        if b.is_null() {
            return Err("the node reports no finalized block".into());
        }
        Ok((hex_u64(&b["number"])?, hex_u64(&b["timestamp"])?))
    }

    pub fn call(&self, to: &EthAddress, data: &[u8], block: u64) -> Result<Vec<u8>, String> {
        unhex(&self.rpc(
            "eth_call",
            json!([{ "to": hex0x(to), "data": hex0x(data) }, format!("0x{block:x}")]),
        )?)
    }

    fn call_addr_arg(&self, to: &EthAddress, sig: &str, who: &EthAddress, block: u64) -> Result<Vec<u8>, String> {
        let mut data = selector(sig).to_vec();
        data.extend_from_slice(&word_addr(who));
        let out = self.call(to, &data, block)?;
        if out.len() != 32 {
            return Err(format!("{sig} returned {} bytes", out.len()));
        }
        Ok(out)
    }

    /// Token balance as the full 256-bit word (compare words, do not truncate).
    pub fn balance_of(&self, token: &EthAddress, who: &EthAddress, block: u64) -> Result<[u8; 32], String> {
        Ok(self.call_addr_arg(token, "balanceOf(address)", who, block)?.try_into().unwrap())
    }

    /// Whether the token's issuer has frozen `who`. Tether and Circle spell the question
    /// differently; a token that answers neither has no freeze list.
    pub fn is_frozen(&self, token: &EthAddress, who: &EthAddress, block: u64) -> bool {
        ["isBlackListed(address)", "isBlacklisted(address)"].iter().any(|sig| self.call_addr_arg(token, sig, who, block).map(|w| w.iter().any(|b| *b != 0)).unwrap_or(false))
    }

    /// The token's own `decimals()`.
    pub fn decimals(&self, token: &EthAddress) -> Result<u64, String> {
        let out = self.call_latest(token, &calldata("decimals()", &[]))?;
        word_to_u64(&out).map_err(|_| "the token does not report its decimals".to_string())
    }

    pub fn logs(&self, filter: Value) -> Result<Vec<Value>, String> {
        Ok(self.rpc("eth_getLogs", json!([filter]))?.as_array().cloned().unwrap_or_default())
    }

    /// One storage word of a contract, at the latest block.
    pub fn storage_at(&self, at: &EthAddress, slot: &[u8; 32]) -> Result<[u8; 32], String> {
        unhex(&self.rpc("eth_getStorageAt", json!([hex0x(at), hex0x(slot), "latest"]))?)?.try_into().map_err(|_| "eth_getStorageAt did not return one word".to_string())
    }

    /// The hash of the code at an address, at the latest block.
    pub fn code_hash(&self, at: &EthAddress) -> Result<[u8; 32], String> {
        Ok(keccak(&unhex(&self.rpc("eth_getCode", json!([hex0x(at), "latest"]))?)?))
    }
}

/// Whether an RPC error is the contract's own answer (a revert), which asking again will
/// not change. Everything else (no connection, a rate limit, a node that is behind) is
/// taken as "could not tell".
fn is_revert(e: &str) -> bool {
    e.contains("revert")
}

/// Why a log was not read as a deposit.
enum Skip {
    /// It is not a deposit the bridge mints for, and never will be.
    Not(String),
    /// The node could not say. The same log may be a deposit when it is asked again.
    Retry(String),
}

impl Skip {
    fn text(self) -> String {
        match self {
            Skip::Not(e) | Skip::Retry(e) => e,
        }
    }
}

impl From<String> for Skip {
    fn from(e: String) -> Self {
        Skip::Not(e)
    }
}

impl From<&str> for Skip {
    fn from(e: &str) -> Self {
        Skip::Not(e.to_string())
    }
}

/// What every sidecar must agree on. None of it is secret.
#[derive(Clone, Debug)]
pub struct Config {
    pub eth_chain_id: u64,
    pub factory: EthAddress,
    pub vault: EthAddress,
    /// `DepositFactory.forwarderCodeHash()`.
    pub forwarder_code_hash: [u8; 32],
    pub zc_chain_id: Vec<u8>,
    /// A mint escrow may stay open at most this many ZCrypt blocks.
    pub max_mint_timeout_blocks: u64,
    pub zc_block_secs: u64,
    /// The receiver gets at least this long to collect a payout on Ethereum.
    pub min_claim_window_secs: u64,
    /// After the payout expires on Ethereum, the burn escrow must stay open this long, so the
    /// operators can still burn the zUSDT of a payout collected at the last moment.
    pub settle_margin_secs: u64,
    /// The furthest ahead a payout may expire when it is signed. A requester cannot ask
    /// for an expiry of their own choosing beyond the window the sidecars use themselves.
    pub max_payout_window_secs: u64,
}

/// A token the vault carries, as the vault records it. All of it is fixed when the token is
/// enabled, except `reserved`, which moves with every payout.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// The token contract. A log from any other address is not a deposit of this token.
    pub token: EthAddress,
    /// The ZCrypt asset it backs.
    pub asset_id: u64,
    /// The Ethereum block it was enabled in. Earlier deposits are not minted.
    pub enabled_at: u64,
    /// Token units behind one unit of the asset (1 when both have the same decimals).
    pub unit: u128,
    pub hot_cap: u128,
    pub daily_limit: u128,
    pub reserved: u128,
}

/// A token's minimum and fees, in units of its asset. Read from the vault for a given
/// Ethereum block; the terms of a deposit are the ones of its own block and never change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Terms {
    /// Smallest deposit and smallest payout.
    pub min_amount: u64,
    /// Kept from every deposit. It pays for the Ethereum transaction that moves the deposit
    /// into the vault. The coin minted is the deposit less this.
    pub mint_fee: u64,
    /// Kept from every payout: it pays for the two Ethereum transactions of a redeem.
    pub redeem_fee: u64,
}

/// A transfer of a carried token into a deposit address, as one sidecar sees it in final
/// blocks, with what it is worth on ZCrypt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub id: DepositId,
    pub token: EthAddress,
    pub asset_id: u64,
    pub to: EthAddress,
    /// What arrived, in the token's own units.
    pub value: u128,
    /// The coin this deposit mints, in units of the asset: the deposit less the mint fee.
    pub credit: u64,
    pub block: u64,
}

/// A Transfer log before it is priced.
struct RawTransfer {
    id: DepositId,
    token: EthAddress,
    to: EthAddress,
    value: u128,
    block: u64,
}

/// A payout a sidecar agreed to sign.
#[derive(Clone, Debug)]
pub struct Approved {
    /// This sidecar's 65-byte vault signature.
    pub sig: [u8; 65],
    pub token: EthAddress,
    /// In the token's own units.
    pub amount: u128,
    pub hashlock: Hash,
}

/// A reason not to sign anything for a token right now (a halt), if there is one.
pub type Refuse = Box<dyn Fn(&EthAddress) -> Option<String> + Send + Sync>;

/// A proposal to mint the coin of one deposit. Built by whoever coordinates (any sidecar, or
/// the user's wallet); every sidecar checks it from scratch.
#[derive(Clone)]
pub struct MintRequest {
    pub deposit: DepositId,
    pub recipient: Address,
    pub opening: CoinOpening,
    pub timeout_height: u64,
}

/// The parts of a ZCrypt escrow a payout decision depends on.
#[derive(Clone, Debug)]
pub struct EscrowView {
    /// The 33-byte key the burn lock committed to (the `0x67` form). For a zUSDT redeem it
    /// is the key that signs the Ethereum address to pay.
    pub payout_key: Vec<u8>,
    pub is_burn: bool,
    pub open: bool,
    /// Settled with its secret. For a burn lock: the coins are burned.
    pub claimed: bool,
    pub asset_id: u64,
    pub value: u64,
    pub hashlock: Hash,
    pub timeout_height: u64,
}

/// Where a ZCrypt node says it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZcTip {
    pub height: u64,
    /// The time of its latest block, unix seconds.
    pub time: u64,
    /// The node's own word that it is still replaying history.
    pub catching_up: bool,
}

/// A sidecar's access to ZCrypt: where the node is, one escrow, and the one transaction a
/// sidecar sends for a redeem (the claim that burns the coins).
pub trait ZcView {
    fn tip(&self) -> Result<ZcTip, String>;
    /// `Ok(None)` only when the node answered and has no such escrow.
    fn escrow(&self, id: &Hash) -> Result<Option<EscrowView>, String>;
    /// Settle an escrow with its secret.
    fn claim(&self, id: &Hash, preimage: &[u8; 32]) -> Result<(), String>;
}

/// Whether a ZCrypt node's answers may be acted on. A node that is replaying history answers
/// with the state of some past block: there, a burn lock that timed out long ago still
/// reads "open" with a day to run, and a sidecar that believed it would pay out for coins
/// their owner already has back. So the node must say it is in sync, and its latest block
/// must be no older than `max_lag_secs` by this machine's clock and by final Ethereum time
/// (a clock this machine does not set).
pub fn zc_fresh(tip: &ZcTip, wall_clock: u64, eth_final_time: Option<u64>, max_lag_secs: u64) -> Result<(), String> {
    if tip.catching_up {
        return Err(format!("the ZCrypt node is still catching up (at height {}); nothing is signed until it is in sync", tip.height));
    }
    let limit = tip.time.saturating_add(max_lag_secs);
    if limit < wall_clock {
        return Err(format!("the ZCrypt node's latest block is {} seconds old; nothing is signed on stale state", wall_clock - tip.time));
    }
    if let Some(eth) = eth_final_time.filter(|t| limit < *t) {
        return Err(format!("the ZCrypt node's latest block is {} seconds older than final Ethereum; nothing is signed on stale state", eth - tip.time));
    }
    Ok(())
}

fn wall_clock() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Whether `url` names this machine itself.
pub fn is_loopback_url(url: &str) -> bool {
    let rest = url.split("://").nth(1).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Check the Ethereum endpoints a sidecar is about to believe, and return the witnesses that
/// count: the ones that are not the primary under another spelling.
///
/// A sidecar signs on what its Ethereum node says. Over plain http to another machine,
/// anyone on the path can say it instead. With no witness, one provider's word mints coins.
/// Both are refused, except for a node on this machine itself (a rehearsal on a local
/// chain), or with the two overrides, which the daemon takes from its environment.
pub fn check_eth_endpoints(primary: &str, witnesses: &[String], allow_plain_http: bool, allow_no_witness: bool) -> Result<Vec<String>, String> {
    let norm = |u: &str| u.trim().trim_end_matches('/').to_ascii_lowercase();
    let local = is_loopback_url(primary);
    for u in std::iter::once(primary).chain(witnesses.iter().map(String::as_str)) {
        if !is_loopback_url(u) && !norm(u).starts_with("https://") && !allow_plain_http {
            return Err(format!("the Ethereum endpoint {u} is not https and not on this machine: whoever sits between could answer for it"));
        }
    }
    let mut distinct: Vec<String> = vec![];
    for w in witnesses {
        if norm(w) != norm(primary) && !distinct.iter().any(|d| norm(d) == norm(w)) {
            distinct.push(w.trim().to_string());
        }
    }
    if distinct.is_empty() && !local && !allow_no_witness {
        return Err("no witness Ethereum node is set (one that is not the primary): a single provider's word would mint coins".into());
    }
    Ok(distinct)
}

/// The slot a proxy keeps its implementation in (ERC-1967): keccak256("eip1967.proxy.implementation") - 1.
pub const RULES_SLOT: [u8; 32] = [
    0x36, 0x08, 0x94, 0xa1, 0x3b, 0xa1, 0xa3, 0x21, 0x06, 0x67, 0xc8, 0x28, 0x49, 0x2d, 0xb9, 0x8d, 0xca, 0x3e, 0x20, 0x76, 0xcc, 0x37, 0x35, 0xa9, 0x20, 0xa3, 0xca, 0x50, 0x5d, 0x38,
    0x2b, 0xbc,
];

/// The vault's `PayoutLocked` and `PayoutClaimed` events of a block range.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultEvents {
    /// `(escrow id, expiry, block)`.
    pub locked: Vec<(Hash, u64, u64)>,
    /// `(escrow id, preimage, block)`.
    pub claimed: Vec<(Hash, [u8; 32], u64)>,
}

/// How one attempt to burn the coins behind a payout ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Burn {
    /// The vault has not paid this out (yet): there is nothing to burn.
    NotCollected,
    /// The burn escrow reads claimed: the coins are gone, by this attempt or an earlier one.
    Burned,
    /// A ZCrypt node that is in sync has no such escrow any more. It was settled long ago.
    Gone,
}

/// One attempt to burn the coins behind a payout, with everything learned on the way, so
/// the caller can keep it and say how urgent a failure is.
#[derive(Clone, Debug)]
pub struct BurnAttempt {
    /// The secret, once known. Kept by the caller, so it is looked up on Ethereum once.
    pub preimage: Option<[u8; 32]>,
    /// The payout's state on the vault, when it could be read.
    pub vault_state: Option<u8>,
    /// ZCrypt blocks left before the burn escrow times out, when both could be read.
    pub blocks_left: Option<u64>,
    /// The escrow timed out before it was burned. Trying again cannot help.
    pub lost: bool,
    pub outcome: Result<Burn, String>,
}

/// The deterministic parts of a deposit's mint.
pub struct MintTerms {
    pub asset_id: u64,
    pub value: u64,
    pub hashlock: Hash,
    pub preimage: [u8; 32],
    pub commitment: Commitment,
}

pub struct Sidecar {
    pub cfg: Config,
    pub eth: Eth,
    /// More Ethereum nodes, ideally run by other people. A deposit must look the same on
    /// every one of them before this sidecar signs for it.
    pub witnesses: Vec<Eth>,
    mint_master: [u8; 32],
    /// The key set of each bridged asset this sidecar has been given and found itself in.
    keysets: std::sync::RwLock<HashMap<u64, MintKeySet>>,
    vault_key: SecretKey,
    /// Deposit address -> the recipient's encoded ZCrypt address. Behind a lock so a
    /// registration never has to wait for a mint in progress.
    watched: std::sync::RwLock<HashMap<EthAddress, Vec<u8>>>,
    /// The tokens the vault carries, as last read. The admin can change a token's two
    /// limits, so the daemon reads the list again on every pass.
    tokens: std::sync::RwLock<Vec<Token>>,
    /// Asked before every signature. The daemon sets it to its halt rules.
    pub refuse: Refuse,
    /// The oldest latest block a ZCrypt node may report and still be believed ([`zc_fresh`]).
    pub zc_max_lag_secs: u64,
    /// Ethereum blocks per log query. Hosted nodes cap the range of one `eth_getLogs`.
    pub log_chunk: u64,
    /// Whether the ZCrypt node's latest block is also held against final Ethereum time.
    /// On, except against a rehearsal chain, whose clock is whatever the rehearsal made it.
    pub eth_clock_check: bool,
}

impl Sidecar {
    pub fn new(cfg: Config, eth_url: &str, mint_master: [u8; 32], vault_key: SecretKey) -> Self {
        Self {
            cfg,
            eth: Eth::new(eth_url),
            witnesses: vec![],
            mint_master,
            keysets: Default::default(),
            vault_key,
            watched: Default::default(),
            tokens: Default::default(),
            refuse: Box::new(|_| None),
            zc_max_lag_secs: 60,
            log_chunk: 500,
            eth_clock_check: true,
        }
    }

    /// The ZCrypt height to act on, from a node that passes [`zc_fresh`]. Every mint and
    /// every payout starts here. `eth_final_time` is the time of the final Ethereum block,
    /// where the caller has it.
    pub fn zc_height(&self, zc: &dyn ZcView, eth_final_time: Option<u64>) -> Result<u64, String> {
        let tip = zc.tip().map_err(|e| format!("the ZCrypt node did not answer: {e}"))?;
        zc_fresh(&tip, wall_clock(), eth_final_time.filter(|_| self.eth_clock_check), self.zc_max_lag_secs)?;
        Ok(tip.height)
    }

    /// This sidecar's mint public key for an asset.
    pub fn mint_pubkey(&self, asset_id: u64) -> Vec<u8> {
        asset_mint_signer(&self.mint_master, asset_id).pubkey()
    }

    /// Tell this sidecar the key set that mints an asset. It must be well formed and hold
    /// this sidecar's own key for that asset.
    pub fn set_keyset(&self, asset_id: u64, keyset: MintKeySet) -> Result<(), String> {
        if !keyset.is_valid() || !keyset.pubkeys.contains(&self.mint_pubkey(asset_id)) {
            return Err("that key set is malformed or does not hold this sidecar's key for the asset".into());
        }
        self.keysets.write().unwrap().insert(asset_id, keyset);
        Ok(())
    }

    pub fn keyset(&self, asset_id: u64) -> Option<MintKeySet> {
        self.keysets.read().unwrap().get(&asset_id).cloned()
    }

    /// Read the list of carried tokens from the vault, in a final block.
    pub fn refresh_tokens(&self) -> Result<Vec<Token>, String> {
        let (fin, _) = self.eth.finalized()?;
        let list = Vault { eth: &self.eth, at: self.cfg.vault }.tokens(Some(fin))?;
        *self.tokens.write().unwrap() = list.clone();
        Ok(list)
    }

    /// The carried tokens as last read.
    pub fn tokens(&self) -> Vec<Token> {
        self.tokens.read().unwrap().clone()
    }

    /// A carried token, or `None` when the vault does not carry it. `Err` when that could
    /// not be found out.
    fn token_checked(&self, token: &EthAddress) -> Result<Option<Token>, String> {
        if let Some(t) = self.tokens.read().unwrap().iter().find(|t| t.token == *token) {
            return Ok(Some(t.clone()));
        }
        Ok(self.refresh_tokens()?.into_iter().find(|t| t.token == *token))
    }

    fn find_token(&self, pick: impl Fn(&Token) -> bool) -> Option<Token> {
        if let Some(t) = self.tokens.read().unwrap().iter().find(|t| pick(t)) {
            return Some(t.clone());
        }
        // Not known yet: it may have been enabled since the last look.
        self.refresh_tokens().ok()?.into_iter().find(|t| pick(t))
    }

    pub fn token(&self, token: &EthAddress) -> Option<Token> {
        self.find_token(|t| t.token == *token)
    }

    pub fn token_of_asset(&self, asset_id: u64) -> Option<Token> {
        self.find_token(|t| t.asset_id == asset_id)
    }

    pub fn add_witness(&mut self, eth_url: &str) {
        self.witnesses.push(Eth::new(eth_url));
    }


    /// This sidecar's signer address on the vault.
    pub fn vault_signer(&self) -> EthAddress {
        let pk = self.vault_key.public_key(&Secp256k1::new()).serialize_uncompressed();
        keccak(&pk[1..])[12..].try_into().unwrap()
    }

    pub fn deposit_address(&self, recipient: &Address) -> EthAddress {
        create2_address(&self.cfg.factory, &deposit_salt(recipient), &self.cfg.forwarder_code_hash)
    }

    /// Start watching the deposit address of `recipient` and return it.
    pub fn register(&self, recipient: &Address) -> EthAddress {
        let a = self.deposit_address(recipient);
        self.watched.write().unwrap().insert(a, recipient.to_bytes());
        a
    }

    /// Stop watching a deposit address.
    pub fn forget(&self, deposit_address: &EthAddress) {
        self.watched.write().unwrap().remove(deposit_address);
    }

    /// The recipient registered for a deposit address.
    pub fn recipient_of(&self, deposit_address: &EthAddress) -> Option<Address> {
        self.watched.read().unwrap().get(deposit_address).and_then(|b| Address::from_bytes(b))
    }

    /// Every transfer of a carried token into a watched address in final blocks from `from_block` on.
    pub fn finalized_deposits(&self, from_block: u64) -> Result<Vec<Deposit>, String> {
        let (fin, _) = self.eth.finalized()?;
        self.deposits_in(from_block, fin)
    }

    /// Deposits in the block range `from_block..=to_block`. The caller keeps `to_block` at or
    /// below the finalized block.
    pub fn deposits_in(&self, from_block: u64, to_block: u64) -> Result<Vec<Deposit>, String> {
        let fin = to_block;
        let watched: std::collections::HashSet<EthAddress> = self.watched.read().unwrap().keys().copied().collect();
        let tokens: Vec<String> = self.refresh_tokens()?.iter().map(|t| hex0x(&t.token)).collect();
        if watched.is_empty() || tokens.is_empty() || from_block > fin {
            return Ok(vec![]);
        }
        let all: Vec<String> = watched.iter().map(|a| hex0x(&word_addr(a))).collect();
        let mut out = vec![];
        // Nodes cap the size of a topic filter, so ask in batches.
        for to in all.chunks(400) {
            let logs = self.eth.logs(json!({
                "address": tokens,
                "fromBlock": format!("0x{from_block:x}"),
                "toBlock": format!("0x{fin:x}"),
                "topics": [hex0x(&transfer_topic()), Value::Null, to],
            }))?;
            for l in &logs {
                let read = self.parse_transfer(l).and_then(|t| if watched.contains(&t.to) { self.price(&self.eth, &t, fin).map(Some) } else { Ok(None) });
                match read {
                    Ok(Some(d)) => out.push(d),
                    // Malformed, too small, too large or from before the token was enabled: not a deposit.
                    Ok(None) | Err(Skip::Not(_)) => {}
                    // The node could not say. Nothing of this range is reported, so the
                    // caller's cursor stays where it is and the range is read again.
                    Err(Skip::Retry(e)) => return Err(format!("a transfer could not be read, the range will be scanned again: {e}")),
                }
            }
        }
        Ok(out)
    }

    /// Read a log as a transfer of a carried token. Rejects anything not emitted by the
    /// contract of a token the vault carries.
    fn parse_transfer(&self, log: &Value) -> Result<RawTransfer, Skip> {
        if log.get("removed").and_then(Value::as_bool) == Some(true) {
            return Err("log was removed by a reorg".into());
        }
        let token: EthAddress = unhex(&log["address"])?.try_into().map_err(|_| "malformed log address")?;
        if self.token_checked(&token).map_err(Skip::Retry)?.is_none() {
            return Err("log is not from a token the bridge carries".into());
        }
        let topics = log["topics"].as_array().ok_or("log has no topics")?;
        if topics.len() != 3 || unhex(&topics[0])? != transfer_topic() {
            return Err("log is not a Transfer".into());
        }
        let to_word = unhex(&topics[2])?;
        if to_word.len() != 32 || to_word[..12].iter().any(|b| *b != 0) {
            return Err("malformed receiver".into());
        }
        Ok(RawTransfer {
            id: DepositId {
                tx: unhex(&log["transactionHash"])?.try_into().map_err(|_| "bad tx hash")?,
                log_index: hex_u64(&log["logIndex"])?,
            },
            token,
            to: to_word[12..].try_into().unwrap(),
            value: u128_of(&unhex(&log["data"])?)?,
            block: hex_u64(&log["blockNumber"])?,
        })
    }

    /// What a transfer is worth: whole units of the asset, less the mint fee of the block it
    /// arrived in. `eth` is asked for the terms, as of its final block `fin`.
    fn price(&self, eth: &Eth, t: &RawTransfer, fin: u64) -> Result<Deposit, Skip> {
        let tok = self.token_checked(&t.token).map_err(Skip::Retry)?.ok_or("the bridge does not carry that token")?;
        if t.block < tok.enabled_at {
            return Err("that payment was made before the bridge carried the token".into());
        }
        // The vault reverts when it has no terms for that block; any other failure is the node's.
        let terms = Vault { eth, at: self.cfg.vault }.terms_at(&t.token, t.block, Some(fin)).map_err(|e| if is_revert(&e) { Skip::Not(e) } else { Skip::Retry(e) })?;
        let units = t.value / tok.unit;
        if units < terms.min_amount as u128 {
            return Err("below the minimum deposit".into());
        }
        let credit = units.checked_sub(terms.mint_fee as u128).filter(|c| *c > 0).ok_or("the deposit does not cover the fee")?;
        if credit > zcrypt_shield::MAX_COIN_VALUE as u128 {
            return Err("too large for one coin".into());
        }
        Ok(Deposit { id: t.id, token: t.token, asset_id: tok.asset_id, to: t.to, value: t.value, credit: credit as u64, block: t.block })
    }

    /// Look one deposit up by id and check all of it against this sidecar's own Ethereum node,
    /// then against every witness node. They must all tell the same story.
    pub fn verify_deposit(&self, id: &DepositId) -> Result<Deposit, String> {
        let d = self.verify_deposit_on(&self.eth, id)?;
        for w in &self.witnesses {
            let other = self.verify_deposit_on(w, id).map_err(|e| format!("a witness node disagrees: {e}"))?;
            if other != d {
                return Err("a witness node reports a different deposit".into());
            }
        }
        Ok(d)
    }

    fn verify_deposit_on(&self, eth: &Eth, id: &DepositId) -> Result<Deposit, String> {
        let (fin, _) = eth.finalized()?;
        let r = eth.rpc("eth_getTransactionReceipt", json!([hex0x(&id.tx)]))?;
        if r.is_null() {
            return Err("no such transaction on Ethereum".into());
        }
        if hex_u64(&r["status"])? != 1 {
            return Err("the transaction failed".into());
        }
        let block = hex_u64(&r["blockNumber"])?;
        if block > fin {
            return Err(format!("not final yet: in block {block}, final up to {fin}"));
        }
        let logs = r["logs"].as_array().ok_or("receipt has no logs")?;
        let log = logs
            .iter()
            .find(|l| hex_u64(&l["logIndex"]).ok() == Some(id.log_index))
            .ok_or("no log at that index in the transaction")?;
        let d = self.parse_transfer(log).and_then(|t| self.price(eth, &t, fin)).map_err(Skip::text)?;
        self.check_block_balance(eth, &d.token, &d.to, block)?;
        // A frozen address cannot be swept into the vault, and a frozen vault cannot pay out.
        for who in [&d.to, &self.cfg.vault] {
            if eth.is_frozen(&d.token, who, fin) {
                return Err("the token's issuer has frozen an address this deposit depends on; minting is paused".into());
            }
        }
        Ok(d)
    }

    /// What reached `who` in `block` must be at least what the Transfer logs of that block
    /// claim. This is what catches a token that announces more than it moves, or that takes
    /// a fee on the way: such a deposit is not minted.
    fn check_block_balance(&self, eth: &Eth, token: &EthAddress, who: &EthAddress, block: u64) -> Result<(), String> {
        let before = u128_of(&eth.balance_of(token, who, block.saturating_sub(1))?)?;
        let after = u128_of(&eth.balance_of(token, who, block)?)?;
        let tag = format!("0x{block:x}");
        let sum = |topics: Value| -> Result<u128, String> {
            let logs = eth.logs(json!({ "address": hex0x(token), "fromBlock": tag, "toBlock": tag, "topics": topics }))?;
            let mut t = 0u128;
            for l in &logs {
                t = t.checked_add(u128_of(&unhex(&l["data"])?)?).ok_or("overflow")?;
            }
            Ok(t)
        };
        let me = hex0x(&word_addr(who));
        let announced_in = sum(json!([hex0x(&transfer_topic()), Value::Null, me]))?;
        let announced_out = sum(json!([hex0x(&transfer_topic()), me]))?;
        if after.checked_add(announced_out).ok_or("overflow")? < before.checked_add(announced_in).ok_or("overflow")? {
            return Err("the token announced more than actually arrived".into());
        }
        Ok(())
    }

    /// The only mint a deposit may produce.
    pub fn mint_terms(&self, d: &Deposit, recipient: &Address) -> MintTerms {
        let preimage = deposit_preimage(self.cfg.eth_chain_id, &d.id);
        MintTerms {
            asset_id: d.asset_id,
            value: d.credit,
            hashlock: zcrypt_core::nullifier::htlc_hashlock(&preimage),
            preimage,
            commitment: zcrypt_shield::commit_asset(d.credit, &deposit_blind(self.cfg.eth_chain_id, &d.id), &recipient.pubkey(), d.asset_id),
        }
    }

    /// Mint escrow timeouts sit on a fixed grid, half the maximum apart. So the timeout is
    /// not something a requester can vary: at any height there are at most two an honest
    /// sidecar will sign, and every sidecar can list them and find an escrow someone else
    /// opened for a deposit.
    fn mint_timeout_step(&self) -> u64 {
        (self.cfg.max_mint_timeout_blocks / 2).max(1)
    }

    /// The timeout to propose at `zc_height`: between one and two steps ahead.
    pub fn mint_timeout(&self, zc_height: u64) -> u64 {
        let g = self.mint_timeout_step();
        ((zc_height + g) / g + 1) * g
    }

    /// Every timeout an open mint escrow could carry at `zc_height`.
    pub fn open_mint_timeouts(&self, zc_height: u64) -> Vec<u64> {
        let g = self.mint_timeout_step();
        let first = zc_height / g + 1;
        (first..=first + 1).map(|k| k * g).filter(|t| *t > zc_height && *t - zc_height <= 2 * g).collect()
    }

    /// Build the mint proposal for a deposit this sidecar has verified.
    pub fn propose_mint(&self, d: &Deposit, recipient: &Address, zc_height: u64) -> Result<MintRequest, String> {
        let blind = deposit_blind(self.cfg.eth_chain_id, &d.id);
        let seed = deposit_note_seed(self.cfg.eth_chain_id, &d.id);
        let opening = CoinOpening::from_blind_seeded(recipient, d.credit, d.asset_id, blind, &seed)?;
        Ok(MintRequest { deposit: d.id, recipient: recipient.clone(), opening, timeout_height: self.mint_timeout(zc_height) })
    }

    /// Check a mint proposal from scratch and, if every part holds, sign it.
    /// Returns the signature and the hashlock the escrow must be opened with.
    pub fn approve_mint(&self, req: &MintRequest, zc_height: u64) -> Result<(SignerSig, Hash), String> {
        self.approve_mint_deposit(req, zc_height).map(|(sig, hashlock, _)| (sig, hashlock))
    }

    /// [`Self::approve_mint`], and the deposit that was verified on the way. A sidecar that
    /// signs for a deposit keeps it, so its books know of the coin before the sweep lands.
    /// `zc_height` must come from [`Self::zc_height`].
    pub fn approve_mint_deposit(&self, req: &MintRequest, zc_height: u64) -> Result<(SignerSig, Hash, Deposit), String> {
        let d = self.verify_deposit(&req.deposit)?;
        if let Some(why) = (self.refuse)(&d.token) {
            return Err(why);
        }
        if self.deposit_address(&req.recipient) != d.to {
            return Err("that deposit address does not belong to this recipient".into());
        }
        let t = self.mint_terms(&d, &req.recipient);
        if req.opening.coin.commitment != t.commitment {
            return Err("the proposed coin is not the coin this deposit creates".into());
        }
        // The note is rebuilt here, byte for byte. A deposit can be minted once, so a note
        // the recipient cannot decrypt would leave their wallet blind to the only coin.
        let note = CoinOpening::seeded_note(
            &req.recipient,
            t.value,
            t.asset_id,
            deposit_blind(self.cfg.eth_chain_id, &d.id),
            &deposit_note_seed(self.cfg.eth_chain_id, &d.id),
        );
        if req.opening.coin.enc_note != note {
            return Err("the note is not the one this deposit's coin carries".into());
        }
        let pk = req.recipient.pubkey();
        req.opening.verify(&pk, t.value, t.asset_id)?;
        let g = self.mint_timeout_step();
        if req.timeout_height % g != 0 || req.timeout_height <= zc_height + g / 2 || req.timeout_height - zc_height > 2 * g {
            return Err("mint escrow timeout is not one this deposit may use now".into());
        }
        let msg = mint_auth::mint_message(
            &self.cfg.zc_chain_id,
            t.asset_id,
            t.value,
            &t.hashlock,
            req.timeout_height,
            &pk,
            &t.commitment,
            &req.opening.coin.note_bind(),
        );
        let keyset = self.keyset(t.asset_id).ok_or("this sidecar has no key set for that asset")?;
        let mut sorted = keyset.pubkeys;
        sorted.sort();
        let signer = asset_mint_signer(&self.mint_master, t.asset_id);
        let key_index = sorted.iter().position(|k| *k == signer.pubkey()).ok_or("this sidecar is not in that asset's key set")? as u32;
        Ok((SignerSig { key_index, sig: signer.sign(&msg) }, t.hashlock, d))
    }

    /// The digest `BridgeVault.payoutDigest` computes.
    pub fn payout_digest(&self, epoch: u64, escrow_id: &Hash, token: &EthAddress, hashlock: &Hash, to: &EthAddress, amount: u128, expiry: u64) -> [u8; 32] {
        let what = [&escrow_id[..], &word_addr(token), hashlock, &word_addr(to), &word_u128(amount), &word_u64(expiry)].concat();
        vault_digest(&self.cfg, epoch, "ZC-BRIDGE-VAULT-PAYOUT-v2", &what)
    }

    /// Approve paying out the tokens behind an open burn escrow of a bridged asset. The token,
    /// the amount and the hashlock are read from the escrow and the vault, never from the request.
    pub fn approve_payout(&self, zc: &dyn ZcView, escrow_id: &Hash, to: &EthAddress, expiry: u64, auth: &[u8; 65]) -> Result<Approved, String> {
        // Time is read from final Ethereum blocks, the clock the vault itself uses.
        let (fin, now) = self.eth.finalized()?;
        // Before anything the node says is believed: it must be at the tip. A node replaying
        // history shows expired burn locks as open, with time to spare.
        let zc_height = self.zc_height(zc, Some(now))?;
        let e = zc.escrow(escrow_id).map_err(|e| format!("the ZCrypt node did not answer: {e}"))?.ok_or("no such escrow on ZCrypt")?;
        if !e.is_burn {
            return Err("that escrow does not burn anything".into());
        }
        if !e.open {
            return Err("that escrow is already settled".into());
        }
        let tok = self.token_of_asset(e.asset_id).ok_or("that escrow holds an asset the bridge does not carry")?;
        if let Some(why) = (self.refuse)(&tok.token) {
            return Err(why);
        }
        if *to == [0u8; 20] || *to == self.cfg.vault || *to == self.cfg.factory || self.tokens().iter().any(|t| t.token == *to) {
            return Err("bad receiver".into());
        }
        // The receiver is named by whoever locked the coins: the burn lock commits to a key,
        // and that key signed this address. Nobody else can point the payout anywhere.
        if e.payout_key.len() != 33 || recover_compressed(&redeem_auth_digest(&self.cfg, escrow_id, to), auth).as_deref() != Some(&e.payout_key[..]) {
            return Err("the receiver is not signed by the key in the burn lock".into());
        }
        let vault = Vault { eth: &self.eth, at: self.cfg.vault };
        let terms = vault.terms_at(&tok.token, fin, Some(fin))?;
        if e.value < terms.min_amount || e.value <= terms.redeem_fee {
            return Err("below the minimum payout".into());
        }
        if self.eth.is_frozen(&tok.token, &self.cfg.vault, fin) {
            return Err("the token's issuer has frozen the vault; payouts are paused".into());
        }
        let left_secs = e.timeout_height.saturating_sub(zc_height).saturating_mul(self.cfg.zc_block_secs);
        if expiry < now + self.cfg.min_claim_window_secs {
            return Err("payout would expire too soon for the receiver".into());
        }
        if expiry > now + self.cfg.max_payout_window_secs {
            return Err("payout would expire later than the bridge allows".into());
        }
        if expiry + self.cfg.settle_margin_secs > now + left_secs {
            return Err("the burn escrow times out too soon after the payout".into());
        }
        if vault.paused(&[0u8; 20])? || vault.paused(&tok.token)? {
            return Err("the vault is paused".into());
        }
        if vault.payout(escrow_id)?.state != 0 {
            return Err("the vault already has a payout for that escrow".into());
        }
        let amount = (e.value - terms.redeem_fee) as u128 * tok.unit;
        // The vault keeps no more than its working balance: anything above it can be moved
        // to the reserve by anyone, so a larger payout could wait forever.
        if amount > tok.hot_cap {
            return Err("more than the bridge pays out in one withdrawal; withdraw it in parts".into());
        }
        let digest = self.payout_digest(vault.epoch()?, escrow_id, &tok.token, &e.hashlock, to, amount, expiry);
        Ok(Approved { sig: sign_digest(&self.vault_key, &digest), token: tok.token, amount, hashlock: e.hashlock })
    }

    /// The deposits to `recipient`'s address inside one Ethereum transaction, each fully
    /// verified. For a payment the block scan did not catch: one made before the address was
    /// registered here, or while this sidecar had lost its state.
    pub fn deposits_in_tx(&self, tx: &[u8; 32], recipient: &Address) -> Result<Vec<Deposit>, String> {
        let r = self.eth.rpc("eth_getTransactionReceipt", json!([hex0x(tx)]))?;
        if r.is_null() {
            return Err("no such transaction".into());
        }
        let mine = self.deposit_address(recipient);
        let mut out = vec![];
        for l in r["logs"].as_array().ok_or("receipt has no logs")? {
            match self.parse_transfer(l) {
                Ok(t) if t.to == mine => out.push(self.verify_deposit(&t.id)?),
                Ok(_) | Err(Skip::Not(_)) => {}
                Err(Skip::Retry(e)) => return Err(e),
            }
        }
        Ok(out)
    }

    /// The vault's payout events in `from_block..=to_block`, in one query. The caller keeps
    /// the range within what its node answers ([`Self::log_chunk`]).
    pub fn vault_events(&self, from_block: u64, to_block: u64) -> Result<VaultEvents, String> {
        let (locked, claimed) = (keccak(b"PayoutLocked(bytes32,address,bytes32,address,uint256,uint64)"), keccak(b"PayoutClaimed(bytes32,bytes32)"));
        let logs = self.eth.logs(json!({
            "address": hex0x(&self.cfg.vault),
            "fromBlock": format!("0x{from_block:x}"),
            "toBlock": format!("0x{to_block:x}"),
            "topics": [[hex0x(&locked), hex0x(&claimed)]],
        }))?;
        let mut out = VaultEvents::default();
        for l in &logs {
            // A node is not trusted to have applied the address filter.
            if unhex(&l["address"])? != self.cfg.vault || l.get("removed").and_then(Value::as_bool) == Some(true) {
                continue;
            }
            let topics = l["topics"].as_array().ok_or("log has no topics")?;
            if topics.len() != 2 {
                continue;
            }
            let (kind, data, block) = (unhex(&topics[0])?, unhex(&l["data"])?, hex_u64(&l["blockNumber"])?);
            let Ok(id) = <Hash>::try_from(unhex(&topics[1])?) else { continue };
            if kind == locked && data.len() == 4 * 32 {
                out.locked.push((id, word_to_u64(&data[96..128])?, block));
            } else if kind == claimed {
                if let Ok(pre) = data.try_into() {
                    out.claimed.push((id, pre, block));
                }
            }
        }
        Ok(out)
    }

    /// The vault's payout events from `from_block` to the latest block, asked for in pieces
    /// of [`Self::log_chunk`] blocks.
    fn vault_events_since(&self, from_block: u64) -> Result<VaultEvents, String> {
        let latest = self.eth.latest_block()?;
        let (mut out, mut from) = (VaultEvents::default(), from_block);
        while from <= latest {
            let to = latest.min(from.saturating_add(self.log_chunk.max(1) - 1));
            let part = self.vault_events(from, to)?;
            out.locked.extend(part.locked);
            out.claimed.extend(part.claimed);
            from = to + 1;
        }
        Ok(out)
    }

    /// Payouts the vault has locked since `from_block`: `(escrow id, expiry)`.
    pub fn locked_payouts(&self, from_block: u64) -> Result<Vec<(Hash, u64)>, String> {
        Ok(self.vault_events_since(from_block)?.locked.into_iter().map(|(id, expiry, _)| (id, expiry)).collect())
    }

    /// Preimages revealed by payouts collected from the vault since `from_block`. Each one
    /// burns the matching burn escrow. Read up to the latest block: a revealed preimage
    /// stays revealed.
    pub fn claimed_preimages(&self, from_block: u64) -> Result<Vec<(Hash, [u8; 32])>, String> {
        Ok(self.vault_events_since(from_block)?.claimed.into_iter().map(|(id, pre, _)| (id, pre)).collect())
    }

    /// The secret one payout was collected with, from the vault's `PayoutClaimed` event for
    /// that escrow id. The vault keeps the secret nowhere else. The search runs from
    /// `to_block` back to `from_block` in pieces of [`Self::log_chunk`] blocks, so it works
    /// however long ago the payout was collected and on nodes that cap a query's range. A
    /// log is believed only if it is the vault's and its secret opens `hashlock`.
    pub fn claim_preimage(&self, escrow_id: &Hash, hashlock: &Hash, from_block: u64, to_block: u64) -> Result<Option<[u8; 32]>, String> {
        let chunk = self.log_chunk.max(1);
        let mut to = to_block;
        loop {
            let from = from_block.max(to.saturating_sub(chunk - 1));
            if from > to {
                return Ok(None);
            }
            let logs = self.eth.logs(json!({
                "address": hex0x(&self.cfg.vault),
                "fromBlock": format!("0x{from:x}"),
                "toBlock": format!("0x{to:x}"),
                "topics": [hex0x(&keccak(b"PayoutClaimed(bytes32,bytes32)")), hex0x(escrow_id)],
            }))?;
            for l in &logs {
                if unhex(&l["address"])? != self.cfg.vault || l.get("removed").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                let topics = l["topics"].as_array().ok_or("log has no topics")?;
                if topics.len() != 2 || unhex(&topics[1])? != escrow_id {
                    continue;
                }
                if let Ok(pre) = <[u8; 32]>::try_from(unhex(&l["data"])?) {
                    if zcrypt_core::nullifier::htlc_hashlock(&pre) == *hashlock {
                        return Ok(Some(pre));
                    }
                }
            }
            if from == from_block || from == 0 {
                return Ok(None);
            }
            to = from - 1;
        }
    }

    /// Burn the coins behind one payout, if the vault has paid it out. This is the step that
    /// must never be skipped: once the tokens are collected, the burn escrow must be claimed
    /// before it times out, or its owner has the coins back as well as the tokens.
    ///
    /// It depends on nothing but the escrow id. The vault's own record says whether the
    /// payout was collected. The secret is `known` when the caller has it, and is otherwise
    /// found in the vault's event for this escrow, searched back to `search_from`. So the
    /// caller can repeat it for as long as it takes, across restarts, and it does not matter
    /// how long ago the payout was collected. `seen_collected` says the caller has already
    /// seen the vault pay this out: then, with the secret in hand, the burn goes ahead even
    /// while Ethereum cannot be reached.
    pub fn burn_collected(&self, zc: &dyn ZcView, escrow_id: &Hash, known: Option<[u8; 32]>, seen_collected: bool, search_from: u64) -> BurnAttempt {
        let mut at = BurnAttempt { preimage: known, vault_state: None, blocks_left: None, lost: false, outcome: Ok(Burn::NotCollected) };
        let pre = match self.collected_secret(&mut at, escrow_id, search_from) {
            Ok(Some(pre)) => pre,
            Ok(None) => return at,
            Err(e) => match known.filter(|_| seen_collected && at.vault_state.is_none()) {
                Some(pre) => pre,
                None => {
                    at.outcome = Err(e);
                    return at;
                }
            },
        };
        at.outcome = (|| -> Result<Burn, String> {
            let escrow = zc.escrow(escrow_id).map_err(|e| format!("the ZCrypt node did not answer: {e}"))?;
            let tip = zc.tip();
            let Some(e) = escrow else {
                // A node that is behind may simply not have reached the lock yet.
                tip.and_then(|t| zc_fresh(&t, wall_clock(), None, self.zc_max_lag_secs)).map_err(|e| format!("the ZCrypt node does not know the burn escrow: {e}"))?;
                return Ok(Burn::Gone);
            };
            if let Ok(t) = &tip {
                at.blocks_left = Some(e.timeout_height.saturating_sub(t.height));
            }
            if e.claimed {
                return Ok(Burn::Burned);
            }
            if !e.open {
                at.lost = true;
                return Err("PAID ON ETHEREUM BUT THE BURN ESCROW EXPIRED: the bridge is short by this payout".into());
            }
            zc.claim(escrow_id, &pre).map_err(|e| format!("the burn was not accepted by ZCrypt: {e}"))?;
            Ok(Burn::Burned)
        })();
        at
    }

    /// The Ethereum half of [`Self::burn_collected`]: `Ok(None)` when the vault has not paid
    /// the payout out, otherwise the secret it was collected with.
    fn collected_secret(&self, at: &mut BurnAttempt, escrow_id: &Hash, search_from: u64) -> Result<Option<[u8; 32]>, String> {
        let latest = self.eth.latest_block()?;
        let p = Vault { eth: &self.eth, at: self.cfg.vault }.payout(escrow_id)?;
        at.vault_state = Some(p.state);
        if p.state != 2 {
            return Ok(None);
        }
        // A secret that does not open the payout's lock is not kept.
        at.preimage = at.preimage.filter(|pre| zcrypt_core::nullifier::htlc_hashlock(pre) == p.hashlock);
        if at.preimage.is_none() {
            at.preimage = self.claim_preimage(escrow_id, &p.hashlock, search_from, latest)?;
        }
        at.preimage.map(Some).ok_or_else(|| format!("the vault has paid out but its claim event was not found in Ethereum blocks {search_from} to {latest}"))
    }

    /// The tokens behind a token's coins that this sidecar can see on Ethereum now: the
    /// vault, the reserve, an admin that was named and has not accepted yet, and the deposit
    /// addresses in `unswept` (deposits that were minted, or signed for, and not swept yet).
    /// In the token's own units.
    pub fn backing(&self, token: &EthAddress, unswept: &[EthAddress]) -> Result<u128, String> {
        let latest = self.eth.latest_block()?;
        let bal = |a: &EthAddress| -> Result<u128, String> { u128_of(&self.eth.balance_of(token, a, latest)?) };
        // The reserve is read from the vault each time: the admin can hand it to a new address.
        // An admin that was named and has not accepted yet counts too, so the old reserve can
        // move its tokens across before the handover without the coins looking uncovered.
        let v = Vault { eth: &self.eth, at: self.cfg.vault };
        let (reserve, next) = (v.reserve()?, v.pending_admin()?);
        let mut counted = std::collections::HashSet::from([self.cfg.vault, reserve]);
        let mut total = bal(&self.cfg.vault)?.checked_add(bal(&reserve)?).ok_or("overflow")?;
        for a in std::iter::once(&next).filter(|a| **a != [0u8; 20]).chain(unswept) {
            if counted.insert(*a) {
                total = total.checked_add(bal(a)?).ok_or("overflow")?;
            }
        }
        Ok(total)
    }

    /// The rules contract the vault runs now and the hash of its code, read from the
    /// proxy's ERC-1967 slot on this sidecar's node and on every witness. They must agree.
    pub fn vault_rules(&self) -> Result<(EthAddress, [u8; 32]), String> {
        let read = |eth: &Eth| -> Result<(EthAddress, [u8; 32]), String> {
            let word = eth.storage_at(&self.cfg.vault, &RULES_SLOT)?;
            let rules: EthAddress = word[12..].try_into().unwrap();
            Ok((rules, eth.code_hash(&rules)?))
        };
        let mine = read(&self.eth)?;
        for w in &self.witnesses {
            if read(w).map_err(|e| format!("a witness node did not answer: {e}"))? != mine {
                return Err("the Ethereum nodes disagree about the rules the vault runs".into());
            }
        }
        Ok(mine)
    }
}

// ---- the wallet's side ----------------------------------------------------------------------

/// The deposit address of `recipient`: computed by the wallet itself, never taken on trust.
pub fn deposit_address(cfg: &Config, recipient: &Address) -> EthAddress {
    create2_address(&cfg.factory, &deposit_salt(recipient), &cfg.forwarder_code_hash)
}

/// The secret and the payout key of one redeem, from the wallet seed and a counter, so a
/// restored wallet can finish or refund a redeem it started.
pub fn redeem_secrets(seed: &[u8; 32], index: u32) -> ([u8; 32], SecretKey) {
    let tagged = |tag: &[u8], n: u8| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(tag);
        h.update(seed);
        h.update(index.to_le_bytes());
        h.update([n]);
        h.finalize().into()
    };
    let preimage = tagged(b"ZC-USDT-REDEEM-PREIMAGE-v1", 0);
    // A hash is a valid secp256k1 key except with negligible probability; step past the rest.
    let key = (0..=255u8).find_map(|n| SecretKey::from_slice(&tagged(b"ZC-USDT-REDEEM-KEY-v1", n)).ok()).expect("a valid key");
    (preimage, key)
}

/// A token payment to a deposit address as one Ethereum node reports it (see
/// `Client::recent_transfers`).
#[derive(Clone, Debug, PartialEq)]
pub struct SeenTransfer {
    pub tx: [u8; 32],
    pub log_index: u64,
    pub token: EthAddress,
    /// What arrived, in the token's own units.
    pub raw: u128,
    pub block: u64,
}

/// A wallet's view of the bridge: the pinned contracts, the sidecars, and Ethereum nodes of
/// its own choosing. The sidecars are asked to do work; nothing they say is believed.
pub struct Client {
    pub cfg: Config,
    pub sidecars: Vec<String>,
    pub eth: Vec<Eth>,
}

impl Client {
    fn post(&self, path: &str, body: &Value) -> Vec<Result<Value, String>> {
        self.sidecars
            .iter()
            .map(|s| {
                let url = format!("{}{}", s.trim_end_matches('/'), path);
                match crate::proxied_agent(&url, 30).post(&url).send_json(body.clone()) {
                    Ok(r) => r.into_json::<Value>().map_err(|e| e.to_string()),
                    Err(ureq::Error::Status(_, r)) => Err(r.into_json::<Value>().ok().and_then(|v| v["error"].as_str().map(str::to_string)).unwrap_or_else(|| "refused".into())),
                    Err(e) => Err(e.to_string()),
                }
            })
            .collect()
    }

    fn get(&self, sidecar: &str, path: &str) -> Result<Value, String> {
        let url = format!("{}{}", sidecar.trim_end_matches('/'), path);
        crate::proxied_agent(&url, 30).get(&url).call().map_err(|e| e.to_string())?.into_json::<Value>().map_err(|e| e.to_string())
    }

    /// Tell the sidecars to watch `recipient`'s deposit address, and return it. The address
    /// is computed here; a sidecar that answers with a different one is an error. Returns
    /// the address and how many sidecars are watching it.
    pub fn register(&self, recipient: &Address) -> Result<(EthAddress, usize), String> {
        let mine = deposit_address(&self.cfg, recipient);
        let mut watching = 0;
        for r in self.post("/register", &json!({ "address": recipient.to_bech32() })).into_iter().flatten() {
            match r["deposit_address"].as_str().map(parse_eth_address) {
                Some(Ok(a)) if a == mine => watching += 1,
                _ => return Err("a sidecar answered with a different deposit address; do not deposit".into()),
            }
        }
        if watching == 0 {
            return Err("no sidecar could be reached".into());
        }
        Ok((mine, watching))
    }

    /// Point the sidecars at a payment they have not picked up, by its Ethereum transaction
    /// hash. They verify it like any other. Returns how many sidecars now know of it.
    pub fn notify_deposit(&self, tx: &[u8; 32], recipient: &Address) -> Result<usize, String> {
        let replies = self.post("/deposit", &json!({ "tx": hex::encode(tx), "address": recipient.to_bech32() }));
        let ok = replies.iter().filter(|r| r.is_ok()).count();
        if ok == 0 {
            return Err(replies.into_iter().find_map(|r| r.err()).unwrap_or_else(|| "no sidecar could be reached".into()));
        }
        Ok(ok)
    }

    /// Payments of `tokens` to the deposit address `to` in the last `lookback` Ethereum
    /// blocks, final or not, with the number of the latest final block. From the first of
    /// the wallet's nodes that answers. This is for showing progress only: nothing is minted
    /// or paid on its word, and a payment in a block that is not final can still disappear.
    pub fn recent_transfers(&self, to: &EthAddress, tokens: &[EthAddress], lookback: u64) -> Result<(u64, Vec<SeenTransfer>), String> {
        let mut last = "the wallet has no Ethereum node".to_string();
        for eth in &self.eth {
            let read = || -> Result<(u64, Vec<SeenTransfer>), String> {
                let latest = eth.latest_block()?;
                let (fin, _) = eth.finalized()?;
                let mut padded = [0u8; 32];
                padded[12..].copy_from_slice(to);
                let logs = eth.logs(json!({
                    "fromBlock": format!("0x{:x}", latest.saturating_sub(lookback)),
                    "toBlock": format!("0x{latest:x}"),
                    "address": tokens.iter().map(|t| hex0x(t)).collect::<Vec<_>>(),
                    "topics": [hex0x(&transfer_topic()), Value::Null, hex0x(&padded)],
                }))?;
                let mut out = vec![];
                for l in logs {
                    if l["removed"].as_bool() == Some(true) {
                        continue;
                    }
                    let token: EthAddress = unhex(&l["address"])?.try_into().map_err(|_| "a log without a token address".to_string())?;
                    let data = unhex(&l["data"])?;
                    // A token that is not one of ours, or an amount no coin could hold, is not shown.
                    let (true, Ok(raw)) = (tokens.contains(&token) && data.len() == 32, u128_of(&data)) else { continue };
                    out.push(SeenTransfer {
                        tx: unhex(&l["transactionHash"])?.try_into().map_err(|_| "a log without a transaction hash".to_string())?,
                        log_index: hex_u64(&l["logIndex"])?,
                        token,
                        raw,
                        block: hex_u64(&l["blockNumber"])?,
                    });
                }
                Ok((fin, out))
            };
            match read() {
                Ok(v) => return Ok(v),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Deposits the sidecars have seen for `recipient`, from the first sidecar that answers.
    pub fn deposits(&self, recipient: &Address) -> Result<Value, String> {
        let mut last = "no sidecars are configured".to_string();
        for s in &self.sidecars {
            match self.get(s, &format!("/deposits/{}", recipient.to_bech32())) {
                Ok(v) => return Ok(v["deposits"].clone()),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// A carried token as the vault records it, read from every Ethereum node the wallet
    /// asks. They must agree.
    pub fn token(&self, token: &EthAddress) -> Result<Token, String> {
        self.agreed(|eth, fin| Vault { eth, at: self.cfg.vault }.token(token, Some(fin))?.ok_or_else(|| "the bridge does not carry that token".to_string()).map(|t| Token { reserved: 0, ..t }))
    }

    /// The token's minimum and fees now, read the same way.
    pub fn terms(&self, token: &EthAddress) -> Result<Terms, String> {
        self.agreed(|eth, fin| Vault { eth, at: self.cfg.vault }.terms_at(token, fin, Some(fin)))
    }

    /// How many of the wallet's Ethereum nodes must give the same answer: two, so one node
    /// cannot lie on its own. A wallet with a single node (a test network on this machine)
    /// has only that one.
    fn needed(&self) -> usize {
        self.eth.len().min(2)
    }

    /// One answer that [`Self::needed`] nodes give alike. The nodes are asked in order and a
    /// node that does not answer (down, or refusing for now) is passed over, so one of them
    /// being rate limited does not stop the wallet. A node that answers differently from
    /// another is never passed over: that is a disagreement and nothing is believed.
    fn agreed<T: PartialEq>(&self, read: impl Fn(&Eth, u64) -> Result<T, String>) -> Result<T, String> {
        let mut got: Option<T> = None;
        let mut same = 0usize;
        let mut last = "no Ethereum node is configured".to_string();
        for eth in &self.eth {
            let answer = (|| -> Result<Option<T>, String> {
                if eth.chain_id()? != self.cfg.eth_chain_id {
                    return Ok(None);
                }
                read(eth, eth.finalized()?.0).map(Some)
            })();
            let v = match answer {
                Ok(Some(v)) => v,
                Ok(None) => return Err("an Ethereum node is on a different chain".into()),
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match &got {
                Some(first) if *first != v => return Err("the Ethereum nodes disagree about the bridge".into()),
                Some(_) => {}
                None => got = Some(v),
            }
            same += 1;
            if same >= self.needed() {
                break;
            }
        }
        match got {
            Some(v) if same >= self.needed() => Ok(v),
            Some(_) => Err(format!("only one Ethereum node answered, and two must agree: {last}")),
            None => Err(last),
        }
    }

    /// Ask for the tokens behind burn escrow `escrow_id` to be locked for `to`. Returns how many
    /// sidecars accepted; `Err` carries a sidecar's reason when none did.
    pub fn request_redeem(&self, escrow_id: &Hash, to: &EthAddress, payout_key: &SecretKey) -> Result<usize, String> {
        let auth = sign_digest(payout_key, &redeem_auth_digest(&self.cfg, escrow_id, to));
        let body = json!({ "escrow_id": hex::encode(escrow_id), "to": hex::encode(to), "auth": hex::encode(auth) });
        let replies = self.post("/redeem", &body);
        let ok = replies.iter().filter(|r| r.is_ok()).count();
        if ok == 0 {
            return Err(replies.into_iter().find_map(|r| r.err()).unwrap_or_else(|| "no sidecar could be reached".into()));
        }
        Ok(ok)
    }

    /// The Ethereum transactions of one withdrawal: the one that set the payout aside (the
    /// vault's `PayoutLocked` event for `escrow_id`) and the one that paid it out
    /// (`PayoutClaimed`), each when it exists. Searched from the latest block back over
    /// `lookback` blocks, `chunk` blocks per query, on the first of the wallet's nodes that
    /// answers. For showing links only: nothing is decided on them.
    pub fn payout_txs(&self, escrow_id: &Hash, lookback: u64, chunk: u64) -> Result<(Option<[u8; 32]>, Option<[u8; 32]>), String> {
        let (locked, claimed) = (keccak(b"PayoutLocked(bytes32,address,bytes32,address,uint256,uint64)"), keccak(b"PayoutClaimed(bytes32,bytes32)"));
        let mut last = "the wallet has no Ethereum node".to_string();
        for eth in &self.eth {
            let read = || -> Result<(Option<[u8; 32]>, Option<[u8; 32]>), String> {
                let latest = eth.latest_block()?;
                let floor = latest.saturating_sub(lookback);
                let chunk = chunk.max(1);
                let mut to = latest;
                let (mut lock_tx, mut claim_tx) = (None, None);
                loop {
                    let from = floor.max(to.saturating_sub(chunk - 1));
                    let logs = eth.logs(json!({
                        "address": hex0x(&self.cfg.vault),
                        "fromBlock": format!("0x{from:x}"),
                        "toBlock": format!("0x{to:x}"),
                        "topics": [[hex0x(&locked), hex0x(&claimed)], hex0x(escrow_id)],
                    }))?;
                    for l in &logs {
                        if unhex(&l["address"])? != self.cfg.vault || l["removed"].as_bool() == Some(true) {
                            continue;
                        }
                        let kind = l["topics"].as_array().and_then(|t| t.first()).map(unhex).transpose()?.unwrap_or_default();
                        let Ok(tx) = <[u8; 32]>::try_from(unhex(&l["transactionHash"])?) else { continue };
                        if kind == locked {
                            lock_tx = Some(tx);
                        } else if kind == claimed {
                            claim_tx = Some(tx);
                        }
                    }
                    // The lock is the older of the two, so finding it ends the search.
                    if lock_tx.is_some() || from <= floor || from == 0 {
                        return Ok((lock_tx, claim_tx));
                    }
                    to = from - 1;
                }
            };
            match read() {
                Ok(v) => return Ok(v),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// The vault has locked this payout (at least `amount` of `token`), finally, on every
    /// Ethereum node the wallet asks. Returns the expiry. Until this is `Ok` the secret must
    /// stay in the wallet.
    pub fn payout_locked(&self, escrow_id: &Hash, token: &EthAddress, hashlock: &Hash, to: &EthAddress, amount: u128) -> Result<u64, String> {
        if self.eth.is_empty() {
            return Err("no Ethereum node is configured to check the payout against".into());
        }
        // A node that cannot be reached at all is passed over. A node that answers must say
        // the payout is locked: anything else from it, a refusal half way included, keeps
        // the secret in the wallet. Two nodes must say yes.
        let mut expiry = u64::MAX;
        let mut yes = 0usize;
        let mut last = String::new();
        for e in &self.eth {
            if let Err(why) = e.chain_id() {
                last = why;
                continue;
            }
            expiry = expiry.min(payout_is_locked(e, &self.cfg, escrow_id, token, hashlock, to, amount, self.cfg.min_claim_window_secs / 2)?);
            yes += 1;
            if yes >= self.needed() {
                return Ok(expiry);
            }
        }
        Err(format!("too few Ethereum nodes answered to check the payout, and two must agree: {last}"))
    }

    /// Hand the secret to the sidecars so they collect the payout for the receiver (who may
    /// hold no ETH to do it). Checks [`Self::payout_locked`] first. Anyone holding the secret
    /// can also call `claim` on the vault directly; it only ever pays the receiver.
    pub fn collect(&self, escrow_id: &Hash, preimage: &[u8; 32], token: &EthAddress, to: &EthAddress, amount: u128) -> Result<usize, String> {
        let hashlock = zcrypt_core::nullifier::htlc_hashlock(preimage);
        self.payout_locked(escrow_id, token, &hashlock, to, amount)?;
        let replies = self.post("/claim", &json!({ "escrow_id": hex::encode(escrow_id), "preimage": hex::encode(preimage) }));
        let ok = replies.iter().filter(|r| r.is_ok()).count();
        if ok == 0 {
            return Err(replies.into_iter().find_map(|r| r.err()).unwrap_or_else(|| "no sidecar could be reached".into()));
        }
        Ok(ok)
    }

    /// The payout as the first Ethereum node sees it now: 0 none, 1 locked, 2 paid, 3 released.
    pub fn payout_state(&self, escrow_id: &Hash) -> Result<VaultPayout, String> {
        // For showing progress only, so the first node that answers is enough.
        let mut last = "no Ethereum node is configured".to_string();
        for eth in &self.eth {
            match (Vault { eth, at: self.cfg.vault }).payout(escrow_id) {
                Ok(p) => return Ok(p),
                Err(e) => last = e,
            }
        }
        Err(last)
    }
}

/// ZCRYPT coins paid to `account` in ZCrypt blocks `from..=to` (plain and bundled transfers).
/// How a daemon finds the coins it pays transaction fees with.
pub fn zcrypt_coins_received(zc: &crate::zcrypt::Zcrypt, account: &zcrypt_core::keys::Account, from: i64, to: i64) -> Result<Vec<zcrypt_core::keys::Coin>, String> {
    let mut found = vec![];
    for h in from..=to {
        for raw in zc.block_txs(h)? {
            let Some((&tag, body)) = raw.split_first() else { continue };
            let stxs = match tag {
                0x55 => crate::swap::parse_transfer_payload(body).map(|(g, m)| vec![g, m]).unwrap_or_default(),
                0x6A => crate::swap::parse_zcrypt_transfer_payload(body).map(|(_, _, s)| vec![s]).unwrap_or_default(),
                _ => vec![],
            };
            for n in stxs.iter().flat_map(|s| s.enc_notes.iter()) {
                let Some(ct) = zcrypt_core::kem::ciphertext_from_bytes(n) else { continue };
                if let Some(c) = account.receive(&ct) {
                    if c.value > 0 && c.asset_id == zcrypt_shield::ASSET_ZCRYPT {
                        found.push(c);
                    }
                }
            }
        }
    }
    Ok(found)
}

/// A REGISTER transaction for a bridged asset with `decimals` decimals, minted by the sidecar
/// key set `authority`. `blessing` is the foundation's approval (`foundation_keys bless`),
/// which a reserved ticker such as zUSDT needs on a chain whose genesis binds a foundation
/// key set. `gas_coin` pays the fee and its change is returned.
pub fn register_asset_tx(
    zc: &crate::zcrypt::Zcrypt,
    gas_owner: &zcrypt_core::keys::Account,
    gas_coin: &zcrypt_core::keys::Coin,
    ticker: &str,
    decimals: u8,
    max_supply: u64,
    authority: &Hash,
    blessing: &[u8],
) -> Result<(Vec<u8>, zcrypt_core::keys::Coin), String> {
    let mut body = crate::swap::register_body(decimals, ticker, max_supply, authority);
    body.extend_from_slice(blessing);
    let (prefix, change) = crate::swap::build_gas_prefix_change(zc, gas_owner, gas_coin, &body)?;
    let mut tx = vec![0x59u8];
    tx.extend_from_slice(&prefix);
    tx.extend_from_slice(&body);
    Ok((tx, change))
}

// ---- what sidecars send each other -------------------------------------------------------

impl MintRequest {
    pub fn to_json(&self) -> Value {
        json!({
            "tx": hex::encode(self.deposit.tx),
            "log_index": self.deposit.log_index,
            "recipient": self.recipient.to_bech32(),
            "opening": hex::encode(self.opening.encode()),
            "timeout_height": self.timeout_height,
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let tx = hex::decode(v["tx"].as_str().ok_or("tx")?).ok().and_then(|b| b.try_into().ok()).ok_or("tx")?;
        let log_index = v["log_index"].as_u64().ok_or("log_index")?;
        let recipient = Address::from_bech32(v["recipient"].as_str().ok_or("recipient")?).ok_or("recipient")?;
        let raw = hex::decode(v["opening"].as_str().ok_or("opening")?).map_err(|_| "opening")?;
        let (opening, used) = CoinOpening::decode(&raw).ok_or("opening")?;
        if used != raw.len() {
            return Err("opening has trailing bytes".into());
        }
        Ok(MintRequest { deposit: DepositId { tx, log_index }, recipient, opening, timeout_height: v["timeout_height"].as_u64().ok_or("timeout_height")? })
    }
}

// ---- signatures, contract calls and transactions ------------------------------------------

/// Sign a 32-byte digest the way `ecrecover` expects: `r ‖ s ‖ v`, low-s, v in {27, 28}.
pub fn sign_digest(key: &SecretKey, digest: &[u8; 32]) -> [u8; 65] {
    let sig = Secp256k1::new().sign_ecdsa_recoverable(&Message::from_digest(*digest), key);
    let (rec, rs) = sig.serialize_compact();
    let mut out = [0u8; 65];
    out[..64].copy_from_slice(&rs);
    out[64] = 27 + rec.to_i32() as u8;
    out
}

/// Whether `sig`'s s value is in the lower half of the curve order. The vault refuses the
/// other form, so a signature that fails this would make the whole transaction revert.
pub fn is_low_s(sig: &[u8; 65]) -> bool {
    const HALF_N: [u8; 32] = [
        0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68,
        0x1B, 0x20, 0xA0,
    ];
    sig[32..64] <= HALF_N[..]
}

/// The compressed public key that made `sig` over `digest`, if `sig` is well formed.
pub fn recover_compressed(digest: &[u8; 32], sig: &[u8; 65]) -> Option<Vec<u8>> {
    use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
    let id = RecoveryId::from_i32(sig[64].checked_sub(27)? as i32).ok()?;
    let rs = RecoverableSignature::from_compact(&sig[..64], id).ok()?;
    Some(Secp256k1::new().recover_ecdsa(&Message::from_digest(*digest), &rs).ok()?.serialize().to_vec())
}

/// What every vault signature covers: the action's tag, this chain, this vault, the signer
/// set, and a hash of the action's own fields (`BridgeVault._digest`).
pub fn vault_digest(cfg: &Config, epoch: u64, tag: &str, what: &[u8]) -> [u8; 32] {
    keccak(&[&keccak(tag.as_bytes())[..], &word_u64(cfg.eth_chain_id), &word_addr(&cfg.vault), &word_u64(epoch), &keccak(what)].concat())
}

/// What the signers approve to enable a token (`BridgeVault.TokenSetup`).
#[derive(Clone, Debug)]
pub struct TokenSetup {
    pub token: EthAddress,
    pub asset_id: u64,
    pub unit: u128,
    pub hot_cap: u128,
    pub daily_limit: u128,
    pub terms: Terms,
}

impl TokenSetup {
    fn words(&self) -> Vec<u8> {
        [
            word_addr(&self.token),
            word_u64(self.asset_id),
            word_u128(self.unit),
            word_u128(self.hot_cap),
            word_u128(self.daily_limit),
            word_u64(self.terms.min_amount),
            word_u64(self.terms.mint_fee),
            word_u64(self.terms.redeem_fee),
        ]
        .concat()
    }

    pub fn digest(&self, cfg: &Config, epoch: u64) -> [u8; 32] {
        vault_digest(cfg, epoch, "ZC-BRIDGE-VAULT-ENABLE-v2", &self.words())
    }

    pub fn calldata(&self, sigs: &[[u8; 65]]) -> Vec<u8> {
        let blob: Vec<u8> = sigs.iter().flat_map(|s| s.to_vec()).collect();
        let mut d = selector("enableToken((address,uint64,uint256,uint256,uint256,uint64,uint64,uint64),bytes)").to_vec();
        d.extend_from_slice(&self.words());
        d.extend_from_slice(&word_u64(9 * 32));
        d.extend_from_slice(&abi_bytes_tail(&blob));
        d
    }
}

fn terms_words(token: &EthAddress, from_block: u64, t: &Terms) -> Vec<u8> {
    [word_addr(token), word_u64(from_block), word_u64(t.min_amount), word_u64(t.mint_fee), word_u64(t.redeem_fee)].concat()
}

/// What the signers approve to change a token's minimum and fees from `from_block` on.
pub fn terms_digest(cfg: &Config, epoch: u64, token: &EthAddress, from_block: u64, t: &Terms) -> [u8; 32] {
    vault_digest(cfg, epoch, "ZC-BRIDGE-VAULT-TERMS-v2", &terms_words(token, from_block, t))
}

pub fn set_terms_calldata(token: &EthAddress, from_block: u64, t: &Terms, sigs: &[[u8; 65]]) -> Vec<u8> {
    let blob: Vec<u8> = sigs.iter().flat_map(|s| s.to_vec()).collect();
    let mut d = selector("setTerms(address,uint64,uint64,uint64,uint64,bytes)").to_vec();
    d.extend_from_slice(&terms_words(token, from_block, t));
    d.extend_from_slice(&word_u64(6 * 32));
    d.extend_from_slice(&abi_bytes_tail(&blob));
    d
}

/// What the signers approve to replace the signer set.
pub fn rotate_digest(cfg: &Config, epoch: u64, threshold: u64, set: &[EthAddress]) -> [u8; 32] {
    // keccak256(abi.encode(address[])): offset word, then the length and the elements.
    let mut list = [word_u64(0x20), word_u64(set.len() as u64)].concat();
    for a in set {
        list.extend_from_slice(&word_addr(a));
    }
    vault_digest(cfg, epoch, "ZC-BRIDGE-VAULT-ROTATE-v2", &[keccak(&list), word_u64(threshold)].concat())
}

/// What a signer approves to pause (`unpause` false) or resume a token; the zero address
/// stands for every token.
pub fn pause_digest(cfg: &Config, epoch: u64, token: &EthAddress, pause_count: u64, unpause: bool) -> [u8; 32] {
    let tag = if unpause { "ZC-BRIDGE-VAULT-UNPAUSE-v2" } else { "ZC-BRIDGE-VAULT-PAUSE-v2" };
    vault_digest(cfg, epoch, tag, &[word_addr(token), word_u64(pause_count)].concat())
}

pub fn pause_calldata(token: &EthAddress, unpause: bool, sigs: &[[u8; 65]]) -> Vec<u8> {
    let blob: Vec<u8> = sigs.iter().flat_map(|s| s.to_vec()).collect();
    calldata(if unpause { "unpause(address,bytes)" } else { "pause(address,bytes)" }, &[&word_addr(token), &word_u64(0x40), &abi_bytes_tail(&blob)])
}

/// What the owner of a burn lock signs to name the Ethereum address that gets the tokens.
pub fn redeem_auth_digest(cfg: &Config, escrow_id: &Hash, to: &EthAddress) -> [u8; 32] {
    let mut m = keccak(b"ZC-USDT-REDEEM-TO-v1").to_vec();
    m.extend_from_slice(&word_u64(cfg.eth_chain_id));
    m.extend_from_slice(&word_addr(&cfg.vault));
    m.extend_from_slice(escrow_id);
    m.extend_from_slice(&word_addr(to));
    keccak(&m)
}

/// Wallet side: has the vault really locked the payout this redeem expects, in a block that
/// cannot be reorganised away, with at least `min_window_secs` left to collect it? Only then
/// is it safe to let the preimage out of the wallet. Returns the payout's expiry.
#[allow(clippy::too_many_arguments)]
pub fn payout_is_locked(eth: &Eth, cfg: &Config, escrow_id: &Hash, token: &EthAddress, hashlock: &Hash, to: &EthAddress, amount: u128, min_window_secs: u64) -> Result<u64, String> {
    let (fin, fin_time) = eth.finalized()?;
    // Final blocks run minutes behind. The window is measured from whichever clock is later,
    // so a stalled chain cannot make an almost expired payout look fresh.
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let now = fin_time.max(wall);
    if eth.chain_id()? != cfg.eth_chain_id {
        return Err("that Ethereum node is on a different chain".into());
    }
    let out = eth.call(&cfg.vault, &calldata("payouts(bytes32)", &[escrow_id]), fin)?;
    let p = decode_payout(&out)?;
    if p.state != 1 {
        return Err("the payout is not locked in a final block yet".into());
    }
    // The amount may be more than expected (a fee was lowered since), never less.
    if p.hashlock != *hashlock || p.to != *to || p.token != *token || p.amount < amount {
        return Err("the vault locked a different payout than this redeem asked for".into());
    }
    if p.expiry < now + min_window_secs {
        return Err("too little time is left to collect the payout".into());
    }
    if eth.is_frozen(token, to, fin) || eth.is_frozen(token, &cfg.vault, fin) {
        return Err("the token's issuer has frozen the receiver or the vault; the payout could not be collected".into());
    }
    Ok(p.expiry)
}

fn decode_payout(out: &[u8]) -> Result<VaultPayout, String> {
    if out.len() != 7 * 32 {
        return Err(format!("payouts() returned {} bytes", out.len()));
    }
    Ok(VaultPayout {
        hashlock: out[..32].try_into().unwrap(),
        token: out[44..64].try_into().unwrap(),
        to: out[76..96].try_into().unwrap(),
        amount: u128_of(&out[96..128])?,
        expiry: word_to_u64(&out[128..160])?,
        state: out[191],
    })
}

/// The Ethereum address of a secp256k1 key.
pub fn eth_address(key: &SecretKey) -> EthAddress {
    keccak(&key.public_key(&Secp256k1::new()).serialize_uncompressed()[1..])[12..].try_into().unwrap()
}

pub fn parse_eth_address(s: &str) -> Result<EthAddress, String> {
    hex::decode(s.trim().trim_start_matches("0x"))
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("not an Ethereum address: {s}"))
}

/// Calldata: the selector of `signature`, then `words` back to back.
pub fn calldata(signature: &str, words: &[&[u8]]) -> Vec<u8> {
    let mut d = selector(signature).to_vec();
    for w in words {
        d.extend_from_slice(w);
    }
    d
}

pub fn abi_addr(a: &EthAddress) -> [u8; 32] {
    word_addr(a)
}

pub fn abi_u64(x: u64) -> [u8; 32] {
    word_u64(x)
}

pub fn abi_u128(x: u128) -> [u8; 32] {
    word_u128(x)
}

/// `bytes` as the tail of an ABI encoding: length word, then the data padded to 32 bytes.
fn abi_bytes_tail(b: &[u8]) -> Vec<u8> {
    let mut t = word_u64(b.len() as u64).to_vec();
    t.extend_from_slice(b);
    t.resize(32 + b.len().div_ceil(32) * 32, 0);
    t
}

pub fn sweep_calldata(salt: &[u8; 32], token: &EthAddress) -> Vec<u8> {
    calldata("sweep(bytes32,address)", &[salt, &word_addr(token)])
}

pub fn skim_calldata(token: &EthAddress) -> Vec<u8> {
    calldata("skim(address)", &[&word_addr(token)])
}

pub fn lock_payout_calldata(escrow_id: &Hash, token: &EthAddress, hashlock: &Hash, to: &EthAddress, amount: u128, expiry: u64, sigs: &[[u8; 65]]) -> Vec<u8> {
    let blob: Vec<u8> = sigs.iter().flat_map(|s| s.to_vec()).collect();
    calldata(
        "lockPayout(bytes32,address,bytes32,address,uint256,uint64,bytes)",
        &[escrow_id, &word_addr(token), hashlock, &word_addr(to), &word_u128(amount), &word_u64(expiry), &word_u64(0xe0), &abi_bytes_tail(&blob)],
    )
}

pub fn claim_calldata(escrow_id: &Hash, preimage: &[u8; 32]) -> Vec<u8> {
    calldata("claim(bytes32,bytes32)", &[escrow_id, preimage])
}

pub fn cancel_calldata(escrow_id: &Hash) -> Vec<u8> {
    calldata("cancel(bytes32)", &[escrow_id])
}

/// Constructor arguments of `BridgeVault`.
/// Arguments of the vault's `initialize(address[],uint256,address)`.
pub fn vault_constructor_args(signers: &[EthAddress], threshold: u64, reserve: &EthAddress) -> Vec<u8> {
    let mut a = [word_u64(0x60), word_u64(threshold), word_addr(reserve), word_u64(signers.len() as u64)].concat();
    for s in signers {
        a.extend_from_slice(&word_addr(s));
    }
    a
}

/// Constructor arguments of `VaultProxy`: the rules contract and the call that sets the
/// vault up.
pub fn vault_proxy_args(rules: &EthAddress, signers: &[EthAddress], threshold: u64, reserve: &EthAddress) -> Vec<u8> {
    let mut setup = calldata("initialize(address[],uint256,address)", &[]);
    setup.extend_from_slice(&vault_constructor_args(signers, threshold, reserve));
    let mut a = [word_addr(rules), word_u64(0x40), word_u64(setup.len() as u64)].concat();
    a.extend_from_slice(&setup);
    a.resize(a.len().div_ceil(32) * 32, 0);
    a
}

/// Deploy a vault: the rules contract, then the proxy that is the vault's address. Returns
/// (vault, rules).
pub fn deploy_vault(eth: &Eth, key: &SecretKey, signers: &[EthAddress], threshold: u64, reserve: &EthAddress) -> Result<(EthAddress, EthAddress), String> {
    let rules = eth.deploy(key, &artifact("BridgeVault")?, &[])?;
    let vault = eth.deploy(key, &artifact("VaultProxy")?, &vault_proxy_args(&rules, signers, threshold, reserve))?;
    Ok((vault, rules))
}

/// Constructor arguments of `DepositFactory`.
pub fn factory_constructor_args(vault: &EthAddress, reserve: &EthAddress) -> Vec<u8> {
    [word_addr(vault), word_addr(reserve)].concat()
}

/// Creation bytecode of a contract in `eth/artifacts.json` (built by `eth/build.sh`).
pub fn artifact(name: &str) -> Result<Vec<u8>, String> {
    let v: Value = serde_json::from_str(include_str!("../eth/artifacts.json")).map_err(|e| e.to_string())?;
    hex::decode(v[name].as_str().ok_or_else(|| format!("no contract {name} in artifacts.json"))?).map_err(|e| e.to_string())
}

/// One payout as the vault stores it. `state`: 0 none, 1 locked, 2 claimed, 3 cancelled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultPayout {
    pub hashlock: Hash,
    pub token: EthAddress,
    pub to: EthAddress,
    /// In the token's own units.
    pub amount: u128,
    pub expiry: u64,
    pub state: u8,
}

/// Read access to a deployed `BridgeVault`.
pub struct Vault<'a> {
    pub eth: &'a Eth,
    pub at: EthAddress,
}

impl Vault<'_> {
    fn word(&self, sig: &str) -> Result<Vec<u8>, String> {
        let out = self.eth.call_latest(&self.at, &calldata(sig, &[]))?;
        if out.len() != 32 {
            return Err(format!("{sig} returned {} bytes", out.len()));
        }
        Ok(out)
    }
    pub fn epoch(&self) -> Result<u64, String> {
        word_to_u64(&self.word("epoch()")?)
    }
    fn call(&self, data: &[u8], block: Option<u64>) -> Result<Vec<u8>, String> {
        match block {
            Some(b) => self.eth.call(&self.at, data, b),
            None => self.eth.call_latest(&self.at, data),
        }
    }
    /// Whether payouts of `token` are paused; the zero address asks about the pause of everything.
    pub fn paused(&self, token: &EthAddress) -> Result<bool, String> {
        Ok(self.call(&calldata("paused(address)", &[&word_addr(token)]), None)?.iter().any(|b| *b != 0))
    }
    pub fn pause_count(&self, token: &EthAddress) -> Result<u64, String> {
        word_to_u64(&self.call(&calldata("pauseCount(address)", &[&word_addr(token)]), None)?)
    }
    /// The address named to take over as admin, or zeros.
    pub fn pending_admin(&self) -> Result<EthAddress, String> {
        self.word("pendingAdmin()")?.get(12..32).and_then(|b| b.try_into().ok()).ok_or_else(|| "bad admin word".to_string())
    }
    pub fn reserve(&self) -> Result<EthAddress, String> {
        self.word("reserve()")?.get(12..32).and_then(|b| b.try_into().ok()).ok_or_else(|| "bad reserve word".to_string())
    }
    /// One token's record, or `None` when the vault does not carry it. `block` picks the
    /// state to read (`None` for the latest).
    pub fn token(&self, token: &EthAddress, block: Option<u64>) -> Result<Option<Token>, String> {
        let out = self.call(&calldata("tokens(address)", &[&word_addr(token)]), block)?;
        if out.len() != 7 * 32 {
            return Err(format!("tokens() returned {} bytes", out.len()));
        }
        let w = |i: usize| &out[i * 32..(i + 1) * 32];
        let enabled_at = word_to_u64(w(1))?;
        if enabled_at == 0 {
            return Ok(None);
        }
        let unit = u128_of(w(2))?;
        if unit == 0 {
            return Err("the vault records a token with no unit".into());
        }
        Ok(Some(Token { token: *token, asset_id: word_to_u64(w(0))?, enabled_at, unit, hot_cap: u128_of(w(3))?, daily_limit: u128_of(w(4))?, reserved: u128_of(w(5))? }))
    }
    /// Every token the vault carries.
    pub fn tokens(&self, block: Option<u64>) -> Result<Vec<Token>, String> {
        let n = word_to_u64(&self.call(&calldata("tokenCount()", &[]), block)?)?;
        let mut out = vec![];
        for i in 0..n {
            let w = self.call(&calldata("tokenList(uint256)", &[&word_u64(i)]), block)?;
            let addr: EthAddress = w.get(12..32).and_then(|b| b.try_into().ok()).ok_or("bad token word")?;
            out.push(self.token(&addr, block)?.ok_or("the vault lists a token it does not carry")?);
        }
        Ok(out)
    }
    /// The terms of `token` in force in Ethereum block `in_block`, as the state at `block` has them.
    pub fn terms_at(&self, token: &EthAddress, in_block: u64, block: Option<u64>) -> Result<Terms, String> {
        let out = self.call(&calldata("termsAt(address,uint256)", &[&word_addr(token), &word_u64(in_block)]), block).map_err(|e| format!("the vault has no terms for that token in that block ({e})"))?;
        if out.len() != 3 * 32 {
            return Err(format!("termsAt() returned {} bytes", out.len()));
        }
        Ok(Terms { min_amount: word_to_u64(&out[..32])?, mint_fee: word_to_u64(&out[32..64])?, redeem_fee: word_to_u64(&out[64..96])? })
    }
    pub fn threshold(&self) -> Result<u64, String> {
        word_to_u64(&self.word("threshold()")?)
    }
    pub fn signers(&self) -> Result<Vec<EthAddress>, String> {
        let n = word_to_u64(&self.word("signerCount()")?)?;
        (0..n)
            .map(|i| {
                let out = self.eth.call_latest(&self.at, &calldata("signers(uint256)", &[&word_u64(i)]))?;
                out.get(12..32).and_then(|b| b.try_into().ok()).ok_or_else(|| "bad signer word".to_string())
            })
            .collect()
    }
    pub fn payout(&self, escrow_id: &Hash) -> Result<VaultPayout, String> {
        decode_payout(&self.eth.call_latest(&self.at, &calldata("payouts(bytes32)", &[escrow_id]))?)
    }
}

fn rlp_bytes(b: &[u8]) -> Vec<u8> {
    if b.len() == 1 && b[0] < 0x80 {
        return b.to_vec();
    }
    let mut out = rlp_len(b.len(), 0x80);
    out.extend_from_slice(b);
    out
}

fn rlp_len(len: usize, base: u8) -> Vec<u8> {
    if len < 56 {
        return vec![base + len as u8];
    }
    let be: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
    let mut out = vec![base + 55 + be.len() as u8];
    out.extend_from_slice(&be);
    out
}

fn rlp_uint(x: u128) -> Vec<u8> {
    let be: Vec<u8> = x.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
    rlp_bytes(&be)
}

fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = items.concat();
    let mut out = rlp_len(body.len(), 0xc0);
    out.extend_from_slice(&body);
    out
}

/// A signed EIP-1559 transaction, ready for `eth_sendRawTransaction`.
#[allow(clippy::too_many_arguments)]
pub fn signed_tx(key: &SecretKey, chain_id: u64, nonce: u64, tip: u128, max_fee: u128, gas: u64, to: Option<&EthAddress>, data: &[u8]) -> Vec<u8> {
    let mut fields = vec![
        rlp_uint(chain_id as u128),
        rlp_uint(nonce as u128),
        rlp_uint(tip),
        rlp_uint(max_fee),
        rlp_uint(gas as u128),
        rlp_bytes(to.map(|a| a.as_slice()).unwrap_or(&[])),
        rlp_uint(0),
        rlp_bytes(data),
        rlp_list(&[]),
    ];
    let mut unsigned = vec![0x02];
    unsigned.extend_from_slice(&rlp_list(&fields));
    let sig = sign_digest(key, &keccak(&unsigned));
    let strip = |b: &[u8]| -> Vec<u8> { b.iter().copied().skip_while(|x| *x == 0).collect() };
    fields.push(rlp_uint((sig[64] - 27) as u128));
    fields.push(rlp_bytes(&strip(&sig[..32])));
    fields.push(rlp_bytes(&strip(&sig[32..64])));
    let mut out = vec![0x02];
    out.extend_from_slice(&rlp_list(&fields));
    out
}

impl Eth {
    pub fn call_latest(&self, to: &EthAddress, data: &[u8]) -> Result<Vec<u8>, String> {
        unhex(&self.rpc("eth_call", json!([{ "to": hex0x(to), "data": hex0x(data) }, "latest"]))?)
    }

    pub fn latest_block(&self) -> Result<u64, String> {
        hex_u64(&self.rpc("eth_blockNumber", json!([]))?)
    }

    pub fn eth_balance(&self, who: &EthAddress) -> Result<u128, String> {
        let v = self.rpc("eth_getBalance", json!([hex0x(who), "latest"]))?;
        u128::from_str_radix(v.as_str().unwrap_or("0x0").trim_start_matches("0x"), 16).map_err(|e| e.to_string())
    }

    /// Sign and send a transaction from `key`, wait until it is mined, and return its receipt.
    /// A revert is an `Err`. The gas is estimated first, so a call that would revert costs nothing.
    pub fn send(&self, key: &SecretKey, to: Option<&EthAddress>, data: &[u8]) -> Result<Value, String> {
        let from = eth_address(key);
        let chain_id = self.chain_id()?;
        let mut call = json!({ "from": hex0x(&from), "data": hex0x(data) });
        if let Some(to) = to {
            call["to"] = json!(hex0x(to));
        }
        let gas = hex_u64(&self.rpc("eth_estimateGas", json!([call]))?)?;
        let gas = gas + gas / 4 + 20_000;
        let nonce = hex_u64(&self.rpc("eth_getTransactionCount", json!([hex0x(&from), "latest"]))?)?;
        let head = self.rpc("eth_getBlockByNumber", json!(["latest", false]))?;
        let base = head["baseFeePerGas"].as_str().and_then(|s| u128::from_str_radix(s.trim_start_matches("0x"), 16).ok()).unwrap_or(0);
        let tip = self
            .rpc("eth_maxPriorityFeePerGas", json!([]))
            .ok()
            .and_then(|v| v.as_str().and_then(|s| u128::from_str_radix(s.trim_start_matches("0x"), 16).ok()))
            .unwrap_or(1_000_000_000)
            .max(1);
        let raw = signed_tx(key, chain_id, nonce, tip, base * 2 + tip, gas, to, data);
        let hash = self.rpc("eth_sendRawTransaction", json!([hex0x(&raw)]))?;
        for _ in 0..600 {
            let r = self.rpc("eth_getTransactionReceipt", json!([hash]))?;
            if !r.is_null() {
                if hex_u64(&r["status"])? != 1 {
                    return Err(format!("transaction {} reverted", hash.as_str().unwrap_or("")));
                }
                return Ok(r);
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        Err(format!("transaction {} was not mined in time", hash.as_str().unwrap_or("")))
    }

    /// Deploy a contract and return its address.
    pub fn deploy(&self, key: &SecretKey, code: &[u8], constructor_args: &[u8]) -> Result<EthAddress, String> {
        let r = self.send(key, None, &[code, constructor_args].concat())?;
        parse_eth_address(r["contractAddress"].as_str().ok_or("receipt has no contract address")?)
    }
}

/// A ZCrypt node over RPC, as a sidecar reads it.
impl ZcView for crate::zcrypt::Zcrypt {
    fn tip(&self) -> Result<ZcTip, String> {
        let s = self.sync_status()?;
        Ok(ZcTip { height: s.height.max(0) as u64, time: s.time, catching_up: s.catching_up })
    }
    fn escrow(&self, id: &Hash) -> Result<Option<EscrowView>, String> {
        Ok(crate::swap::query_escrow(self, id)?.map(|e| EscrowView {
            payout_key: e.btc_claim_pk,
            is_burn: e.kind == "burn",
            open: e.state == "open",
            claimed: e.state == "claimed",
            asset_id: e.asset_id,
            value: e.value,
            hashlock: e.hashlock,
            timeout_height: e.timeout_height,
        }))
    }
    fn claim(&self, id: &Hash, preimage: &[u8; 32]) -> Result<(), String> {
        self.broadcast(&crate::swap::claim_tx(id, preimage)).map(|_| ())
    }
}

fn u128_of(word: &[u8]) -> Result<u128, String> {
    if word.len() != 32 || word[..16].iter().any(|b| *b != 0) {
        return Err("amount does not fit 128 bits".into());
    }
    Ok(u128::from_be_bytes(word[16..].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create2_matches_the_eip_1014_example() {
        // EIP-1014 example 2: deployer 0xdeadbeef…, salt 0, init code 0x00.
        let factory: EthAddress = hex::decode("deadbeef00000000000000000000000000000000").unwrap().try_into().unwrap();
        let got = create2_address(&factory, &[0u8; 32], &keccak(&[0u8]));
        assert_eq!(hex::encode(got), "b928f69bb1d91cd65274e3c79d8986362984fda3");
    }

    #[test]
    fn a_deposit_has_one_preimage_and_one_canonical_blind() {
        let a = DepositId { tx: [7u8; 32], log_index: 3 };
        let b = DepositId { tx: [7u8; 32], log_index: 4 };
        assert_eq!(deposit_preimage(1, &a), deposit_preimage(1, &a));
        assert_ne!(deposit_preimage(1, &a), deposit_preimage(1, &b));
        assert_ne!(deposit_preimage(1, &a), deposit_preimage(5, &a), "another chain is another deposit");
        assert_ne!(deposit_blind(1, &a), deposit_blind(1, &b));
        assert!(deposit_blind(1, &a).iter().all(|l| *l < zcrypt_shield::FIELD_ORDER));
    }

    #[test]
    fn rlp_matches_the_yellow_paper_examples() {
        assert_eq!(rlp_bytes(b"dog"), [0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_list(&[rlp_bytes(b"cat"), rlp_bytes(b"dog")]), [0xc8, 0x83, b'c', b'a', b't', 0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_uint(0), [0x80]);
        assert_eq!(rlp_uint(15), [0x0f]);
        assert_eq!(rlp_uint(1024), [0x82, 0x04, 0x00]);
        let long = [b'a'; 56];
        assert_eq!(&rlp_bytes(&long)[..2], &[0xb8, 56]);
    }

    #[test]
    fn a_dev_key_has_its_known_address() {
        // The first key of the well-known "test test ... junk" development mnemonic.
        let k = SecretKey::from_slice(&hex::decode("ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80").unwrap()).unwrap();
        assert_eq!(hex::encode(eth_address(&k)), "f39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    }

    #[test]
    fn a_node_that_is_behind_is_not_believed() {
        let now = 1_800_000_000;
        let tip = |time, catching_up| ZcTip { height: 9, time, catching_up };
        // At the tip: a block a few seconds old, and well ahead of final Ethereum.
        assert!(zc_fresh(&tip(now - 3, false), now, Some(now - 800), 60).is_ok());
        assert!(zc_fresh(&tip(now - 60, false), now, None, 60).is_ok());
        // Replaying history: the node says so.
        assert!(zc_fresh(&tip(now - 3, true), now, None, 60).unwrap_err().contains("catching up"));
        // It does not say so, but its latest block is old.
        assert!(zc_fresh(&tip(now - 61, false), now, None, 60).unwrap_err().contains("61 seconds old"));
        assert!(zc_fresh(&tip(now - 90_000, false), now, Some(now - 800), 60).is_err());
        // This machine's clock is wrong (set back a day): final Ethereum time still tells.
        assert!(zc_fresh(&tip(now - 90_000, false), now - 90_000, Some(now - 800), 60).unwrap_err().contains("older than final Ethereum"));
    }

    #[test]
    fn a_remote_ethereum_node_needs_https_and_a_witness() {
        let w = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // Production: https, and a witness that is somebody else.
        assert_eq!(check_eth_endpoints("https://a.example/v1", &w(&["https://b.example"]), false, false).unwrap(), w(&["https://b.example"]));
        // No witness, or only the primary again under another spelling.
        assert!(check_eth_endpoints("https://a.example/v1", &[], false, false).unwrap_err().contains("no witness"));
        assert!(check_eth_endpoints("https://a.example/v1", &w(&["https://A.example/v1/"]), false, false).unwrap_err().contains("no witness"));
        // Plain http to another machine, as primary or as witness.
        assert!(check_eth_endpoints("http://a.example", &w(&["https://b.example"]), false, false).unwrap_err().contains("not https"));
        assert!(check_eth_endpoints("https://a.example", &w(&["http://10.0.0.5:8545"]), false, false).unwrap_err().contains("not https"));
        assert!(check_eth_endpoints("http://localhost.evil.example", &[], false, true).is_err());
        // The overrides, each for its own rule.
        assert!(check_eth_endpoints("http://geth:8545", &w(&["https://b.example"]), true, false).is_ok());
        assert!(check_eth_endpoints("http://geth:8545", &[], true, false).is_err());
        assert!(check_eth_endpoints("https://a.example", &[], false, true).unwrap().is_empty());
        // A rehearsal against a chain on this machine needs neither.
        for local in ["http://127.0.0.1:8545", "http://localhost:18545/", "http://[::1]:8545"] {
            assert!(check_eth_endpoints(local, &[], false, false).unwrap().is_empty(), "{local}");
        }
        assert!(!is_loopback_url("http://127.0.0.1.example.org"));
        assert!(!is_loopback_url("http://user@example.org:8545"));
    }

    #[test]
    fn the_rules_slot_is_the_erc_1967_one() {
        let mut slot = keccak(b"eip1967.proxy.implementation");
        slot[31] -= 1;
        assert_eq!(slot, RULES_SLOT);
    }

    #[test]
    fn only_a_revert_is_a_final_answer() {
        assert!(is_revert("eth_call: {\"code\":3,\"message\":\"execution reverted: no terms in that block\"}"));
        assert!(!is_revert("eth_call: Connection refused"));
        assert!(!is_revert("eth_call: {\"code\":-32005,\"message\":\"rate limit exceeded\"}"));
    }

    #[test]
    fn an_amount_wider_than_64_bits_is_refused_not_truncated() {
        let mut w = [0u8; 32];
        w[23] = 1;
        assert!(word_to_u64(&w).is_err());
        w[23] = 0;
        w[31] = 9;
        assert_eq!(word_to_u64(&w).unwrap(), 9);
    }
}
