//! The token bridge, end to end: a local Ethereum node (Anvil) with the deposit factory, the
//! vault and stand-ins for Tether's USDT and other tokens; three sidecars; and an in-process
//! ZCrypt node holding test assets minted by a 2-of-3 ML-DSA authority.
//!
//! Needs `anvil` and `solc` on the PATH. Without them every test here prints why and passes
//! (set `ZCRYPT_REQUIRE_ANVIL=1` to make that a failure).

use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use zcrypt_bridge::usdt::*;
use zcrypt_core::hash::Hash;
use zcrypt_core::htlc_shield::{CoinOpening, EscrowKind, EscrowState, BURN_PK};
use zcrypt_core::keys::{self, Account, Address, Coin};
use zcrypt_core::mint_auth::{MintKeySet, MintSigner, SignerSig};
use zcrypt_core::node::Node;
use zcrypt_core::nullifier::htlc_hashlock;
use zcrypt_core::shield_tx::{self, Spend};
use zcrypt_shield::{Commitment, OutCoin};

const CHAIN: &[u8] = b"zcrypt-usdt-test";
const USDT: u64 = 1_000_000; // one USDT in base units
const HOT_CAP: u64 = 10_000 * USDT;
const DAILY_LIMIT: u64 = 5_000 * USDT;

fn tools_present() -> bool {
    let have = Command::new("anvil").arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok();
    if !have {
        assert!(std::env::var("ZCRYPT_REQUIRE_ANVIL").is_err(), "anvil is required");
        eprintln!("skipped: anvil is not installed");
    }
    have
}

/// Creation bytecode, from the checked-in `eth/artifacts.json`: the same bytes a deployment uses.
fn bytecode(name: &str) -> Vec<u8> {
    zcrypt_bridge::usdt::artifact(name).unwrap()
}

/// The checked-in bytecode is what the Solidity sources compile to. Needs solc 0.8.29, the
/// version `eth/build.sh` pins; skipped without it.
#[test]
fn the_checked_in_bytecode_matches_the_sources() {
    let ver = Command::new("solc").arg("--version").output().map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    if !ver.contains("0.8.29") {
        assert!(std::env::var("ZCRYPT_REQUIRE_ANVIL").is_err(), "solc 0.8.29 is required");
        eprintln!("skipped: solc 0.8.29 is not installed");
        return;
    }
    let out = Command::new("solc")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/eth"))
        .args(["--optimize", "--optimize-runs", "200", "--evm-version", "cancun", "--combined-json", "bin"])
        .args(["DepositFactory.sol", "BridgeVault.sol", "VaultProxy.sol", "test/Mocks.sol"])
        .output()
        .expect("run solc");
    assert!(out.status.success(), "solc: {}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("solc json");
    for (k, c) in v["contracts"].as_object().unwrap() {
        let bin = c["bin"].as_str().unwrap();
        if !bin.is_empty() {
            let name = k.rsplit(':').next().unwrap();
            assert_eq!(hex::encode(bytecode(name)), bin, "{name}: run eth/build.sh");
        }
    }
}

fn w_addr(a: &EthAddress) -> Vec<u8> {
    let mut w = vec![0u8; 12];
    w.extend_from_slice(a);
    w
}
fn w_u(x: u64) -> Vec<u8> {
    let mut w = vec![0u8; 24];
    w.extend_from_slice(&x.to_be_bytes());
    w
}
fn w_wide(x: u128) -> Vec<u8> {
    let mut w = vec![0u8; 16];
    w.extend_from_slice(&x.to_be_bytes());
    w
}
fn calldata(sig: &str, words: &[Vec<u8>]) -> Vec<u8> {
    let mut d = keccak(sig.as_bytes())[..4].to_vec();
    for w in words {
        d.extend_from_slice(w);
    }
    d
}
fn hx(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}
fn addr_of(v: &Value) -> EthAddress {
    hex::decode(v.as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap()
}

struct Env {
    anvil: Child,
    eth: Eth,
    accts: Vec<EthAddress>,
    usdt: EthAddress,
    vault: EthAddress,
    factory: EthAddress,
    faker: EthAddress,
    reserve: EthAddress,
    cfg: Option<Config>,
    sidecars: Vec<Sidecar>,
    mint_seeds: Vec<[u8; 32]>,
    vault_keys: Vec<SecretKey>,
    keyset: MintKeySet,
    node: Node,
    asset: u64,
    /// Forked from Ethereum mainnet: `usdt` is Tether's real contract.
    fork: bool,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.anvil.kill();
        let _ = self.anvil.wait();
    }
}

impl Env {
    fn new(token: &str) -> Env {
        Env::start(token, None)
    }

    fn start(token: &str, fork_url: Option<String>) -> Env {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut args = vec!["--port".to_string(), port.to_string(), "--silent".to_string()];
        if let Some(u) = &fork_url {
            args.extend(["--fork-url".to_string(), u.clone()]);
        }
        let anvil = Command::new("anvil")
            .args(&args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start anvil");
        let url = format!("http://127.0.0.1:{port}");
        let eth = Eth::new(&url);
        let mut up = false;
        for _ in 0..300 {
            if eth.chain_id().is_ok() {
                up = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(up, "anvil did not start");
        let accts: Vec<EthAddress> = eth.rpc("eth_accounts", json!([])).unwrap().as_array().unwrap().iter().map(addr_of).collect();

        let mint_seeds: Vec<[u8; 32]> = (0..3u8).map(|i| [0xA0 + i; 32]).collect();
        let vault_keys: Vec<SecretKey> = (0..3u8).map(|i| SecretKey::from_slice(&[0x11 + i; 32]).unwrap()).collect();
        // Each asset has its own key set: every sidecar's key for it comes from its one seed.
        let keyset = keyset_for(&mint_seeds, zcrypt_core::asset_registry::asset_id_for("tUSDT"));

        let mut node = Node::new();
        node.set_height(10);
        let asset = node.register_asset("tUSDT", 6, Some(keyset.commitment()), 100_000_000_000 * USDT).unwrap();

        let mut env = Env {
            anvil, eth, accts, usdt: [0; 20], vault: [0; 20], factory: [0; 20], faker: [0; 20], reserve: [0xC0; 20],
            cfg: None, sidecars: vec![], mint_seeds, vault_keys, keyset, node, asset, fork: fork_url.is_some(),
        };
        env.usdt = if env.fork {
            hex::decode("dac17f958d2ee523a2206206994597c13d831ec7").unwrap().try_into().unwrap()
        } else {
            env.deploy(token, &[])
        };
        let signer_addrs: Vec<EthAddress> = env.vault_keys.iter().map(eth_address).collect();
        let rules = env.deploy("BridgeVault", &[]);
        env.vault = env.deploy("VaultProxy", &vault_proxy_args(&rules, &signer_addrs, 2, &env.reserve));
        env.factory = env.deploy("DepositFactory", &factory_constructor_args(&env.vault, &env.reserve));
        env.faker = env.deploy("Faker", &[]);
        let code_hash: [u8; 32] = env.view(&env.factory, calldata("forwarderCodeHash()", &[])).try_into().unwrap();
        let cfg = Config {
            eth_chain_id: env.eth.chain_id().unwrap(),
            factory: env.factory,
            vault: env.vault,
            forwarder_code_hash: code_hash,
            zc_chain_id: CHAIN.to_vec(),
            max_mint_timeout_blocks: 3_600,
            zc_block_secs: 1,
            min_claim_window_secs: 600,
            settle_margin_secs: 600,
            max_payout_window_secs: 86_400,
        };
        env.cfg = Some(cfg.clone());
        // Two of the three signers enable the token; from the next final block it is carried.
        let usdt = env.usdt;
        env.enable(&usdt, asset, 1, HOT_CAP as u128, DAILY_LIMIT as u128, Terms { min_amount: USDT, mint_fee: 0, redeem_fee: 0 }).expect("enable the token");
        env.finalize();
        for i in 0..3 {
            let s = Sidecar::new(cfg.clone(), &url, env.mint_seeds[i], env.vault_keys[i]);
            s.set_keyset(asset, env.keyset.clone()).unwrap();
            assert_eq!(s.vault_signer(), signer_addrs[i]);
            env.sidecars.push(s);
        }
        env
    }

    /// A signer's index is its position among the key set's sorted public keys.
    fn key_index(&self, i: usize) -> u32 {
        let mut sorted = self.keyset.pubkeys.clone();
        sorted.sort();
        let pk = asset_mint_signer(&self.mint_seeds[i], self.asset).pubkey();
        sorted.iter().position(|k| *k == pk).unwrap() as u32
    }

    /// Register another bridged asset on ZCrypt, minted by the sidecars' keys for it.
    fn add_asset(&mut self, ticker: &str) -> u64 {
        let ks = keyset_for(&self.mint_seeds, zcrypt_core::asset_registry::asset_id_for(ticker));
        let id = self.node.register_asset(ticker, 6, Some(ks.commitment()), 100_000_000_000 * USDT).unwrap();
        for s in &self.sidecars {
            s.set_keyset(id, ks.clone()).unwrap();
        }
        id
    }

    fn setup(&self, token: &EthAddress, asset_id: u64, unit: u128, hot_cap: u128, daily_limit: u128, terms: Terms) -> TokenSetup {
        TokenSetup { token: *token, asset_id, unit, hot_cap, daily_limit, terms }
    }

    /// Enable a token on the vault, signed by the first two signers.
    fn enable(&self, token: &EthAddress, asset_id: u64, unit: u128, hot_cap: u128, daily_limit: u128, terms: Terms) -> Result<Value, String> {
        let s = self.setup(token, asset_id, unit, hot_cap, daily_limit, terms);
        let d = s.digest(self.cfg.as_ref().unwrap(), 0);
        self.tx(&self.accts[4], Some(&self.vault), s.calldata(&[sign_digest(&self.vault_keys[0], &d), sign_digest(&self.vault_keys[1], &d)]))
    }

    /// Change a token's terms from two blocks ahead, and mine up to there.
    fn set_terms(&self, token: &EthAddress, terms: Terms) -> u64 {
        let cfg = self.cfg.as_ref().unwrap();
        let from = self.latest() + 2;
        let d = terms_digest(cfg, 0, token, from, &terms);
        let sigs = [sign_digest(&self.vault_keys[1], &d), sign_digest(&self.vault_keys[2], &d)];
        self.tx(&self.accts[4], Some(&self.vault), set_terms_calldata(token, from, &terms, &sigs)).expect("set terms");
        while self.latest() < from {
            self.mine(1);
        }
        from
    }

    /// A word of the vault's record of a token: 0 asset, 1 enabled at, 2 unit, 3 working
    /// balance, 4 daily limit, 5 reserved, 6 paid out.
    fn token_word(&self, token: &EthAddress, i: usize) -> u128 {
        let out = self.view(&self.vault, calldata("tokens(address)", &[w_addr(token)]));
        u128::from_be_bytes(out[i * 32 + 16..(i + 1) * 32].try_into().unwrap())
    }

    fn balance_wide(&self, token: &EthAddress, who: &EthAddress) -> u128 {
        u128::from_be_bytes(self.view(token, calldata("balanceOf(address)", &[w_addr(who)]))[16..].try_into().unwrap())
    }

    /// Send a transaction from an unlocked dev account. A revert is an `Err`.
    fn tx(&self, from: &EthAddress, to: Option<&EthAddress>, data: Vec<u8>) -> Result<Value, String> {
        let mut t = json!({ "from": hx(from), "data": hx(&data), "gas": "0x7a1200" });
        if let Some(to) = to {
            t["to"] = json!(hx(to));
        }
        let h = self.eth.rpc("eth_sendTransaction", json!([t]))?;
        let mut r = Value::Null;
        for _ in 0..200 {
            r = self.eth.rpc("eth_getTransactionReceipt", json!([h]))?;
            if !r.is_null() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        if r["status"].as_str() != Some("0x1") {
            return Err("reverted".into());
        }
        Ok(r)
    }

    fn deploy(&self, name: &str, args: &[u8]) -> EthAddress {
        let mut code = bytecode(name);
        code.extend_from_slice(args);
        addr_of(&self.tx(&self.accts[0], None, code).unwrap_or_else(|e| panic!("deploy {name}: {e}"))["contractAddress"])
    }

    fn view(&self, to: &EthAddress, data: Vec<u8>) -> Vec<u8> {
        let r = self.eth.rpc("eth_call", json!([{ "to": hx(to), "data": hx(&data) }, "latest"])).unwrap();
        hex::decode(r.as_str().unwrap().trim_start_matches("0x")).unwrap()
    }

    fn view_try(&self, to: &EthAddress, data: Vec<u8>) -> Result<Value, String> {
        self.eth.rpc("eth_call", json!([{ "to": hx(to), "data": hx(&data) }, "latest"]))
    }

    fn balance(&self, token: &EthAddress, who: &EthAddress) -> u64 {
        u64::from_be_bytes(self.view(token, calldata("balanceOf(address)", &[w_addr(who)]))[24..].try_into().unwrap())
    }

    fn latest(&self) -> u64 {
        u64::from_str_radix(self.eth.rpc("eth_blockNumber", json!([])).unwrap().as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    }

    /// Send a transaction as any address (the node signs for it).
    fn tx_as(&self, who: &EthAddress, to: &EthAddress, data: Vec<u8>) -> Result<Value, String> {
        self.eth.rpc("anvil_impersonateAccount", json!([hx(who)]))?;
        self.eth.rpc("anvil_setBalance", json!([hx(who), "0x56bc75e2d63100000"]))?;
        self.tx(who, Some(to), data)
    }

    fn mine(&self, blocks: u64) {
        self.eth.rpc("anvil_mine", json!([format!("0x{blocks:x}")])).unwrap();
    }

    /// Mine until everything mined so far is final.
    fn finalize(&self) {
        let latest = self.latest();
        for _ in 0..40 {
            if self.eth.finalized().map(|f| f.0 >= latest).unwrap_or(false) {
                return;
            }
            self.mine(16);
        }
        panic!("the chain did not finalize");
    }

    /// Transfer `amount` of `token` and return the id of the Transfer log to `to`.
    fn transfer(&self, token: &EthAddress, from: &EthAddress, to: &EthAddress, amount: u64) -> DepositId {
        let r = self.tx(from, Some(token), calldata("transfer(address,uint256)", &[w_addr(to), w_u(amount)])).expect("transfer");
        log_to(&r, to)
    }

    fn fund(&self, token: &EthAddress, who: &EthAddress, amount: u64) {
        if self.fork && *token == self.usdt {
            // Tether keeps balances in the mapping at storage slot 2.
            let slot = keccak(&[w_addr(who), w_u(2)].concat());
            self.eth.rpc("anvil_setStorageAt", json!([hx(token), hx(&slot), hx(&w_u(amount))])).unwrap();
            assert_eq!(self.balance(token, who), amount, "Tether's balance slot");
            return;
        }
        self.tx(&self.accts[0], Some(token), calldata("mint(address,uint256)", &[w_addr(who), w_u(amount)])).expect("mint test tokens");
    }

    fn fund_wide(&self, token: &EthAddress, who: &EthAddress, amount: u128) {
        self.tx(&self.accts[0], Some(token), calldata("mint(address,uint256)", &[w_addr(who), w_wide(amount)])).expect("mint test tokens");
    }

    fn transfer_wide(&self, token: &EthAddress, from: &EthAddress, to: &EthAddress, amount: u128) -> DepositId {
        let r = self.tx(from, Some(token), calldata("transfer(address,uint256)", &[w_addr(to), w_wide(amount)])).expect("transfer");
        log_to(&r, to)
    }

    fn register(&mut self, recipient: &Address) -> EthAddress {
        let a: Vec<EthAddress> = self.sidecars.iter_mut().map(|s| s.register(recipient)).collect();
        assert!(a.iter().all(|x| *x == a[0]), "every sidecar derives the same address");
        // The contract agrees with the off-chain derivation.
        let onchain = self.view(&self.factory, calldata("depositAddress(bytes32)", &[deposit_salt(recipient).to_vec()]));
        assert_eq!(&onchain[12..], &a[0]);
        a[0]
    }

    /// Collect approvals from `who`, open the mint escrow and complete it.
    fn mint(&mut self, who: &[usize], req: &MintRequest) -> Result<Commitment, String> {
        let id = self.open_mint(who, req)?;
        let pre = deposit_preimage(self.sidecars[0].cfg.eth_chain_id, &req.deposit);
        self.node.htlc_claim(&id, &pre)?.ok_or_else(|| "a mint escrow yields a coin".to_string())
    }

    fn open_mint(&mut self, who: &[usize], req: &MintRequest) -> Result<Hash, String> {
        let mut sigs = vec![];
        let mut lock = [0u8; 32];
        for &i in who {
            let (sig, l) = self.sidecars[i].approve_mint(req, self.node.height())?;
            sigs.push(sig);
            lock = l;
        }
        let d = self.sidecars[0].verify_deposit(&req.deposit)?;
        let keyset = self.sidecars[0].keyset(d.asset_id).ok_or("no key set for that asset")?;
        self.node.htlc_open(CHAIN, d.asset_id, d.credit, lock, req.timeout_height, req.recipient.pubkey(), &req.opening, &keyset, &sigs)
    }

    /// The honest proposal for a deposit.
    fn propose(&self, id: &DepositId, recipient: &Address) -> Result<MintRequest, String> {
        let d = self.sidecars[0].verify_deposit(id)?;
        self.sidecars[0].propose_mint(&d, recipient, self.node.height())
    }

    fn sweep(&self, recipient: &Address) -> Result<Value, String> {
        // Called by an outsider on purpose: sweeping needs no permission.
        self.sweep_token(recipient, &self.usdt)
    }

    fn sweep_token(&self, recipient: &Address, token: &EthAddress) -> Result<Value, String> {
        self.tx(&self.accts[5], Some(&self.factory), sweep_calldata(&deposit_salt(recipient), token))
    }
}

fn log_to(receipt: &Value, to: &EthAddress) -> DepositId {
    let want = hx(&w_addr(to));
    let l = receipt["logs"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["topics"].as_array().is_some_and(|t| t.len() == 3 && t[2].as_str() == Some(want.as_str())))
        .expect("a Transfer log to the receiver");
    DepositId {
        tx: hex::decode(receipt["transactionHash"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap(),
        log_index: u64::from_str_radix(l["logIndex"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap(),
    }
}

fn keyset_for(mint_seeds: &[[u8; 32]], asset_id: u64) -> MintKeySet {
    MintKeySet::new(2, mint_seeds.iter().map(|s| asset_mint_signer(s, asset_id).pubkey()).collect())
}

fn payout_digest_of(env: &Env, id: &[u8; 32], token: &EthAddress, hl: &Hash, to: &EthAddress, amount: u64, expiry: u64) -> Vec<u8> {
    env.view(&env.vault, calldata("payoutDigest(bytes32,address,bytes32,address,uint256,uint64)", &[id.to_vec(), w_addr(token), hl.to_vec(), w_addr(to), w_u(amount), w_u(expiry)]))
}

fn person() -> (Account, Address) {
    let (a, _) = keys::new_account();
    let addr = a.normal_address();
    (a, addr)
}

/// A request that is honest except that it mints `value` to `recipient`.
fn forged_request(env: &Env, id: &DepositId, recipient: &Address, value: u64) -> MintRequest {
    let blind = deposit_blind(env.sidecars[0].cfg.eth_chain_id, id);
    let chain = env.sidecars[0].cfg.eth_chain_id;
    let opening = CoinOpening::from_blind_seeded(recipient, value, env.asset, blind, &deposit_note_seed(chain, id)).unwrap();
    MintRequest { deposit: *id, recipient: recipient.clone(), opening, timeout_height: env.sidecars[0].mint_timeout(env.node.height()) }
}

#[test]
fn a_deposit_to_a_qr_address_mints_once_and_only_what_arrived() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, attacker) = (env.accts[1], env.accts[2]);
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&env.usdt.clone(), &user, 1_000 * USDT);

    // A plain transfer to the address in the QR code. Nothing is deployed there yet.
    let dep = env.transfer(&env.usdt.clone(), &user, &qr, 100 * USDT);

    // Not final: no sidecar sees it, and none will sign for it.
    assert!(env.sidecars[0].finalized_deposits(0).unwrap().is_empty());
    let err = env.sidecars[0].verify_deposit(&dep).unwrap_err();
    assert!(err.contains("not final"), "{err}");

    env.finalize();
    let seen = env.sidecars[1].finalized_deposits(0).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].id, seen[0].to, seen[0].token, seen[0].value, seen[0].credit), (dep, qr, env.usdt, 100 * USDT as u128, 100 * USDT));
    assert_eq!(env.sidecars[1].recipient_of(&qr).unwrap().to_bytes(), alice_addr.to_bytes());

    let req = env.propose(&dep, &alice_addr).unwrap();

    // The note is built from the deposit, the same bytes every time, and Alice can read it.
    assert_eq!(req.opening.coin.enc_note, env.propose(&dep, &alice_addr).unwrap().opening.coin.enc_note);
    let note = zcrypt_core::kem::ciphertext_from_bytes(&req.opening.coin.enc_note).unwrap();
    assert_eq!(alice.receive(&note).map(|c| (c.value, c.asset_id)), Some((100 * USDT, env.asset)));

    // One sidecar is not enough, and the same sidecar twice is still one.
    let (one, lock) = env.sidecars[0].approve_mint(&req, env.node.height()).unwrap();
    let pk = alice_addr.pubkey();
    for sigs in [vec![one.clone()], vec![one.clone(), one.clone()]] {
        assert!(env.node.htlc_open(CHAIN, env.asset, 100 * USDT, lock, req.timeout_height, pk, &req.opening, &env.keyset, &sigs).is_err());
    }

    // Two of three: the escrow opens. A second escrow for the same deposit cannot, because it
    // would have to create the same coin.
    let id = env.open_mint(&[0, 2], &req).unwrap();
    // Whoever opened it, every sidecar can find it: the timeout is one of a fixed few.
    assert!(env.sidecars[1].open_mint_timeouts(env.node.height()).contains(&req.timeout_height));
    let again = req.clone();
    let err = env.open_mint(&[1, 2], &again).unwrap_err();
    assert!(err.contains("duplicate") || err.contains("settlement coin") || err.contains("already exists"), "{err}");

    // Anyone can complete the mint with the public preimage; the coin is Alice's.
    let pre = deposit_preimage(env.sidecars[0].cfg.eth_chain_id, &dep);
    let minted = env.node.htlc_claim(&id, &pre).unwrap().expect("coin");
    let coin = alice.own_asset_coin(100 * USDT, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &dep), env.asset);
    assert_eq!(coin.commitment(), minted, "the wallet rebuilds its coin from public deposit data");
    assert_eq!(env.node.asset_minted(env.asset), 100 * USDT);

    // Replays after the coin exists: refused, supply unchanged.
    assert!(env.mint(&[0, 1], &again).is_err());
    assert!(env.mint(&[0, 1, 2], &req).is_err());
    assert_eq!(env.node.asset_minted(env.asset), 100 * USDT);

    // A rogue sidecar signs a mint with no deposit behind it. Alone it is worth nothing.
    let (_, thief) = person();
    let (_, opening) = CoinOpening::create(&thief, 1_000_000 * USDT, env.asset).unwrap();
    let lock = htlc_hashlock(&[9u8; 32]);
    let msg = zcrypt_core::mint_auth::mint_message(CHAIN, env.asset, 1_000_000 * USDT, &lock, 600, &thief.pubkey(), &opening.coin.commitment, &opening.coin.note_bind());
    let rogue = SignerSig { key_index: env.key_index(1), sig: asset_mint_signer(&env.mint_seeds[1], env.asset).sign(&msg) };
    let outsider = SignerSig { key_index: env.key_index(2), sig: MintSigner::from_seed(&[0x77; 32]).sign(&msg) };
    for sigs in [vec![rogue.clone()], vec![rogue.clone(), outsider]] {
        assert!(env.node.htlc_open(CHAIN, env.asset, 1_000_000 * USDT, lock, 600, thief.pubkey(), &opening, &env.keyset, &sigs).is_err());
    }

    // Sweep: anyone can trigger it and the USDT can only land in the vault.
    assert_eq!(env.balance(&env.usdt, &env.vault), 0);
    env.sweep(&alice_addr).unwrap();
    assert_eq!((env.balance(&env.usdt, &env.vault), env.balance(&env.usdt, &qr)), (100 * USDT, 0));
    // The forwarder obeys the factory alone.
    assert!(env.tx(&attacker, Some(&qr), calldata("flush(address,address)", &[w_addr(&env.usdt), w_addr(&attacker)])).is_err());

    // A second payment to the same QR code is a second deposit and a second coin.
    let dep2 = env.transfer(&env.usdt.clone(), &user, &qr, 25 * USDT);
    env.finalize();
    let req2 = env.propose(&dep2, &alice_addr).unwrap();
    env.mint(&[1, 2], &req2).unwrap();
    env.sweep(&alice_addr).unwrap();
    assert_eq!(env.node.asset_minted(env.asset), 125 * USDT);
    assert_eq!(env.balance(&env.usdt, &env.vault), 125 * USDT, "every zUSDT is backed in the vault");
}

#[test]
fn fake_tokens_fake_events_and_short_payments_mint_nothing_extra() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, attacker) = (env.accts[1], env.accts[2]);
    let (_alice, alice_addr) = person();
    let (_mallory, mallory_addr) = person();
    let qr = env.register(&alice_addr);
    env.register(&mallory_addr);
    let (usdt, faker) = (env.usdt, env.faker);
    env.fund(&usdt, &user, 1_000 * USDT);

    // 1. A look-alike token ("Tether USD", "USDT", 6 decimals) sent to the deposit address.
    env.fund(&faker, &attacker, 1_000_000 * USDT);
    let fake_token = env.transfer(&faker, &attacker, &qr, 1_000_000 * USDT);
    // 2. A contract that just emits Transfer, Swept and PayoutClaimed events.
    let r = env.tx(&attacker, Some(&faker), calldata("fakeTransfer(address,address,uint256)", &[w_addr(&user), w_addr(&qr), w_u(1_000_000 * USDT)])).unwrap();
    let fake_event = log_to(&r, &qr);
    env.tx(&attacker, Some(&faker), calldata("fakeSwept(bytes32,address,uint256)", &[deposit_salt(&alice_addr).to_vec(), w_addr(&qr), w_u(1_000_000 * USDT)])).unwrap();
    // 3. Dust, below the minimum.
    let dust = env.transfer(&usdt, &user, &qr, USDT / 2);
    // 4. A real payment of 40.
    let real = env.transfer(&usdt, &user, &qr, 40 * USDT);
    env.finalize();

    // Only the real payment is a deposit, for every sidecar.
    for s in &env.sidecars {
        let seen = s.finalized_deposits(0).unwrap();
        assert_eq!(seen.len(), 1);
        assert_eq!((seen[0].id, seen[0].credit), (real, 40 * USDT));
    }
    for (id, why) in [(fake_token, "not from a token the bridge carries"), (fake_event, "not from a token the bridge carries"), (dust, "below the minimum")] {
        let err = env.sidecars[0].verify_deposit(&id).unwrap_err();
        assert!(err.contains(why), "{err}");
        let forged = forged_request(&env, &id, &alice_addr, 1_000_000 * USDT);
        assert!(env.mint(&[0, 1, 2], &forged).is_err());
    }

    // Paid 40, asks for 100: refused by every sidecar. The honest 40 goes through.
    let greedy = forged_request(&env, &real, &alice_addr, 100 * USDT);
    for s in &env.sidecars {
        let err = s.approve_mint(&greedy, env.node.height()).unwrap_err();
        assert!(err.contains("not the coin this deposit creates"), "{err}");
    }
    // Someone else's deposit claimed for the attacker's own ZCrypt address.
    let hijack = forged_request(&env, &real, &mallory_addr, 40 * USDT);
    let err = env.sidecars[0].approve_mint(&hijack, env.node.height()).unwrap_err();
    assert!(err.contains("does not belong to this recipient"), "{err}");
    // The right recipient and value but a coin with a different blind.
    let mut odd = env.propose(&real, &alice_addr).unwrap();
    odd.opening = CoinOpening::create(&alice_addr, 40 * USDT, env.asset).unwrap().1;
    assert!(env.sidecars[0].approve_mint(&odd, env.node.height()).is_err());
    // The right coin, but a note made with other randomness. The sidecars rebuild the note
    // themselves, so one the recipient might not be able to read is never signed.
    let mut unreadable = env.propose(&real, &alice_addr).unwrap();
    unreadable.opening = keys_opening(&alice_addr, 40 * USDT, env.asset, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &real));
    assert_eq!(unreadable.opening.coin.commitment, env.propose(&real, &alice_addr).unwrap().opening.coin.commitment);
    let err = env.sidecars[0].approve_mint(&unreadable, env.node.height()).unwrap_err();
    assert!(err.contains("note is not the one"), "{err}");
    // A timeout of the requester's own choosing.
    let mut shifted = env.propose(&real, &alice_addr).unwrap();
    shifted.timeout_height += 1;
    let err = env.sidecars[0].approve_mint(&shifted, env.node.height()).unwrap_err();
    assert!(err.contains("not one this deposit may use"), "{err}");
    // A timeout far in the future.
    let mut slow = env.propose(&real, &alice_addr).unwrap();
    slow.timeout_height += 1_000_000;
    assert!(env.sidecars[0].approve_mint(&slow, env.node.height()).is_err());
    assert_eq!(env.node.asset_minted(env.asset), 0);

    let honest = env.propose(&real, &alice_addr).unwrap();
    env.mint(&[0, 1], &honest).unwrap();
    assert_eq!(env.node.asset_minted(env.asset), 40 * USDT);

    // Sweeping moves the real USDT and leaves the fake token where it is.
    env.sweep(&alice_addr).unwrap();
    assert_eq!(env.balance(&usdt, &env.vault), 40 * USDT + USDT / 2);
    assert_eq!(env.balance(&faker, &env.vault), 0);

    // Tether's fee switch: 100 sent with a 1% fee, 99 arrives, 99 is minted. (The sweep
    // into the vault would lose a second fee, which is why a token that takes fees must not
    // be enabled, and why every sidecar halts a token whose coins outnumber its backing.)
    env.tx(&env.accts[0], Some(&usdt), calldata("setFee(uint256)", &[w_u(100)])).unwrap();
    let (_bob, bob_addr) = person();
    let bob_qr = env.register(&bob_addr);
    let taxed = env.transfer(&usdt, &user, &bob_qr, 100 * USDT);
    env.finalize();
    assert_eq!(env.balance(&usdt, &bob_qr), 99 * USDT);
    let full = forged_request(&env, &taxed, &bob_addr, 100 * USDT);
    assert!(env.mint(&[0, 1, 2], &full).is_err());
    let net = env.propose(&taxed, &bob_addr).unwrap();
    env.mint(&[0, 2], &net).unwrap();
    assert_eq!(env.node.asset_minted(env.asset), 139 * USDT);
}

#[test]
fn reorged_frozen_and_lying_deposits_are_not_minted() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let user = env.accts[1];
    let usdt = env.usdt;
    env.fund(&usdt, &user, 1_000 * USDT);
    let (_a, a_addr) = person();
    let (_b, b_addr) = person();
    let (_c, c_addr) = person();
    let (a_qr, b_qr, c_qr) = (env.register(&a_addr), env.register(&b_addr), env.register(&c_addr));

    // A deposit that a reorg removes before it is final.
    let snap = env.eth.rpc("evm_snapshot", json!([])).unwrap();
    let gone = env.transfer(&usdt, &user, &a_qr, 50 * USDT);
    assert!(env.sidecars[0].verify_deposit(&gone).unwrap_err().contains("not final"));
    env.eth.rpc("evm_revert", json!([snap])).unwrap();
    env.finalize();
    let err = env.sidecars[0].verify_deposit(&gone).unwrap_err();
    assert!(err.contains("no such transaction"), "{err}");
    assert!(env.sidecars[0].finalized_deposits(0).unwrap().is_empty());
    assert_eq!(env.balance(&usdt, &user), 1_000 * USDT);

    // Tether freezes a deposit address after the payment: it cannot be swept, so no mint.
    let frozen = env.transfer(&usdt, &user, &b_qr, 50 * USDT);
    env.tx(&env.accts[0], Some(&usdt), calldata("addBlackList(address)", &[w_addr(&b_qr)])).unwrap();
    env.finalize();
    let err = env.propose(&frozen, &b_addr).err().expect("refused");
    assert!(err.contains("frozen"), "{err}");
    assert!(env.sweep(&b_addr).is_err());

    // An unaffected deposit still mints.
    let fine = env.transfer(&usdt, &user, &c_qr, 50 * USDT);
    env.finalize();
    let req = env.propose(&fine, &c_addr).unwrap();
    env.mint(&[0, 1], &req).unwrap();

    // Tether freezes the vault: every sidecar stops minting.
    let (_d, d_addr) = person();
    let d_qr = env.register(&d_addr);
    let late = env.transfer(&usdt, &user, &d_qr, 50 * USDT);
    env.tx(&env.accts[0], Some(&usdt), calldata("addBlackList(address)", &[w_addr(&env.vault)])).unwrap();
    env.finalize();
    for s in &env.sidecars {
        assert!(s.verify_deposit(&late).unwrap_err().contains("frozen"));
    }
    assert_eq!(env.node.asset_minted(env.asset), 50 * USDT);

    // If the configured token ever announced more than it moved, nothing is minted.
    let mut lying = Env::new("LyingTether");
    let luser = lying.accts[1];
    let lusdt = lying.usdt;
    lying.fund(&lusdt, &luser, 1_000 * USDT);
    let (_e, e_addr) = person();
    let e_qr = lying.register(&e_addr);
    let lie = lying.transfer(&lusdt, &luser, &e_qr, 10 * USDT);
    lying.finalize();
    assert_eq!(lying.balance(&lusdt, &e_qr), 10 * USDT);
    let err = lying.sidecars[0].verify_deposit(&lie).unwrap_err();
    assert!(err.contains("announced more than actually arrived"), "{err}");
}

// ---- the way out ---------------------------------------------------------------------------

fn escrow_view(node: &Node, id: &Hash) -> Option<EscrowView> {
    node.htlc_escrow(id).map(|e| EscrowView {
        payout_key: e.btc_claim_pk.clone(),
        is_burn: e.kind == EscrowKind::Burn,
        open: e.state == EscrowState::Open,
        claimed: e.state == EscrowState::Claimed,
        asset_id: e.asset_id,
        value: e.value,
        hashlock: e.hashlock,
        timeout_height: e.timeout_height,
    })
}

/// A block time no clock in these tests gets ahead of: the in-process node is always at its
/// own tip, and the test Ethereum chain runs on a clock of its own.
const AT_THE_TIP: u64 = u64::MAX / 2;

fn wall() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}

/// The in-process node, read only, at its tip.
struct View<'a>(&'a Node);
impl ZcView for View<'_> {
    fn tip(&self) -> Result<ZcTip, String> {
        Ok(ZcTip { height: self.0.height(), time: AT_THE_TIP, catching_up: false })
    }
    fn escrow(&self, id: &Hash) -> Result<Option<EscrowView>, String> {
        Ok(escrow_view(self.0, id))
    }
    fn claim(&self, _: &Hash, _: &[u8; 32]) -> Result<(), String> {
        Err("this view only reads".into())
    }
}

/// The same node as a sidecar's own node might show it: with whatever it says of its tip.
struct Behind<'a>(&'a Node, ZcTip);
impl ZcView for Behind<'_> {
    fn tip(&self) -> Result<ZcTip, String> {
        Ok(self.1)
    }
    fn escrow(&self, id: &Hash) -> Result<Option<EscrowView>, String> {
        Ok(escrow_view(self.0, id))
    }
    fn claim(&self, _: &Hash, _: &[u8; 32]) -> Result<(), String> {
        Err("this view only reads".into())
    }
}

/// A ZCrypt node that can be switched off, and that takes the burn when it is on.
struct Flaky<'a> {
    node: std::cell::RefCell<&'a mut Node>,
    down: std::cell::Cell<bool>,
}
impl Flaky<'_> {
    fn up(&self) -> Result<(), String> {
        if self.down.get() {
            return Err("connection refused".into());
        }
        Ok(())
    }
}
impl ZcView for Flaky<'_> {
    fn tip(&self) -> Result<ZcTip, String> {
        self.up()?;
        Ok(ZcTip { height: self.node.borrow().height(), time: AT_THE_TIP, catching_up: false })
    }
    fn escrow(&self, id: &Hash) -> Result<Option<EscrowView>, String> {
        self.up()?;
        Ok(escrow_view(&self.node.borrow(), id))
    }
    fn claim(&self, id: &Hash, preimage: &[u8; 32]) -> Result<(), String> {
        self.up()?;
        self.node.borrow_mut().htlc_claim(id, preimage).map(|_| ())
    }
}

fn spend_of(node: &Node, c: &Coin) -> Spend {
    let pool: Vec<Commitment> = node.commitment_leaves();
    let idx = pool.iter().position(|x| *x == c.commitment()).expect("coin is in the pool");
    let mut t = zcrypt_shield::tree::CommitmentTree::new();
    for &x in &pool {
        t.append(x).unwrap();
    }
    let (path_siblings, path_dirs) = t.path(idx).unwrap();
    Spend { value: c.value, blind: c.blind, spend_secret: c.spend_secret, asset_id: c.asset_id, path_siblings, path_dirs }
}

/// Lock `value` of `coin` in a burn escrow under `lock`. Returns the escrow id and the change.
/// The key a test wallet commits to in its burn locks; it signs the Ethereum receiver.
fn redeem_key() -> SecretKey {
    SecretKey::from_slice(&[0x5A; 32]).unwrap()
}

fn auth(env: &Env, escrow_id: &Hash, to: &EthAddress) -> [u8; 65] {
    sign_digest(&redeem_key(), &redeem_auth_digest(&env.sidecars[0].cfg, escrow_id, to))
}

fn burn_lock(node: &mut Node, owner: &Account, coin: &Coin, value: u64, lock: Hash, timeout: u64) -> (Hash, Coin) {
    let pk = redeem_key().public_key(&Secp256k1::new()).serialize();
    burn_lock_keyed(node, owner, coin, value, lock, timeout, &pk)
}

fn burn_lock_keyed(node: &mut Node, owner: &Account, coin: &Coin, value: u64, lock: Hash, timeout: u64, payout_key: &[u8]) -> (Hash, Coin) {
    let asset = coin.asset_id;
    let burn_blind = keys::random_blind();
    let change_blind = keys::random_blind();
    let refund = CoinOpening::create(&owner.normal_address(), value, asset).unwrap().1;
    let envelope = zcrypt_core::htlc_shield::lock_envelope(
        if payout_key.is_empty() { zcrypt_core::htlc_shield::ENV_BURN_LOCK } else { zcrypt_core::htlc_shield::ENV_BURN_LOCK_BTC },
        asset, value, &lock, timeout, &owner.pubkey(), &owner.pubkey(), payout_key,
        std::slice::from_ref(&refund.coin),
    );
    let burn_out: OutCoin = (value, burn_blind, BURN_PK, asset);
    let change_out: OutCoin = (coin.value - value, change_blind, owner.pubkey(), asset);
    let covers = || vec![keys::cover_note_bytes(), keys::cover_note_bytes()];
    let tx = shield_tx::build_bound(CHAIN, &[spend_of(node, coin)], &[burn_out, change_out], 0, covers(), &envelope).expect("lock proof");

    // Gas: a ZCRYPT note bound to the lock. The gas coin is seeded, since this test is about USDT.
    let fee = zcrypt_core::emission::MIN_FEE;
    let gas_coin = owner.own_coin(fee + 1_000, keys::random_blind());
    node.seed_coin(gas_coin.commitment());
    let gas_blind = keys::random_blind();
    let gas_burn: OutCoin = (fee, gas_blind, BURN_PK, zcrypt_shield::ASSET_ZCRYPT);
    let gas_change: OutCoin = (1_000, keys::random_blind(), owner.pubkey(), zcrypt_shield::ASSET_ZCRYPT);
    let gas = shield_tx::build_bound(
        CHAIN, &[spend_of(node, &gas_coin)], &[gas_burn, gas_change], 0, covers(),
        &shield_tx::gas_pay_envelope(&shield_tx::txbind(CHAIN, &tx)),
    )
    .expect("gas proof");
    let id = node
        .htlc_burn_lock(CHAIN, &tx, Some((&gas, gas_blind)), value, burn_blind, asset, lock, timeout, owner.pubkey(), payout_key, &refund)
        .expect("burn lock");
    (id, owner.own_asset_coin(coin.value - value, change_blind, asset))
}

fn lock_payout_data(token: &EthAddress, id: &Hash, lock: &Hash, to: &EthAddress, amount: u64, expiry: u64, sigs: &[[u8; 65]]) -> Vec<u8> {
    lock_payout_calldata(id, token, lock, to, amount as u128, expiry, sigs)
}

/// An approval as the tests use it: the signature, the amount and the hashlock.
fn ok(a: Approved) -> ([u8; 65], u64, Hash) {
    (a.sig, a.amount as u64, a.hashlock)
}

#[test]
fn a_redeem_pays_usdt_and_burns_zusdt_together_or_not_at_all() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, attacker, relayer) = (env.accts[1], env.accts[2], env.accts[3]);
    let receiver: EthAddress = [0xBE; 20];
    let usdt = env.usdt;
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdt, &user, 1_000 * USDT);

    // In: 100 USDT becomes a 100 zUSDT coin, and the USDT is swept to the vault.
    let dep = env.transfer(&usdt, &user, &qr, 100 * USDT);
    env.finalize();
    let req = env.propose(&dep, &alice_addr).unwrap();
    let mint_escrow = env.open_mint(&[0, 1], &req).unwrap();
    env.node.htlc_claim(&mint_escrow, &deposit_preimage(env.sidecars[0].cfg.eth_chain_id, &dep)).unwrap();
    env.sweep(&alice_addr).unwrap();
    let coin = alice.own_asset_coin(100 * USDT, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &dep), env.asset);

    // Out: Alice locks 60 zUSDT under a secret only she knows.
    let secret = [0x5E; 32];
    let lock = htlc_hashlock(&secret);
    let timeout = env.node.height() + 7_200;
    let (burn_id, change) = burn_lock(&mut env.node, &alice, &coin, 60 * USDT, lock, timeout);
    assert_eq!(env.node.asset_minted(env.asset), 100 * USDT, "locked is not burned yet");

    let (_, now) = env.eth.finalized().unwrap();
    let expiry = now + 3_600;

    // What a sidecar refuses to approve.
    {
        let view = View(&env.node);
        let s = &env.sidecars[0];
        assert!(s.approve_payout(&view, &[0x42; 32], &receiver, expiry, &auth(&env, &[0x42; 32], &receiver)).unwrap_err().contains("no such escrow"));
        assert!(s.approve_payout(&view, &mint_escrow, &receiver, expiry, &auth(&env, &mint_escrow, &receiver)).unwrap_err().contains("does not burn"));
        assert!(s.approve_payout(&view, &burn_id, &receiver, now + 60, &auth(&env, &burn_id, &receiver)).unwrap_err().contains("too soon for the receiver"));
        assert!(s.approve_payout(&view, &burn_id, &receiver, now + 7_000, &auth(&env, &burn_id, &receiver)).unwrap_err().contains("times out too soon"));
        assert!(s.approve_payout(&view, &burn_id, &receiver, now + 90_000, &auth(&env, &burn_id, &receiver)).unwrap_err().contains("later than the bridge allows"));
        assert!(s.approve_payout(&view, &burn_id, &env.vault, expiry, &auth(&env, &burn_id, &env.vault)).is_err());
        assert!(s.approve_payout(&view, &burn_id, &[0; 20], expiry, &auth(&env, &burn_id, &[0; 20])).is_err());

        // A ZCrypt node that is behind is not believed, whatever it shows. Replaying history,
        // a node shows locks that timed out long ago as open: signing on that would pay out
        // for coins their owner already has back. The same request a node at the tip gets
        // signed is refused from a node that says it is catching up, and from one that does
        // not say so but whose latest block is old.
        let (h, good) = (env.node.height(), auth(&env, &burn_id, &receiver));
        let syncing = Behind(&env.node, ZcTip { height: h, time: AT_THE_TIP, catching_up: true });
        assert!(s.approve_payout(&syncing, &burn_id, &receiver, expiry, &good).unwrap_err().contains("catching up"));
        let stale = Behind(&env.node, ZcTip { height: h, time: wall() - 3_600, catching_up: false });
        assert!(s.approve_payout(&stale, &burn_id, &receiver, expiry, &good).unwrap_err().contains("stale state"));
        // Old by final Ethereum time alone: a sidecar whose own clock is wrong still refuses.
        let behind_eth = Behind(&env.node, ZcTip { height: h, time: now - 3_600, catching_up: false });
        assert!(s.zc_height(&behind_eth, Some(now)).is_err());
        assert!(s.zc_height(&syncing, None).is_err() && s.zc_height(&stale, None).is_err(), "nor is a mint proposed or signed from it");
        let fresh = Behind(&env.node, ZcTip { height: h, time: wall().max(now), catching_up: false });
        assert_eq!(s.zc_height(&fresh, Some(now)), Ok(h));
        assert!(s.approve_payout(&fresh, &burn_id, &receiver, expiry, &good).is_ok());
    }

    let (sig0, amount, hl) = ok(env.sidecars[0].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap());
    let (sig2, ..) = ok(env.sidecars[2].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap());
    assert_eq!((amount, hl), (60 * USDT, lock));

    // What the vault refuses.
    let vault = env.vault;
    let lockp = |to: &EthAddress, amt: u64, sigs: &[[u8; 65]]| env.tx(&relayer, Some(&vault), lock_payout_data(&usdt, &burn_id, &lock, to, amt, expiry, sigs));
    assert!(lockp(&receiver, amount, &[sig0]).is_err(), "one signature");
    assert!(lockp(&receiver, amount, &[sig0, sig0]).is_err(), "the same signer twice");
    assert!(lockp(&receiver, 100 * USDT, &[sig0, sig2]).is_err(), "a larger amount than was signed");
    assert!(lockp(&attacker, amount, &[sig0, sig2]).is_err(), "a different receiver than was signed");
    // A signature by a key that is not a vault signer.
    let digest = env.sidecars[0].payout_digest(0, &burn_id, &usdt, &lock, &receiver, amount as u128, expiry);
    let outsider = {
        let k = SecretKey::from_slice(&[0x99; 32]).unwrap();
        let (rec, rs) = Secp256k1::new().sign_ecdsa_recoverable(&Message::from_digest(digest), &k).serialize_compact();
        let mut o = [0u8; 65];
        o[..64].copy_from_slice(&rs);
        o[64] = 27 + rec.to_i32() as u8;
        o
    };
    assert!(lockp(&receiver, amount, &[sig0, outsider]).is_err(), "an outsider's signature");
    // The digest the sidecars sign is the digest the contract checks.
    let onchain = env.view(&vault, calldata("payoutDigest(bytes32,address,bytes32,address,uint256,uint64)", &[burn_id.to_vec(), w_addr(&usdt), lock.to_vec(), w_addr(&receiver), w_u(amount), w_u(expiry)]));
    assert_eq!(onchain, digest);

    lockp(&receiver, amount, &[sig0, sig2]).expect("two signers lock the payout");
    assert!(lockp(&receiver, amount, &[sig0, sig2]).is_err(), "one payout per escrow");

    // Collecting it: the wrong secret fails, nobody can cancel early, the right secret pays
    // the receiver whoever submits it.
    let claim = |from: &EthAddress, pre: &[u8; 32]| env.tx(from, Some(&vault), calldata("claim(bytes32,bytes32)", &[burn_id.to_vec(), pre.to_vec()]));
    assert!(claim(&attacker, &[1u8; 32]).is_err());
    assert!(env.tx(&attacker, Some(&vault), calldata("cancel(bytes32)", &[burn_id.to_vec()])).is_err());
    claim(&attacker, &secret).expect("claim");
    assert_eq!(env.balance(&usdt, &receiver), 60 * USDT);
    assert_eq!(env.balance(&usdt, &attacker), 0);
    assert!(claim(&relayer, &secret).is_err(), "paid once");

    // A forged PayoutClaimed event from another contract is not a preimage.
    env.tx(&attacker, Some(&env.faker), calldata("fakeClaimed(bytes32,bytes32)", &[[0x42u8; 32].to_vec(), [7u8; 32].to_vec()])).unwrap();
    let revealed = env.sidecars[1].claimed_preimages(0).unwrap();
    assert_eq!(revealed, vec![(burn_id, secret)]);

    // The revealed secret burns the zUSDT. Supply and vault agree again.
    assert!(env.node.htlc_claim(&burn_id, &revealed[0].1).unwrap().is_none());
    assert_eq!(env.node.asset_minted(env.asset), 40 * USDT);
    assert_eq!(env.balance(&usdt, &vault), 40 * USDT);
    assert!(env.sidecars[0].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap_err().contains("already settled"));

    // Not at all: a payout nobody collects. The USDT returns to the pool, the zUSDT to Alice.
    let secret2 = [0x6F; 32];
    let lock2 = htlc_hashlock(&secret2);
    let timeout2 = env.node.height() + 7_200;
    let (burn2, _) = burn_lock(&mut env.node, &alice, &change, 40 * USDT, lock2, timeout2);
    env.finalize();
    let (_, now2) = env.eth.finalized().unwrap();
    let expiry2 = now2 + 3_600;
    let (a, amount2, _) = ok(env.sidecars[1].approve_payout(&View(&env.node), &burn2, &receiver, expiry2, &auth(&env, &burn2, &receiver)).unwrap());
    let (b, ..) = ok(env.sidecars[2].approve_payout(&View(&env.node), &burn2, &receiver, expiry2, &auth(&env, &burn2, &receiver)).unwrap());
    env.tx(&relayer, Some(&vault), lock_payout_data(&usdt, &burn2, &lock2, &receiver, amount2, expiry2, &[a, b])).unwrap();
    // The vault will not promise the same USDT twice.
    assert_eq!(env.token_word(&usdt, 5), 40 * USDT as u128);

    env.eth.rpc("evm_increaseTime", json!([4_000])).unwrap();
    env.mine(1);
    assert!(env.tx(&relayer, Some(&vault), calldata("claim(bytes32,bytes32)", &[burn2.to_vec(), secret2.to_vec()])).is_err(), "too late");
    env.tx(&attacker, Some(&vault), calldata("cancel(bytes32)", &[burn2.to_vec()])).expect("anyone may cancel an expired payout");
    env.node.set_height(timeout2);
    assert!(env.node.htlc_expire(&burn2).unwrap().is_some(), "Alice's zUSDT comes back");
    assert_eq!(env.node.asset_minted(env.asset), 40 * USDT);
    assert_eq!(env.balance(&usdt, &vault), 40 * USDT);
    assert_eq!(env.balance(&usdt, &receiver), 60 * USDT);
}

/// The same flow against Tether's real contract code, on a local fork of Ethereum mainnet.
/// Opt in with `ZCRYPT_ETH_FORK_URL=<an Ethereum mainnet RPC URL>`.
#[test]
fn the_real_tether_contract_on_a_mainnet_fork() {
    let Ok(url) = std::env::var("ZCRYPT_ETH_FORK_URL") else {
        eprintln!("skipped: set ZCRYPT_ETH_FORK_URL to run against the real USDT contract");
        return;
    };
    if !tools_present() {
        return;
    }
    let mut env = Env::start("", Some(url));
    assert_eq!(env.sidecars[0].cfg.eth_chain_id, 1);
    let start = env.latest();
    let (user, attacker, relayer) = (env.accts[1], env.accts[2], env.accts[3]);
    let receiver: EthAddress = [0xBE; 20];
    let usdt = env.usdt;
    let symbol = env.view(&usdt, calldata("symbol()", &[]));
    assert!(symbol.windows(4).any(|w| w == b"USDT"), "this is Tether");
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdt, &user, 1_000 * USDT);

    // A look-alike token and a real payment, both to the QR address.
    env.fund(&env.faker.clone(), &attacker, 1_000_000 * USDT);
    let fake = env.transfer(&env.faker.clone(), &attacker, &qr, 1_000_000 * USDT);
    let dep = env.transfer(&usdt, &user, &qr, 250 * USDT);
    assert!(env.sidecars[0].verify_deposit(&dep).unwrap_err().contains("not final"));
    env.finalize();
    let seen = env.sidecars[2].finalized_deposits(start).unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!((seen[0].id, seen[0].credit), (dep, 250 * USDT));
    assert!(env.sidecars[0].verify_deposit(&fake).unwrap_err().contains("not from a token the bridge carries"));

    let req = env.propose(&dep, &alice_addr).unwrap();
    env.mint(&[0, 1], &req).unwrap();
    assert_eq!(env.node.asset_minted(env.asset), 250 * USDT);

    // The forwarder moves real USDT (whose transfer returns nothing) into the vault.
    let vault = env.vault;
    env.sweep(&alice_addr).unwrap();
    assert_eq!((env.balance(&usdt, &vault), env.balance(&usdt, &qr)), (250 * USDT, 0));

    // Out: 100 zUSDT burned for 100 real USDT.
    let coin = alice.own_asset_coin(250 * USDT, deposit_blind(1, &dep), env.asset);
    let secret = [0x3C; 32];
    let lock = htlc_hashlock(&secret);
    let timeout = env.node.height() + 7_200;
    let (burn_id, change) = burn_lock(&mut env.node, &alice, &coin, 100 * USDT, lock, timeout);
    let (_, now) = env.eth.finalized().unwrap();
    let expiry = now + 3_600;
    let (a, amount, _) = ok(env.sidecars[0].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap());
    let (b, ..) = ok(env.sidecars[1].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap());
    env.tx(&relayer, Some(&vault), lock_payout_data(&usdt, &burn_id, &lock, &receiver, amount, expiry, &[a, b])).unwrap();
    let before = env.balance(&usdt, &receiver);
    env.tx(&relayer, Some(&vault), calldata("claim(bytes32,bytes32)", &[burn_id.to_vec(), secret.to_vec()])).unwrap();
    assert_eq!(env.balance(&usdt, &receiver) - before, 100 * USDT);
    let revealed = env.sidecars[1].claimed_preimages(start).unwrap();
    assert_eq!(revealed, vec![(burn_id, secret)]);
    env.node.htlc_claim(&burn_id, &secret).unwrap();
    assert_eq!(env.node.asset_minted(env.asset), 150 * USDT);
    assert_eq!(env.balance(&usdt, &vault), 150 * USDT);

    // Tether's owner blacklists the vault with the real addBlackList. Everything pauses.
    let owner: EthAddress = env.view(&usdt, calldata("owner()", &[]))[12..].try_into().unwrap();
    let late = env.transfer(&usdt, &user, &qr, 50 * USDT);
    env.tx_as(&owner, &usdt, calldata("addBlackList(address)", &[w_addr(&vault)])).expect("Tether owner blacklists the vault");
    env.finalize();
    assert!(env.sidecars[0].verify_deposit(&late).unwrap_err().contains("frozen"));
    let (burn2, _) = burn_lock(&mut env.node, &alice, &change, 50 * USDT, htlc_hashlock(&[0x4D; 32]), timeout);
    let (_, now) = env.eth.finalized().unwrap();
    assert!(env.sidecars[0].approve_payout(&View(&env.node), &burn2, &receiver, now + 3_600, &auth(&env, &burn2, &receiver)).unwrap_err().contains("frozen"));
    assert_eq!(env.node.asset_minted(env.asset), 150 * USDT);
}

fn sign(key: &SecretKey, digest: &[u8]) -> [u8; 65] {
    sign_digest(key, digest.try_into().unwrap())
}

fn tail_addrs(a: &[EthAddress]) -> Vec<u8> {
    let mut t = w_u(a.len() as u64);
    for x in a {
        t.extend_from_slice(&w_addr(x));
    }
    t
}

fn tail_bytes(b: &[u8]) -> Vec<u8> {
    let mut t = w_u(b.len() as u64);
    t.extend_from_slice(b);
    t.resize(32 + b.len().div_ceil(32) * 32, 0);
    t
}

/// The vault's own limits, with payouts signed directly by the signer keys.
#[test]
fn the_vault_keeps_its_daily_limit_its_reserve_and_its_signer_set() {
    if !tools_present() {
        return;
    }
    let env = Env::new("MockTether");
    let (user, attacker, relayer) = (env.accts[1], env.accts[2], env.accts[3]);
    let (usdt, vault, reserve) = (env.usdt, env.vault, env.reserve);
    let receiver: EthAddress = [0xBE; 20];
    let keys = env.vault_keys.clone();
    let word = |sig: &str| env.view(&vault, calldata(sig, &[]));
    let num = |sig: &str| u64::from_be_bytes(word(sig)[24..].try_into().unwrap());
    let now = || env.eth.rpc("eth_getBlockByNumber", json!(["latest", false])).unwrap()["timestamp"].as_str().map(|t| u64::from_str_radix(&t[2..], 16).unwrap()).unwrap();
    let lock_with = |id: [u8; 32], amount: u64, signers: &[&SecretKey]| {
        let hl = htlc_hashlock(&id);
        let expiry = now() + 3_600;
        let d = env.view(&vault, calldata("payoutDigest(bytes32,address,bytes32,address,uint256,uint64)", &[id.to_vec(), w_addr(&usdt), hl.to_vec(), w_addr(&receiver), w_u(amount), w_u(expiry)]));
        let sigs: Vec<[u8; 65]> = signers.iter().map(|k| sign(k, &d)).collect();
        env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, &usdt, &hl, &receiver, amount as u128, expiry, &sigs))
    };

    // Skim: everything above the working balance goes to the reserve, whoever calls.
    env.fund(&usdt, &vault, 4_000 * USDT);
    assert!(env.tx(&attacker, Some(&vault), skim_calldata(&usdt)).is_err(), "nothing above the cap");
    env.fund(&usdt, &vault, 26_000 * USDT);
    env.tx(&attacker, Some(&vault), skim_calldata(&usdt)).expect("skim");
    assert_eq!((env.balance(&usdt, &vault), env.balance(&usdt, &reserve)), (HOT_CAP, 20_000 * USDT));

    // A payout to the token's own contract would be gone for good.
    {
        let (id, hl, expiry) = ([9u8; 32], htlc_hashlock(&[9; 32]), now() + 3_600);
        let d = payout_digest_of(&env, &id, &usdt, &hl, &usdt, 10 * USDT, expiry);
        let sigs = [sign(&keys[0], &d), sign(&keys[1], &d)];
        assert!(env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, &usdt, &hl, &usdt, (10 * USDT) as u128, expiry, &sigs)).is_err());
    }
    // New terms cannot be dated so far ahead that nothing could ever follow them.
    {
        let cfg = env.cfg.as_ref().unwrap();
        let terms = Terms { min_amount: 9 * USDT, mint_fee: USDT, redeem_fee: USDT };
        let far = env.latest() + 5_000_000;
        let d = terms_digest(cfg, 0, &usdt, far, &terms);
        assert!(env.tx(&relayer, Some(&vault), set_terms_calldata(&usdt, far, &terms, &[sign_digest(&keys[0], &d), sign_digest(&keys[1], &d)])).is_err(), "terms dated years ahead");
    }
    // A factory must share the vault's reserve, and a token sent to the factory is not stuck.
    {
        let mut code = bytecode("DepositFactory");
        code.extend_from_slice(&factory_constructor_args(&vault, &[0xEE; 20]));
        assert!(env.tx(&relayer, None, code).is_err(), "another reserve");
        env.fund(&usdt, &env.factory, 7 * USDT);
        let before = env.balance(&usdt, &reserve);
        env.tx(&attacker, Some(&env.factory), calldata("rescueOwn(address)", &[w_addr(&usdt)])).expect("anyone may send it on");
        assert_eq!((env.balance(&usdt, &env.factory), env.balance(&usdt, &reserve)), (0, before + 7 * USDT));
    }

    // The daily limit.
    lock_with([1; 32], 3_000 * USDT, &[&keys[0], &keys[1]]).expect("first payout of the day");
    assert!(lock_with([2; 32], 2_001 * USDT, &[&keys[0], &keys[1]]).is_err(), "over the daily limit");
    lock_with([2; 32], 2_000 * USDT, &[&keys[1], &keys[2]]).expect("exactly the daily limit");
    assert!(lock_with([3; 32], USDT, &[&keys[0], &keys[1]]).is_err(), "the day is used up");
    // Locked USDT is not skimmable and not promised twice.
    assert_eq!(env.token_word(&usdt, 5), 5_000 * USDT as u128);
    env.fund(&usdt, &vault, 7_000 * USDT);
    env.tx(&user, Some(&vault), skim_calldata(&usdt)).expect("skim");
    assert_eq!(env.balance(&usdt, &vault), HOT_CAP + 5_000 * USDT);
    env.eth.rpc("evm_increaseTime", json!([86_400])).unwrap();
    env.mine(1);
    lock_with([3; 32], USDT, &[&keys[0], &keys[1]]).expect("a new day");

    // Pause: one signer stops new payouts. Collecting an existing one still works.
    let all: EthAddress = [0; 20];
    let pd = env.view(&vault, calldata("pauseDigest(address)", &[w_addr(&all)]));
    assert_eq!(pd, pause_digest(env.cfg.as_ref().unwrap(), 0, &all, 0, false), "the pause digest is computed the same off chain");
    let outsider = SecretKey::from_slice(&[0x99; 32]).unwrap();
    let pause = |sig: [u8; 65]| env.tx(&attacker, Some(&vault), pause_calldata(&all, false, &[sig]));
    assert!(pause(sign(&outsider, &pd)).is_err(), "an outsider cannot pause");
    let pause_sig = sign(&keys[2], &pd);
    pause(pause_sig).expect("one signer pauses");
    assert!(lock_with([4; 32], USDT, &[&keys[0], &keys[1]]).unwrap_err().contains("revert"), "paused");
    env.tx(&attacker, Some(&vault), claim_calldata(&[3; 32], &[3; 32])).expect("a locked payout is still collectable");
    assert_eq!(env.balance(&usdt, &receiver), USDT);
    let ud = env.view(&vault, calldata("unpauseDigest(address)", &[w_addr(&all)]));
    assert_eq!(ud, pause_digest(env.cfg.as_ref().unwrap(), 0, &all, 0, true));
    let unpause = |ks: &[&SecretKey]| {
        let sigs: Vec<[u8; 65]> = ks.iter().map(|k| sign(k, &ud)).collect();
        env.tx(&attacker, Some(&vault), pause_calldata(&all, true, &sigs))
    };
    assert!(unpause(&[&keys[2]]).is_err(), "one signer cannot resume");
    unpause(&[&keys[0], &keys[2]]).expect("two signers resume");
    assert!(pause(pause_sig).is_err(), "an old pause signature does not work again");
    lock_with([4; 32], USDT, &[&keys[0], &keys[1]]).expect("running again");

    // Rotation: the current set hands over to a new one, and old approvals die with it.
    let fresh: Vec<SecretKey> = (0..3u8).map(|i| SecretKey::from_slice(&[0x71 + i; 32]).unwrap()).collect();
    let fresh_addrs: Vec<EthAddress> = fresh.iter().map(eth_address).collect();
    let rd = env.view(&vault, [calldata("rotateDigest(address[],uint256)", &[w_u(0x40), w_u(2)]), tail_addrs(&fresh_addrs)].concat());
    assert_eq!(rd, rotate_digest(env.cfg.as_ref().unwrap(), 0, 2, &fresh_addrs), "the rotate digest is computed the same off chain");
    let rotate = |ks: &[&SecretKey]| {
        let sigs: Vec<u8> = ks.iter().flat_map(|k| sign(k, &rd).to_vec()).collect();
        let arr = tail_addrs(&fresh_addrs);
        let head = calldata("rotateSigners(address[],uint256,bytes)", &[w_u(0x60), w_u(2), w_u(0x60 + arr.len() as u64)]);
        env.tx(&attacker, Some(&vault), [head, arr, tail_bytes(&sigs)].concat())
    };
    assert!(rotate(&[&keys[0]]).is_err(), "one signer cannot rotate");
    assert!(rotate(&[&fresh[0], &fresh[1]]).is_err(), "the new set cannot vote itself in");
    rotate(&[&keys[0], &keys[1]]).expect("two signers rotate");
    assert_eq!(num("epoch()"), 1);
    assert!(rotate(&[&keys[0], &keys[1]]).is_err(), "a rotation does not replay");
    assert!(lock_with([5; 32], USDT, &[&keys[0], &keys[1]]).is_err(), "the old set no longer signs");
    lock_with([5; 32], USDT, &[&fresh[1], &fresh[2]]).expect("the new set signs");
    assert_eq!(Vault { eth: &env.eth, at: vault }.signers().unwrap(), fresh_addrs);

    // A payout nobody collects gives its share of the day back when it is released, so
    // redeems that are opened and abandoned cannot use up the daily limit for free.
    let day = now() / 86_400;
    let used = || u64::from_be_bytes(env.view(&vault, calldata("lockedOnDay(address,uint256)", &[w_addr(&usdt), w_u(day)]))[24..].try_into().unwrap());
    let before = used();
    lock_with([6; 32], 100 * USDT, &[&fresh[0], &fresh[1]]).expect("a payout that will not be collected");
    assert_eq!(used(), before + 100 * USDT);
    env.eth.rpc("evm_increaseTime", json!([3_601])).unwrap();
    env.mine(1);
    env.tx(&attacker, Some(&vault), cancel_calldata(&[6; 32])).expect("release");
    assert_eq!(used(), before);
    assert!(env.tx(&attacker, Some(&vault), cancel_calldata(&[6; 32])).is_err(), "released once");
}

/// Things sent to a deposit address by mistake end up at the reserve, never with the caller.
#[test]
fn wrong_tokens_and_eth_sent_to_a_deposit_address_go_to_the_reserve() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, attacker) = (env.accts[1], env.accts[2]);
    let (usdt, factory, faker, reserve) = (env.usdt, env.factory, env.faker, env.reserve);
    let (_, alice_addr) = person();
    let qr = env.register(&alice_addr);
    let salt = deposit_salt(&alice_addr);

    env.fund(&faker, &user, 500 * USDT);
    env.transfer(&faker, &user, &qr, 500 * USDT);
    env.fund(&usdt, &user, 70 * USDT);
    env.transfer(&usdt, &user, &qr, 70 * USDT);
    env.eth.rpc("eth_sendTransaction", json!([{ "from": hx(&user), "to": hx(&qr), "value": "0xde0b6b3a7640000" }])).unwrap();
    env.mine(1);

    let rescue = |token: &EthAddress| env.tx(&attacker, Some(&factory), calldata("rescue(bytes32,address)", &[salt.to_vec(), w_addr(token)]));
    assert!(rescue(&usdt).is_err(), "USDT cannot be diverted from the vault");
    rescue(&faker).expect("rescue the other token");
    assert_eq!((env.balance(&faker, &reserve), env.balance(&faker, &attacker), env.balance(&faker, &qr)), (500 * USDT, 0, 0));
    env.tx(&attacker, Some(&factory), calldata("rescueEth(bytes32)", &[salt.to_vec()])).expect("rescue ETH");
    assert_eq!(env.eth.eth_balance(&reserve).unwrap(), 1_000_000_000_000_000_000);
    assert_eq!(env.eth.eth_balance(&qr).unwrap(), 0);
    // The USDT is untouched by all of that and still sweeps to the vault.
    env.sweep(&alice_addr).unwrap();
    assert_eq!(env.balance(&usdt, &env.vault), 70 * USDT);
    // Nobody but the factory can command a forwarder.
    assert!(env.tx(&attacker, Some(&qr), calldata("flush(address,address)", &[w_addr(&usdt), w_addr(&attacker)])).is_err());
    assert!(env.tx(&attacker, Some(&qr), calldata("flushEth(address)", &[w_addr(&attacker)])).is_err());
}

/// One vault and one deposit address for several tokens: each token is enabled by two
/// signers, mints its own asset, and keeps its own limits, fees and pause.
#[test]
fn one_address_takes_every_enabled_token_each_on_its_own_books() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, attacker, relayer) = (env.accts[1], env.accts[2], env.accts[3]);
    let (usdt, vault, reserve, factory) = (env.usdt, env.vault, env.reserve, env.factory);
    let cfg = env.cfg.clone().unwrap();
    let chain = cfg.eth_chain_id;
    let keys = env.vault_keys.clone();
    let receiver: EthAddress = [0xBE; 20];
    let (dai, usdc, other) = (env.deploy("MockDai", &[]), env.deploy("MockUsdc", &[]), env.deploy("MockDai", &[]));
    // One key set may mint one asset only, so a second asset under zUSDT's keys is refused.
    assert!(env.node.register_asset("tDAI", 6, Some(env.keyset.commitment()), 100_000_000_000 * USDT).is_err());
    let t_dai = env.add_asset("tDAI");
    let t_usdc = env.add_asset("tUSDC");
    assert_ne!(env.sidecars[0].mint_pubkey(t_dai), env.sidecars[0].mint_pubkey(env.asset), "a sidecar's key differs per asset");
    const DAI: u128 = 1_000_000_000_000_000_000;
    // DAI has 18 decimals and its coin has 6: a million million DAI units behind each coin unit.
    let unit = DAI / USDT as u128;

    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);

    // A DAI payment made before the bridge carries DAI is not a deposit, now or later.
    for t in [&dai, &other] {
        env.fund_wide(t, &user, 10_000 * DAI);
    }
    let early = env.transfer_wide(&dai, &user, &qr, 50 * DAI);
    env.finalize();
    assert!(env.sidecars[0].verify_deposit(&early).unwrap_err().contains("not from a token the bridge carries"));

    // Enabling a token takes two signers, happens once, and gives each asset one token.
    let dai_terms = Terms { min_amount: 2 * USDT, mint_fee: USDT / 2, redeem_fee: USDT };
    let setup = env.setup(&dai, t_dai, unit, 1_000 * DAI, 500 * DAI, dai_terms);
    let digest = setup.digest(&cfg, 0);
    let words = setup.calldata(&[])[4..4 + 8 * 32].to_vec();
    assert_eq!(env.view(&vault, calldata("enableDigest((address,uint64,uint256,uint256,uint256,uint64,uint64,uint64))", &[words])), digest, "the enable digest is computed the same off chain");
    let outsider = SecretKey::from_slice(&[0x99; 32]).unwrap();
    assert!(env.tx(&attacker, Some(&vault), setup.calldata(&[sign_digest(&keys[0], &digest)])).is_err(), "one signer cannot enable a token");
    assert!(env.tx(&attacker, Some(&vault), setup.calldata(&[sign_digest(&keys[0], &digest), sign_digest(&outsider, &digest)])).is_err(), "nor with an outsider");
    // Signatures for one setup do not enable another (here: a larger daily limit).
    let bigger = env.setup(&dai, t_dai, unit, 1_000 * DAI, 5_000_000 * DAI, dai_terms);
    assert!(env.tx(&attacker, Some(&vault), bigger.calldata(&[sign_digest(&keys[0], &digest), sign_digest(&keys[1], &digest)])).is_err());
    env.enable(&dai, t_dai, unit, 1_000 * DAI, 500 * DAI, dai_terms).expect("two signers enable DAI");
    assert!(env.enable(&dai, t_dai, unit, 1_000 * DAI, 5_000_000 * DAI, dai_terms).is_err(), "a token is enabled once; its limits are fixed");
    assert!(env.enable(&other, t_dai, unit, 0, 0, dai_terms).is_err(), "an asset is backed by one token");
    assert!(env.enable(&[0x77; 20], t_usdc, 1, 0, 0, dai_terms).is_err(), "an address with no contract is not a token");
    assert!(env.enable(&usdc, t_usdc, 1, 0, 0, Terms { min_amount: USDT, mint_fee: USDT, redeem_fee: 0 }).is_err(), "the minimum must be above the fees");
    env.enable(&usdc, t_usdc, 1, 1_000 * USDT as u128, 500 * USDT as u128, Terms { min_amount: USDT, mint_fee: 0, redeem_fee: 0 }).expect("enable USDC");
    env.finalize();
    for s in &env.sidecars {
        let list = s.refresh_tokens().unwrap();
        assert_eq!(list.iter().map(|t| (t.token, t.asset_id, t.unit)).collect::<Vec<_>>(), vec![(usdt, env.asset, 1), (dai, t_dai, unit), (usdc, t_usdc, 1)]);
    }
    assert!(env.sidecars[0].verify_deposit(&early).unwrap_err().contains("before the bridge carried"));

    // One address, three tokens, three coins. A token the bridge does not carry mints nothing.
    env.fund(&usdt, &user, 1_000 * USDT);
    env.fund(&usdc, &user, 1_000 * USDT);
    let d_usdt = env.transfer(&usdt, &user, &qr, 30 * USDT);
    let d_dai = env.transfer_wide(&dai, &user, &qr, 100 * DAI + 123_456_789_000_000_000);
    let d_usdc = env.transfer(&usdc, &user, &qr, 70 * USDT);
    let d_other = env.transfer_wide(&other, &user, &qr, 5 * DAI);
    env.finalize();
    assert_eq!(env.sidecars[1].finalized_deposits(0).unwrap().len(), 3);
    assert!(env.sidecars[1].verify_deposit(&d_other).is_err());
    // 100.123456789 DAI is 100.123456 coin units; the fee of half a unit comes off that.
    let dd = env.sidecars[2].verify_deposit(&d_dai).unwrap();
    let dai_credit = 100 * USDT + 123_456 - USDT / 2;
    assert_eq!((dd.token, dd.asset_id, dd.credit), (dai, t_dai, dai_credit));
    // A coin of one asset cannot be minted for a deposit of another token.
    let cross = CoinOpening::from_blind_seeded(&alice_addr, 30 * USDT, t_dai, deposit_blind(chain, &d_usdt), &deposit_note_seed(chain, &d_usdt)).unwrap();
    let cross = MintRequest { deposit: d_usdt, recipient: alice_addr.clone(), opening: cross, timeout_height: env.sidecars[0].mint_timeout(env.node.height()) };
    assert!(env.sidecars[0].approve_mint(&cross, env.node.height()).unwrap_err().contains("not the coin this deposit creates"));
    for d in [&d_usdt, &d_dai, &d_usdc] {
        let req = env.propose(d, &alice_addr).unwrap();
        env.mint(&[0, 1], &req).unwrap();
    }
    assert_eq!((env.node.asset_minted(env.asset), env.node.asset_minted(t_dai), env.node.asset_minted(t_usdc)), (30 * USDT, dai_credit, 70 * USDT));

    // Sweeping: each carried token goes to the vault; anything else can only be rescued to
    // the reserve, and a carried token cannot be "rescued" away from the vault.
    for t in [&usdt, &dai, &usdc] {
        env.sweep_token(&alice_addr, t).unwrap();
    }
    assert!(env.sweep_token(&alice_addr, &other).is_err(), "a token the bridge does not carry is not swept");
    let rescue = |token: &EthAddress| env.tx(&attacker, Some(&factory), calldata("rescue(bytes32,address)", &[deposit_salt(&alice_addr).to_vec(), w_addr(token)]));
    assert!(rescue(&dai).is_err());
    rescue(&other).unwrap();
    assert_eq!(env.balance_wide(&other, &reserve), 5 * DAI);
    assert_eq!(env.balance_wide(&dai, &vault), 150 * DAI + 123_456_789_000_000_000, "the early payment and the dust are in the vault too");
    assert!(env.balance_wide(&dai, &vault) >= env.node.asset_minted(t_dai) as u128 * unit);

    // Out: 40 tDAI burned pays 39 DAI (the fee is one unit), in DAI and nothing else.
    let coin = alice.own_asset_coin(dai_credit, deposit_blind(chain, &d_dai), t_dai);
    let secret = [0x7D; 32];
    let lock = htlc_hashlock(&secret);
    let timeout = env.node.height() + 7_200;
    let (burn_id, _) = burn_lock(&mut env.node, &alice, &coin, 40 * USDT, lock, timeout);
    let (_, now) = env.eth.finalized().unwrap();
    let expiry = now + 3_600;
    let a = env.sidecars[0].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap();
    let b = env.sidecars[2].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap();
    assert_eq!((a.token, a.amount, b.amount), (dai, 39 * DAI, 39 * DAI));
    assert!(env.tx(&relayer, Some(&vault), lock_payout_calldata(&burn_id, &usdt, &lock, &receiver, a.amount, expiry, &[a.sig, b.sig])).is_err(), "signatures for DAI do not move USDT");
    env.tx(&relayer, Some(&vault), lock_payout_calldata(&burn_id, &dai, &lock, &receiver, a.amount, expiry, &[a.sig, b.sig])).expect("lock the DAI payout");
    assert_eq!((env.token_word(&dai, 5), env.token_word(&usdt, 5)), (39 * DAI, 0), "only DAI is reserved");
    env.finalize();
    assert!(payout_is_locked(&env.eth, &cfg, &burn_id, &usdt, &lock, &receiver, 39 * DAI, 600).is_err(), "the wallet checks which token was locked");
    assert!(payout_is_locked(&env.eth, &cfg, &burn_id, &dai, &lock, &receiver, 40 * DAI, 600).is_err(), "and that it is not less than it expects");
    assert_eq!(payout_is_locked(&env.eth, &cfg, &burn_id, &dai, &lock, &receiver, 39 * DAI, 600).unwrap(), expiry);
    env.tx(&attacker, Some(&vault), claim_calldata(&burn_id, &secret)).unwrap();
    env.node.htlc_claim(&burn_id, &secret).unwrap();
    assert_eq!((env.balance_wide(&dai, &receiver), env.balance(&usdt, &receiver)), (39 * DAI, 0));
    assert_eq!(env.node.asset_minted(t_dai), dai_credit - 40 * USDT);
    assert!(env.balance_wide(&dai, &vault) >= env.node.asset_minted(t_dai) as u128 * unit);

    // Payouts signed directly by the signer keys, to try the vault's own per-token rules.
    let latest_time = || env.eth.rpc("eth_getBlockByNumber", json!(["latest", false])).unwrap()["timestamp"].as_str().map(|t| u64::from_str_radix(&t[2..], 16).unwrap()).unwrap();
    let lock_with = |token: &EthAddress, id: [u8; 32], amount: u128| {
        let hl = htlc_hashlock(&id);
        let expiry = latest_time() + 3_600;
        let d = env.sidecars[0].payout_digest(0, &id, token, &hl, &receiver, amount, expiry);
        env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, token, &hl, &receiver, amount, expiry, &[sign_digest(&keys[0], &d), sign_digest(&keys[1], &d)]))
    };
    env.fund_wide(&dai, &vault, 1_000 * DAI);
    assert!(lock_with(&other, [1; 32], DAI).is_err(), "no payout of a token the vault does not carry");

    // One signer pauses DAI alone. USDT keeps paying.
    let pd = pause_digest(&cfg, 0, &dai, 0, false);
    assert_eq!(env.view(&vault, calldata("pauseDigest(address)", &[w_addr(&dai)])), pd);
    env.tx(&attacker, Some(&vault), pause_calldata(&dai, false, &[sign_digest(&keys[2], &pd)])).expect("pause DAI");
    assert!(lock_with(&dai, [2; 32], DAI).is_err(), "DAI is paused");
    lock_with(&usdt, [3; 32], 10 * USDT as u128).expect("USDT is not");
    let ud = pause_digest(&cfg, 0, &dai, 0, true);
    assert!(env.tx(&attacker, Some(&vault), pause_calldata(&dai, true, &[sign_digest(&keys[2], &ud)])).is_err(), "one signer cannot resume");
    env.tx(&attacker, Some(&vault), pause_calldata(&dai, true, &[sign_digest(&keys[0], &ud), sign_digest(&keys[2], &ud)])).expect("two signers resume DAI");

    // Each token has its own daily limit: DAI's 500 is used up, USDT's is untouched by that.
    lock_with(&dai, [4; 32], 461 * DAI).expect("up to DAI's daily limit");
    assert!(lock_with(&dai, [5; 32], DAI).is_err(), "DAI's day is used up");
    lock_with(&usdt, [6; 32], 10 * USDT as u128).expect("USDT has its own day");

    // Skim is per token too, and a token the vault does not carry goes to the reserve whole.
    assert!(env.tx(&attacker, Some(&vault), skim_calldata(&dai)).is_err(), "DAI is under its working balance");
    env.fund_wide(&other, &vault, 7 * DAI);
    env.tx(&attacker, Some(&vault), skim_calldata(&other)).expect("skim a stray token");
    assert_eq!(env.balance_wide(&other, &reserve), 12 * DAI);

    // New terms start in a later block. What an earlier deposit mints never changes.
    let new_terms = Terms { min_amount: 3 * USDT, mint_fee: USDT, redeem_fee: USDT };
    let past = terms_digest(&cfg, 0, &dai, env.latest(), &new_terms);
    assert!(env.tx(&attacker, Some(&vault), set_terms_calldata(&dai, env.latest(), &new_terms, &[sign_digest(&keys[0], &past), sign_digest(&keys[1], &past)])).is_err(), "terms cannot start in the past");
    let from = env.latest() + 5;
    let one = terms_digest(&cfg, 0, &dai, from, &new_terms);
    assert_eq!(env.view(&vault, calldata("termsDigest(address,uint64,uint64,uint64,uint64)", &[w_addr(&dai), w_u(from), w_u(3 * USDT), w_u(USDT), w_u(USDT)])), one);
    assert!(env.tx(&attacker, Some(&vault), set_terms_calldata(&dai, from, &new_terms, &[sign_digest(&keys[0], &one)])).is_err(), "one signer cannot change the terms");
    env.set_terms(&dai, new_terms);
    let d_dai2 = env.transfer_wide(&dai, &user, &qr, 10 * DAI);
    let small = env.transfer_wide(&dai, &user, &qr, DAI + DAI / 2);
    env.finalize();
    assert_eq!(env.sidecars[0].verify_deposit(&d_dai).unwrap().credit, dai_credit, "the old deposit keeps the terms of its block");
    assert_eq!(env.sidecars[0].verify_deposit(&d_dai2).unwrap().credit, 9 * USDT);
    assert!(env.sidecars[0].verify_deposit(&small).unwrap_err().contains("below the minimum"));
    assert!(env.mint(&[0, 1], &env.propose(&d_dai, &alice_addr).unwrap()).is_err(), "and its coin exists already");

    // Circle's freeze list is spelled differently from Tether's; both are understood.
    let (_bob, bob_addr) = person();
    let bob_qr = env.register(&bob_addr);
    let frozen = env.transfer(&usdc, &user, &bob_qr, 20 * USDT);
    env.tx(&env.accts[0], Some(&usdc), calldata("blacklist(address)", &[w_addr(&bob_qr)])).unwrap();
    env.finalize();
    assert!(env.sidecars[0].verify_deposit(&frozen).unwrap_err().contains("frozen"));
}

/// Fees, and who may name the Ethereum address a redeem pays.
#[test]
fn fees_are_kept_and_only_the_burner_names_the_receiver() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    env.set_terms(&env.usdt, Terms { min_amount: 5 * USDT, mint_fee: 2 * USDT, redeem_fee: 3 * USDT });
    let (user, attacker, relayer) = (env.accts[1], env.accts[2], env.accts[3]);
    let receiver: EthAddress = [0xBE; 20];
    let (usdt, vault) = (env.usdt, env.vault);
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdt, &user, 1_000 * USDT);

    // 100 USDT in is a 98 zUSDT coin: the fee stays in the vault as backing nobody owns.
    let dep = env.transfer(&usdt, &user, &qr, 100 * USDT);
    env.finalize();
    let req = env.propose(&dep, &alice_addr).unwrap();
    env.mint(&[0, 2], &req).unwrap();
    env.sweep(&alice_addr).unwrap();
    assert_eq!((env.node.asset_minted(env.asset), env.balance(&usdt, &vault)), (98 * USDT, 100 * USDT));
    // A proposal for the full 100 is not the coin this deposit creates.
    let mut greedy = req.clone();
    greedy.opening = keys_opening(&alice_addr, 100 * USDT, env.asset, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &dep));
    assert!(env.sidecars[1].approve_mint(&greedy, env.node.height()).is_err());

    let coin = alice.own_asset_coin(98 * USDT, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &dep), env.asset);
    let secret = [0x21; 32];
    let lock = htlc_hashlock(&secret);
    let timeout = env.node.height() + 7_200;
    let (burn_id, change) = burn_lock(&mut env.node, &alice, &coin, 50 * USDT, lock, timeout);
    let (_, now) = env.eth.finalized().unwrap();
    let expiry = now + 3_600;

    // The attacker saw the burn lock on chain and asks for the payout to go to them.
    let s = &env.sidecars[0];
    let view = View(&env.node);
    let outsider = SecretKey::from_slice(&[0x99; 32]).unwrap();
    let forged = sign_digest(&outsider, &redeem_auth_digest(&s.cfg, &burn_id, &attacker));
    assert!(s.approve_payout(&view, &burn_id, &attacker, expiry, &forged).unwrap_err().contains("not signed by the key"));
    // Alice's signature for her receiver does not carry over to another address.
    let good = auth(&env, &burn_id, &receiver);
    assert!(s.approve_payout(&view, &burn_id, &attacker, expiry, &good).unwrap_err().contains("not signed by the key"));
    // Nor to another escrow.
    let (other, _) = burn_lock(&mut env.node, &alice, &change, 10 * USDT, htlc_hashlock(&[0x22; 32]), timeout);
    let view = View(&env.node);
    assert!(s.approve_payout(&view, &other, &receiver, expiry, &good).unwrap_err().contains("not signed by the key"));

    // 50 zUSDT burned pays 47 USDT.
    let (a, amount, _) = ok(s.approve_payout(&view, &burn_id, &receiver, expiry, &good).unwrap());
    let (b, ..) = ok(env.sidecars[1].approve_payout(&view, &burn_id, &receiver, expiry, &good).unwrap());
    assert_eq!(amount, 47 * USDT);
    env.tx(&relayer, Some(&vault), lock_payout_calldata(&burn_id, &usdt, &lock, &receiver, amount as u128, expiry, &[a, b])).unwrap();
    // The wallet's own check before it lets the secret out.
    let cfg = env.sidecars[0].cfg.clone();
    assert!(payout_is_locked(&env.eth, &cfg, &burn_id, &usdt, &lock, &receiver, (amount) as u128, 600).unwrap_err().contains("not locked in a final block"));
    env.finalize();
    assert!(payout_is_locked(&env.eth, &cfg, &burn_id, &usdt, &lock, &attacker, (amount) as u128, 600).is_err());
    assert!(payout_is_locked(&env.eth, &cfg, &burn_id, &usdt, &lock, &receiver, (50 * USDT) as u128, 600).is_err());
    assert!(payout_is_locked(&env.eth, &cfg, &burn_id, &usdt, &lock, &receiver, (amount) as u128, 86_400).unwrap_err().contains("too little time"));
    assert_eq!(payout_is_locked(&env.eth, &cfg, &burn_id, &usdt, &lock, &receiver, (amount) as u128, 600).unwrap(), expiry);
    env.tx(&attacker, Some(&vault), claim_calldata(&burn_id, &secret)).unwrap();
    env.node.htlc_claim(&burn_id, &secret).unwrap();
    assert_eq!(env.balance(&usdt, &receiver), 47 * USDT);
    // Supply 48 (plus 10 still locked), vault 53: every coin is covered, with 5 of fees over.
    assert_eq!((env.node.asset_minted(env.asset), env.balance(&usdt, &vault)), (48 * USDT, 53 * USDT));
}

/// A burn lock that commits to no key cannot be paid out: there is nobody to say where to.
#[test]
fn a_burn_lock_without_a_payout_key_is_not_paid() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let user = env.accts[1];
    let usdt = env.usdt;
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdt, &user, 100 * USDT);
    let dep = env.transfer(&usdt, &user, &qr, 100 * USDT);
    env.finalize();
    let req = env.propose(&dep, &alice_addr).unwrap();
    env.mint(&[0, 1], &req).unwrap();
    env.sweep(&alice_addr).unwrap();
    let coin = alice.own_asset_coin(100 * USDT, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &dep), env.asset);
    let timeout = env.node.height() + 7_200;
    let (id, _) = burn_lock_keyed(&mut env.node, &alice, &coin, 40 * USDT, htlc_hashlock(&[9; 32]), timeout, &[]);
    let (_, now) = env.eth.finalized().unwrap();
    let to: EthAddress = [0xBE; 20];
    let err = env.sidecars[0].approve_payout(&View(&env.node), &id, &to, now + 3_600, &auth(&env, &id, &to)).unwrap_err();
    assert!(err.contains("not signed by the key"), "{err}");
}

fn keys_opening(to: &Address, value: u64, asset: u64, blind: zcrypt_shield::Blind) -> CoinOpening {
    CoinOpening::from_blind(to, value, asset, blind).unwrap().1
}

/// The vault keeps no more of a token than its working balance (anyone may move the rest to
/// the reserve), so a single withdrawal larger than that is refused before anything is signed.
#[test]
fn a_withdrawal_larger_than_the_working_balance_is_refused() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let user = env.accts[1];
    let receiver: EthAddress = [0xBE; 20];
    let usdc = env.deploy("MockUsdc", &[]);
    let t_usdc = env.add_asset("tUSDC");
    // Working balance 50, daily limit 500.
    env.enable(&usdc, t_usdc, 1, (50 * USDT) as u128, (500 * USDT) as u128, Terms { min_amount: 2 * USDT, mint_fee: 0, redeem_fee: USDT }).expect("enable");
    env.finalize();
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdc, &user, 200 * USDT);
    let dep = env.transfer(&usdc, &user, &qr, 120 * USDT);
    env.finalize();
    let req = env.propose(&dep, &alice_addr).unwrap();
    env.mint(&[0, 1], &req).unwrap();
    env.sweep_token(&alice_addr, &usdc).unwrap();
    let chain = env.sidecars[0].cfg.eth_chain_id;
    let coin = alice.own_asset_coin(120 * USDT, deposit_blind(chain, &dep), t_usdc);
    let timeout = env.node.height() + 7_200;
    let (_, now) = env.eth.finalized().unwrap();
    // 60 burned would pay 59: more than the 50 the vault keeps.
    let (big, change) = burn_lock(&mut env.node, &alice, &coin, 60 * USDT, htlc_hashlock(&[1; 32]), timeout);
    let err = env.sidecars[0].approve_payout(&View(&env.node), &big, &receiver, now + 3_600, &auth(&env, &big, &receiver)).unwrap_err();
    assert!(err.contains("in one withdrawal"), "{err}");
    // 51 burned pays exactly 50.
    let (fits, _) = burn_lock(&mut env.node, &alice, &change, 51 * USDT, htlc_hashlock(&[2; 32]), timeout);
    let a = env.sidecars[0].approve_payout(&View(&env.node), &fits, &receiver, now + 3_600, &auth(&env, &fits, &receiver)).unwrap();
    assert_eq!(a.amount, (50 * USDT) as u128);
}

/// The reserve is the admin: it alone can take a token out of the vault, to itself, and
/// never what is locked for a payout.
#[test]
fn only_the_admin_withdraws_and_never_a_locked_payout() {
    if !tools_present() {
        return;
    }
    let env = Env::new("MockTether");
    let (attacker, relayer) = (env.accts[2], env.accts[3]);
    let (usdt, vault, reserve) = (env.usdt, env.vault, env.reserve);
    let receiver: EthAddress = [0xBE; 20];
    let keys = env.vault_keys.clone();
    env.fund(&usdt, &vault, 3_000 * USDT);
    let id = [7u8; 32];
    let hl = htlc_hashlock(&id);
    let now = env.eth.rpc("eth_getBlockByNumber", json!(["latest", false])).unwrap()["timestamp"].as_str().map(|t| u64::from_str_radix(&t[2..], 16).unwrap()).unwrap();
    let expiry = now + 3_600;
    let d = payout_digest_of(&env, &id, &usdt, &hl, &receiver, 1_000 * USDT, expiry);
    env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, &usdt, &hl, &receiver, (1_000 * USDT) as u128, expiry, &[sign(&keys[0], &d), sign(&keys[1], &d)])).expect("lock");

    let take = |amount: u64| calldata("adminWithdraw(address,uint256)", &[w_addr(&usdt), w_u(amount)]);
    assert!(env.tx(&attacker, Some(&vault), take(USDT)).is_err(), "a stranger is not the admin");
    assert!(env.tx(&relayer, Some(&vault), take(USDT)).is_err());
    assert!(env.tx_as(&reserve, &vault, take(2_001 * USDT)).is_err(), "the locked payout stays");
    assert!(env.tx_as(&reserve, &vault, take(0)).is_err());
    env.tx_as(&reserve, &vault, take(2_000 * USDT)).expect("the admin empties the free balance");
    assert_eq!((env.balance(&usdt, &vault), env.balance(&usdt, &reserve)), (1_000 * USDT, 2_000 * USDT));
    // The receiver still collects.
    env.tx(&attacker, Some(&vault), calldata("claim(bytes32,bytes32)", &[id.to_vec(), id.to_vec()])).expect("claim");
    assert_eq!((env.balance(&usdt, &receiver), env.balance(&usdt, &vault)), (1_000 * USDT, 0));
}

/// The working balance and the daily limit of a token are the admin's to change, and nobody
/// else's: not a stranger, and not the signers, whose stolen keys the limits are there for.
#[test]
fn only_the_admin_changes_the_limits() {
    if !tools_present() {
        return;
    }
    let env = Env::new("MockTether");
    let (attacker, relayer) = (env.accts[2], env.accts[3]);
    let (usdt, vault, reserve) = (env.usdt, env.vault, env.reserve);
    let receiver: EthAddress = [0xBE; 20];
    let keys = env.vault_keys.clone();
    let set = |token: &EthAddress, cap: u64, daily: u64| calldata("setLimits(address,uint256,uint256)", &[w_addr(token), w_u(cap), w_u(daily)]);
    let now = || env.eth.rpc("eth_getBlockByNumber", json!(["latest", false])).unwrap()["timestamp"].as_str().map(|t| u64::from_str_radix(&t[2..], 16).unwrap()).unwrap();
    let lock = |id: [u8; 32], amount: u64| {
        let hl = htlc_hashlock(&id);
        let expiry = now() + 3_600;
        let d = payout_digest_of(&env, &id, &usdt, &hl, &receiver, amount, expiry);
        env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, &usdt, &hl, &receiver, amount as u128, expiry, &[sign(&keys[0], &d), sign(&keys[1], &d)]))
    };

    assert!(env.tx(&attacker, Some(&vault), set(&usdt, 1, 1)).is_err(), "a stranger is not the admin");
    for k in &keys {
        let signer = eth_address(k);
        assert!(env.tx_as(&signer, &vault, set(&usdt, u64::MAX, u64::MAX)).is_err(), "a signer is not the admin");
    }
    assert!(env.tx_as(&reserve, &vault, set(&[0x77; 20], 1, 1)).is_err(), "a token the vault does not carry");
    assert_eq!((env.token_word(&usdt, 3), env.token_word(&usdt, 4)), (HOT_CAP as u128, DAILY_LIMIT as u128));

    // Raised: a payout over the old daily limit goes through, and more stays in the vault.
    env.fund(&usdt, &vault, 30_000 * USDT);
    assert!(lock([1; 32], DAILY_LIMIT + USDT).is_err(), "over the limit it was enabled with");
    env.tx_as(&reserve, &vault, set(&usdt, 20_000 * USDT, 8_000 * USDT)).expect("the admin raises both");
    assert_eq!((env.token_word(&usdt, 3), env.token_word(&usdt, 4)), ((20_000 * USDT) as u128, (8_000 * USDT) as u128));
    lock([1; 32], DAILY_LIMIT + USDT).expect("under the new limit");
    env.tx(&attacker, Some(&vault), skim_calldata(&usdt)).expect("skim");
    assert_eq!((env.balance(&usdt, &vault), env.balance(&usdt, &reserve)), (20_000 * USDT + DAILY_LIMIT + USDT, 10_000 * USDT - DAILY_LIMIT - USDT));

    // Lowered: what is locked stays locked, nothing more is locked today, and the vault is
    // skimmed down to the new working balance.
    env.tx_as(&reserve, &vault, set(&usdt, 1_000 * USDT, 2_000 * USDT)).expect("the admin lowers both");
    assert!(lock([2; 32], USDT).is_err(), "the day is over the lowered limit");
    env.tx(&attacker, Some(&vault), skim_calldata(&usdt)).expect("skim");
    assert_eq!(env.balance(&usdt, &vault), 1_000 * USDT + DAILY_LIMIT + USDT);
    env.tx(&attacker, Some(&vault), calldata("claim(bytes32,bytes32)", &[[1u8; 32].to_vec(), [1u8; 32].to_vec()])).expect("the locked payout is still collected");
    assert_eq!(env.balance(&usdt, &receiver), DAILY_LIMIT + USDT);
    env.eth.rpc("evm_increaseTime", json!([86_400])).unwrap();
    env.mine(1);
    env.fund(&usdt, &vault, 5_000 * USDT);
    assert!(lock([2; 32], 2_001 * USDT).is_err(), "over the new limit");
    lock([2; 32], 2_000 * USDT).expect("a new day, the new limit");
}

/// The vault's rules can be replaced by the admin alone, at once, and everything the vault
/// holds and records carries over.
#[test]
fn only_the_admin_upgrades_and_the_books_carry_over() {
    if !tools_present() {
        return;
    }
    let env = Env::new("MockTether");
    let (attacker, relayer) = (env.accts[2], env.accts[3]);
    let (usdt, vault, reserve) = (env.usdt, env.vault, env.reserve);
    let receiver: EthAddress = [0xBE; 20];
    let keys = env.vault_keys.clone();
    let signers: Vec<EthAddress> = keys.iter().map(eth_address).collect();
    env.fund(&usdt, &vault, 3_000 * USDT);
    let id = [7u8; 32];
    let hl = htlc_hashlock(&id);
    let now = env.eth.rpc("eth_getBlockByNumber", json!(["latest", false])).unwrap()["timestamp"].as_str().map(|t| u64::from_str_radix(&t[2..], 16).unwrap()).unwrap();
    let expiry = now + 3_600;
    let d = payout_digest_of(&env, &id, &usdt, &hl, &receiver, 1_000 * USDT, expiry);
    let sigs = [sign(&keys[0], &d), sign(&keys[1], &d)];
    env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, &usdt, &hl, &receiver, (1_000 * USDT) as u128, expiry, &sigs)).expect("lock");

    let old = env.view(&vault, calldata("implementation()", &[]));
    let old_rules: EthAddress = old[12..].try_into().unwrap();
    let v2 = env.deploy("VaultV2", &[]);
    let up = |to: &EthAddress| calldata("upgradeTo(address)", &[w_addr(to)]);
    let setup = [calldata("initialize(address[],uint256,address)", &[]), vault_constructor_args(&[attacker], 1, &attacker)].concat();

    // The vault cannot be set up a second time, and the rules contract is not a vault.
    assert!(env.tx(&attacker, Some(&vault), setup.clone()).is_err(), "set up twice");
    assert!(env.tx(&attacker, Some(&old_rules), setup).is_err(), "the rules contract itself");
    assert!(env.tx(&attacker, Some(&old_rules), up(&v2)).is_err());
    // Only the admin upgrades: not a stranger, and not the signers' approvals.
    assert!(env.tx(&attacker, Some(&vault), up(&v2)).is_err(), "a stranger");
    assert!(env.tx(&relayer, Some(&vault), up(&v2)).is_err());
    assert!(env.view_try(&vault, calldata("version()", &[])).is_err(), "the old rules have no version");
    // Not to something that is not vault rules (it could never be upgraded again).
    assert!(env.tx_as(&reserve, &vault, up(&env.faker)).is_err(), "not vault rules");
    assert!(env.tx_as(&reserve, &vault, up(&[0x77; 20])).is_err(), "no contract there");
    env.tx_as(&reserve, &vault, up(&v2)).expect("the admin upgrades");

    assert_eq!(env.view(&vault, calldata("implementation()", &[]))[12..], v2);

    // The admin hands over: only the admin names a successor, and only the named one accepts.
    let heir = env.accts[5];
    let name = |who: &EthAddress| calldata("changeAdmin(address)", &[w_addr(who)]);
    let accept = || calldata("acceptAdmin()", &[]);
    let admin_of = |at: &EthAddress| -> EthAddress { env.view(at, calldata("reserve()", &[]))[12..].try_into().unwrap() };
    assert!(env.tx(&attacker, Some(&vault), name(&attacker)).is_err(), "a stranger names nobody");
    assert!(env.tx(&attacker, Some(&vault), accept()).is_err(), "nobody is named yet");
    env.tx_as(&reserve, &vault, name(&heir)).expect("the admin names a successor");
    assert!(env.tx(&attacker, Some(&vault), accept()).is_err(), "only the named one accepts");
    assert_eq!(admin_of(&vault), reserve, "nothing changes until it accepts");
    env.tx(&heir, Some(&vault), accept()).expect("accept");
    assert_eq!((admin_of(&vault), admin_of(&env.factory)), (heir, heir), "the factory follows the vault");
    // The old admin has no power left; the new one has all of it, and skims go to it.
    let take = calldata("adminWithdraw(address,uint256)", &[w_addr(&usdt), w_u(500 * USDT)]);
    assert!(env.tx_as(&reserve, &vault, take.clone()).is_err(), "the old admin");
    assert!(env.tx_as(&reserve, &vault, up(&old_rules)).is_err());
    assert!(env.tx_as(&reserve, &vault, name(&reserve)).is_err());
    env.tx(&heir, Some(&vault), take).expect("the new admin withdraws");
    assert_eq!((env.balance(&usdt, &heir), env.balance(&usdt, &reserve)), (500 * USDT, 0));
    env.fund(&usdt, &heir, 500 * USDT);
    env.tx(&heir, Some(&usdt), calldata("transfer(address,uint256)", &[w_addr(&vault), w_u(500 * USDT)])).expect("put it back");
    env.tx(&heir, Some(&vault), up(&v2)).expect("and upgrades");
    assert_eq!(env.view(&vault, calldata("version()", &[]))[31], 2);
    // Same address, same money, same signers, same promised payout.
    let v = Vault { eth: &env.eth, at: vault };
    assert_eq!((v.signers().unwrap(), v.threshold().unwrap()), (signers, 2));
    assert_eq!(env.view(&vault, calldata("reserve()", &[]))[12..], heir);
    assert_eq!(env.balance(&usdt, &vault), 3_000 * USDT);
    assert!(env.tx(&relayer, Some(&vault), lock_payout_calldata(&id, &usdt, &hl, &receiver, (1_000 * USDT) as u128, expiry, &sigs)).is_err(), "the escrow is still used");
    env.tx(&attacker, Some(&vault), calldata("claim(bytes32,bytes32)", &[id.to_vec(), id.to_vec()])).expect("claim under the new rules");
    assert_eq!(env.balance(&usdt, &receiver), 1_000 * USDT);
}

/// The double pay this guards against: the receiver collects the USDT, the sidecar cannot
/// reach ZCrypt for a while, the vault's event scrolls out of the blocks the sidecar reads,
/// and nothing burns the zUSDT before its lock runs out. The burn must not depend on having
/// seen the event in time, nor on anything the sidecar kept in memory.
#[test]
fn a_collected_payout_is_burned_however_late_zcrypt_comes_back() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, relayer) = (env.accts[1], env.accts[3]);
    let receiver: EthAddress = [0xBE; 20];
    let (usdt, vault) = (env.usdt, env.vault);
    let (alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdt, &user, 1_000 * USDT);
    let dep = env.transfer(&usdt, &user, &qr, 100 * USDT);
    env.finalize();
    let req = env.propose(&dep, &alice_addr).unwrap();
    env.mint(&[0, 1], &req).unwrap();
    env.sweep(&alice_addr).unwrap();
    let coin = alice.own_asset_coin(100 * USDT, deposit_blind(env.sidecars[0].cfg.eth_chain_id, &dep), env.asset);

    let secret = [0x5E; 32];
    let lock = htlc_hashlock(&secret);
    let timeout = env.node.height() + 7_200;
    let (burn_id, _) = burn_lock(&mut env.node, &alice, &coin, 60 * USDT, lock, timeout);
    let (_, now) = env.eth.finalized().unwrap();
    let expiry = now + 3_600;
    let (a, amount, _) = ok(env.sidecars[0].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap());
    let (b, ..) = ok(env.sidecars[2].approve_payout(&View(&env.node), &burn_id, &receiver, expiry, &auth(&env, &burn_id, &receiver)).unwrap());
    let locked_in = hex_block(&env.tx(&relayer, Some(&vault), lock_payout_data(&usdt, &burn_id, &lock, &receiver, amount, expiry, &[a, b])).unwrap());

    // A node that caps the range of a log query: everything below asks in small pieces.
    env.sidecars[1].log_chunk = 40;
    // Somebody else names the same escrow in a look-alike event with another secret.
    env.tx(&relayer, Some(&env.faker), calldata("fakeClaimed(bytes32,bytes32)", &[burn_id.to_vec(), [7u8; 32].to_vec()])).unwrap();

    // Locked, not collected: there is nothing to burn, and nothing is burned.
    {
        let zc = Flaky { node: std::cell::RefCell::new(&mut env.node), down: std::cell::Cell::new(false) };
        let at = env.sidecars[1].burn_collected(&zc, &burn_id, None, false, locked_in);
        assert_eq!((at.outcome, at.vault_state, at.preimage), (Ok(Burn::NotCollected), Some(1), None));
        // Not even with the secret in hand: a payout that may yet be released is not burned.
        assert_eq!(env.sidecars[1].burn_collected(&zc, &burn_id, Some(secret), false, locked_in).outcome, Ok(Burn::NotCollected));
    }
    assert_eq!(env.node.asset_minted(env.asset), 100 * USDT);

    // The receiver collects. From here the coins must be burned before `timeout`.
    env.tx(&relayer, Some(&vault), calldata("claim(bytes32,bytes32)", &[burn_id.to_vec(), secret.to_vec()])).expect("claim");
    assert_eq!(env.balance(&usdt, &receiver), 60 * USDT);

    let s = &env.sidecars[1];
    let zc = Flaky { node: std::cell::RefCell::new(&mut env.node), down: std::cell::Cell::new(true) };

    // ZCrypt cannot be reached. The attempt fails, and says what it knows.
    let at = s.burn_collected(&zc, &burn_id, None, false, locked_in);
    assert_eq!((at.vault_state, at.preimage, at.lost), (Some(2), Some(secret), false));
    assert!(at.outcome.unwrap_err().contains("did not answer"));

    // Time passes on Ethereum: the vault's event is far outside the blocks a sidecar
    // re-reads each tick.
    env.eth.rpc("anvil_mine", json!(["0x12c"])).unwrap();
    let latest = env.eth.latest_block().unwrap();
    assert!(s.vault_events(latest - 64, latest).unwrap().claimed.is_empty(), "the event has left the window");

    // The sidecar restarts in between. All it has is the escrow id of a redeem it had
    // seen locked: no secret, nothing in memory. Still down: still failing, never dropped.
    for _ in 0..3 {
        let at = s.burn_collected(&zc, &burn_id, None, false, locked_in);
        assert_eq!((at.vault_state, at.preimage), (Some(2), Some(secret)), "found again in the vault's own event for this escrow");
        assert!(at.outcome.is_err());
    }
    // It did not even see the payout locked: the search goes back from the latest block.
    assert_eq!(s.burn_collected(&zc, &burn_id, None, false, 0).preimage, Some(secret));
    assert_eq!(s.claim_preimage(&burn_id, &lock, 0, latest).unwrap(), Some(secret));
    assert_eq!(s.claim_preimage(&burn_id, &lock, latest - 10, latest).unwrap(), None, "not in those blocks");
    assert_eq!(s.claim_preimage(&burn_id, &htlc_hashlock(&[7u8; 32]), 0, latest).unwrap(), None, "the look-alike event is not the vault's");
    assert_eq!(s.claimed_preimages(0).unwrap(), vec![(burn_id, secret)], "the same answer in pieces of 40 blocks");

    // Ethereum cannot be reached either. A sidecar that had seen the payout collected and
    // kept the secret gets as far as ZCrypt; one that had not does not guess.
    let blind = Sidecar::new(s.cfg.clone(), "http://127.0.0.1:1", env.mint_seeds[1], env.vault_keys[1]);
    assert!(blind.burn_collected(&zc, &burn_id, Some(secret), true, locked_in).outcome.unwrap_err().contains("ZCrypt node did not answer"));
    let err = blind.burn_collected(&zc, &burn_id, Some(secret), false, locked_in).outcome.unwrap_err();
    assert!(!err.contains("ZCrypt"), "{err}");
    assert_eq!(zc.node.borrow().asset_minted(env.asset), 100 * USDT, "nothing burned yet");

    // ZCrypt is back, long after the event went by. The very next attempt burns.
    zc.down.set(false);
    let at = s.burn_collected(&zc, &burn_id, None, false, locked_in);
    assert_eq!(at.outcome, Ok(Burn::Burned));
    assert_eq!(at.blocks_left, Some(timeout - zc.node.borrow().height()), "and it knew how long it had");
    assert_eq!(zc.node.borrow().asset_minted(env.asset), 40 * USDT);
    assert_eq!(zc.node.borrow().htlc_escrow(&burn_id).unwrap().state, EscrowState::Claimed);
    // Asked again (the other sidecars do), it is burned already, with or without Ethereum.
    assert_eq!(s.burn_collected(&zc, &burn_id, None, false, locked_in).outcome, Ok(Burn::Burned));
    assert_eq!(blind.burn_collected(&zc, &burn_id, Some(secret), true, locked_in).outcome, Ok(Burn::Burned));
    assert_eq!(zc.node.borrow().asset_minted(env.asset), 40 * USDT, "burned once");
    assert_eq!(env.balance(&usdt, &vault), 40 * USDT);
}

fn hex_block(receipt: &Value) -> u64 {
    u64::from_str_radix(receipt["blockNumber"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Two sidecars can mint for a deposit the third never scanned. Until the sweep lands, the
/// coins exist and the tokens are still at the deposit address: a sidecar that counts only
/// the vault and the reserve would see coins without backing and halt the token. A sidecar
/// that signs keeps the deposit it verified, and counts that address.
#[test]
fn a_cosigner_counts_the_deposit_it_signed_for_and_a_real_shortfall_still_shows() {
    if !tools_present() {
        return;
    }
    let mut env = Env::new("MockTether");
    let (user, attacker) = (env.accts[1], env.accts[2]);
    let usdt = env.usdt;
    let (_alice, alice_addr) = person();
    let qr = env.register(&alice_addr);
    env.fund(&usdt, &user, 1_000 * USDT);
    let dep = env.transfer(&usdt, &user, &qr, 100 * USDT);
    env.finalize();
    let req = env.propose(&dep, &alice_addr).unwrap();

    // Sidecar 1 is asked to sign. What it verified comes back with the signature.
    let (_, _, seen) = env.sidecars[1].approve_mint_deposit(&req, env.node.height()).unwrap();
    assert_eq!((seen.id, seen.to, seen.token, seen.value, seen.credit), (dep, qr, usdt, 100 * USDT as u128, 100 * USDT));
    env.mint(&[0, 1], &req).unwrap();
    let supply = env.node.asset_minted(env.asset) as u128;
    assert_eq!(supply, 100 * USDT as u128);

    // Minted, not swept. Without the deposit the books are short; with it they are not.
    let s = &env.sidecars[1];
    assert_eq!(s.backing(&usdt, &[]).unwrap(), 0, "what a co-signer saw before: coins and no tokens");
    assert_eq!(s.backing(&usdt, &[seen.to]).unwrap(), supply);
    assert_eq!(s.backing(&usdt, &[seen.to, seen.to, env.vault]).unwrap(), supply, "no address is counted twice");

    // A sidecar that signed nothing learns the deposit from one that did. It believes its
    // own Ethereum node, not the peer: the transaction must hold a deposit to the address
    // that belongs to the recipient it was told.
    let learned = env.sidecars[2].deposits_in_tx(&dep.tx, &alice_addr).unwrap();
    assert_eq!(learned, vec![seen.clone()]);
    let (_, stranger) = person();
    assert!(env.sidecars[2].deposits_in_tx(&dep.tx, &stranger).unwrap().is_empty(), "not a deposit of that recipient");
    assert!(env.sidecars[2].deposits_in_tx(&[9u8; 32], &alice_addr).is_err(), "no such transaction");

    // Swept: the tokens are in the vault and the address no longer matters.
    env.sweep(&alice_addr).unwrap();
    assert_eq!(s.backing(&usdt, &[]).unwrap(), supply);
    assert_eq!(s.backing(&usdt, &[seen.to]).unwrap(), supply);

    // Tokens that really leave are really missing, deposit record or not.
    env.tx_as(&env.vault, &usdt, calldata("transfer(address,uint256)", &[w_addr(&attacker), w_u(USDT)])).unwrap();
    assert!(s.backing(&usdt, &[seen.to]).unwrap() < supply, "a real shortfall is still one");
}

/// The vault is a proxy, and its admin can replace the rules it runs at once. A sidecar
/// reads which rules those are, so it can stop when they change.
#[test]
fn a_sidecar_sees_which_rules_the_vault_runs() {
    if !tools_present() {
        return;
    }
    let env = Env::new("MockTether");
    let s = &env.sidecars[0];
    let (rules, code) = s.vault_rules().unwrap();
    assert_eq!(rules.to_vec(), env.view(&env.vault, calldata("implementation()", &[]))[12..].to_vec());
    assert_ne!(code, keccak(&[]), "there is code there");

    // The admin (the reserve) points the vault at new rules: another address, same code here.
    let next = env.deploy("BridgeVault", &[]);
    assert!(env.tx(&env.accts[2], Some(&env.vault), calldata("upgradeTo(address)", &[w_addr(&next)])).is_err(), "not just anyone");
    env.tx_as(&env.reserve, &env.vault, calldata("upgradeTo(address)", &[w_addr(&next)])).expect("the admin upgrades");
    let (after, code_after) = s.vault_rules().unwrap();
    assert_eq!(after, next);
    assert_ne!(after, rules, "the change is visible at once, before any block is final");
    assert_eq!(code_after, code);
}
