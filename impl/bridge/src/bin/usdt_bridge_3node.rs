//! End to end: the zUSDT bridge with three real sidecar processes, against the 3-validator
//! ZCrypt network and a local Ethereum node. With `ZCRYPT_ETH_FORK_URL` set to an Ethereum
//! mainnet RPC, that node is a fork of mainnet and the token is Tether's real contract.
//! Without it, a stand-in token with Tether's quirks is deployed on an empty chain.
//!
//!   ZC_URL=http://localhost:46657 ZCRYPT_ETH_FORK_URL=<mainnet rpc> usdt_bridge_3node
//!   usdt_bridge_3node --reserved-auth     print the ZCRYPT_RESERVED_MINT_AUTH this driver blesses with
//!   usdt_bridge_3node --bless <ticker> <decimals> <max-supply> <authority-hex>
//!                                         the test foundation's blessing, as hex
//!   usdt_bridge_3node --fund <address>... give each address 1 ZCRYPT from the test faucet
//!
//! The last two are for rehearsing a launch on the test network (chain/e2e/run-usdt-launch.sh).
//!
//! Needs `anvil` on the PATH and `usdt_sidecar` built next to this binary. The network must
//! be fresh (or set USDT_E2E_TICKER to a ticker it has not seen): the sidecars check that
//! every coin of the asset is backed by this run's vault.

use bitcoin::secp256k1::{Secp256k1, SecretKey};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use zcrypt_bridge::swap;
use zcrypt_bridge::usdt::*;
use zcrypt_bridge::zcrypt::Zcrypt;
use zcrypt_core::emission::MIN_FEE;
use zcrypt_core::keys::{self, Account, Coin};
use zcrypt_core::mint_auth::{authorize, derive_keyset, encode_auth, reserved_register_message, MintKeySet, MintSigner};
use zcrypt_core::nullifier::htlc_hashlock;

const USDT: u64 = 1_000_000;
const MINT_FEE: u64 = 2 * USDT;
const REDEEM_FEE: u64 = 3 * USDT;
const TETHER: &str = "dac17f958d2ee523a2206206994597c13d831ec7";
/// Anvil's first development key. Public knowledge; it only ever holds test ETH.
const DEV_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

fn say(s: &str) {
    println!("\n== {s} ==");
}

/// The foundation key set of the test network: the devnet foundation seed, as `foundation_keys` derives it.
fn test_foundation() -> (MintKeySet, Vec<MintSigner>) {
    derive_keyset(&zcrypt_core::hash::h(b"ZC-RESERVED-MINT", &[&[0xF0u8; 32]]), 3, 2)
}

struct Procs {
    anvil: Child,
    sidecars: Vec<Option<Child>>,
    dir: std::path::PathBuf,
}

impl Drop for Procs {
    fn drop(&mut self) {
        for c in self.sidecars.iter_mut().flatten() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let _ = self.anvil.kill();
        let _ = self.anvil.wait();
        if std::thread::panicking() {
            for i in 0..self.sidecars.len() {
                let log = std::fs::read_to_string(self.dir.join(format!("sidecar{i}.log"))).unwrap_or_default();
                let tail: Vec<&str> = log.lines().rev().take(25).collect();
                eprintln!("--- sidecar {i}, last lines ---");
                for l in tail.iter().rev() {
                    eprintln!("{l}");
                }
            }
        } else {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

struct World {
    eth: Eth,
    zc: Zcrypt,
    usdt: EthAddress,
    fork: bool,
    dev: SecretKey,
    urls: Vec<String>,
}

impl World {
    fn mine(&self, blocks: u64) {
        // A forked node fetches state from a public Ethereum server and can be slow to answer.
        let mut last = String::new();
        for _ in 0..6 {
            match self.eth.rpc("anvil_mine", json!([format!("0x{blocks:x}")])) {
                Ok(_) => return,
                Err(e) => last = e,
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        panic!("mine: {last}");
    }

    /// Mine until everything up to now is final.
    fn finalize(&self) {
        let target = self.eth.latest_block().unwrap();
        for _ in 0..20 {
            if self.eth.finalized().map(|f| f.0 >= target).unwrap_or(false) {
                return;
            }
            self.mine(32);
        }
        panic!("the local Ethereum node never finalized block {target}");
    }

    fn usdt_balance(&self, who: &EthAddress) -> u64 {
        let w = self.eth.balance_of(&self.usdt, who, self.eth.latest_block().unwrap()).unwrap();
        u64::from_be_bytes(w[24..].try_into().unwrap())
    }

    fn give_eth(&self, who: &EthAddress) {
        self.eth.rpc("anvil_setBalance", json!([format!("0x{}", hex::encode(who)), "0x8ac7230489e80000"])).unwrap();
    }

    fn give_usdt(&self, who: &EthAddress, amount: u64) {
        if self.fork {
            // Tether keeps balances in the mapping at storage slot 2.
            let slot = keccak(&[abi_addr(who), abi_u64(2)].concat());
            self.eth.rpc("anvil_setStorageAt", json!([format!("0x{TETHER}"), format!("0x{}", hex::encode(slot)), format!("0x{}", hex::encode(abi_u64(amount)))])).unwrap();
        } else {
            self.eth.send(&self.dev, Some(&self.usdt), &calldata("mint(address,uint256)", &[&abi_addr(who), &abi_u64(amount)])).unwrap();
        }
        assert_eq!(self.usdt_balance(who), amount);
    }

    /// Send `amount` of `token` and return the id of the Transfer it logged.
    fn pay(&self, key: &SecretKey, token: &EthAddress, to: &EthAddress, amount: u64) -> DepositId {
        self.pay_wide(key, token, to, amount as u128)
    }

    fn pay_wide(&self, key: &SecretKey, token: &EthAddress, to: &EthAddress, amount: u128) -> DepositId {
        let r = self.eth.send(key, Some(token), &calldata("transfer(address,uint256)", &[&abi_addr(to), &abi_u128(amount)])).expect("transfer");
        let log = r["logs"].as_array().and_then(|l| l.iter().find(|l| l["topics"][0].as_str() == Some(&format!("0x{}", hex::encode(transfer_topic()))))).expect("a Transfer log");
        let tx = hex::decode(r["transactionHash"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
        let log_index = u64::from_str_radix(log["logIndex"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        DepositId { tx, log_index }
    }

    fn supply(&self, asset: u64) -> u64 {
        let v: Value = serde_json::from_str(&self.zc.query(&format!("/asset/id/{asset}")).unwrap()).unwrap();
        v["minted"].as_u64().unwrap()
    }

    fn balance(&self, token: &EthAddress, who: &EthAddress) -> u128 {
        let w = self.eth.balance_of(token, who, self.eth.latest_block().unwrap()).unwrap();
        u128::from_be_bytes(w[16..].try_into().unwrap())
    }

    /// What sidecar `i` reports about one token.
    fn token_status(&self, i: usize, token: &EthAddress) -> Value {
        let want = hex::encode(token);
        self.status(i)["tokens"].as_array().and_then(|l| l.iter().find(|t| t["token"].as_str() == Some(want.as_str())).cloned()).unwrap_or(Value::Null)
    }

    fn status(&self, i: usize) -> Value {
        ureq::get(&format!("{}/status", self.urls[i])).call().ok().and_then(|r| r.into_json().ok()).unwrap_or(Value::Null)
    }

    /// Wait for `done`, keeping the local Ethereum chain moving so blocks become final.
    fn wait(&self, what: &str, secs: u64, mut done: impl FnMut() -> bool) {
        let start = Instant::now();
        loop {
            if done() {
                println!("  ok: {what} ({}s)", start.elapsed().as_secs());
                return;
            }
            assert!(start.elapsed() < Duration::from_secs(secs), "timed out waiting for: {what}");
            self.mine(8);
            std::thread::sleep(Duration::from_secs(2));
        }
    }
}

fn start_sidecar(dir: &std::path::Path, i: usize, envs: &[(String, String)]) -> Child {
    let bin = std::env::current_exe().unwrap().parent().unwrap().join("usdt_sidecar");
    assert!(bin.exists(), "build usdt_sidecar first: {}", bin.display());
    let log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("sidecar{i}.log"))).unwrap();
    Command::new(bin).envs(envs.iter().cloned()).stdout(log.try_clone().unwrap()).stderr(log).spawn().expect("start usdt_sidecar")
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--reserved-auth") {
        println!("{}", hex::encode(test_foundation().0.commitment()));
        return;
    }
    zcrypt_bridge::zcrypt::set_broadcast_jitter(false);
    let zc_url = std::env::var("ZC_URL").unwrap_or_else(|_| "http://localhost:46657".to_string());
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some("--bless") {
        let (fks, fsigners) = test_foundation();
        let authority: [u8; 32] = hex::decode(&argv[4]).ok().and_then(|b| b.try_into().ok()).expect("authority: 64 hex");
        let msg = reserved_register_message(swap::chain_id(), &argv[1], argv[2].parse().expect("decimals"), argv[3].parse().expect("max supply"), &authority);
        println!("{}", hex::encode(encode_auth(&fks, &authorize(&fks, &fsigners, &msg))));
        return;
    }
    if argv.first().map(String::as_str) == Some("--fund") {
        let zc = Zcrypt::new(&zc_url);
        let funder = Account::from_seed([0x78; 32]);
        for a in &argv[1..] {
            let to = keys::Address::from_bech32(a).expect("a ZCrypt address");
            let c = funder.own_coin(1_000_000 + MIN_FEE, keys::random_blind());
            zc.broadcast(&swap::seed_tx(&c.commitment())).expect("seed");
            swap::wait_for_leaf(&zc, &c.commitment());
            let blind = keys::random_blind();
            let note = zcrypt_core::kem::ciphertext_to_bytes(&keys::encrypt_note(&to, 1_000_000, blind));
            let (tx, _) = swap::build_zcrypt_transfer(&zc, &[c], keys::out_coin(&to, 1_000_000, blind), note, &funder, MIN_FEE).expect("fund transfer");
            zc.broadcast(&tx).expect("fund");
            println!("funded {a}");
        }
        return;
    }
    let fork_url = std::env::var("ZCRYPT_ETH_FORK_URL").ok().filter(|s| !s.trim().is_empty());
    let ticker = std::env::var("USDT_E2E_TICKER").unwrap_or_else(|_| "zUSDT".to_string());
    let zc = Zcrypt::new(&zc_url);
    assert!(zc.query(&format!("/asset/by_ticker/{ticker}")).is_err(), "{ticker} already exists on this network: start a fresh one or set USDT_E2E_TICKER");

    say(&format!("Ethereum: a local node{}", if fork_url.is_some() { ", forked from mainnet (real USDT)" } else { " with a stand-in token (set ZCRYPT_ETH_FORK_URL for real USDT)" }));
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut args = vec!["--port".to_string(), port.to_string(), "--silent".to_string()];
    if let Some(u) = &fork_url {
        args.extend(["--fork-url".to_string(), u.clone()]);
    }
    let anvil = Command::new("anvil").args(&args).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("anvil is not installed");
    let dir = std::env::temp_dir().join(format!("zc-usdt-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut procs = Procs { anvil, sidecars: vec![], dir: dir.clone() };
    let eth_url = format!("http://127.0.0.1:{port}");
    let eth = Eth::new(&eth_url);
    let mut up = false;
    for _ in 0..600 {
        if eth.chain_id().is_ok() {
            up = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(up, "the local Ethereum node did not start");
    let eth_chain_id = eth.chain_id().unwrap();
    let dev = SecretKey::from_slice(&hex::decode(DEV_KEY).unwrap()).unwrap();
    let fork = fork_url.is_some();
    let ports: Vec<u16> = (0..3).map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()).collect();
    let urls: Vec<String> = ports.iter().map(|p| format!("http://127.0.0.1:{p}")).collect();
    let mut w = World { eth, zc, usdt: [0; 20], fork, dev, urls: urls.clone() };
    w.give_eth(&eth_address(&w.dev));
    w.usdt = if fork { parse_eth_address(TETHER).unwrap() } else { w.eth.deploy(&w.dev, &artifact("MockTether").unwrap(), &[]).unwrap() };
    if fork {
        assert_eq!(eth_chain_id, 1);
        let symbol = w.eth.call_latest(&w.usdt, &calldata("symbol()", &[])).unwrap();
        assert!(symbol.windows(4).any(|x| x == b"USDT"), "this is Tether");
    }

    say("Three operators make their keys; the contracts are deployed");
    let mint_seeds: Vec<[u8; 32]> = (0..3u8).map(|i| [0xA0 + i; 32]).collect();
    let vault_keys: Vec<SecretKey> = (0..3u8).map(|i| SecretKey::from_slice(&[0x11 + i; 32]).unwrap()).collect();
    let relayers: Vec<SecretKey> = (0..3u8).map(|i| SecretKey::from_slice(&[0x31 + i; 32]).unwrap()).collect();
    // Each coin has its own key set: every sidecar's key for it comes from its one seed.
    let keyset_for = |t: &str| MintKeySet::new(2, mint_seeds.iter().map(|s| asset_mint_signer(s, zcrypt_core::asset_registry::asset_id_for(t)).pubkey()).collect());
    let keyset = keyset_for(&ticker);
    let signers: Vec<EthAddress> = vault_keys.iter().map(eth_address).collect();
    let reserve: EthAddress = [0xC0; 20];
    let (hot_cap, daily) = (300 * USDT, 5_000 * USDT);
    let (vault, _) = deploy_vault(&w.eth, &w.dev, &signers, 2, &reserve).expect("deploy vault");
    let factory = w.eth.deploy(&w.dev, &artifact("DepositFactory").unwrap(), &factory_constructor_args(&vault, &reserve)).expect("deploy factory");
    let cfg = Config {
        eth_chain_id,
        factory,
        vault,
        forwarder_code_hash: keccak(&artifact("Forwarder").unwrap()),
        zc_chain_id: swap::chain_id().to_vec(),
        max_mint_timeout_blocks: 259_200,
        zc_block_secs: 1,
        min_claim_window_secs: 300,
        settle_margin_secs: 120,
        max_payout_window_secs: 86_400,
    };
    let terms = Terms { min_amount: 5 * USDT, mint_fee: MINT_FEE, redeem_fee: REDEEM_FEE };
    // Two of the three signers approve a token; anyone may then send the approval in.
    let enable = |setup: &TokenSetup| {
        let d = setup.digest(&cfg, 0);
        let one = w.eth.send(&w.dev, Some(&vault), &setup.calldata(&[sign_digest(&vault_keys[0], &d)]));
        assert!(one.is_err(), "one signer cannot enable a token");
        w.eth.send(&w.dev, Some(&vault), &setup.calldata(&[sign_digest(&vault_keys[0], &d), sign_digest(&vault_keys[2], &d)])).expect("enable the token");
    };
    let faker = w.eth.deploy(&w.dev, &artifact("Faker").unwrap(), &[]).expect("deploy look-alike token");
    println!("  vault 0x{}  factory 0x{}", hex::encode(vault), hex::encode(factory));
    for r in &relayers {
        w.give_eth(&eth_address(r));
    }
    let start_block = w.eth.latest_block().unwrap();
    w.finalize();

    say(&format!("{ticker} is registered on ZCrypt under the sidecar key set, with the foundation's blessing"));
    let funder = Account::from_seed([0x77; 32]);
    let seed = |owner: &Account, value: u64| -> Coin {
        let c = owner.own_coin(value, keys::random_blind());
        w.zc.broadcast(&swap::seed_tx(&c.commitment())).expect("seed");
        swap::wait_for_leaf(&w.zc, &c.commitment());
        c
    };
    let max_supply = 100_000_000_000 * USDT;
    let authority = keyset.commitment();
    let (fks, fsigners) = test_foundation();
    let blessing = encode_auth(&fks, &authorize(&fks, &fsigners, &reserved_register_message(swap::chain_id(), &ticker, 6, max_supply, &authority)));
    // Without the blessing the name stays parked (when the network binds a foundation key set).
    let bound = std::env::var("ZCRYPT_RESERVED_MINT_AUTH").map(|v| !v.trim().is_empty()).unwrap_or(false);
    if bound {
        let c = seed(&funder, MIN_FEE * 2);
        let (tx, _) = register_asset_tx(&w.zc, &funder, &c, &ticker, 6, max_supply, &authority, &[]).unwrap();
        let err = w.zc.broadcast(&tx).expect_err("an unblessed registration is refused");
        println!("  ok: unblessed registration refused ({})", err.chars().take(90).collect::<String>());
        let mut other = [0x66u8; 32];
        other[0] = 1;
        let c = seed(&funder, MIN_FEE * 2);
        let (tx, _) = register_asset_tx(&w.zc, &funder, &c, &ticker, 6, max_supply, &other, &blessing).unwrap();
        w.zc.broadcast(&tx).expect_err("a blessing does not cover another authority");
        println!("  ok: the blessing does not carry over to another mint authority");
    }
    let c = seed(&funder, MIN_FEE * 2);
    let (tx, _) = register_asset_tx(&w.zc, &funder, &c, &ticker, 6, max_supply, &authority, &blessing).unwrap();
    w.zc.broadcast(&tx).expect("register");
    let asset: u64 = w.zc.query(&format!("/asset/by_ticker/{ticker}")).unwrap().trim().parse().unwrap();
    println!("  {ticker} is asset {asset}");
    enable(&TokenSetup { token: w.usdt, asset_id: asset, unit: 1, hot_cap: hot_cap as u128, daily_limit: daily as u128, terms });
    w.finalize();
    println!("  two signers enabled USDT on the vault as {ticker}");

    say("Each sidecar's fee wallet is funded with ZCRYPT by an ordinary transfer");
    let zc_start = w.zc.height().unwrap();
    let mut envs: Vec<Vec<(String, String)>> = vec![];
    for i in 0..3 {
        let (gas, phrase) = keys::new_account();
        let put = |name: &str, body: String| -> String {
            let p = dir.join(format!("{name}{i}"));
            std::fs::write(&p, body).unwrap();
            p.display().to_string()
        };
        let coin = seed(&funder, 1_000_000 + MIN_FEE);
        let blind = keys::random_blind();
        let to = gas.normal_address();
        let note = zcrypt_core::kem::ciphertext_to_bytes(&keys::encrypt_note(&to, 1_000_000, blind));
        let (tx, _) = swap::build_zcrypt_transfer(&w.zc, &[coin], keys::out_coin(&to, 1_000_000, blind), note, &funder, MIN_FEE).expect("fund transfer");
        w.zc.broadcast(&tx).expect("fund the fee wallet");
        let peers: Vec<String> = (0..3).filter(|j| *j != i).map(|j| urls[j].clone()).collect();
        let e = |k: &str, v: String| (k.to_string(), v);
        envs.push(vec![
            e("ZC_URL", zc_url.clone()),
            e("ETH_URL", eth_url.clone()),
            // Sidecar 0 also cross-checks a second node (here, the same one).
            e("ETH_WITNESS_URLS", if i == 0 { eth_url.clone() } else { String::new() }),
            e("ETH_CHAIN_ID", eth_chain_id.to_string()),
            e("USDT_FACTORY", hex::encode(factory)),
            e("USDT_VAULT", hex::encode(vault)),
            e("USDT_MINT_SEED_FILE", put("mint-seed", hex::encode(mint_seeds[i]))),
            e("USDT_VAULT_KEY_FILE", put("vault-key", hex::encode(vault_keys[i].secret_bytes()))),
            e("USDT_RELAYER_KEY_FILE", put("relayer-key", hex::encode(relayers[i].secret_bytes()))),
            e("USDT_GAS_PHRASE_FILE", put("gas-phrase", phrase)),
            e("USDT_PEERS", peers.join(",")),
            e("USDT_LISTEN", format!("127.0.0.1:{}", ports[i])),
            e("USDT_STATE", dir.join(format!("state{i}.json")).display().to_string()),
            e("USDT_PAYOUT_WINDOW_SECS", "900".into()),
            e("USDT_MIN_CLAIM_WINDOW_SECS", "300".into()),
            e("USDT_SETTLE_MARGIN_SECS", "120".into()),
            e("USDT_TAKEOVER_SECS", "25".into()),
            e("USDT_POLL_SECS", "2".into()),
            e("USDT_ETH_START_BLOCK", start_block.to_string()),
            e("USDT_ZC_START", zc_start.to_string()),
            e("ZCRYPT_BROADCAST_JITTER", "0".into()),
        ]);
    }
    for (i, e) in envs.iter().enumerate() {
        procs.sidecars.push(Some(start_sidecar(&dir, i, e)));
    }
    w.wait("all three sidecars are up and have found their fee coins", 180, || (0..3).all(|i| w.status(i)["gas_zcrypt_atomic"].as_u64().unwrap_or(0) >= 1_000_000));

    let client = Client { cfg: cfg.clone(), sidecars: urls.clone(), eth: vec![Eth::new(&eth_url)] };

    say("Alice asks for her deposit address and pays 250 USDT to it, like paying anyone");
    let alice = Account::from_seed([0x41; 32]);
    let alice_addr = alice.normal_address();
    let (qr, watching) = client.register(&alice_addr).expect("register");
    assert_eq!(watching, 3);
    println!("  deposit address 0x{} (watched by {watching} sidecars)", hex::encode(qr));
    let user = SecretKey::from_slice(&[0x51; 32]).unwrap();
    let attacker = SecretKey::from_slice(&[0x52; 32]).unwrap();
    for k in [&user, &attacker] {
        w.give_eth(&eth_address(k));
    }
    w.give_usdt(&eth_address(&user), 1_000 * USDT);
    // Three things that must mint nothing: a look-alike token, a forged event, dust.
    w.eth.send(&attacker, Some(&faker), &calldata("mint(address,uint256)", &[&abi_addr(&eth_address(&attacker)), &abi_u64(1_000_000 * USDT)])).unwrap();
    w.pay(&attacker, &faker, &qr, 1_000_000 * USDT);
    w.eth.send(&attacker, Some(&faker), &calldata("fakeTransfer(address,address,uint256)", &[&abi_addr(&eth_address(&user)), &abi_addr(&qr), &abi_u64(999 * USDT)])).unwrap();
    w.pay(&user, &w.usdt, &qr, USDT);
    let dep = w.pay(&user, &w.usdt, &qr, 250 * USDT);
    assert_eq!(w.supply(asset), 0, "nothing is minted before the deposit is final");
    w.finalize();
    let coin1 = alice.own_asset_coin(250 * USDT - MINT_FEE, deposit_blind(eth_chain_id, &dep), asset);
    w.wait("Alice's 248 zUSDT coin is on ZCrypt", 240, || w.zc.leaves().map(|l| l.contains(&coin1.commitment())).unwrap_or(false));
    // The sweep empties the address: the 1 USDT of dust goes along, as backing no coin is owed.
    w.wait("the USDT is swept into the vault", 180, || w.usdt_balance(&vault) == 251 * USDT && w.usdt_balance(&qr) == 0);
    std::thread::sleep(Duration::from_secs(8));
    assert_eq!(w.supply(asset), 248 * USDT, "one coin for one deposit; the fake token, the forged event and the dust minted nothing");
    println!("  ok: supply is exactly 248 zUSDT with three sidecars racing for the same deposit");

    say("One sidecar goes down; the other two still mint");
    if let Some(mut c) = procs.sidecars[2].take() {
        let _ = c.kill();
        let _ = c.wait();
    }
    let dep2 = w.pay(&user, &w.usdt, &qr, 100 * USDT);
    w.finalize();
    let coin2 = alice.own_asset_coin(100 * USDT - MINT_FEE, deposit_blind(eth_chain_id, &dep2), asset);
    w.wait("the second deposit mints 98 zUSDT with two of three", 300, || w.zc.leaves().map(|l| l.contains(&coin2.commitment())).unwrap_or(false));
    procs.sidecars[2] = Some(start_sidecar(&dir, 2, &envs[2]));
    w.wait("the third sidecar is back, from its saved state", 120, || w.status(2)["eth_block"].as_u64().is_some());
    w.wait("both deposits are in the vault", 240, || w.usdt_balance(&vault) + w.usdt_balance(&reserve) == 351 * USDT);
    assert_eq!(w.supply(asset), 346 * USDT);

    say("Alice redeems 100 zUSDT to an Ethereum address that holds no ETH");
    let receiver: EthAddress = [0xBE; 20];
    let before = w.usdt_balance(&receiver);
    let (secret, payout_key) = redeem_secrets(&[0x41; 32], 0);
    let lock = htlc_hashlock(&secret);
    let payout_pk = bitcoin::PublicKey::new(payout_key.public_key(&Secp256k1::new()));
    let gas1 = seed(&alice, MIN_FEE * 2);
    let burn = swap::redeem_user_burn_for(&w.zc, &alice, &[coin1.clone()], &gas1, asset, &lock, 100 * USDT, &payout_pk, 3_600).expect("burn lock");
    let change1 = alice.own_asset_coin(burn.change_value, burn.change_blind, asset);
    // Someone watching the chain asks for Alice's payout to be sent to them instead.
    let thief = Client { cfg: cfg.clone(), sidecars: urls.clone(), eth: vec![] };
    let stolen = thief.request_redeem(&burn.escrow_id, &eth_address(&attacker), &attacker).expect_err("a stranger cannot name the receiver");
    println!("  ok: a stranger's request is refused ({stolen})");
    assert_eq!(client.request_redeem(&burn.escrow_id, &receiver, &payout_key).expect("redeem request"), 3);
    let amount = 100 * USDT - REDEEM_FEE;
    assert!(client.collect(&burn.escrow_id, &secret, &w.usdt, &receiver, amount as u128).is_err(), "the wallet keeps the secret until the payout is locked and final");
    w.wait("the vault holds 97 USDT for Alice's receiver, in a final block", 300, || client.payout_locked(&burn.escrow_id, &w.usdt, &lock, &receiver, amount as u128).is_ok());
    assert_eq!(w.supply(asset), 346 * USDT, "locked is not burned");
    client.collect(&burn.escrow_id, &secret, &w.usdt, &receiver, amount as u128).expect("hand over the secret");
    w.wait("the receiver has 97 USDT", 180, || w.usdt_balance(&receiver) == before + amount);
    w.wait("and the 100 zUSDT are burned", 180, || w.supply(asset) == 246 * USDT);
    let e = swap::query_escrow(&w.zc, &burn.escrow_id).unwrap().unwrap();
    assert_eq!(e.state, "claimed");

    say("A redeem nobody collects: the USDT goes back to the pool");
    let (secret2, key2) = redeem_secrets(&[0x41; 32], 1);
    let lock2 = htlc_hashlock(&secret2);
    let gas2 = seed(&alice, MIN_FEE * 2);
    let burn2 = swap::redeem_user_burn_for(&w.zc, &alice, &[change1], &gas2, asset, &lock2, 40 * USDT, &bitcoin::PublicKey::new(key2.public_key(&Secp256k1::new())), 3_600).expect("burn lock");
    client.request_redeem(&burn2.escrow_id, &receiver, &key2).expect("redeem request");
    w.wait("the vault locks 37 USDT", 300, || client.payout_state(&burn2.escrow_id).map(|p| p.state == 1).unwrap_or(false));
    w.eth.rpc("evm_increaseTime", json!([1_000])).unwrap();
    w.finalize();
    w.wait("the uncollected payout is released", 180, || client.payout_state(&burn2.escrow_id).map(|p| p.state == 3).unwrap_or(false));
    w.eth.send(&attacker, Some(&vault), &claim_calldata(&burn2.escrow_id, &secret2)).expect_err("a released payout cannot be collected");
    assert_eq!(w.usdt_balance(&receiver), before + amount);
    assert_eq!(swap::query_escrow(&w.zc, &burn2.escrow_id).unwrap().unwrap().state, "open", "Alice's zUSDT is still hers to take back at the timeout");

    say("Bob pays his address before any sidecar has heard of him");
    let bob = Account::from_seed([0x42; 32]);
    let bob_addr = bob.normal_address();
    let bob_qr = deposit_address(&cfg, &bob_addr);
    let dep_bob = w.pay(&user, &w.usdt, &bob_qr, 30 * USDT);
    w.finalize();
    let coin_bob = bob.own_asset_coin(30 * USDT - MINT_FEE, deposit_blind(eth_chain_id, &dep_bob), asset);
    for _ in 0..10 {
        w.mine(8);
        std::thread::sleep(Duration::from_secs(2));
    }
    assert!(!w.zc.leaves().unwrap().contains(&coin_bob.commitment()), "nobody was watching that address");
    // Pointing the sidecars at a transaction that paid somebody else gets nothing.
    assert_eq!(client.notify_deposit(&dep.tx, &bob_addr).ok(), Some(3));
    assert_eq!(client.notify_deposit(&dep_bob.tx, &bob_addr).expect("notify"), 3);
    w.wait("Bob's 28 zUSDT coin is on ZCrypt once the sidecars are told where to look", 240, || w.zc.leaves().map(|l| l.contains(&coin_bob.commitment())).unwrap_or(false));
    w.wait("and his USDT is in the vault", 180, || w.usdt_balance(&bob_qr) == 0);
    std::thread::sleep(Duration::from_secs(8));
    assert_eq!(w.supply(asset), 274 * USDT, "Alice's old deposit was not minted a second time for Bob");

    say("A second token is switched on while the sidecars run: DAI, with 18 decimals");
    let ticker2 = std::env::var("USDT_E2E_TICKER2").unwrap_or_else(|_| "zDAI".to_string());
    const DAI: u128 = 1_000_000_000_000_000_000;
    let dai = w.eth.deploy(&w.dev, &artifact("MockDai").unwrap(), &[]).expect("deploy the DAI stand-in");
    w.eth.send(&w.dev, Some(&dai), &calldata("mint(address,uint256)", &[&abi_addr(&eth_address(&user)), &abi_u128(1_000 * DAI)])).unwrap();
    // Paid before the bridge carries DAI: never a deposit.
    w.pay_wide(&user, &dai, &qr, 9 * DAI);
    let authority2 = keyset_for(&ticker2).commitment();
    let blessing2 = encode_auth(&fks, &authorize(&fks, &fsigners, &reserved_register_message(swap::chain_id(), &ticker2, 6, max_supply, &authority2)));
    let c = seed(&funder, MIN_FEE * 2);
    let (tx, _) = register_asset_tx(&w.zc, &funder, &c, &ticker2, 6, max_supply, &authority2, &blessing2).unwrap();
    w.zc.broadcast(&tx).expect("register the second asset");
    let zdai: u64 = w.zc.query(&format!("/asset/by_ticker/{ticker2}")).unwrap().trim().parse().unwrap();
    enable(&TokenSetup { token: dai, asset_id: zdai, unit: DAI / USDT as u128, hot_cap: 300 * DAI, daily_limit: 5_000 * DAI, terms });
    w.wait("every sidecar has checked DAI and serves it, with no restart and no new setting", 240, || (0..3).all(|i| w.token_status(i, &dai)["served"].as_bool() == Some(true)));
    // The same address Alice uses for USDT.
    let dep_dai = w.pay_wide(&user, &dai, &qr, 80 * DAI + DAI / 2 + 123_000_000_000);
    let dai_coin = alice.own_asset_coin(80 * USDT + USDT / 2 - MINT_FEE, deposit_blind(eth_chain_id, &dep_dai), zdai);
    w.wait("80.5 DAI to Alice's usual address becomes a 78.5 zDAI coin", 300, || w.zc.leaves().map(|l| l.contains(&dai_coin.commitment())).unwrap_or(false));
    w.wait("and the DAI is in the vault", 180, || w.balance(&dai, &qr) == 0);
    assert_eq!(w.supply(zdai), 80 * USDT + USDT / 2 - MINT_FEE, "the earlier DAI payment minted nothing");
    assert_eq!(w.supply(asset), 274 * USDT, "and no zUSDT came of it");
    let (secret3, key3) = redeem_secrets(&[0x41; 32], 2);
    let lock3 = htlc_hashlock(&secret3);
    let gas3 = seed(&alice, MIN_FEE * 2);
    let burn3 = swap::redeem_user_burn_for(&w.zc, &alice, &[dai_coin], &gas3, zdai, &lock3, 30 * USDT, &bitcoin::PublicKey::new(key3.public_key(&Secp256k1::new())), 3_600).expect("burn lock");
    assert_eq!(client.terms(&dai).expect("the wallet reads DAI's terms from the vault"), terms);
    assert_eq!(client.token(&dai).expect("and its record").unit, DAI / USDT as u128);
    client.request_redeem(&burn3.escrow_id, &receiver, &key3).expect("redeem request");
    let dai_out = (30 * USDT - REDEEM_FEE) as u128 * (DAI / USDT as u128);
    w.wait("the vault holds 27 DAI for the receiver, in a final block", 300, || client.payout_locked(&burn3.escrow_id, &dai, &lock3, &receiver, dai_out).is_ok());
    assert!(client.payout_locked(&burn3.escrow_id, &w.usdt, &lock3, &receiver, dai_out).is_err(), "it is DAI that was locked, not USDT");
    client.collect(&burn3.escrow_id, &secret3, &dai, &receiver, dai_out).expect("hand over the secret");
    w.wait("the receiver has 27 DAI", 180, || w.balance(&dai, &receiver) == dai_out);
    w.wait("and the 30 zDAI are burned", 180, || w.supply(zdai) == 50 * USDT + USDT / 2 - MINT_FEE);

    say("The books: every zUSDT is backed, and the sidecars agree");
    let backing = w.usdt_balance(&vault) + w.usdt_balance(&reserve);
    let supply = w.supply(asset);
    println!("  {supply} zUSDT base units exist; vault + reserve hold {backing}");
    assert_eq!((supply, backing), (274 * USDT, 284 * USDT));
    for i in 0..3 {
        let s = w.status(i);
        assert!(s["halted"].is_null(), "sidecar {i} halted: {s}");
        for token in [&w.usdt, &dai] {
            let t = w.token_status(i, token);
            let wide = |k: &str| t[k].as_str().and_then(|x| x.parse::<u128>().ok()).unwrap_or_else(|| panic!("sidecar {i} has no {k}: {t}"));
            assert!(t["halted"].is_null() && wide("backing") >= wide("supply"), "sidecar {i}: {t}");
        }
    }

    say("The admin upgrades the vault, hands over to a new admin and withdraws, while the sidecars run");
    let send_as = |from: &EthAddress, to: &EthAddress, data: Vec<u8>| {
        w.give_eth(from);
        let f = format!("0x{}", hex::encode(from));
        w.eth.rpc("anvil_impersonateAccount", json!([f])).unwrap();
        w.eth.rpc("eth_sendTransaction", json!([{ "from": f, "to": format!("0x{}", hex::encode(to)), "data": format!("0x{}", hex::encode(data)), "gas": "0x7a1200" }])).unwrap();
        w.mine(1);
    };
    let v = Vault { eth: &w.eth, at: vault };
    let rules_now = || -> EthAddress { w.eth.call_latest(&vault, &calldata("implementation()", &[])).unwrap()[12..].try_into().unwrap() };
    let rules2 = w.eth.deploy(&w.dev, &artifact("BridgeVault").unwrap(), &[]).expect("deploy new rules");
    send_as(&eth_address(&attacker), &vault, calldata("upgradeTo(address)", &[&abi_addr(&rules2)]));
    assert_ne!(rules_now(), rules2, "a stranger does not upgrade the vault");
    send_as(&reserve, &vault, calldata("upgradeTo(address)", &[&abi_addr(&rules2)]));
    assert_eq!(rules_now(), rules2);
    println!("  ok: the vault at 0x{} now runs the rules at 0x{}", hex::encode(vault), hex::encode(rules2));
    // New rules can change what a deposit or a payout means, so every sidecar stops signing
    // the moment it sees them, and starts again when its operator has named the new rules.
    w.wait("every sidecar stops signing under rules nobody has acknowledged", 120, || (0..3).all(|i| w.status(i)["rules_problem"].is_string() && w.status(i)["halted"].is_string()));
    for i in 0..3 {
        std::fs::write(dir.join(format!("state{i}.json.rules-ack")), format!("0x{}", hex::encode(rules2))).expect("acknowledge the new rules");
    }
    w.wait("and carries on once its operator has named them", 120, || (0..3).all(|i| w.status(i)["rules_problem"].is_null() && w.status(i)["halted"].is_null()));
    println!("  ok: the sidecars halted on the upgrade and resumed on the operators' word");
    let heir_key = SecretKey::from_slice(&[0x5A; 32]).unwrap();
    let heir = eth_address(&heir_key);
    w.give_eth(&heir);
    send_as(&reserve, &vault, calldata("changeAdmin(address)", &[&abi_addr(&heir)]));
    assert_eq!((v.reserve().unwrap(), v.pending_admin().unwrap()), (reserve, heir), "named, not the admin yet");
    // The old reserve moves what it holds to the new one before the handover.
    let (r_usdt, r_dai) = (w.usdt_balance(&reserve), w.balance(&dai, &reserve));
    if r_usdt > 0 {
        send_as(&reserve, &w.usdt, calldata("transfer(address,uint256)", &[&abi_addr(&heir), &abi_u64(r_usdt)]));
    }
    if r_dai > 0 {
        send_as(&reserve, &dai, calldata("transfer(address,uint256)", &[&abi_addr(&heir), &abi_u128(r_dai)]));
    }
    w.eth.send(&heir_key, Some(&vault), &calldata("acceptAdmin()", &[])).expect("accept");
    assert_eq!(v.reserve().unwrap(), heir);
    println!("  ok: the admin is now 0x{} and holds the reserve's {r_usdt} USDT units", hex::encode(heir));
    let take = w.usdt_balance(&vault).min(10 * USDT);
    assert!(take > 0);
    send_as(&reserve, &vault, calldata("adminWithdraw(address,uint256)", &[&abi_addr(&w.usdt), &abi_u64(take)]));
    assert_eq!(w.usdt_balance(&heir), r_usdt, "the old admin withdraws nothing");
    w.eth.send(&heir_key, Some(&vault), &calldata("adminWithdraw(address,uint256)", &[&abi_addr(&w.usdt), &abi_u64(take)])).expect("admin withdraw");
    assert_eq!((w.usdt_balance(&heir), w.usdt_balance(&reserve)), (r_usdt + take, 0));
    println!("  ok: the new admin withdrew {take} USDT units from the vault to itself");
    // The bridge carries on under the new rules and the new admin: a deposit and a redeem.
    let dep_up = w.pay(&user, &w.usdt, &qr, 40 * USDT);
    let coin_up = alice.own_asset_coin(40 * USDT - MINT_FEE, deposit_blind(eth_chain_id, &dep_up), asset);
    w.wait("a 40 USDT deposit made after the upgrade is minted", 300, || w.zc.leaves().map(|l| l.contains(&coin_up.commitment())).unwrap_or(false));
    w.wait("and swept into the vault", 240, || w.usdt_balance(&vault) + w.usdt_balance(&heir) == 284 * USDT + 40 * USDT);
    let (secret_up, key_up) = redeem_secrets(&[0x41; 32], 7);
    let lock_up = htlc_hashlock(&secret_up);
    let pk_up = bitcoin::PublicKey::new(key_up.public_key(&Secp256k1::new()));
    let gas_up = seed(&alice, MIN_FEE * 2);
    let burn_up = swap::redeem_user_burn_for(&w.zc, &alice, &[coin_up.clone()], &gas_up, asset, &lock_up, 20 * USDT, &pk_up, 3_600).expect("burn lock");
    let receiver_up: EthAddress = [0xBD; 20];
    assert_eq!(client.request_redeem(&burn_up.escrow_id, &receiver_up, &key_up).expect("redeem request"), 3);
    let out_up = (20 * USDT - REDEEM_FEE) as u128;
    w.wait("a redeem after the upgrade is locked in the vault, in a final block", 300, || client.payout_locked(&burn_up.escrow_id, &w.usdt, &lock_up, &receiver_up, out_up).is_ok());
    client.collect(&burn_up.escrow_id, &secret_up, &w.usdt, &receiver_up, out_up).expect("hand over the secret");
    w.wait("the receiver is paid", 180, || w.usdt_balance(&receiver_up) as u128 == out_up);
    let supply_up = 274 * USDT + 40 * USDT - MINT_FEE - 20 * USDT;
    w.wait("and the coins are burned", 180, || w.supply(asset) == supply_up);
    for _ in 0..6 {
        w.mine(8);
        std::thread::sleep(Duration::from_secs(2));
    }
    assert!((0..3).all(|i| w.token_status(i, &w.usdt)["halted"].is_null() && w.token_status(i, &dai)["halted"].is_null() && w.status(i)["halted"].is_null()), "no sidecar stopped during the upgrade or the handover");
    println!("  ok: no sidecar stopped; every coin stayed covered throughout");

    say("USDT goes missing from the vault: every sidecar stops USDT on its own, and only USDT");
    w.give_eth(&vault);
    let vh = format!("0x{}", hex::encode(vault));
    w.eth.rpc("anvil_impersonateAccount", json!([vh])).unwrap();
    let all = w.usdt_balance(&vault);
    let data = calldata("transfer(address,uint256)", &[&abi_addr(&eth_address(&attacker)), &abi_u64(all)]);
    w.eth.rpc("eth_sendTransaction", json!([{ "from": vh, "to": format!("0x{}", hex::encode(w.usdt)), "data": format!("0x{}", hex::encode(data)) }])).unwrap();
    w.mine(1);
    assert_eq!(w.usdt_balance(&vault), 0);
    w.wait("all three sidecars have halted USDT", 180, || (0..3).all(|i| w.token_status(i, &w.usdt)["halted"].is_string()));
    assert!((0..3).all(|i| w.token_status(i, &dai)["halted"].is_null() && w.status(i)["halted"].is_null()), "DAI is not halted");
    let dep3 = w.pay(&user, &w.usdt, &qr, 60 * USDT);
    w.finalize();
    let refused = client.request_redeem(&burn2.escrow_id, &receiver, &key2).expect_err("halted sidecars approve nothing");
    println!("  ok: redeem requests are refused ({refused})");
    for _ in 0..15 {
        w.mine(8);
        std::thread::sleep(Duration::from_secs(2));
    }
    let coin3 = alice.own_asset_coin(60 * USDT - MINT_FEE, deposit_blind(eth_chain_id, &dep3), asset);
    assert!(!w.zc.leaves().unwrap().contains(&coin3.commitment()), "nothing is minted while halted");
    assert_eq!(w.supply(asset), supply_up);
    println!("  ok: a USDT deposit made during the halt is seen but not minted");
    let dep_dai2 = w.pay_wide(&user, &dai, &qr, 12 * DAI);
    let dai_coin2 = alice.own_asset_coin(12 * USDT - MINT_FEE, deposit_blind(eth_chain_id, &dep_dai2), zdai);
    w.wait("DAI carries on: a 12 DAI deposit still mints while USDT is halted", 300, || w.zc.leaves().map(|l| l.contains(&dai_coin2.commitment())).unwrap_or(false));

    drop(procs);
    println!("\nUSDT BRIDGE E2E: GREEN ({}, plus a second token with 18 decimals)", if fork { "real USDT on a mainnet fork" } else { "stand-in token" });
}
