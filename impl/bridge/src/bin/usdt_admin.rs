//! Operator tool for the token bridge: make keys, deploy the contracts, register an asset,
//! enable a token, and the vault's emergency controls. `impl/bridge/USDT.md` walks through a
//! launch with it.
//!
//!   usdt_admin keygen <dir>                          one sidecar's three keys and the phrase
//!                                                    of its fee wallet, in <dir>
//!   usdt_admin mint-key <ticker>                     this sidecar's mint public key for one coin
//!   usdt_admin keyset <threshold> <out.json> <mint-pubkey-hex>...   that coin's key set
//!   usdt_admin deploy                                the vault and the factory (see env below)
//!   usdt_admin register <ticker> <decimals> <max-supply-base-units> <authority-hex> [blessing-hex]
//!   usdt_admin check                                 read a deployment back and print it
//!
//!   A token is enabled by enough signers approving the same line:
//!   usdt_admin sign enable <token> <ticker> <hot-cap> <daily-limit> <min> <mint-fee> <redeem-fee>
//!   usdt_admin enable      <token> <ticker> <hot-cap> <daily-limit> <min> <mint-fee> <redeem-fee> <sig-hex>...
//!   usdt_admin sign terms  <token> <from-block> <min> <mint-fee> <redeem-fee>
//!   usdt_admin terms       <token> <from-block> <min> <mint-fee> <redeem-fee> <sig-hex>...
//!   The working balance and the daily limit are in the token's own units. The minimum and
//!   the fees are in units of the ZCrypt asset.
//!   usdt_admin limits <token> <hot-cap> <daily-limit>   the admin alone changes the two limits
//!
//!   usdt_admin pause <token|all>                     one signer stops new payouts
//!   usdt_admin sign unpause <token|all>              print this signer's approval
//!   usdt_admin unpause <token|all> <sig-hex>...      send it with enough approvals
//!   usdt_admin sign rotate <threshold> <signer-address>...
//!   usdt_admin rotate <threshold> <a,b,c> <sig-hex>...
//!
//! Environment, as each command needs it:
//!   ETH_URL, ETH_CHAIN_ID, ZC_URL, USDT_VAULT, USDT_FACTORY
//!   DEPLOYER_KEY_FILE / USDT_RELAYER_KEY_FILE   an Ethereum key with ETH for the transaction
//!   USDT_VAULT_KEY_FILE                         this signer's vault key
//!   mint-key, sign enable: USDT_MINT_SEED_FILE; sign enable also USDT_KEYSET_FILE (that coin's)
//!   deploy: VAULT_SIGNERS (a,b,c)  VAULT_THRESHOLD  [USDT_RESERVE, default: the deployer]
//!   register: USDT_GAS_PHRASE_FILE, USDT_ZC_START (height to look for the fee coin from)

use bitcoin::secp256k1::rand::RngCore;
use bitcoin::secp256k1::SecretKey;
use serde_json::json;
use zcrypt_bridge::usdt::*;
use zcrypt_bridge::zcrypt::Zcrypt;
use zcrypt_core::keys::Account;
use zcrypt_core::mint_auth::MintKeySet;

fn die(msg: &str) -> ! {
    eprintln!("usdt_admin: {msg}");
    std::process::exit(2)
}

fn need(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| die(&format!("{k} is not set")))
}

fn addr_env(k: &str) -> EthAddress {
    parse_eth_address(&need(k)).unwrap_or_else(|e| die(&format!("{k}: {e}")))
}

fn key_file(k: &str) -> SecretKey {
    let path = need(k);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| die(&format!("{k}: cannot read {path}: {e}")));
    hex::decode(raw.trim().trim_start_matches("0x")).ok().and_then(|b| SecretKey::from_slice(&b).ok()).unwrap_or_else(|| die(&format!("{k}: {path} does not hold a key")))
}

fn write_secret(path: &std::path::Path, hexed: &str) {
    if path.exists() {
        die(&format!("{} already exists; refusing to overwrite a key", path.display()));
    }
    let mut o = std::fs::OpenOptions::new();
    o.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    use std::io::Write;
    o.open(path).and_then(|mut f| f.write_all(format!("{hexed}\n").as_bytes())).unwrap_or_else(|e| die(&format!("{}: {e}", path.display())));
}

fn addrs(csv: &str) -> Vec<EthAddress> {
    csv.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|a| parse_eth_address(a).unwrap_or_else(|e| die(&e))).collect()
}

fn sigs(args: &[String]) -> Vec<[u8; 65]> {
    args.iter().map(|s| hex::decode(s.trim_start_matches("0x")).ok().and_then(|b| <[u8; 65]>::try_from(b).ok()).unwrap_or_else(|| die("each approval is 130 hex characters"))).collect()
}

fn abi_tail_addrs(a: &[EthAddress]) -> Vec<u8> {
    let mut t = abi_u64(a.len() as u64).to_vec();
    for x in a {
        t.extend_from_slice(&abi_addr(x));
    }
    t
}

fn abi_tail_bytes(b: &[u8]) -> Vec<u8> {
    let mut t = abi_u64(b.len() as u64).to_vec();
    t.extend_from_slice(b);
    t.resize(32 + b.len().div_ceil(32) * 32, 0);
    t
}

/// What the vault's signatures are bound to. The digests are built here, never taken from
/// the node: a node that lies about a counter can only get a signature the vault will not
/// accept, not one for something else.
fn vault_cfg(vault: &EthAddress) -> Config {
    let chain: u64 = need("ETH_CHAIN_ID").parse().unwrap_or_else(|_| die("ETH_CHAIN_ID must be a number"));
    Config {
        eth_chain_id: chain,
        factory: [0; 20],
        vault: *vault,
        forwarder_code_hash: [0; 32],
        zc_chain_id: vec![],
        max_mint_timeout_blocks: 0,
        zc_block_secs: 1,
        min_claim_window_secs: 0,
        settle_margin_secs: 0,
        max_payout_window_secs: 0,
    }
}

fn number<T: std::str::FromStr>(s: &str, what: &str) -> T {
    s.parse().unwrap_or_else(|_| die(&format!("{what} must be a number")))
}

/// `all` is every token at once (the zero address on the vault).
fn token_or_all(s: Option<&String>) -> EthAddress {
    match s.map(String::as_str) {
        Some("all") => [0; 20],
        Some(a) => parse_eth_address(a).unwrap_or_else(|e| die(&e)),
        None => die("name a token address, or `all`"),
    }
}

/// The setup of a token from `<token> <ticker> <hot-cap> <daily-limit> <min> <mint-fee> <redeem-fee>`.
/// The asset is looked up on ZCrypt by its ticker, and the unit follows from the token's
/// decimals and the asset's. Prints what is about to be approved.
fn token_setup(eth: &Eth, a: &[String]) -> TokenSetup {
    if a.len() < 7 {
        die("expected <token> <ticker> <hot-cap> <daily-limit> <min> <mint-fee> <redeem-fee>");
    }
    let token = parse_eth_address(&a[0]).unwrap_or_else(|e| die(&e));
    let zc = Zcrypt::new(&need("ZC_URL"));
    let asset_id: u64 = zc.query(&format!("/asset/by_ticker/{}", a[1])).ok().and_then(|s| s.trim().parse().ok()).unwrap_or_else(|| die(&format!("{} is not registered on ZCrypt", a[1])));
    let meta: serde_json::Value = serde_json::from_str(&zc.query(&format!("/asset/id/{asset_id}")).unwrap_or_else(|e| die(&e))).unwrap_or_else(|e| die(&e.to_string()));
    let asset_decimals = meta["decimals"].as_u64().unwrap_or_else(|| die("the asset reports no decimals"));
    let token_decimals = eth.decimals(&token).unwrap_or_else(|e| die(&e));
    let shift = token_decimals.checked_sub(asset_decimals).filter(|s| *s <= 30).unwrap_or_else(|| die("the asset must not have more decimals than the token"));
    let s = TokenSetup {
        token,
        asset_id,
        unit: 10u128.pow(shift as u32),
        hot_cap: number(&a[2], "the working balance"),
        daily_limit: number(&a[3], "the daily limit"),
        terms: Terms { min_amount: number(&a[4], "the minimum"), mint_fee: number(&a[5], "the mint fee"), redeem_fee: number(&a[6], "the redeem fee") },
    };
    eprintln!("token 0x{} ({token_decimals} decimals) backs {} (asset {asset_id}, {asset_decimals} decimals)", hex::encode(token), a[1]);
    eprintln!("  {} token units behind one unit of the asset", s.unit);
    eprintln!("  working balance {} and daily limit {} token units (the admin can change both later: `limits`)", s.hot_cap, s.daily_limit);
    eprintln!("  minimum {}, mint fee {}, redeem fee {} asset units", s.terms.min_amount, s.terms.mint_fee, s.terms.redeem_fee);
    s
}

/// Before a signer approves a token: the asset it backs must be minted by the key set in
/// USDT_KEYSET_FILE, and that set must hold this signer's own mint key for the asset.
/// Otherwise coins of that asset could be made by somebody else and redeemed from the vault.
fn check_asset_keys(asset_id: u64) {
    let raw = std::fs::read_to_string(need("USDT_KEYSET_FILE")).unwrap_or_else(|e| die(&format!("USDT_KEYSET_FILE: {e}")));
    let ks: serde_json::Value = serde_json::from_str(&raw).unwrap_or_else(|e| die(&format!("USDT_KEYSET_FILE: {e}")));
    let pubkeys: Vec<Vec<u8>> = ks["pubkeys"].as_array().unwrap_or_else(|| die("USDT_KEYSET_FILE: no pubkeys")).iter().map(|p| p.as_str().and_then(|s| hex::decode(s).ok()).unwrap_or_else(|| die("USDT_KEYSET_FILE: a pubkey is not hex"))).collect();
    let keyset = MintKeySet::new(ks["threshold"].as_u64().unwrap_or(0) as u32, pubkeys);
    if !keyset.pubkeys.contains(&asset_mint_signer(&seed_file("USDT_MINT_SEED_FILE"), asset_id).pubkey()) {
        die("the key set in USDT_KEYSET_FILE does not hold this signer's mint key for that coin");
    }
    let zc = Zcrypt::new(&need("ZC_URL"));
    let meta: serde_json::Value = serde_json::from_str(&zc.query(&format!("/asset/id/{asset_id}")).unwrap_or_else(|e| die(&e))).unwrap_or_else(|e| die(&e.to_string()));
    if meta["authority"].as_str() != Some(&hex::encode(keyset.commitment())) {
        die("that coin is NOT minted by the key set in USDT_KEYSET_FILE: do not enable its token");
    }
    eprintln!("  the coin is minted by the key set in USDT_KEYSET_FILE, which holds this signer's key");
}

fn seed_file(k: &str) -> [u8; 32] {
    let path = need(k);
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| die(&format!("{k}: cannot read {path}: {e}")));
    hex::decode(raw.trim().trim_start_matches("0x")).ok().and_then(|b| b.try_into().ok()).unwrap_or_else(|| die(&format!("{k}: {path} must hold 64 hex characters")))
}

fn terms_args(a: &[String]) -> (EthAddress, u64, Terms) {
    if a.len() < 5 {
        die("expected <token> <from-block> <min> <mint-fee> <redeem-fee>");
    }
    (
        parse_eth_address(&a[0]).unwrap_or_else(|e| die(&e)),
        number(&a[1], "the first block"),
        Terms { min_amount: number(&a[2], "the minimum"), mint_fee: number(&a[3], "the mint fee"), redeem_fee: number(&a[4], "the redeem fee") },
    )
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    match cmd {
        "keygen" => {
            let dir = std::path::PathBuf::from(args.get(1).unwrap_or_else(|| die("usage: usdt_admin keygen <dir>")));
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&e.to_string()));
            let mut rng = bitcoin::secp256k1::rand::rngs::OsRng;
            let mut fresh = || {
                let mut b = [0u8; 32];
                rng.fill_bytes(&mut b);
                b
            };
            let seed = fresh();
            let key = |b: [u8; 32]| SecretKey::from_slice(&b).unwrap_or_else(|_| die("unlucky key; run again"));
            let (vault, relayer) = (key(fresh()), key(fresh()));
            write_secret(&dir.join("mint-seed.hex"), &hex::encode(seed));
            write_secret(&dir.join("vault-key.hex"), &hex::encode(vault.secret_bytes()));
            write_secret(&dir.join("relayer-key.hex"), &hex::encode(relayer.secret_bytes()));
            // The fee wallet: a fresh ZCrypt wallet that only ever holds the ZCRYPT for mint fees.
            let (fee_wallet, phrase) = zcrypt_core::keys::new_account();
            write_secret(&dir.join("gas-phrase.txt"), &phrase);
            println!("vault_signer=0x{}", hex::encode(eth_address(&vault)));
            println!("relayer=0x{}", hex::encode(eth_address(&relayer)));
            println!("fee_wallet={}", fee_wallet.normal_address().to_bech32());
            println!("Keys written to {} (owner-only). Back them up offline; send the first two lines above to the coordinator.", dir.display());
            println!("Send the relayer some ETH and the fee wallet some ZCRYPT before starting the sidecar.");
            println!("For each coin the bridge will mint, run `usdt_admin mint-key <ticker>` and send that line too.");
        }
        "mint-key" => {
            let ticker = args.get(1).unwrap_or_else(|| die("usage: usdt_admin mint-key <ticker>"));
            let asset_id = zcrypt_core::asset_registry::asset_id_for(ticker);
            println!("mint_pubkey[{ticker}]={}", hex::encode(asset_mint_signer(&seed_file("USDT_MINT_SEED_FILE"), asset_id).pubkey()));
        }
        "keyset" => {
            if args.len() < 4 {
                die("usage: usdt_admin keyset <threshold> <out.json> <mint-pubkey-hex>...");
            }
            let threshold: u32 = args[1].parse().unwrap_or_else(|_| die("threshold must be a number"));
            let pubkeys: Vec<Vec<u8>> = args[3..].iter().map(|p| hex::decode(p).unwrap_or_else(|_| die("a pubkey is not hex"))).collect();
            if threshold == 0 || threshold as usize > pubkeys.len() {
                die("threshold must be between 1 and the number of keys");
            }
            let ks = MintKeySet::new(threshold, pubkeys.clone());
            let out = json!({ "threshold": threshold, "pubkeys": pubkeys.iter().map(hex::encode).collect::<Vec<_>>() });
            std::fs::write(&args[2], serde_json::to_vec_pretty(&out).unwrap()).unwrap_or_else(|e| die(&e.to_string()));
            println!("authority={}", hex::encode(ks.commitment()));
        }
        "deploy" => {
            let eth = Eth::new(&need("ETH_URL"));
            let key = key_file("DEPLOYER_KEY_FILE");
            // The reserve is the vault's admin. Unless another address is named, it is the
            // wallet that deploys.
            let reserve = match std::env::var("USDT_RESERVE") {
                Ok(v) if !v.trim().is_empty() => addr_env("USDT_RESERVE"),
                _ => eth_address(&key),
            };
            eprintln!("reserve and admin: 0x{}", hex::encode(reserve));
            let signers = addrs(&need("VAULT_SIGNERS"));
            let threshold: u64 = number(&need("VAULT_THRESHOLD"), "VAULT_THRESHOLD");
            let (vault, rules) = deploy_vault(&eth, &key, &signers, threshold, &reserve).unwrap_or_else(|e| die(&format!("vault: {e}")));
            eprintln!("vault rules: 0x{}", hex::encode(rules));
            let factory = eth.deploy(&key, &artifact("DepositFactory").unwrap(), &factory_constructor_args(&vault, &reserve)).unwrap_or_else(|e| die(&format!("factory: {e}")));
            let v = Vault { eth: &eth, at: vault };
            if v.signers().ok() != Some(signers) || v.threshold().ok() != Some(threshold) {
                die("the vault does not report the signers it was deployed with");
            }
            println!("ETH_CHAIN_ID={}", eth.chain_id().unwrap_or(0));
            println!("USDT_VAULT=0x{}", hex::encode(vault));
            println!("USDT_FACTORY=0x{}", hex::encode(factory));
            println!("USDT_ETH_START_BLOCK={}", eth.latest_block().unwrap_or(0));
        }
        // Put this build's vault rules on Ethereum. Anyone may; it changes nothing by itself.
        "deploy-rules" => {
            let eth = Eth::new(&need("ETH_URL"));
            let rules = eth.deploy(&key_file("DEPLOYER_KEY_FILE"), &artifact("BridgeVault").unwrap(), &[]).unwrap_or_else(|e| die(&format!("rules: {e}")));
            println!("0x{}", hex::encode(rules));
        }
        // Point the vault at new rules. The key must be the vault's admin (its reserve).
        "upgrade" => {
            let eth = Eth::new(&need("ETH_URL"));
            let key = key_file("ADMIN_KEY_FILE");
            let vault = addr_env("USDT_VAULT");
            let rules = parse_eth_address(args.get(1).map(|s| s.as_str()).unwrap_or_else(|| die("usage: upgrade <new rules address>"))).unwrap_or_else(|e| die(&e));
            let admin = eth.call_latest(&vault, &calldata("reserve()", &[])).unwrap_or_else(|e| die(&e));
            if admin.len() != 32 || admin[12..] != eth_address(&key) {
                die("that key is not the vault's admin");
            }
            eth.send(&key, Some(&vault), &calldata("upgradeTo(address)", &[&[vec![0u8; 12], rules.to_vec()].concat()])).unwrap_or_else(|e| die(&format!("upgrade: {e}")));
            let now = eth.call_latest(&vault, &calldata("implementation()", &[])).unwrap_or_else(|e| die(&e));
            if now.len() != 32 || now[12..] != rules {
                die("the vault does not report the new rules");
            }
            println!("the vault now runs 0x{}", hex::encode(rules));
        }
        // Take a token out of the vault to the admin: `withdraw <token address> <amount in the
        // token's smallest units>`. What is locked for a payout stays.
        "withdraw" => {
            let eth = Eth::new(&need("ETH_URL"));
            let key = key_file("ADMIN_KEY_FILE");
            let vault = addr_env("USDT_VAULT");
            let usage = "usage: withdraw <token address> <amount in the token's smallest units>";
            let token = parse_eth_address(args.get(1).map(|s| s.as_str()).unwrap_or_else(|| die(usage))).unwrap_or_else(|e| die(&e));
            let amount: u128 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or_else(|| die(usage));
            if (Vault { eth: &eth, at: vault }).reserve().unwrap_or_else(|e| die(&e)) != eth_address(&key) {
                die("that key is not the vault's admin");
            }
            eth.send(&key, Some(&vault), &calldata("adminWithdraw(address,uint256)", &[&[vec![0u8; 12], token.to_vec()].concat(), &abi_u128(amount)])).unwrap_or_else(|e| die(&format!("withdraw: {e}")));
            println!("{amount} units of 0x{} went from the vault to the admin, 0x{}", hex::encode(token), hex::encode(eth_address(&key)));
        }
        // New working balance and daily limit for a carried token, by the admin alone:
        // `limits <token address> <hot-cap> <daily-limit>`, both in the token's smallest units.
        "limits" => {
            let eth = Eth::new(&need("ETH_URL"));
            let key = key_file("ADMIN_KEY_FILE");
            let vault = addr_env("USDT_VAULT");
            let usage = "usage: limits <token address> <hot-cap> <daily-limit>   (in the token's smallest units)";
            let token = parse_eth_address(args.get(1).map(|s| s.as_str()).unwrap_or_else(|| die(usage))).unwrap_or_else(|e| die(&e));
            let hot_cap: u128 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or_else(|| die(usage));
            let daily_limit: u128 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or_else(|| die(usage));
            let v = Vault { eth: &eth, at: vault };
            if v.reserve().unwrap_or_else(|e| die(&e)) != eth_address(&key) {
                die("that key is not the vault's admin");
            }
            let was = v.token(&token, None).unwrap_or_else(|e| die(&e)).unwrap_or_else(|| die("the vault does not carry that token"));
            let word = |a: &[u8]| [vec![0u8; 12], a.to_vec()].concat();
            eth.send(&key, Some(&vault), &calldata("setLimits(address,uint256,uint256)", &[&word(&token), &abi_u128(hot_cap), &abi_u128(daily_limit)])).unwrap_or_else(|e| die(&format!("limits: {e}")));
            let now = v.token(&token, None).unwrap_or_else(|e| die(&e)).unwrap_or_else(|| die("the vault does not carry that token"));
            if (now.hot_cap, now.daily_limit) != (hot_cap, daily_limit) {
                die("the vault does not report the new limits");
            }
            println!("0x{}: working balance {} -> {}, daily limit {} -> {}", hex::encode(token), was.hot_cap, now.hot_cap, was.daily_limit, now.daily_limit);
        }
        // Hand the vault to a new admin: `change-admin <address>` with the admin's key, then
        // `accept-admin` with the new admin's key.
        "change-admin" | "accept-admin" => {
            let eth = Eth::new(&need("ETH_URL"));
            let key = key_file("ADMIN_KEY_FILE");
            let vault = addr_env("USDT_VAULT");
            let v = Vault { eth: &eth, at: vault };
            if cmd == "change-admin" {
                let to = parse_eth_address(args.get(1).map(|s| s.as_str()).unwrap_or_else(|| die("usage: change-admin <new admin address>"))).unwrap_or_else(|e| die(&e));
                if v.reserve().unwrap_or_else(|e| die(&e)) != eth_address(&key) {
                    die("that key is not the vault's admin");
                }
                eth.send(&key, Some(&vault), &calldata("changeAdmin(address)", &[&[vec![0u8; 12], to.to_vec()].concat()])).unwrap_or_else(|e| die(&format!("change admin: {e}")));
                println!("0x{} is named. Nothing changes until it accepts. Next: move the reserve's tokens to it, then accept-admin with its key.", hex::encode(to));
            } else {
                eth.send(&key, Some(&vault), &calldata("acceptAdmin()", &[])).unwrap_or_else(|e| die(&format!("accept admin: {e}")));
                if v.reserve().unwrap_or_else(|e| die(&e)) != eth_address(&key) {
                    die("the vault does not report the new admin");
                }
                println!("the vault's admin and reserve is now 0x{}", hex::encode(eth_address(&key)));
            }
        }
        "check" => {
            let eth = Eth::new(&need("ETH_URL"));
            let (vault, factory) = (addr_env("USDT_VAULT"), addr_env("USDT_FACTORY"));
            let v = Vault { eth: &eth, at: vault };
            let word = |to: &EthAddress, sig: &str| eth.call_latest(to, &calldata(sig, &[])).map(hex::encode).unwrap_or_else(|e| format!("error: {e}"));
            println!("chain id          {}", eth.chain_id().map(|c| c.to_string()).unwrap_or_else(|e| e));
            println!("vault.reserve     {}   (the admin: may withdraw and upgrade)", word(&vault, "reserve()"));
            println!("vault.rules       {}", word(&vault, "implementation()"));
            println!("vault.next admin  {}   (named, has not accepted; zeros mean none)", word(&vault, "pendingAdmin()"));
            println!("vault.threshold   {:?}", v.threshold());
            println!("vault.signers     {:?}", v.signers().map(|s| s.iter().map(|a| format!("0x{}", hex::encode(a))).collect::<Vec<_>>()));
            println!("vault.epoch       {:?}   everything paused {:?}", v.epoch(), v.paused(&[0; 20]));
            println!("factory.vault     {}", word(&factory, "vault()"));
            println!("factory.reserve   {}", word(&factory, "reserve()"));
            let hash = word(&factory, "forwarderCodeHash()");
            let ours = hex::encode(keccak(&artifact("Forwarder").unwrap()));
            println!("forwarder code    {hash} ({})", if hash == ours { "matches this build" } else { "DOES NOT MATCH THIS BUILD" });
            let latest = eth.latest_block().unwrap_or(0);
            match v.tokens(None) {
                Ok(list) if list.is_empty() => println!("tokens            none enabled yet"),
                Ok(list) => {
                    for t in list {
                        println!("token 0x{}", hex::encode(t.token));
                        println!("  asset {}   unit {}   enabled in block {}   paused {:?}", t.asset_id, t.unit, t.enabled_at, v.paused(&t.token));
                        println!("  working balance {}   daily limit {}   reserved {}", t.hot_cap, t.daily_limit, t.reserved);
                        match v.terms_at(&t.token, latest, None) {
                            Ok(x) => println!("  minimum {}   mint fee {}   redeem fee {}", x.min_amount, x.mint_fee, x.redeem_fee),
                            Err(e) => println!("  terms: {e}"),
                        }
                    }
                }
                Err(e) => println!("tokens            error: {e}"),
            }
        }
        "register" => {
            if args.len() < 5 {
                die("usage: usdt_admin register <ticker> <decimals> <max-supply-base-units> <authority-hex> [blessing-hex]");
            }
            let zc = Zcrypt::new(&need("ZC_URL"));
            let decimals: u8 = number(&args[2], "decimals");
            let max: u64 = number(&args[3], "max supply");
            let authority: [u8; 32] = hex::decode(&args[4]).ok().and_then(|b| b.try_into().ok()).unwrap_or_else(|| die("authority must be 64 hex characters"));
            let blessing = args.get(5).map(|b| hex::decode(b).unwrap_or_else(|_| die("the blessing must be hex"))).unwrap_or_default();
            let phrase = std::fs::read_to_string(need("USDT_GAS_PHRASE_FILE")).unwrap_or_else(|e| die(&e.to_string()));
            let account = Account::from_mnemonic(phrase.trim(), "").unwrap_or_else(|| die("USDT_GAS_PHRASE_FILE does not hold a valid phrase"));
            // Blocks start at 1: a start taken from a chain that had made no block yet is 0.
            let from: i64 = std::env::var("USDT_ZC_START").ok().and_then(|s| s.parse().ok()).unwrap_or(1).max(1);
            let tip = zc.height().unwrap_or_else(|e| die(&e));
            let leaves = zc.leaves().unwrap_or_else(|e| die(&e));
            // Many blocks through a public node: read them a stretch at a time, and try a
            // stretch again when the node does not answer, instead of losing the whole scan.
            let mut coins = vec![];
            let mut at = from;
            while at <= tip {
                let end = (at + 499).min(tip);
                let mut tries = 0u64;
                loop {
                    match zcrypt_coins_received(&zc, &account, at, end) {
                        Ok(found) => break coins.extend(found),
                        Err(e) if tries < 8 => {
                            tries += 1;
                            eprintln!("usdt_admin: blocks {at} to {end}: {e}; trying again in {}s", 5 * tries);
                            std::thread::sleep(std::time::Duration::from_secs(5 * tries));
                        }
                        Err(e) => die(&e),
                    }
                }
                if (end - from) / 10_000 != (at - 1 - from).max(0) / 10_000 || end == tip {
                    eprintln!("usdt_admin: looked for the fee coin up to block {end} of {tip}");
                }
                at = end + 1;
            }
            // The newest coin still on the tree; an older one may have been spent already.
            let coin = coins.iter().rev().find(|c| c.value >= zcrypt_core::emission::MIN_FEE && leaves.contains(&c.commitment())).unwrap_or_else(|| {
                die(&format!("no ZCRYPT coin for the fee was found from height {from}; send 1 ZCRYPT to {}", account.normal_address().to_bech32()))
            });
            let (tx, _) = register_asset_tx(&zc, &account, coin, &args[1], decimals, max, &authority, &blessing).unwrap_or_else(|e| die(&e));
            zc.broadcast(&tx).unwrap_or_else(|e| die(&format!("the chain refused the registration: {e}")));
            println!("registered {} as asset {}", args[1], zc.query(&format!("/asset/by_ticker/{}", args[1])).unwrap_or_default().trim());
        }
        "sign" => {
            let eth = Eth::new(&need("ETH_URL"));
            let vault = addr_env("USDT_VAULT");
            let cfg = vault_cfg(&vault);
            let v = Vault { eth: &eth, at: vault };
            let epoch = v.epoch().unwrap_or_else(|e| die(&e));
            let d = match args.get(1).map(String::as_str) {
                Some("enable") => {
                    let setup = token_setup(&eth, &args[2..]);
                    check_asset_keys(setup.asset_id);
                    setup.digest(&cfg, epoch)
                }
                Some("terms") => {
                    let (token, from, terms) = terms_args(&args[2..]);
                    terms_digest(&cfg, epoch, &token, from, &terms)
                }
                Some("unpause") => {
                    let token = token_or_all(args.get(2));
                    // An approval to resume is good for the pause it was made in. Signed while
                    // nothing is paused, it would be good for the NEXT pause: whoever held it
                    // could undo an emergency stop the moment it was made.
                    if !v.paused(&token).unwrap_or_else(|e| die(&e)) {
                        die("that is not paused; an approval to resume is only signed while the pause is in force");
                    }
                    pause_digest(&cfg, epoch, &token, v.pause_count(&token).unwrap_or_else(|e| die(&e)), true)
                }
                Some("rotate") if args.len() >= 4 => {
                    let set: Vec<EthAddress> = args[3..].iter().map(|a| parse_eth_address(a).unwrap_or_else(|e| die(&e))).collect();
                    rotate_digest(&cfg, epoch, number(&args[2], "threshold"), &set)
                }
                _ => die("usage: usdt_admin sign enable ... | sign terms ... | sign unpause <token|all> | sign rotate <threshold> <signer-address>..."),
            };
            println!("{}", hex::encode(sign_digest(&key_file("USDT_VAULT_KEY_FILE"), &d)));
        }
        "enable" => {
            let eth = Eth::new(&need("ETH_URL"));
            let vault = addr_env("USDT_VAULT");
            let setup = token_setup(&eth, &args[1..]);
            eth.send(&key_file("USDT_RELAYER_KEY_FILE"), Some(&vault), &setup.calldata(&sigs(&args[8..]))).unwrap_or_else(|e| die(&e));
            println!("the vault now carries token 0x{} as asset {}", hex::encode(setup.token), setup.asset_id);
        }
        "terms" => {
            let eth = Eth::new(&need("ETH_URL"));
            let vault = addr_env("USDT_VAULT");
            let (token, from, terms) = terms_args(&args[1..]);
            eth.send(&key_file("USDT_RELAYER_KEY_FILE"), Some(&vault), &set_terms_calldata(&token, from, &terms, &sigs(&args[6..]))).unwrap_or_else(|e| die(&e));
            println!("new terms for token 0x{} from block {from}", hex::encode(token));
        }
        "pause" => {
            let eth = Eth::new(&need("ETH_URL"));
            let vault = addr_env("USDT_VAULT");
            let token = token_or_all(args.get(1));
            let v = Vault { eth: &eth, at: vault };
            let d = pause_digest(&vault_cfg(&vault), v.epoch().unwrap_or_else(|e| die(&e)), &token, v.pause_count(&token).unwrap_or_else(|e| die(&e)), false);
            let sig = sign_digest(&key_file("USDT_VAULT_KEY_FILE"), &d);
            eth.send(&key_file("USDT_RELAYER_KEY_FILE"), Some(&vault), &pause_calldata(&token, false, &[sig])).unwrap_or_else(|e| die(&e));
            println!("paused: no new payouts until enough signers unpause it");
        }
        "unpause" => {
            let eth = Eth::new(&need("ETH_URL"));
            let vault = addr_env("USDT_VAULT");
            let token = token_or_all(args.get(1));
            eth.send(&key_file("USDT_RELAYER_KEY_FILE"), Some(&vault), &pause_calldata(&token, true, &sigs(&args[2..]))).unwrap_or_else(|e| die(&e));
            println!("running again");
        }
        "rotate" => {
            if args.len() < 4 {
                die("usage: usdt_admin rotate <threshold> <a,b,c> <sig-hex>...");
            }
            let eth = Eth::new(&need("ETH_URL"));
            let vault = addr_env("USDT_VAULT");
            let threshold: u64 = number(&args[1], "threshold");
            let set = addrs(&args[2]);
            let arr = abi_tail_addrs(&set);
            let head = calldata("rotateSigners(address[],uint256,bytes)", &[&abi_u64(0x60), &abi_u64(threshold), &abi_u64(0x60 + arr.len() as u64)]);
            let blob: Vec<u8> = sigs(&args[3..]).iter().flat_map(|s| s.to_vec()).collect();
            eth.send(&key_file("USDT_RELAYER_KEY_FILE"), Some(&vault), &[head, arr, abi_tail_bytes(&blob)].concat()).unwrap_or_else(|e| die(&e));
            println!("the vault's signers are now {:?}", Vault { eth: &eth, at: vault }.signers().map(|s| s.iter().map(|a| format!("0x{}", hex::encode(a))).collect::<Vec<_>>()));
        }
        _ => die("commands: keygen, mint-key, keyset, deploy, check, register, sign, enable, terms, pause, unpause, rotate (see the top of usdt_admin.rs)"),
    }
}
