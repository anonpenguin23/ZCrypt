//! The bridge operator's always-on WATCHER DAEMON. It settles the public bridge autonomously:
//! sweeps shield deposits into the reserve, re-anchors deposits a Bitcoin reorg moved, locks
//! reserve BTC for redeems (persisting every funding intent before broadcast), finalizes each
//! redeem when the user claims, and refunds locks the user never claimed once their CLTV
//! passes. All idempotent and resumable via a persisted state file.
//!
//! Config (env):
//!   ZC_URL                  ZCrypt CometBFT RPC              (default http://localhost:36657)
//!   BTC_URL/USER/PASS       bitcoind RPC. Plain HTTP + basic auth, so outside regtest the
//!                           URL must be loopback, a private/VPN address, a single-label
//!                           host, or https:// (ZCRYPT_BTC_RPC_ALLOW_PUBLIC=1 overrides).
//!   BTC_WALLET              operator payout wallet          (default "operator")
//!   BTC_NETWORK             regtest|signet|testnet|bitcoin  (default regtest)
//!   ZCRYPT_RESERVE_KEY_FILE file with the DERIVED 32-byte reserve key (64 hex or raw). This
//!                           is H("BTCBRDG", wallet_seed), exactly what the desktop wallet's
//!                           bridge_init derives; its pubkey is the chain's zbtc_reserve_pk.
//!                           PREFERRED: mount as a docker secret / 0400 file.
//!   ZCRYPT_RESERVE_WALLET_SEED_FILE  file with the operator WALLET seed; the daemon derives
//!                           the reserve key with the same rule. Discouraged (that seed also
//!                           spends the operator's shielded coins).
//!   ZCRYPT_RESERVE_SEED     legacy: the DERIVED key as 64 hex in the environment.
//!   WATCHER_STATE           state file path                 (default ./bridge-watcher-state.json)
//!                           An exclusive lock file `<state>.lock` sits next to it: a second
//!                           daemon on the same state refuses to start (it would fund every
//!                           open redeem twice).
//!   WATCHER_CURSOR_SEED     ZC height a FRESH state (no file) starts scanning from, instead
//!                           of genesis. Ignored once the state has a cursor.
//!   ZCRYPT_WATCHER_FRESH_STATE=1  allow a fresh state (no file, cursor 0, no seed) although
//!                           the operator wallet already shows P2WSH sends. Without it such a
//!                           start is refused as a probably LOST state file.
//!   WATCHER_POLL_SECS       seconds between passes          (default 10)
//!   WATCHER_FINALIZE_MARGIN ZCrypt blocks a redeem escrow must have left. Default: the
//!                           network redeem window (mainnet 475200, what the compose ships).
//!                           A value BELOW the default is refused unless
//!                           ZCRYPT_WATCHER_ALLOW_LOW_MARGIN=1 (it thins the safety slack);
//!                           it always floors at the network minimum. The BTC lock the
//!                           daemon funds is derived to expire before the escrow, with slack.
//!   WATCHER_FEE_TARGET      claim fee confirmation target   (default 1 = aggressive)
//!   WATCHER_SOLVENCY_GUARD  off | warn | enforce. The solvency stop: every tick compares the
//!                           zBTC supply on ZCrypt with the BTC this daemon can account for
//!                           (operator wallet balance, minted deposits not yet swept, redeem
//!                           HTLCs funded and not yet finalized, plus
//!                           WATCHER_RESERVE_OFFLINE_SATS). `enforce` funds no NEW redeem while
//!                           the supply exceeds that by more than the tolerance (sweeps,
//!                           refunds and finalizes continue) and also pauses when the supply
//!                           or the balance cannot be read. `warn` only logs. Default: warn on
//!                           bitcoin, off elsewhere. The daemon's view is a lower bound: it
//!                           does not see reserve BTC kept outside this wallet, and the miner
//!                           fees the reserve has paid are a permanent gap unless topped up,
//!                           so set the two values below before choosing `enforce`.
//!   WATCHER_SOLVENCY_TOLERANCE_SATS  shortfall still tolerated (default 100000 = 0.001 BTC).
//!   WATCHER_RESERVE_OFFLINE_SATS     reserve BTC held outside the operator wallet, e.g. cold
//!                           storage (default 0). Taken on the operator's word: keep it
//!                           current, an overstated value blinds the check.
//!   ZCRYPT_CHAIN_ID         chain id to bind txs to         (default zcrypt-1)
//!
//!   bridge_watcher --print-reserve-pk   print the 33-byte compressed reserve pubkey (hex)
//!                                       for the configured key and exit (no daemon start).
//!
//! At startup the daemon checks that its reserve key is the one the chain registered zBTC
//! against and refuses to run otherwise (with the wrong key nothing would ever be swept).
//! The legacy ZCRYPT_RESERVE_SEED environment variable is refused.
//!
//! NOTE: the reserve key is a HOT key here (single secp256k1). For mainnet, front it with
//! threshold/HSM custody and keep only a low hot float (see the launch runbook). The daemon
//! never prints or logs the secret, only its pubkey.

use std::cell::Cell;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use zcrypt_bridge::watcher::{
    btc_rpc_url_policy, zc_rpc_url_policy, finalize_margin_policy, fresh_state_guard, previous_reserve_keys_from_env, reserve_key_from_env, seed_cursor,
    solvency_mode_policy, watcher_tick_guarded, FeeBumper, InstanceLock, SolvencyGuard, SolvencyMode, WatcherState, SCAN_BLOCKS_PER_TICK,
    SCAN_PERSIST_EVERY,
};
use zcrypt_bridge::zcrypt::Zcrypt;
use zcrypt_bridge::{swap, Btc};

fn env(k: &str, d: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| d.to_string())
}

/// Whether the operator wallet has ever SENT to a P2WSH address (an HTLC funding): read from
/// `listtransactions`, decoding each send's address and checking its output script type.
fn wallet_has_p2wsh_sends(btc: &Btc) -> Result<bool, String> {
    use bitcoincore_rpc::RpcApi as _;
    use serde_json::json;
    use std::str::FromStr as _;
    let lt: serde_json::Value = btc
        .rpc
        .call("listtransactions", &[json!("*"), json!(10_000), json!(0), json!(true)])
        .map_err(|e| e.to_string())?;
    for t in lt.as_array().into_iter().flatten() {
        if t["category"].as_str() != Some("send") {
            continue;
        }
        let Some(addr) = t["address"].as_str() else { continue };
        let Ok(a) = bitcoin::Address::from_str(addr) else { continue };
        if a.assume_checked().script_pubkey().is_p2wsh() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn main() {
    // The reserve key controls all bridged BTC — required, never defaulted, never printed.
    let reserve = match reserve_key_from_env() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    let reserve_pk_hex = hex::encode(reserve.pk.inner.serialize());
    if std::env::args().any(|a| a == "--print-reserve-pk") {
        println!("{reserve_pk_hex}");
        return;
    }
    // Keys retired by `rotate_reserve` that still have deposits to sweep / redeems to refund.
    let previous = match previous_reserve_keys_from_env() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    let keys = swap::ReserveKeys { current: &reserve, previous: &previous };

    let zc_url = env("ZC_URL", "http://localhost:36657");
    let zc = Zcrypt::new(&zc_url);
    let btc_url = env("BTC_URL", "http://localhost:18443");
    // A typo here must not fall back to regtest (every safety margin off): refuse it.
    let net = match zcrypt_bridge::network_from_str_strict(&env("BTC_NETWORK", "regtest")) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("[bridge-watcher] BTC_NETWORK: {e}");
            std::process::exit(2);
        }
    };
    if matches!(net, bitcoin::Network::Testnet | bitcoin::Network::Testnet4) {
        eprintln!("[bridge-watcher] BTC_NETWORK testnet: served with the SIGNET safety profile (no regtest shortcuts)");
    }
    // Startup invariant: the bitcoind RPC is plaintext, so on a real network it must be
    // reached over a private link (see `btc_rpc_url_policy`).
    let allow_public = matches!(env("ZCRYPT_BTC_RPC_ALLOW_PUBLIC", "0").trim(), "1" | "true" | "yes");
    if let Err(e) = btc_rpc_url_policy(net, &btc_url, allow_public) {
        eprintln!("[bridge-watcher] {e}");
        std::process::exit(2);
    }
    // Startup invariant: on a real network the ZCrypt RPC must be the operator's own node
    // over a private path (see `zc_rpc_url_policy`).
    let allow_public_zc = matches!(env("ZCRYPT_ZC_RPC_ALLOW_PUBLIC", "0").trim(), "1" | "true" | "yes");
    if let Err(e) = zc_rpc_url_policy(net, &zc_url, allow_public_zc) {
        eprintln!("[bridge-watcher] {e}");
        std::process::exit(2);
    }
    if net != bitcoin::Network::Regtest && env("BTC_USER", "zcrypt") == "zcrypt" && env("BTC_PASS", "zcrypt") == "zcrypt" {
        eprintln!(
            "[bridge-watcher] WARNING: the bitcoind RPC uses the default zcrypt/zcrypt credentials on {net:?}. \
             This wallet holds the reserve: set BTC_USER and BTC_PASS to a private, random pair."
        );
    }
    let wallet = env("BTC_WALLET", "operator");
    let _ = Btc::ensure_wallet(&btc_url, &env("BTC_USER", "zcrypt"), &env("BTC_PASS", "zcrypt"), &wallet);
    let operator_btc = Btc::connect(&btc_url, &env("BTC_USER", "zcrypt"), &env("BTC_PASS", "zcrypt"), &wallet, net)
        .expect("connect bitcoind");
    let shield_dest = operator_btc.new_address().expect("operator payout address");

    // zBTC is bound at genesis; a chain without it cannot be served.
    let asset: u64 = match swap::ensure_zbtc_registered(&zc) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    // Startup invariant (bridge N10): this key must be the chain's zBTC reserve authority.
    if let Err(e) = swap::assert_reserve_matches_chain(&zc, asset, &reserve) {
        eprintln!("[bridge-watcher] {e}");
        std::process::exit(2);
    }
    let state_path = PathBuf::from(env("WATCHER_STATE", "bridge-watcher-state.json"));
    let poll = Duration::from_secs(env("WATCHER_POLL_SECS", "10").parse().unwrap_or(10));
    let requested: Option<u64> = std::env::var("WATCHER_FINALIZE_MARGIN").ok().and_then(|s| s.trim().parse().ok());
    let allow_low = matches!(env("ZCRYPT_WATCHER_ALLOW_LOW_MARGIN", "0").trim(), "1" | "true" | "yes");
    // Startup invariant (bridge H1 / N9): a margin below the network default is refused unless
    // explicitly allowed; the network floor (claim window + slack) always holds.
    let margin: u64 = match finalize_margin_policy(net, requested, allow_low) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    if allow_low && margin < swap::default_finalize_margin(net) {
        eprintln!("[bridge-watcher] WARNING: running with a finalize margin of {margin} ZC blocks, below the {net:?} default {} (ZCRYPT_WATCHER_ALLOW_LOW_MARGIN=1)", swap::default_finalize_margin(net));
    }
    let min_lock_secs = swap::min_user_claim_blocks(net) * swap::BTC_BLOCK_TIME_SECS + swap::redeem_slack_secs(net, swap::min_user_claim_blocks(net));
    assert!(margin * swap::ZC_BLOCK_TIME_SECS >= min_lock_secs, "margin below the network floor (policy bug)");
    let fee_target: u32 = env("WATCHER_FEE_TARGET", "1").parse().unwrap_or(1);
    // The solvency stop (see WATCHER_SOLVENCY_GUARD above). An unknown mode or an unparseable
    // amount is refused: a typo must not silently turn the check off or zero a limit.
    let sats_env = |k: &str, d: u64| -> u64 {
        match std::env::var(k) {
            Err(_) => d,
            Ok(v) => v.trim().parse().unwrap_or_else(|_| {
                eprintln!("[bridge-watcher] {k}: {v:?} is not a whole number of satoshis");
                std::process::exit(2);
            }),
        }
    };
    let solvency = match solvency_mode_policy(net, std::env::var("WATCHER_SOLVENCY_GUARD").ok().as_deref()) {
        Ok(mode) => SolvencyGuard {
            mode,
            tolerance_sat: sats_env("WATCHER_SOLVENCY_TOLERANCE_SATS", 100_000),
            offline_reserve_sat: sats_env("WATCHER_RESERVE_OFFLINE_SATS", 0),
        },
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    if net == bitcoin::Network::Bitcoin && solvency.mode == SolvencyMode::Off {
        eprintln!("[bridge-watcher] WARNING: the solvency stop is OFF on mainnet (WATCHER_SOLVENCY_GUARD=off)");
    }
    // Redeem claims are read from this node's mempool as well as from blocks, which needs
    // `gettxspendingprevout` (Bitcoin Core 24+). Probe it once with an outpoint nobody spends.
    {
        use bitcoin::hashes::Hash as _;
        let probe = zcrypt_bridge::HtlcUtxo {
            outpoint: bitcoin::OutPoint { txid: bitcoin::Txid::all_zeros(), vout: 0 },
            value: bitcoin::Amount::ZERO,
            script: bitcoin::ScriptBuf::new(),
        };
        if let Err(e) = zcrypt_bridge::BtcBackend::htlc_mempool_claim(&operator_btc, &probe) {
            eprintln!(
                "[bridge-watcher] WARNING: unconfirmed redeem claims cannot be read from this bitcoind's mempool ({e}).                  A claim is then only seen once mined; upgrade to Bitcoin Core 24 or newer."
            );
        }
    }

    eprintln!(
        "[bridge-watcher] zBTC asset {asset}, reserve pubkey {reserve_pk_hex} (+{} retired), state {}, poll {}s, finalize margin {margin} ZC blocks, \
         solvency stop {:?} (tolerance {} sats, declared offline reserve {} sats)",
        previous.len(),
        state_path.display(),
        poll.as_secs(),
        solvency.mode,
        solvency.tolerance_sat,
        solvency.offline_reserve_sat
    );

    // Single instance per state file (audit H5): two daemons on one wallet would double-fund.
    let _lock = match InstanceLock::acquire(&state_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    // A present but unparseable state file is fatal (bridge N12): never restart from empty.
    let state_file_existed = state_path.exists();
    let mut state = match WatcherState::load(&state_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[bridge-watcher] {e}");
            std::process::exit(2);
        }
    };
    let seed: Option<i64> = std::env::var("WATCHER_CURSOR_SEED").ok().and_then(|s| s.trim().parse().ok());
    if let Some(c) = seed_cursor(&mut state, seed) {
        eprintln!("[bridge-watcher] fresh state: cursor seeded at ZC height {c} (WATCHER_CURSOR_SEED)");
    }
    // A fresh state over a wallet that already funded HTLCs is almost always a LOST state
    // file (audit H5): refuse unless the operator says otherwise.
    let allow_fresh = matches!(env("ZCRYPT_WATCHER_FRESH_STATE", "0").trim(), "1" | "true" | "yes");
    let has_p2wsh_sends = match wallet_has_p2wsh_sends(&operator_btc) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("[bridge-watcher] could not list the operator wallet's sends ({e}); assuming it has HTLC history");
            true
        }
    };
    if let Err(e) = fresh_state_guard(state_file_existed, state.cursor, has_p2wsh_sends, allow_fresh) {
        eprintln!("[bridge-watcher] {e}");
        std::process::exit(2);
    }
    // stderr is block-buffered under Docker. A catch-up used to scan for hours and
    // print nothing until the tick returned, so the log looked frozen at an old cursor
    // while the state file moved. Flush every line, and print the cursor every
    // SCAN_PERSIST_EVERY blocks during the scan itself.
    let last_logged = Cell::new(state.cursor);
    let persist = |st: &WatcherState| {
        let saved = st.save(&state_path);
        if st.cursor >= last_logged.get().saturating_add(SCAN_PERSIST_EVERY) {
            eprintln!("[bridge-watcher] scanning cursor={}", st.cursor);
            let _ = std::io::stderr().flush();
            last_logged.set(st.cursor);
        }
        saved
    };
    let bumper: &dyn FeeBumper = &operator_btc;
    // A warn-only solvency finding repeats every tick while it lasts: print it at most
    // once per SOLVENCY_WARN_EVERY.
    const SOLVENCY_WARN_EVERY: Duration = Duration::from_secs(600);
    let mut solvency_warned_at: Option<std::time::Instant> = None;
    loop {
        let cursor_before = state.cursor;
        match watcher_tick_guarded(
            &mut state, &zc, &operator_btc, &keys, &shield_dest, asset, margin, fee_target, Some(bumper), Some(SCAN_BLOCKS_PER_TICK),
            &solvency, &persist,
        ) {
            Ok(r) => {
                if let Some(w) = &r.solvency_warning {
                    if solvency_warned_at.is_none_or(|t| t.elapsed() >= SOLVENCY_WARN_EVERY) {
                        eprintln!("[bridge-watcher] *** SOLVENCY: {w} ***");
                        solvency_warned_at = Some(std::time::Instant::now());
                    }
                }
                if r.redeem_funding_paused {
                    eprintln!("[bridge-watcher] *** SOLVENCY STOP: new redeem fundings are paused this tick (details below) ***");
                }
                if r.swept + r.locked + r.finalized + r.refunded + r.reanchored + r.resumed + r.deferred + r.at_risk + r.critical + r.rejected > 0
                    || r.pause_new_shields
                    || !r.errors.is_empty()
                    || r.behind > 0
                {
                    eprintln!(
                        "[bridge-watcher] cursor={} behind={} retry_heights={} swept={} locked={} finalized={} refunded={} reanchored={} resumed={} deferred={} bumped={} promoted={} at_risk={} critical={} pause_shields={} rejected={} errors={}",
                        state.cursor, r.behind, state.retry_heights.len(), r.swept, r.locked, r.finalized, r.refunded, r.reanchored, r.resumed, r.deferred, r.bumped, r.promoted, r.at_risk, r.critical,
                        r.pause_new_shields, r.rejected, r.errors.len()
                    );
                }
                if r.critical > 0 || r.pause_new_shields {
                    eprintln!(
                        "[bridge-watcher] *** CRITICAL: {} deposit(s) near BTC refund — \
                         PAUSE NEW SHIELDS; sweep immediately ***",
                        r.critical.max(r.at_risk)
                    );
                } else if r.at_risk > 0 {
                    eprintln!(
                        "[bridge-watcher] *** ALERT: {} deposit(s) within soft refund window — PRIORITIZE ***",
                        r.at_risk
                    );
                }
                for e in &r.errors {
                    eprintln!("[bridge-watcher]   non-fatal: {e}");
                }
                if let Err(e) = state.save(&state_path) {
                    eprintln!("[bridge-watcher] WARNING: failed to persist state: {e}");
                }
                let _ = std::io::stderr().flush();
                // Still behind, and this tick moved the cursor: settle again immediately.
                // Sleeping the poll interval here is how a catch-up used to fall further
                // behind a 1-second chain. A tick that made no progress sleeps, so a
                // stuck block RPC is not retried in a tight loop.
                if r.behind > 0 && state.cursor > cursor_before {
                    continue;
                }
            }
            Err(e) => {
                eprintln!("[bridge-watcher] tick error (will retry): {e}");
                let _ = std::io::stderr().flush();
            }
        }
        std::thread::sleep(poll);
    }
}
