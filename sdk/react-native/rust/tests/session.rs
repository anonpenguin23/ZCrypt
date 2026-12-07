//! The bridge as the TypeScript layer drives it: node replies in as JSON text, a session opened
//! from the phrase or seed, a real funding transfer scanned, then plan, prove, the node's answer
//! and the record, with the store handed out as bytes and opened again.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use zcrypt_react_native::*;
use zcrypt_wallet_core::amount::{ATOMIC, FEE};
use zcrypt_wallet_core::keys::Keys;
use zcrypt_wallet_core::node::NodeStatus;
use zcrypt_wallet_core::scan::{self, CompactBlock, CompactShield};
use zcrypt_wallet_core::send;
use zcrypt_wallet_core::store::CoinStore;
use zcrypt_wallet_core::Commitment;

const ALICE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const BOB: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";
const FAUCET: &str = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong";
const CHAIN_ID: &str = "zcrypt-test";
const GENESIS: &str = "ABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABABAB";

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn seed(phrase: &str) -> Vec<u8> {
    bip39::Mnemonic::parse(phrase).unwrap().to_seed("").to_vec()
}

fn status_json(tip: u64, genesis: &str) -> String {
    json!({ "result": {
        "node_info": { "network": CHAIN_ID },
        "sync_info": { "earliest_block_hash": genesis, "latest_block_height": tip.to_string() },
    }})
    .to_string()
}

fn abci_json(value: &[u8]) -> String {
    json!({ "result": { "response": { "code": 0, "value": B64.encode(value) } } }).to_string()
}

fn leaves_json(leaves: &[Commitment]) -> String {
    let bytes: Vec<u8> = leaves
        .iter()
        .flat_map(|c| c.iter().flat_map(|l| l.to_le_bytes()))
        .collect();
    abci_json(hex::encode(bytes).as_bytes())
}

fn page_json(rows: &[(u64, &[u8])]) -> String {
    let txs: Vec<Value> = rows
        .iter()
        .map(|(h, tx)| json!({ "height": h.to_string(), "index": 0, "tx": B64.encode(tx), "tx_result": { "code": 0 } }))
        .collect();
    json!({ "result": { "txs": txs, "total_count": rows.len().to_string() } }).to_string()
}

/// A faucet coin, and the faucet's real `0x6A` transfer of `value` to `to` (proved here), as a
/// node's block carries it.
fn funding(to: &str, value: u64) -> (Commitment, Vec<u8>) {
    let faucet = Keys::from_mnemonic(FAUCET, "").unwrap();
    let addr = zcrypt_core::keys::Address::from_bech32(&faucet.address()).unwrap();
    let (coin, note) = zcrypt_core::keys::send(&addr, value + FEE);
    let status = NodeStatus {
        chain_id: CHAIN_ID.into(),
        genesis_hash: GENESIS.into(),
        latest_height: 1,
    };
    let mut store = CoinStore::new(&status, CHAIN_ID);
    let shield = CompactShield {
        nullifiers: Vec::new(),
        commitments: vec![coin.iter().flat_map(|l| l.to_le_bytes()).collect()],
        notes: vec![zcrypt_core::kem::ciphertext_to_bytes(&note)],
    };
    let block = CompactBlock {
        height: 1,
        shields: vec![shield],
    };
    scan::scan(&faucet, &mut store, &[block], 1).unwrap();
    let plan = send::plan_transfer(&store, to, value).unwrap();
    let proved = send::prove_transfer(&faucet, &mut store, &plan, &[coin], CHAIN_ID).unwrap();
    (coin, proved.tx)
}

fn tx_of(body: &str) -> Vec<u8> {
    let v = parse(body);
    assert_eq!(v["method"], "broadcast_tx_commit");
    B64.decode(v["params"]["tx"].as_str().unwrap()).unwrap()
}

#[test]
fn stateless_helpers() {
    let bob = Keys::from_mnemonic(BOB, "").unwrap().address();
    let info = parse(&describe_address(format!(" {bob}\n")).unwrap());
    assert_eq!(info["address"], bob.as_str());
    assert_eq!(info["fingerprint"].as_str().unwrap().len(), 14);
    assert_eq!(
        describe_address("zc1nope".into()).unwrap_err().kind(),
        "address"
    );

    assert_eq!(parse_amount("1.5".into()).unwrap(), "1500000");
    assert_eq!(
        parse_amount("1.0000001".into()).unwrap_err().kind(),
        "amount"
    );
    assert_eq!(format_amount("1500000".into()).unwrap(), "1.5");
    assert_eq!(format_amount("-1".into()).unwrap_err().kind(), "input");
    assert_eq!(fee(), "0.01");
    assert_eq!(sdk_version(), env!("CARGO_PKG_VERSION"));

    let paths = parse(&node_paths());
    assert_eq!(paths["status"], "/status");
    assert_eq!(paths["chainId"], "/abci_query?path=%22/chain_id%22");
    assert_eq!(paths["txSearchPerPage"], 1);
    assert_eq!(paths["indexLag"], 2);
    assert!(tx_search_path(3, 9, 2).contains("page=2"));

    let node = parse(&node_info(status_json(9, GENESIS), abci_json(CHAIN_ID.as_bytes())).unwrap());
    assert_eq!(node["chainId"], CHAIN_ID);
    assert_eq!(node["chainTag"], format!("{CHAIN_ID}:{GENESIS}"));
    assert_eq!(node["latestHeight"], 9);
    assert_eq!(
        node_info("not json".into(), "{}".into())
            .unwrap_err()
            .kind(),
        "node"
    );
    assert_eq!(store_summary(b"{}".to_vec()).unwrap_err().kind(), "store");
}

#[test]
fn opening_a_session() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap().address();
    let from_seed = Session::from_seed(seed(ALICE)).unwrap();
    let from_phrase = Session::from_mnemonic(format!("  {ALICE} "), String::new()).unwrap();
    assert_eq!(from_seed.address().unwrap(), alice);
    assert_eq!(from_phrase.address().unwrap(), alice);
    let with_passphrase = Session::from_mnemonic(ALICE.into(), "TREZOR".into()).unwrap();
    assert_ne!(with_passphrase.address().unwrap(), alice);

    assert_eq!(
        Session::from_seed(vec![0; 32]).err().unwrap().kind(),
        "seed"
    );
    assert_eq!(
        Session::from_mnemonic("not a phrase".into(), String::new())
            .err()
            .unwrap()
            .kind(),
        "mnemonic"
    );

    assert_eq!(from_seed.summary().unwrap_err().kind(), "no-store");
    from_seed.wipe();
    from_seed.wipe();
    assert!(!from_seed.is_open());
    assert_eq!(from_seed.address().unwrap_err().kind(), "closed");
}

#[test]
fn stores_are_bound_to_one_chain_generation() {
    let session = Session::from_mnemonic(ALICE.into(), String::new()).unwrap();
    let chain = abci_json(CHAIN_ID.as_bytes());

    session
        .open_store(status_json(500, GENESIS), chain.clone(), None, Some(400))
        .unwrap();
    assert_eq!(parse(&session.summary().unwrap())["scanHeight"], 399);
    let saved = session.store_json().unwrap().into_bytes();
    assert_eq!(
        parse(&store_summary(saved.clone()).unwrap())["scanHeight"],
        399
    );

    // The same chain opens; another generation of it (a new genesis) is refused.
    session
        .open_store(
            status_json(600, GENESIS),
            chain.clone(),
            Some(saved.clone()),
            None,
        )
        .unwrap();
    let reset = "CD".repeat(32);
    let err = session
        .open_store(status_json(600, &reset), chain.clone(), Some(saved), None)
        .unwrap_err();
    assert_eq!(err.kind(), "chain-mismatch");

    // A birth height above the tip starts at the tip.
    session
        .open_store(status_json(50, GENESIS), chain, None, Some(1_000))
        .unwrap();
    assert_eq!(parse(&session.summary().unwrap())["scanHeight"], 50);
}

#[test]
fn a_store_opens_only_for_the_account_it_belongs_to() {
    let alice = Session::from_mnemonic(ALICE.into(), String::new()).unwrap();
    let bob = Session::from_mnemonic(BOB.into(), String::new()).unwrap();
    let chain = abci_json(CHAIN_ID.as_bytes());

    alice
        .open_store(status_json(500, GENESIS), chain.clone(), None, Some(400))
        .unwrap();
    let saved = alice.store_json().unwrap().into_bytes();
    assert_eq!(
        parse(&store_summary(saved.clone()).unwrap())["scanHeight"],
        399
    );

    // The owner opens it again; another phrase's session is refused and keeps no store.
    alice
        .open_store(
            status_json(600, GENESIS),
            chain.clone(),
            Some(saved.clone()),
            None,
        )
        .unwrap();
    let err = bob
        .open_store(status_json(600, GENESIS), chain, Some(saved), None)
        .unwrap_err();
    assert_eq!(err.kind(), "account-mismatch");
    assert_eq!(bob.summary().unwrap_err().kind(), "no-store");
}

#[test]
fn sync_send_and_record_through_the_bridge() {
    let alice = Session::from_seed(seed(ALICE)).unwrap();
    let alice_address = alice.address().unwrap();
    let bob = Keys::from_mnemonic(BOB, "").unwrap().address();
    let chain = abci_json(CHAIN_ID.as_bytes());
    alice
        .open_store(status_json(9, GENESIS), chain.clone(), None, None)
        .unwrap();

    // Sync: a page with the faucet's transfer of 5 ZCRYPT at height 3.
    let (faucet_coin, funding_tx) = funding(&alice_address, 5 * ATOMIC);
    alice.scan_begin().unwrap();
    let page = parse(&alice.scan_add_page(page_json(&[(3, &funding_tx)])).unwrap());
    assert_eq!(page, json!({ "total": 1, "count": 1, "maxHeight": 3 }));
    let scanned = parse(&alice.scan_commit(7, false).unwrap());
    assert_eq!(
        scanned,
        json!({ "received": [{ "height": 3, "amount": "5" }], "spent": 0, "height": 7 })
    );
    let summary = parse(&alice.summary().unwrap());
    assert_eq!(summary["spendable"], "5");
    assert_eq!(summary["spendableAtomic"], "5000000");
    assert_eq!(summary["scanHeight"], 7);
    assert_eq!(summary["history"][0]["type"], "received");

    // A partial pass keeps only whole blocks: rows of the highest height seen are dropped.
    alice.scan_begin().unwrap();
    alice.scan_add_page(page_json(&[(8, &funding_tx)])).unwrap();
    let cut = parse(&alice.scan_commit(99, true).unwrap());
    assert_eq!(
        cut["height"], 7,
        "the store does not move past a block it may have half-read"
    );
    assert_eq!(cut["received"], json!([]));
    assert_eq!(alice.scan_commit(3, false).unwrap_err().kind(), "input");

    // The store survives as bytes: a new session of the same phrase opens it.
    let saved = alice.store_json().unwrap().into_bytes();
    alice.wipe();
    let alice = Session::from_mnemonic(ALICE.into(), String::new()).unwrap();
    alice
        .open_store(status_json(9, GENESIS), chain.clone(), Some(saved), None)
        .unwrap();
    assert_eq!(parse(&alice.summary().unwrap())["spendable"], "5");

    // Leaves: the faucet coin and the transfer's three outputs, as the node lists them.
    let tx_outputs: Vec<Commitment> = scan::compact_tx(&funding_tx)[0]
        .commitments
        .iter()
        .map(|b| scan::commitment_from_bytes(b).unwrap())
        .collect();
    let mut leaves = vec![faucet_coin];
    leaves.extend(tx_outputs);
    assert_eq!(alice.leaves_append(leaves_json(&leaves)).unwrap(), 4);
    assert_eq!(alice.leaves_count().unwrap(), 4);
    assert!(alice.leaves_still_valid(leaves_json(&leaves[3..])).unwrap());

    // Plan: refusals carry their kind.
    assert_eq!(
        alice
            .plan_transfer(bob.clone(), "0".into())
            .unwrap_err()
            .kind(),
        "amount"
    );
    assert_eq!(
        alice
            .plan_transfer(bob.clone(), (5 * ATOMIC).to_string())
            .unwrap_err()
            .kind(),
        "insufficient-funds"
    );
    assert_eq!(alice.prove_transfer().unwrap_err().kind(), "no-plan");

    // Send 1.5 ZCRYPT to Bob: plan, prove the plan the session kept, the node accepts at 12.
    let plan = parse(&alice.plan_transfer(bob.clone(), "1500000".into()).unwrap());
    assert_eq!(plan["amount"], "1.5");
    assert_eq!(plan["fee"], "0.01");
    assert_eq!(plan["change"], "3.49");
    assert_eq!(plan["inputs"], 1);
    assert_eq!(plan["to"]["address"], bob.as_str());
    assert_eq!(
        alice.record_broadcast("{}".into()).unwrap_err().kind(),
        "no-proved"
    );
    let tx = tx_of(&alice.prove_transfer().unwrap());
    assert_eq!(tx[0], 0x6A);

    let refused = json!({ "result": { "check_tx": { "code": 5, "log": "nullifier already spent" }, "tx_result": { "code": 0 }, "hash": "AA", "height": "0" } }).to_string();
    let err = alice.record_broadcast(refused).unwrap_err();
    assert_eq!(err.kind(), "node-refused");
    assert!(err.to_string().contains("nullifier already spent"), "{err}");

    let accepted = json!({ "result": { "check_tx": { "code": 0 }, "tx_result": { "code": 0 }, "hash": "c0ffee", "height": "12" } }).to_string();
    let recorded = parse(&alice.record_broadcast(accepted.clone()).unwrap());
    assert_eq!(recorded, json!({ "hash": "C0FFEE", "height": 12 }));
    let summary = parse(&alice.summary().unwrap());
    assert_eq!(summary["spendable"], "3.49");
    assert_eq!(summary["history"][0]["type"], "sent");
    assert_eq!(summary["history"][0]["amount"], "1.5");
    assert_eq!(
        alice.record_broadcast(accepted).unwrap_err().kind(),
        "no-proved"
    );
    assert_eq!(alice.prove_transfer().unwrap_err().kind(), "no-plan");

    // Bob's session finds the payment in the transfer Alice proved.
    let bob_session = Session::from_mnemonic(BOB.into(), String::new()).unwrap();
    bob_session
        .open_store(status_json(20, GENESIS), chain, None, None)
        .unwrap();
    bob_session.scan_begin().unwrap();
    bob_session
        .scan_add_page(page_json(&[(3, &funding_tx), (12, &tx)]))
        .unwrap();
    let found = parse(&bob_session.scan_commit(18, false).unwrap());
    assert_eq!(
        found["received"],
        json!([{ "height": 12, "amount": "1.5" }])
    );

    // Closed: everything that needs the keys refuses.
    alice.wipe();
    assert_eq!(alice.scan_commit(20, false).unwrap_err().kind(), "closed");
    assert_eq!(
        alice.plan_transfer(bob, "1".into()).unwrap_err().kind(),
        "closed"
    );
    assert_eq!(alice.leaves_count().unwrap_err().kind(), "closed");
}

#[test]
fn a_store_that_started_late_can_scan_earlier_blocks() {
    let session = Session::from_mnemonic(ALICE.into(), String::new()).unwrap();
    let chain = abci_json(CHAIN_ID.as_bytes());
    let info = parse(
        &session
            .open_store(status_json(500, GENESIS), chain, None, Some(490))
            .unwrap(),
    );
    assert_eq!(info["birthMargin"], 10);
    let summary = parse(&session.summary().unwrap());
    assert_eq!(
        (summary["birthday"].clone(), summary["scanHeight"].clone()),
        (490.into(), 489.into())
    );
    assert_eq!(summary["earlierUnscanned"], true);

    // On a chain this young every offer is the first block, offered once, as "genesis".
    let offers = parse(&session.restart_offers(500).unwrap());
    assert_eq!(offers, json!([{"birthday": "genesis", "height": 1}]));

    let again = parse(&session.restart("genesis".into(), 500).unwrap());
    assert_eq!(
        (again["birthday"].clone(), again["scanHeight"].clone()),
        (1.into(), 0.into())
    );
    assert_eq!(parse(&session.restart_offers(500).unwrap()), json!([]));
    assert_eq!(
        session.restart("soon".into(), 500).unwrap_err().kind(),
        "store"
    );

    // The person's answer that nothing was received earlier clears the question.
    let mut store = parse(&session.store_json().unwrap());
    store["earlier_unscanned"] = true.into();
    session
        .open_store(
            status_json(500, GENESIS),
            abci_json(CHAIN_ID.as_bytes()),
            Some(store.to_string().into_bytes()),
            None,
        )
        .unwrap();
    assert_eq!(parse(&session.summary().unwrap())["earlierUnscanned"], true);
    assert_eq!(
        parse(&session.confirm_nothing_earlier().unwrap())["earlierUnscanned"],
        false
    );
}
