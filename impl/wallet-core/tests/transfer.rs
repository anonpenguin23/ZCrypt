//! A real private transfer, offline: Alice is funded, proves a payment to Bob, the crate checks the
//! proof, and both scans read the result. The proof is the chain's: `shield_tx::verify` passes.

mod common;

use common::*;
use zcrypt_wallet_core::amount::{ATOMIC, FEE};
use zcrypt_wallet_core::keys::Keys;
use zcrypt_wallet_core::node::Broadcast;
use zcrypt_wallet_core::scan::{self, compact_tx};
use zcrypt_wallet_core::send::{plan_transfer, prove_transfer, record_broadcast};
use zcrypt_wallet_core::store::{CoinStore, HistoryEntry};
use zcrypt_wallet_core::{Commitment, Error};

/// A pool with some coins of other people in it, then the given leaves.
fn pool(own: &[Commitment]) -> Vec<Commitment> {
    let stranger = Keys::from_mnemonic(BOB, "stranger").unwrap().address();
    let mut leaves: Vec<Commitment> = (0..5).map(|i| funding(&stranger, 1_000 + i).0).collect();
    leaves.extend_from_slice(own);
    leaves
}

#[test]
fn alice_pays_bob_and_both_scans_agree() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let bob = Keys::from_mnemonic(BOB, "").unwrap();
    let mut alice_store = CoinStore::new(&status(), CHAIN_ID);
    let mut bob_store = CoinStore::new(&status(), CHAIN_ID);

    // Height 3: a faucet pays Alice 5 ZCRYPT.
    let (funded, shield) = funding(&alice.address(), 5 * ATOMIC);
    let got = scan::scan(&alice, &mut alice_store, &[block(3, vec![shield])], 4).unwrap();
    assert_eq!(got.received, vec![(3, 5 * ATOMIC)]);
    assert_eq!(alice_store.balance().spendable, 5 * ATOMIC);
    assert_eq!(alice_store.scan_height, 4);

    // Alice sends 1.5 ZCRYPT to Bob.
    let plan = plan_transfer(&alice_store, &bob.address(), 1_500_000).unwrap();
    assert_eq!(
        (plan.amount, plan.fee, plan.change),
        (1_500_000, FEE, 5 * ATOMIC - 1_500_000 - FEE)
    );
    assert_eq!(plan.inputs.len(), 1);
    let leaves = pool(&[funded]);
    let proved = prove_transfer(&alice, &mut alice_store, &plan, &leaves, CHAIN_ID).unwrap();
    assert_eq!(proved.tx[0], 0x6A);
    assert!(
        proved.tx.len() > 1_000_000,
        "a transfer carries its ~2 MB proof, got {}",
        proved.tx.len()
    );
    assert_eq!(alice_store.next_change, 1, "the change took change key 0");

    // The node accepts it at height 7.
    record_broadcast(
        &mut alice_store,
        &proved,
        &Broadcast {
            hash: "AB".into(),
            height: 7,
        },
    );
    assert_eq!(alice_store.balance().spendable, plan.change);

    // Height 7 as both wallets download it.
    let block7 = block(7, compact_tx(&proved.tx));
    let got = scan::scan(&bob, &mut bob_store, std::slice::from_ref(&block7), 8).unwrap();
    assert_eq!(got.received, vec![(7, 1_500_000)]);
    assert_eq!(bob_store.balance().spendable, 1_500_000);
    assert!(matches!(
        bob_store.history()[0],
        HistoryEntry::Received {
            amount: 1_500_000,
            height: 7,
            ..
        }
    ));

    // Alice's own scan of the same block changes nothing: spend and change are already recorded.
    let before = alice_store.clone();
    let got = scan::scan(&alice, &mut alice_store, &[block7], 8).unwrap();
    assert!(got.received.is_empty() && got.spent == 0);
    assert_eq!(alice_store.coins, before.coins);
    assert!(matches!(
        alice_store.history()[0],
        HistoryEntry::Sent {
            amount: 1_500_000,
            height: 7,
            ..
        }
    ));
}

#[test]
fn a_restored_wallet_finds_change_and_the_spend_from_the_chain_alone() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let bob = Keys::from_mnemonic(BOB, "").unwrap();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let (funded, shield) = funding(&alice.address(), 3 * ATOMIC);
    let block3 = block(3, vec![shield]);
    scan::scan(&alice, &mut store, std::slice::from_ref(&block3), 3).unwrap();
    let plan = plan_transfer(&store, &bob.address(), ATOMIC).unwrap();
    let proved = prove_transfer(&alice, &mut store, &plan, &pool(&[funded]), CHAIN_ID).unwrap();

    // The phrase alone, on another device, after the transfer was mined: no record_broadcast.
    let mut restored = CoinStore::new(&status(), CHAIN_ID);
    let out = scan::scan(
        &alice,
        &mut restored,
        &[block3, block(9, compact_tx(&proved.tx))],
        9,
    )
    .unwrap();
    assert_eq!(out.received, vec![(3, 3 * ATOMIC), (9, 2 * ATOMIC - FEE)]);
    assert_eq!(out.spent, 1);
    assert_eq!(restored.balance().spendable, 2 * ATOMIC - FEE);
    assert_eq!(restored.next_change, 1);
}

#[test]
fn a_proof_for_another_chain_id_is_refused_by_the_check() {
    // The chain id is a public input of the proof: a transfer proved for one chain must not
    // verify under another. The crate proves under the id it is given and verifies under the same,
    // so verify the bytes under a different id here.
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let (funded, shield) = funding(&alice.address(), 2 * ATOMIC);
    scan::scan(&alice, &mut store, &[block(3, vec![shield])], 3).unwrap();
    let plan = plan_transfer(&store, &alice.address(), ATOMIC).unwrap();
    let proved = prove_transfer(&alice, &mut store, &plan, &pool(&[funded]), CHAIN_ID).unwrap();
    let stx = zcrypt_core::shield_tx::from_bytes(&proved.tx[1 + 8 + zcrypt_shield::BLIND_BYTES..])
        .unwrap();
    assert!(zcrypt_core::shield_tx::verify(CHAIN_ID.as_bytes(), &stx).is_ok());
    assert!(zcrypt_core::shield_tx::verify(b"zcrypt-1", &stx).is_err());
}

#[test]
fn a_coin_missing_from_the_tree_is_not_spent() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let (_, shield) = funding(&alice.address(), 2 * ATOMIC);
    scan::scan(&alice, &mut store, &[block(3, vec![shield])], 3).unwrap();
    let plan = plan_transfer(&store, &alice.address(), ATOMIC).unwrap();
    let err = prove_transfer(&alice, &mut store, &plan, &pool(&[]), CHAIN_ID).unwrap_err();
    assert!(matches!(err, Error::CoinNotOnChain), "{err}");
    assert_eq!(err.kind(), "coin-not-on-chain");
}

#[test]
fn coins_selection_refuses_what_the_chain_would() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let to = Keys::from_mnemonic(BOB, "").unwrap().address();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let shields = [ATOMIC, ATOMIC, ATOMIC]
        .iter()
        .map(|v| funding(&alice.address(), *v).1)
        .collect();
    scan::scan(&alice, &mut store, &[block(3, shields)], 3).unwrap();
    assert_eq!(store.balance().coins, 3);

    assert!(matches!(
        plan_transfer(&store, &to, 0),
        Err(Error::ZeroAmount)
    ));
    // Exactly one coin covers 0.99 + fee.
    assert_eq!(
        plan_transfer(&store, &to, ATOMIC - FEE)
            .unwrap()
            .inputs
            .len(),
        1
    );
    // Two coins cover 1.5 + fee.
    assert_eq!(
        plan_transfer(&store, &to, 1_500_000).unwrap().inputs.len(),
        2
    );
    // 2.5 needs all three coins; a spend takes two.
    let err = plan_transfer(&store, &to, 2_500_000).unwrap_err();
    assert!(
        matches!(err, Error::NeedsConsolidation { consolidate } if consolidate == 2 * ATOMIC - FEE),
        "{err}"
    );
    assert_eq!(err.kind(), "needs-consolidation");
    // 3 + fee is more than there is.
    let err = plan_transfer(&store, &to, 3 * ATOMIC).unwrap_err();
    assert!(
        matches!(err, Error::InsufficientFunds { available, needed } if available == 3 * ATOMIC && needed == 3 * ATOMIC + FEE)
    );
    assert!(matches!(
        plan_transfer(&store, "zc1nope", ATOMIC),
        Err(Error::Address(_))
    ));
    assert_eq!(plan_transfer(&store, &to, 0).unwrap_err().kind(), "amount");
    assert_eq!(
        plan_transfer(&store, &to, 3 * ATOMIC).unwrap_err().kind(),
        "insufficient-funds"
    );
    assert_eq!(
        plan_transfer(&store, "zc1nope", ATOMIC).unwrap_err().kind(),
        "address"
    );
}

#[test]
fn a_note_that_lies_about_its_commitment_is_ignored() {
    // A sender can encrypt any note to our key; only the commitment is what the proof made.
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let (_, honest) = funding(&alice.address(), ATOMIC);
    let (_, big) = funding(&alice.address(), 1_000 * ATOMIC);
    let forged = zcrypt_wallet_core::scan::CompactShield {
        notes: big.notes,
        ..honest
    };
    let out = scan::scan(&alice, &mut store, &[block(3, vec![forged])], 3).unwrap();
    assert!(out.received.is_empty());
    assert_eq!(store.balance().spendable, 0);
}

#[test]
fn the_store_round_trips_and_refuses_another_chain() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let (_, shield) = funding(&alice.address(), ATOMIC);
    scan::scan(&alice, &mut store, &[block(3, vec![shield])], 3).unwrap();
    let back = CoinStore::from_bytes(&store.to_bytes()).unwrap();
    assert_eq!(back, store);
    assert!(store.check_node(&status(), CHAIN_ID).is_ok());
    assert!(matches!(
        store.check_node(&status(), "zcrypt-1"),
        Err(Error::ChainMismatch { .. })
    ));
    assert_eq!(
        store.check_node(&status(), "zcrypt-1").unwrap_err().kind(),
        "chain-mismatch"
    );
    let mut regenesis = status();
    regenesis.genesis_hash = "BB".repeat(32);
    assert!(matches!(
        store.check_node(&regenesis, CHAIN_ID),
        Err(Error::ChainMismatch { .. })
    ));

    let mut v = serde_json::to_value(&store).unwrap();
    v["version"] = 99.into();
    let err = CoinStore::from_bytes(v.to_string().as_bytes()).unwrap_err();
    assert!(matches!(err, Error::StoreVersion(99, 1)));
    // No secret in the debug form.
    assert!(!format!("{:?}", store.coins[0]).contains(&store.coins[0].blind[0].to_string()));
}
