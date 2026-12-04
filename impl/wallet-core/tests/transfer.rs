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

#[test]
fn a_transfer_to_the_own_address_costs_the_fee_alone() {
    // ZCRYPT sent to the wallet's own address: the balance drops by the fee the moment the node
    // accepts it, and the scan of that block adds nothing (no second coin, no second line).
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let mut store = CoinStore::new(&status(), CHAIN_ID);
    let (funded, shield) = funding(&alice.address(), 5 * ATOMIC);
    scan::scan(&alice, &mut store, &[block(3, vec![shield])], 4).unwrap();

    let plan = plan_transfer(&store, &alice.address(), ATOMIC).unwrap();
    let proved = prove_transfer(&alice, &mut store, &plan, &pool(&[funded]), CHAIN_ID).unwrap();
    record_broadcast(
        &mut store,
        &proved,
        &Broadcast {
            hash: "AB".into(),
            height: 7,
        },
    );
    assert_eq!(store.balance().spendable, 5 * ATOMIC - FEE);
    assert_eq!(store.balance().coins, 2, "the payment and the change");
    assert!(matches!(
        store.history()[0],
        HistoryEntry::Sent {
            amount: ATOMIC,
            fee: FEE,
            height: 7,
            ..
        }
    ));

    let before = store.clone();
    let out = scan::scan(&alice, &mut store, &[block(7, compact_tx(&proved.tx))], 8).unwrap();
    assert!(out.received.is_empty() && out.spent == 0, "{out:?}");
    assert_eq!(store.coins, before.coins);
    assert_eq!(store.history, before.history);

    // The payment is spendable: it is the receive key's coin, as the scan would have found it.
    let next = plan_transfer(&store, &alice.address(), 4 * ATOMIC).unwrap();
    assert_eq!(next.inputs.len(), 2);
}

#[test]
fn a_new_store_starts_at_its_birthday() {
    use zcrypt_wallet_core::store::{
        birthday_height, Birthday, BIRTH_MARGIN_BLOCKS, MAX_BLOCKS_PER_DAY,
    };
    let tip = 2_453_060;
    assert_eq!(
        birthday_height(Birthday::Now, tip),
        tip - BIRTH_MARGIN_BLOCKS
    );
    assert_eq!(
        birthday_height(Birthday::DaysAgo(7), tip),
        tip - 7 * MAX_BLOCKS_PER_DAY - BIRTH_MARGIN_BLOCKS
    );
    assert_eq!(
        birthday_height(Birthday::DaysAgo(365), tip),
        1,
        "never below the first block"
    );
    assert_eq!(birthday_height(Birthday::Genesis, tip), 1);
    assert_eq!(birthday_height(Birthday::Now, 3), 1);
    assert_eq!(Birthday::parse("now").unwrap(), Birthday::Now);
    assert_eq!(Birthday::parse("days:30").unwrap(), Birthday::DaysAgo(30));
    assert_eq!(Birthday::parse("genesis").unwrap(), Birthday::Genesis);
    assert!(Birthday::parse("days:").is_err() && Birthday::parse("soon").is_err());

    let store = CoinStore::starting_at(&status(), CHAIN_ID, 1_000);
    assert_eq!((store.birthday, store.scan_height), (1_000, 999));
    assert_eq!(
        CoinStore::new(&status(), CHAIN_ID).scan_height,
        0,
        "new() still scans from genesis"
    );

    // A store written before birthdays existed reads back as one that scanned from genesis.
    let mut old = serde_json::to_value(CoinStore::new(&status(), CHAIN_ID)).unwrap();
    old.as_object_mut().unwrap().remove("birthday");
    assert_eq!(
        CoinStore::from_bytes(old.to_string().as_bytes())
            .unwrap()
            .birthday,
        0
    );
}

#[test]
fn a_restart_scans_again_from_another_block_and_keeps_change_keys_and_sends() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let bob = Keys::from_mnemonic(BOB, "").unwrap();
    let mut store = CoinStore::starting_at(&status(), CHAIN_ID, 100);
    let (funded, shield) = funding(&alice.address(), 3 * ATOMIC);
    let paid = block(120, vec![shield]);
    scan::scan(&alice, &mut store, std::slice::from_ref(&paid), 130).unwrap();
    let plan = plan_transfer(&store, &bob.address(), ATOMIC).unwrap();
    let proved = prove_transfer(&alice, &mut store, &plan, &pool(&[funded]), CHAIN_ID).unwrap();
    record_broadcast(
        &mut store,
        &proved,
        &Broadcast {
            hash: "CD".into(),
            height: 140,
        },
    );
    let sent = block(140, compact_tx(&proved.tx));
    scan::scan(&alice, &mut store, std::slice::from_ref(&sent), 150).unwrap();

    // Again from block 50: the coins come back from the chain alone, the send stays listed, and
    // the next change key is still the one after those used.
    let mut again = store.restarted_at(50).unwrap();
    assert_eq!(
        (again.birthday, again.scan_height, again.next_change),
        (50, 49, store.next_change)
    );
    assert!(again.coins.is_empty());
    assert_eq!(
        again.history.len(),
        1,
        "only the send: the receipt comes back with the scan"
    );
    scan::scan(&alice, &mut again, &[paid.clone(), sent.clone()], 150).unwrap();
    assert_eq!(again.balance(), store.balance());
    assert_eq!(again.history.len(), 2);

    // After the first block that holds a coin (30 days, then 1 day): it would drop the coin of
    // block 120, so it is refused, and the store is unchanged. Block 120 itself finds it again.
    let before = again.clone();
    assert_eq!(again.first_found(), Some(120));
    for later in [121, 130, 145] {
        let err = again.restarted_at(later).unwrap_err();
        assert!(
            matches!(err, Error::RestartLater { found: 120, asked } if asked == later),
            "{err}"
        );
        assert_eq!(err.kind(), "restart-later");
    }
    assert_eq!(again, before);
    let mut from_coin = again.restarted_at(120).unwrap();
    scan::scan(&alice, &mut from_coin, &[paid.clone(), sent.clone()], 150).unwrap();
    assert_eq!(
        (from_coin.balance(), from_coin.history.len()),
        (store.balance(), 2)
    );

    // From the first block: until the scan again reaches block 120, the store holds only the
    // send, yet a later start (a day, a week) would still drop the coin of block 120 and the
    // change of block 140. The floor of what it knew refuses it, and lifts once the scan passes.
    let mut genesis = again.restarted_at(1).unwrap();
    assert_eq!(genesis.found_floor, Some(120));
    scan::scan(&alice, &mut genesis, &[], 100).unwrap();
    assert!(genesis.coins.is_empty());
    for later in [121, 141, 1_000] {
        let err = genesis.restarted_at(later).unwrap_err();
        assert!(
            matches!(err, Error::RestartLater { found: 120, .. }),
            "{err}"
        );
    }
    assert!(genesis
        .restart_offers(2_000_000)
        .iter()
        .all(|&(_, h)| h <= 120));
    scan::scan(&alice, &mut genesis, &[paid, sent], 150).unwrap();
    assert_eq!(
        genesis.first_found(),
        Some(120),
        "the coin itself, found again"
    );
    assert_eq!(genesis.balance(), store.balance());
    assert!(genesis.restarted_at(121).is_err());
}

#[test]
fn a_later_restart_keeps_the_question_about_earlier_blocks_and_an_earlier_one_answers_it() {
    let mut restored = CoinStore::starting_at(&status(), CHAIN_ID, 1_000);
    restored.earlier_unscanned = true;
    assert!(
        restored.restarted_at(2_000).unwrap().earlier_unscanned,
        "blocks before 1000 still unscanned"
    );
    assert!(!restored.restarted_at(500).unwrap().earlier_unscanned);
}

#[test]
fn a_store_may_start_later_when_it_found_nothing_before_and_the_offers_are_what_it_can_take() {
    use zcrypt_wallet_core::store::{Birthday, MAX_BLOCKS_PER_DAY};
    let tip = 2_453_060;
    let day = tip - MAX_BLOCKS_PER_DAY - 10;
    // A store made before birthdays, still scanning from genesis, that found nothing: skipping
    // ahead loses nothing it knows.
    let mut legacy = CoinStore::new(&status(), CHAIN_ID);
    legacy.birthday = 0;
    legacy.scan_height = 1_000_000;
    let skipped = legacy.restarted_at(day).unwrap();
    assert_eq!((skipped.birthday, skipped.scan_height), (day, day - 1));
    let offers: Vec<_> = legacy
        .restart_offers(tip)
        .into_iter()
        .map(|(b, _)| b)
        .collect();
    assert_eq!(
        offers,
        vec![Birthday::DaysAgo(1), Birthday::DaysAgo(7)],
        "a month back and genesis are block 1 on this chain, the store's own start"
    );

    // A store with a coin offers only what starts before it.
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let mut held = CoinStore::starting_at(&status(), CHAIN_ID, day);
    let (_, shield) = funding(&alice.address(), ATOMIC);
    scan::scan(&alice, &mut held, &[block(day + 5, vec![shield])], day + 10).unwrap();
    let offers: Vec<_> = held
        .restart_offers(tip)
        .into_iter()
        .map(|(b, h)| (b.text(), h))
        .collect();
    assert_eq!(
        offers,
        vec![
            ("days:7".to_string(), tip - 7 * MAX_BLOCKS_PER_DAY - 10),
            ("genesis".to_string(), 1),
        ],
        "a month back is the first block on this chain: offered as that"
    );
    assert!(
        held.restarted_at(day + 5).is_ok(),
        "the coin's own block finds it again"
    );
    assert!(held.restarted_at(day + 6).is_err());

    // A store whose only line is a send still knows of that block: its change came there and its
    // inputs before it. A later start is refused; one at or before the send is taken.
    let mut sent_only = CoinStore::new(&status(), CHAIN_ID);
    sent_only.scan_height = 1_000_000;
    sent_only.history.push(HistoryEntry::Sent {
        height: 500,
        amount: ATOMIC,
        fee: 1,
        to: "zc1…".into(),
        fingerprint: "f".into(),
        hash: "AB".into(),
    });
    assert_eq!(sent_only.first_found(), Some(500));
    assert!(sent_only.restart_offers(tip).is_empty());
    assert!(matches!(
        sent_only.restarted_at(day),
        Err(Error::RestartLater { found: 500, .. })
    ));
    let again = sent_only.restarted_at(500).unwrap();
    assert_eq!(again.history, sent_only.history);
}

#[test]
fn a_store_belongs_to_the_account_that_first_used_it() {
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let bob = Keys::from_mnemonic(BOB, "").unwrap();
    let (funded, shield) = funding(&alice.address(), 5 * ATOMIC);
    let blocks = [block(3, vec![shield])];

    let mut store = CoinStore::new(&status(), CHAIN_ID);
    assert_eq!(store.account, None);
    scan::scan(&alice, &mut store, &blocks, 3).unwrap();
    assert_eq!(store.account, Some(alice.address()));

    // Another phrase's keys neither scan into the store nor spend from it, and the store is untouched.
    let before = store.clone();
    let err = scan::scan(&bob, &mut store, &blocks, 4).unwrap_err();
    assert!(matches!(err, Error::AccountMismatch));
    assert_eq!(err.kind(), "account-mismatch");
    let plan = plan_transfer(&store, &alice.address(), ATOMIC).unwrap();
    let leaves = pool(&[funded]);
    assert!(matches!(
        prove_transfer(&bob, &mut store, &plan, &leaves, CHAIN_ID),
        Err(Error::AccountMismatch)
    ));
    assert_eq!(store, before);

    // The binding survives the file and a restart; the owner still scans into it.
    let mut reread = CoinStore::from_bytes(&store.to_bytes()).unwrap();
    assert_eq!(reread.account, Some(alice.address()));
    assert!(reread.restarted_at(1).unwrap().check_account(&bob).is_err());
    scan::scan(&alice, &mut reread, &blocks, 4).unwrap();

    // A store written before the binding existed is unbound and takes its first user.
    let mut old: serde_json::Value = serde_json::from_slice(&store.to_bytes()).unwrap();
    old.as_object_mut().unwrap().remove("account");
    let mut legacy = CoinStore::from_bytes(old.to_string().as_bytes()).unwrap();
    assert_eq!(legacy.account, None);
    // Other keys cannot claim it: its coins do not open under them, and it stays unbound.
    assert!(matches!(
        legacy.check_account(&bob),
        Err(Error::AccountMismatch)
    ));
    assert_eq!(legacy.account, None);
    legacy.check_account(&alice).unwrap();
    assert_eq!(legacy.account, Some(alice.address()));
}

/// CometBFT's `tx_search` returns every transaction of a block, those that failed at delivery
/// too. A spend that failed spent nothing and paid nobody.
#[test]
fn a_transaction_that_failed_at_delivery_is_not_scanned() {
    use base64::Engine;
    let alice = Keys::from_mnemonic(ALICE, "").unwrap();
    let bob = Keys::from_mnemonic(BOB, "").unwrap();
    let mut alice_store = CoinStore::new(&status(), CHAIN_ID);
    let mut bob_store = CoinStore::new(&status(), CHAIN_ID);
    let (funded, shield) = funding(&alice.address(), 5 * ATOMIC);
    scan::scan(&alice, &mut alice_store, &[block(3, vec![shield])], 4).unwrap();
    let plan = plan_transfer(&alice_store, &bob.address(), 1_500_000).unwrap();
    let proved =
        prove_transfer(&alice, &mut alice_store, &plan, &pool(&[funded]), CHAIN_ID).unwrap();

    let page = |code: u32| {
        let tx = base64::engine::general_purpose::STANDARD.encode(&proved.tx);
        let json = format!(
            r#"{{"result":{{"txs":[{{"height":"7","index":0,"tx":"{tx}","tx_result":{{"code":{code}}}}}],"total_count":"1"}}}}"#
        );
        zcrypt_wallet_core::node::parse_tx_search(&json).unwrap()
    };

    let failed = scan::compact_blocks(&page(11).txs);
    assert_eq!(failed.len(), 1, "the block is still reported");
    assert!(failed[0].shields.is_empty());
    let got = scan::scan(&bob, &mut bob_store, &failed, 8).unwrap();
    assert!(got.received.is_empty());
    assert_eq!(bob_store.balance().spendable, 0);
    let mut alice_again = alice_store.clone();
    let got = scan::scan(&alice, &mut alice_again, &failed, 8).unwrap();
    assert_eq!(got.spent, 0, "the input is still unspent");

    let landed = scan::compact_blocks(&page(0).txs);
    assert_eq!(landed[0].shields.len(), compact_tx(&proved.tx).len());
    let got = scan::scan(&bob, &mut bob_store, &landed, 8).unwrap();
    assert_eq!(got.received, vec![(7, 1_500_000)]);
}
