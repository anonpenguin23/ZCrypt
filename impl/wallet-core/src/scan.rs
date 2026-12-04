//! Finding the account's coins: compact transactions and the trial-decrypting scanner.
//!
//! A ZCrypt transaction carries one or more shield spends, each with its nullifiers, its output
//! commitments, one ML-KEM encrypted note per output and a ~2.1 MB proof. The scanner needs all
//! of it but the proof, so a block's transactions are first cut down to [`CompactShield`]s
//! ([`compact_tx`]): about 4.5 KB per spend. A wallet cuts them from the full transactions it
//! downloads with `tx_search`; [`CompactBlock`] is the JSON shape of the result, and the shape a
//! proof-free sync endpoint could serve directly.
//!
//! The scanner then opens every note with the account's keys (the receive key and the change
//! sub-keys, gap-walked like an HD wallet) and checks that what a note claims is exactly the
//! output commitment it sits beside: a note is the sender's word, the commitment is what the
//! proof made. Own spends are found by nullifier, never by asking the node.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use zcrypt_core::htlc_shield::CoinOpening;
use zcrypt_core::kem;
use zcrypt_core::keys::Account;
use zcrypt_core::shield_tx::{self, ShieldTx};
use zcrypt_shield::{Commitment, BLIND_BYTES};

use crate::keys::Keys;
use crate::store::{CoinRecord, CoinStore, Owner};
use crate::Error;

/// Change sub-keys tried past the highest one in use (an HD gap limit).
pub const CHANGE_GAP: u32 = 20;

/// The proof-free part of one shield spend.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactShield {
    /// Registry keys of the spend's nullifiers (32 bytes each, hex).
    #[serde(with = "hex_list")]
    pub nullifiers: Vec<Vec<u8>>,
    /// Output commitments (64 bytes each, hex), in output order.
    #[serde(with = "hex_list")]
    pub commitments: Vec<Vec<u8>>,
    /// Encrypted notes (base64), one per output, in output order.
    #[serde(with = "b64_list")]
    pub notes: Vec<Vec<u8>>,
}

/// The compact spends of one block, in block order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompactBlock {
    pub height: u64,
    pub shields: Vec<CompactShield>,
}

/// What one scan found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct ScanOutcome {
    /// New coins (payments and change), as `(height, value)`.
    pub received: Vec<(u64, u64)>,
    /// Own coins newly seen spent.
    pub spent: usize,
    /// The store's height after the scan.
    pub height: u64,
}

/// The compact spends inside one raw consensus transaction (any tag that carries a shield spend:
/// transfers, gas notes, stake pledges, escrow locks). Other transactions give none.
pub fn compact_tx(raw: &[u8]) -> Vec<CompactShield> {
    shield_txs(raw).iter().map(compact).collect()
}

/// Group `tx_search` rows into compact blocks, ascending. A row whose transaction failed at
/// delivery (`code` not 0) adds nothing to its block.
pub fn compact_blocks(txs: &[crate::node::IndexedTx]) -> Vec<CompactBlock> {
    let mut rows: Vec<&crate::node::IndexedTx> = txs.iter().collect();
    rows.sort_by_key(|t| (t.height, t.index));
    let mut out: Vec<CompactBlock> = Vec::new();
    for t in rows {
        // A transaction that failed at delivery adds no spends or outputs, but its block is kept.
        let shields = t.shields();
        match out.last_mut() {
            Some(b) if b.height == t.height => b.shields.extend(shields),
            _ => out.push(CompactBlock {
                height: t.height,
                shields,
            }),
        }
    }
    out
}

/// Scan `blocks` (ascending, every block after the store's height up to `covered_to` that has
/// transactions) into the store, then move the store's height to `covered_to`.
pub fn scan(
    keys: &Keys,
    store: &mut CoinStore,
    blocks: &[CompactBlock],
    covered_to: u64,
) -> Result<ScanOutcome, Error> {
    store.check_account(keys)?;
    let mut outcome = ScanOutcome::default();
    // Widen the change window until a pass finds no key past it: a coin on change key i can only
    // be found once keys up to i are tried, and the pass that finds it re-reads the same blocks.
    loop {
        let window = store.next_change.saturating_add(CHANGE_GAP);
        let change: Vec<(Owner, Account)> = (0..window)
            .map(|i| (Owner::Change(i), keys.change(i)))
            .collect();
        let accounts: Vec<(Owner, &Account)> = std::iter::once((Owner::Receive, keys.master()))
            .chain(change.iter().map(|(o, a)| (*o, a)))
            .collect();
        let pass = scan_pass(&accounts, store, blocks);
        outcome.received.extend(pass.received);
        outcome.spent += pass.spent;
        if store.next_change.saturating_add(CHANGE_GAP) <= window {
            break;
        }
    }
    if covered_to > store.scan_height {
        store.scan_height = covered_to;
    }
    outcome.height = store.scan_height;
    Ok(outcome)
}

struct PassOut {
    received: Vec<(u64, u64)>,
    spent: usize,
}

fn scan_pass(
    accounts: &[(Owner, &Account)],
    store: &mut CoinStore,
    blocks: &[CompactBlock],
) -> PassOut {
    let mut out = PassOut {
        received: Vec::new(),
        spent: 0,
    };
    let mut by_nf: HashMap<String, usize> = store
        .coins
        .iter()
        .enumerate()
        .map(|(i, c)| (c.nullifier_key.clone(), i))
        .collect();
    for block in blocks {
        for shield in &block.shields {
            for (note, commitment) in shield.notes.iter().zip(&shield.commitments) {
                let Some(ct) = kem::ciphertext_from_bytes(note) else {
                    continue;
                };
                for (owner, acc) in accounts {
                    let Some(coin) = acc.receive(&ct) else {
                        continue;
                    };
                    // The note decrypted, so it was meant for us; it counts only if it opens the
                    // commitment beside it.
                    if crate::node::leaf_to_bytes(&coin.commitment()).as_slice()
                        != commitment.as_slice()
                    {
                        break;
                    }
                    let record = CoinRecord::new(&coin, *owner, block.height);
                    if store
                        .coins
                        .iter()
                        .all(|c| c.commitment != record.commitment)
                    {
                        if let Owner::Change(i) = owner {
                            store.next_change = store.next_change.max(i + 1);
                        }
                        store.record_received(&record);
                        by_nf.insert(record.nullifier_key.clone(), store.coins.len());
                        out.received.push((block.height, record.value));
                        store.coins.push(record);
                    }
                    break;
                }
            }
            for nf in &shield.nullifiers {
                if let Some(&i) = by_nf.get(&hex::encode(nf)) {
                    if store.coins[i].mark_spent(block.height) {
                        out.spent += 1;
                    }
                }
            }
        }
    }
    out
}

fn compact(stx: &ShieldTx) -> CompactShield {
    CompactShield {
        nullifiers: stx
            .inputs
            .iter()
            .map(|i| shield_tx::nf_registry_key(&i.nullifier).to_vec())
            .collect(),
        commitments: stx
            .output_commitments
            .iter()
            .map(|c| crate::node::leaf_to_bytes(c).to_vec())
            .collect(),
        notes: stx.enc_notes.clone(),
    }
}

// Transaction framing: the node parses each tag's layout (impl/abci-node/src/main.rs), and the
// wallet finds the shield spends the same way (`shield_txs_in_tx`, wallet/src-tauri).

/// Every shield spend embedded in a raw consensus transaction.
pub(crate) fn shield_txs(tx: &[u8]) -> Vec<ShieldTx> {
    let Some((&tag, body)) = tx.split_first() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match tag {
        // gas_blind(64) ‖ gas_len(4) ‖ gas_tx ‖ main_tx
        0x55 => {
            if let Some((gas, rest)) = gas_prefix(body) {
                if let Some(main) = shield_tx::from_bytes(rest) {
                    out.push(gas);
                    out.push(main);
                }
            }
        }
        // native ZCRYPT transfer: burn_value(8) ‖ burn_blind(64) ‖ shield
        0x6A => push_at(body, 8 + BLIND_BYTES, &mut out),
        // native swap lock: header(248) ‖ sponsor_ref(32) ‖ claim opening ‖ refund opening ‖ shield
        0x6B => push_after_two_openings(body, 248 + 32, &mut out),
        // REGISTER / HTLC_OPEN: a gas prefix (its change note may be ours), then the payload
        0x59 | 0x5A => {
            if let Some((gas, _)) = gas_prefix(body) {
                out.push(gas);
            }
        }
        // bond: pk(32) stake(8) reward(32) commission(2) nonce(8) sig(64) stake_blind(64) ‖ shield
        0x57 => push_at(body, 146 + BLIND_BYTES, &mut out),
        // burn lock: header(184) ‖ opening ‖ [gas prefix] ‖ shield
        0x5D => push_lock(body, 184, &mut out),
        // delegate: del_pk(32) target(20) stake(8) reward(32) sig(64) stake_blind(64) ‖ shield
        0x5F => push_at(body, 156 + BLIND_BYTES, &mut out),
        // swap lock: header(248) ‖ claim opening ‖ refund opening ‖ gas prefix ‖ shield
        0x62 => push_swap(body, &mut out),
        // BTC burn lock: btc key(33) ‖ header(184) ‖ opening ‖ [gas prefix] ‖ shield
        0x67 => push_lock(body, 33 + 184, &mut out),
        _ => {}
    }
    out
}

fn gas_prefix(b: &[u8]) -> Option<(ShieldTx, &[u8])> {
    let len_end = BLIND_BYTES.checked_add(4)?;
    let len = u32::from_le_bytes(b.get(BLIND_BYTES..len_end)?.try_into().ok()?) as usize;
    let end = len_end.checked_add(len)?;
    let gas = shield_tx::from_bytes(b.get(len_end..end)?)?;
    Some((gas, &b[end..]))
}

fn push_at(body: &[u8], off: usize, out: &mut Vec<ShieldTx>) {
    if let Some(stx) = body
        .get(off..)
        .filter(|r| !r.is_empty())
        .and_then(shield_tx::from_bytes)
    {
        out.push(stx);
    }
}

fn push_lock(body: &[u8], off: usize, out: &mut Vec<ShieldTx>) {
    let Some(rest) = body.get(off..).filter(|r| !r.is_empty()) else {
        return;
    };
    let at = CoinOpening::decode(rest).map_or(off, |(_, n)| off + n);
    let Some(rest) = body.get(at..).filter(|r| !r.is_empty()) else {
        return;
    };
    if let Some((gas, main)) = gas_prefix(rest) {
        if let Some(stx) = shield_tx::from_bytes(main) {
            out.push(gas);
            out.push(stx);
            return;
        }
    }
    if let Some(stx) = shield_tx::from_bytes(rest) {
        out.push(stx);
    }
}

fn push_after_two_openings(body: &[u8], off: usize, out: &mut Vec<ShieldTx>) {
    let Some((_, n1)) = body.get(off..).and_then(CoinOpening::decode) else {
        return;
    };
    let Some((_, n2)) = body.get(off + n1..).and_then(CoinOpening::decode) else {
        return;
    };
    push_at(body, off + n1 + n2, out);
}

fn push_swap(body: &[u8], out: &mut Vec<ShieldTx>) {
    const HEADER: usize = 248;
    let Some(after) = body.get(HEADER..).filter(|r| !r.is_empty()) else {
        return;
    };
    let rest = match CoinOpening::decode(after) {
        Some((_, n1)) => match after.get(n1..).and_then(CoinOpening::decode) {
            Some((_, n2)) => &after[n1 + n2..],
            None => return,
        },
        None => after,
    };
    if let Some((gas, main)) = gas_prefix(rest) {
        out.push(gas);
        if let Some(stx) = shield_tx::from_bytes(main) {
            out.push(stx);
        }
    }
}

/// Commitment of a 64-byte leaf, for callers holding [`CompactShield::commitments`].
pub fn commitment_from_bytes(b: &[u8]) -> Option<Commitment> {
    (b.len() == crate::node::LEAF_BYTES).then(|| crate::node::leaf_from_bytes(b))
}

mod hex_list {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(hex::encode))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| hex::decode(s).map_err(serde::de::Error::custom))
            .collect()
    }
}

mod b64_list {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    const B64: base64::engine::general_purpose::GeneralPurpose =
        base64::engine::general_purpose::STANDARD;

    pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(v.iter().map(|b| B64.encode(b)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
        Vec::<String>::deserialize(d)?
            .iter()
            .map(|s| B64.decode(s).map_err(serde::de::Error::custom))
            .collect()
    }
}
