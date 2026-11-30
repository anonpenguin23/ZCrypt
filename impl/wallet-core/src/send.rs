//! A private ZCRYPT transfer: plan, prove, check, and record once the node accepted it.
//!
//! The wire form is the native transfer, tag `0x6A`: `0x6A ‖ burn value(8) ‖ burn blind(64)
//! ‖ shield spend`. One STARK proof (~2.1 MB) spends one or two of the account's coins into three
//! outputs: the revealed 0.01 ZCRYPT burn (the fee), the payment, and the change to a fresh change
//! sub-key. Nothing readable about the payment reaches the chain, so approval is of the
//! [`TransferPlan`], and [`prove_transfer`] releases bytes only after checking that the proof's
//! outputs are exactly that plan and that the proof verifies under the node's chain id.
//!
//! Proving takes seconds (1 to 12 on a desktop core; the proof-of-work grinding makes it
//! vary) and about 35 MB: run it off any UI thread.

use serde::Serialize;
use zcrypt_core::htlc_shield::BURN_PK;
use zcrypt_core::kem;
use zcrypt_core::keys::{self as zkeys, Coin};
use zcrypt_core::shield_tx::{self, ShieldTx, Spend};
use zcrypt_shield::tree::CommitmentTree;
use zcrypt_shield::{
    commit_asset, Blind, Commitment, OutCoin, ASSET_ZCRYPT, BLIND_BYTES, MAX_COIN_VALUE, N_IN,
};

use crate::address::{self, AddressInfo};
use crate::amount::FEE;
use crate::keys::Keys;
use crate::node::Broadcast;
use crate::store::{CoinRecord, CoinStore, HistoryEntry, Owner};
use crate::Error;

/// Tag byte of a native ZCRYPT transfer.
pub const ZCRYPT_TRANSFER_TAG: u8 = 0x6A;

/// What the person approves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TransferPlan {
    pub to: AddressInfo,
    /// Atomic units the recipient receives.
    pub amount: u64,
    /// Atomic units burned as the fee (0.01 ZCRYPT).
    pub fee: u64,
    /// Atomic units that come back to a change sub-key.
    pub change: u64,
    /// Commitments of the coins spent (one or two).
    pub inputs: Vec<String>,
}

/// A proved, checked transfer, ready to broadcast.
#[derive(Clone, Debug)]
pub struct ProvedTransfer {
    pub plan: TransferPlan,
    /// The consensus transaction bytes (`0x6A …`), about 2.1 MB.
    pub tx: Vec<u8>,
    /// The change coin, recorded once the node accepts the transfer.
    change: Option<CoinRecord>,
    /// The payment, when it goes to this account's own receive address (merging coins, or a
    /// transfer to oneself): recorded with the change, so the balance drops by the fee alone.
    own_payment: Option<CoinRecord>,
}

/// Picks the coins for sending `amount` to `to` (largest first, at most two). Refuses what the
/// chain would refuse: a zero amount, a coin above the circuit's limit, a balance that does not
/// cover amount plus fee, and a balance spread over more coins than one spend takes.
pub fn plan_transfer(store: &CoinStore, to: &str, amount: u64) -> Result<TransferPlan, Error> {
    let to = address::describe(to)?;
    if amount == 0 {
        return Err(Error::ZeroAmount);
    }
    if amount > MAX_COIN_VALUE {
        return Err(Error::AmountTooLarge(amount));
    }
    let need = amount + FEE;
    let mut coins: Vec<&CoinRecord> = store
        .unspent_zcrypt()
        .filter(|c| c.value <= MAX_COIN_VALUE)
        .collect();
    coins.sort_by(|a, b| {
        b.value
            .cmp(&a.value)
            .then_with(|| a.commitment.cmp(&b.commitment))
    });
    let total: u64 = coins.iter().map(|c| c.value).sum();
    if total < need {
        return Err(Error::InsufficientFunds {
            available: total,
            needed: need,
        });
    }
    let mut chosen = Vec::with_capacity(N_IN);
    let mut sum = 0u64;
    for c in coins.iter().take(N_IN) {
        chosen.push(*c);
        sum += c.value;
        if sum >= need {
            break;
        }
    }
    if sum < need {
        let top: u64 = coins.iter().take(N_IN).map(|c| c.value).sum();
        return match top.checked_sub(FEE).filter(|v| *v > 0) {
            Some(consolidate) => Err(Error::NeedsConsolidation { consolidate }),
            None => Err(Error::InsufficientFunds {
                available: total,
                needed: need,
            }),
        };
    }
    let change = sum - need;
    if change > MAX_COIN_VALUE {
        return Err(Error::AmountTooLarge(change));
    }
    Ok(TransferPlan {
        to,
        amount,
        fee: FEE,
        change,
        inputs: chosen.iter().map(|c| c.commitment.clone()).collect(),
    })
}

/// Proves `plan` against the commitment tree `leaves` (every leaf, in node order) under the node's
/// `chain_id`, then checks the result before returning it. Takes the next change sub-key, so the
/// caller persists the store afterwards whether or not the broadcast succeeds.
pub fn prove_transfer(
    keys: &Keys,
    store: &mut CoinStore,
    plan: &TransferPlan,
    leaves: &[Commitment],
    chain_id: &str,
) -> Result<ProvedTransfer, Error> {
    store.check_account(keys)?;
    let to = address::parse(&plan.to.address)?;
    let inputs: Vec<Coin> = plan
        .inputs
        .iter()
        .map(|com| {
            let rec = store
                .coins
                .iter()
                .find(|c| &c.commitment == com && !c.is_spent())
                .ok_or(Error::CoinNotOnChain)?;
            rec.coin(keys)
        })
        .collect::<Result<_, _>>()?;
    let sum: u64 = inputs.iter().map(|c| c.value).sum();
    if sum != plan.amount + plan.fee + plan.change {
        return Err(Error::BindCheck(
            "the plan's amounts do not add up to its inputs".into(),
        ));
    }

    let tree =
        CommitmentTree::restore(leaves.to_vec()).map_err(|e| Error::Tree(format!("{e:?}")))?;
    let spends = inputs
        .iter()
        .map(|coin| {
            let com = coin.commitment();
            let idx = leaves
                .iter()
                .position(|l| *l == com)
                .ok_or(Error::CoinNotOnChain)?;
            let (path_siblings, path_dirs) = tree.path(idx).ok_or(Error::CoinNotOnChain)?;
            Ok(Spend {
                value: coin.value,
                blind: coin.blind,
                spend_secret: coin.spend_secret,
                asset_id: ASSET_ZCRYPT,
                path_siblings,
                path_dirs,
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;

    let change_index = store.next_change;
    store.next_change += 1;
    let change_acct = keys.change(change_index);
    let change_addr = change_acct.stealth_address();

    let burn_blind = zkeys::random_blind();
    let pay_blind = zkeys::random_blind();
    let change_blind = zkeys::random_blind();
    let outputs: [OutCoin; 3] = [
        (plan.fee, burn_blind, BURN_PK, ASSET_ZCRYPT),
        zkeys::out_coin(&to, plan.amount, pay_blind),
        zkeys::out_coin(&change_addr, plan.change, change_blind),
    ];
    let notes = vec![
        zkeys::cover_note_bytes(),
        kem::ciphertext_to_bytes(&zkeys::encrypt_note(&to, plan.amount, pay_blind)),
        kem::ciphertext_to_bytes(&zkeys::encrypt_note(
            &change_addr,
            plan.change,
            change_blind,
        )),
    ];
    let stx =
        shield_tx::build(chain_id.as_bytes(), &spends, &outputs, 0, notes).ok_or(Error::Prove)?;

    bind_check(chain_id, &stx, plan, &outputs, &inputs)?;
    let tx = encode(plan.fee, &burn_blind, &stx);
    if parse(&tx).map(|(v, b, s)| (v, b, shield_tx::to_bytes(&s)))
        != Some((plan.fee, burn_blind, shield_tx::to_bytes(&stx)))
    {
        return Err(Error::BindCheck(
            "the encoded transfer does not read back".into(),
        ));
    }

    let change = (plan.change > 0).then(|| {
        CoinRecord::new(
            &change_acct.own_coin(plan.change, change_blind),
            Owner::Change(change_index),
            0,
        )
    });
    let own_payment = if plan.to.address == keys.address() {
        let coin = keys.master().own_coin(plan.amount, pay_blind);
        if coin.commitment() != output_commitment(&outputs[1]) {
            return Err(Error::BindCheck(
                "the payment to this account does not open under its keys".into(),
            ));
        }
        Some(CoinRecord::new(&coin, Owner::Receive, 0))
    } else {
        None
    };
    Ok(ProvedTransfer {
        plan: plan.clone(),
        tx,
        change,
        own_payment,
    })
}

/// Records an accepted transfer: its inputs spent and its change coin owned (and the payment, when
/// it is to this account), at the block height the node gave. Later scans see the same block and
/// change nothing.
pub fn record_broadcast(store: &mut CoinStore, proved: &ProvedTransfer, accepted: &Broadcast) {
    for com in &proved.plan.inputs {
        if let Some(c) = store.coins.iter_mut().find(|c| &c.commitment == com) {
            c.mark_spent(accepted.height);
        }
    }
    for own in proved.change.iter().chain(&proved.own_payment) {
        if store.coins.iter().all(|c| c.commitment != own.commitment) {
            store.coins.push(CoinRecord {
                height: accepted.height,
                ..own.clone()
            });
        }
    }
    store.history.push(HistoryEntry::Sent {
        height: accepted.height,
        amount: proved.plan.amount,
        fee: proved.plan.fee,
        to: proved.plan.to.short.clone(),
        fingerprint: proved.plan.to.fingerprint.clone(),
        hash: accepted.hash.clone(),
    });
}

/// The proof's outputs must be exactly the plan: burn first (the node's 0x6A rule), then the
/// payment to the recipient's key, then the change to ours; the spent nullifiers must be the
/// inputs'; and the proof must verify under the chain id the node binds.
fn bind_check(
    chain_id: &str,
    stx: &ShieldTx,
    plan: &TransferPlan,
    outputs: &[OutCoin; 3],
    inputs: &[Coin],
) -> Result<(), Error> {
    if stx.fee != 0 {
        return Err(Error::BindCheck("the in-proof fee must be 0".into()));
    }
    let expected: Vec<Commitment> = outputs.iter().map(output_commitment).collect();
    if stx.output_commitments != expected {
        return Err(Error::BindCheck(
            "the proof's outputs are not the approved burn, payment and change".into(),
        ));
    }
    if outputs[0].0 != plan.fee || outputs[1].0 != plan.amount || outputs[2].0 != plan.change {
        return Err(Error::BindCheck(
            "an output value differs from the plan".into(),
        ));
    }
    for coin in inputs {
        if !stx.inputs.iter().any(|i| i.nullifier == coin.nullifier()) {
            return Err(Error::BindCheck("an input's nullifier is missing".into()));
        }
    }
    shield_tx::verify(chain_id.as_bytes(), stx).map_err(Error::BindCheck)?;
    Ok(())
}

fn output_commitment((value, blind, pk, asset): &OutCoin) -> Commitment {
    commit_asset(*value, blind, pk, *asset)
}

fn encode(burn: u64, burn_blind: &Blind, stx: &ShieldTx) -> Vec<u8> {
    let body = shield_tx::to_bytes(stx);
    let mut t = Vec::with_capacity(1 + 8 + BLIND_BYTES + body.len());
    t.push(ZCRYPT_TRANSFER_TAG);
    t.extend_from_slice(&burn.to_le_bytes());
    for limb in burn_blind {
        t.extend_from_slice(&limb.to_le_bytes());
    }
    t.extend_from_slice(&body);
    t
}

fn parse(tx: &[u8]) -> Option<(u64, Blind, ShieldTx)> {
    let (&tag, b) = tx.split_first()?;
    if tag != ZCRYPT_TRANSFER_TAG || b.len() < 8 + BLIND_BYTES {
        return None;
    }
    let burn = u64::from_le_bytes(b[0..8].try_into().ok()?);
    let blind: Blind = core::array::from_fn(|i| {
        u64::from_le_bytes(b[8 + i * 8..16 + i * 8].try_into().unwrap_or_default())
    });
    Some((burn, blind, shield_tx::from_bytes(&b[8 + BLIND_BYTES..])?))
}
