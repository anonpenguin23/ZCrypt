//! Fixtures: phrases, a node status, and a funding note that stands in for a faucet payment.

#![allow(dead_code)]

use zcrypt_core::kem;
use zcrypt_core::keys::Address;
use zcrypt_wallet_core::node::NodeStatus;
use zcrypt_wallet_core::scan::{CompactBlock, CompactShield};
use zcrypt_wallet_core::Commitment;

/// BIP-39's all-`abandon` 12-word test phrase (a common length).
pub const ALICE: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
/// BIP-39's 24-word test phrase (wallet/src-tauri makes 24 words).
pub const BOB: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art";

pub const CHAIN_ID: &str = "zcrypt-test";

pub fn status() -> NodeStatus {
    NodeStatus {
        chain_id: CHAIN_ID.into(),
        genesis_hash: "AA".repeat(32),
        latest_height: 10,
    }
}

/// A payment of `value` to `to` as a block would carry it: one output commitment and its note.
pub fn funding(to: &str, value: u64) -> (Commitment, CompactShield) {
    let addr = Address::from_bech32(to).expect("valid address");
    let (commitment, ct) = zcrypt_core::keys::send(&addr, value);
    let shield = CompactShield {
        nullifiers: Vec::new(),
        commitments: vec![leaf_bytes(&commitment)],
        notes: vec![kem::ciphertext_to_bytes(&ct)],
    };
    (commitment, shield)
}

pub fn block(height: u64, shields: Vec<CompactShield>) -> CompactBlock {
    CompactBlock { height, shields }
}

pub fn leaf_bytes(c: &Commitment) -> Vec<u8> {
    c.iter().flat_map(|l| l.to_le_bytes()).collect()
}
