//! The coin store: the account's coins on one chain generation, the sync height, and history.
//!
//! The store holds no spend secret: a coin's secret comes back from the keys and the coin's owner
//! (receive key or change key i). It does hold each coin's value and blind, which link the coin to
//! the account, so the caller encrypts the bytes at rest ([`CoinStore::to_bytes`]) the way it
//! encrypts any other wallet state. One store belongs to one chain generation
//! ([`crate::node::NodeStatus::chain_tag`]); a node that serves another is refused.

use serde::{Deserialize, Serialize};
use zcrypt_core::keys::Coin;
use zcrypt_shield::{Blind, ASSET_ZCRYPT};

use crate::keys::Keys;
use crate::node::NodeStatus;
use crate::Error;

/// Version of the store's bytes. A store of another version is refused, and the caller rebuilds
/// it from the chain (the phrase restores every coin).
pub const STORE_VERSION: u32 = 1;

/// Which of the account's keys owns a coin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "index", rename_all = "lowercase")]
pub enum Owner {
    /// The reusable receive address.
    Receive,
    /// Change sub-key `i`.
    Change(u32),
}

/// One coin of the account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinRecord {
    /// The coin's commitment, a leaf of the commitment tree (64 bytes, hex).
    pub commitment: String,
    /// Registry key of the nullifier its spend publishes (32 bytes, hex).
    pub nullifier_key: String,
    pub value: u64,
    pub asset_id: u64,
    pub blind: Blind,
    pub owner: Owner,
    /// Height of the block that created it.
    pub height: u64,
    /// Height of the block that spent it.
    pub spent_height: Option<u64>,
}

impl core::fmt::Debug for CoinRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CoinRecord")
            .field("commitment", &self.commitment)
            .field("value", &self.value)
            .field("asset_id", &self.asset_id)
            .field("blind", &"<redacted>")
            .field("owner", &self.owner)
            .field("height", &self.height)
            .field("spent_height", &self.spent_height)
            .finish()
    }
}

impl CoinRecord {
    pub(crate) fn new(coin: &Coin, owner: Owner, height: u64) -> Self {
        CoinRecord {
            commitment: hex::encode(crate::node::leaf_to_bytes(&coin.commitment())),
            nullifier_key: hex::encode(zcrypt_core::shield_tx::nf_registry_key(&coin.nullifier())),
            value: coin.value,
            asset_id: coin.asset_id,
            blind: coin.blind,
            owner,
            height,
            spent_height: None,
        }
    }

    pub fn is_spent(&self) -> bool {
        self.spent_height.is_some()
    }

    /// Marks the coin spent at `height`; false when it already was.
    pub(crate) fn mark_spent(&mut self, height: u64) -> bool {
        if self.is_spent() {
            return false;
        }
        self.spent_height = Some(height);
        true
    }

    /// The spendable coin, with its secret from `keys`. Fails when the keys are not the store's.
    pub(crate) fn coin(&self, keys: &Keys) -> Result<Coin, Error> {
        let coin = match self.owner {
            Owner::Receive => keys
                .master()
                .own_asset_coin(self.value, self.blind, self.asset_id),
            Owner::Change(i) => {
                keys.change(i)
                    .own_asset_coin(self.value, self.blind, self.asset_id)
            }
        };
        if hex::encode(crate::node::leaf_to_bytes(&coin.commitment())) != self.commitment {
            return Err(Error::Store(
                "a coin does not open under these keys; the store belongs to another phrase".into(),
            ));
        }
        Ok(coin)
    }
}

/// One line of the account's history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum HistoryEntry {
    /// A payment to the receive address.
    Received {
        height: u64,
        amount: u64,
        commitment: String,
    },
    /// A transfer this wallet built and the node accepted.
    Sent {
        height: u64,
        amount: u64,
        fee: u64,
        /// The recipient's [`crate::address::AddressInfo::short`] form.
        to: String,
        /// The recipient's [`crate::address::AddressInfo::fingerprint`].
        fingerprint: String,
        /// CometBFT transaction hash.
        hash: String,
    },
}

/// Spendable balance of ZCRYPT.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Balance {
    /// Atomic units in unspent ZCRYPT coins.
    pub spendable: u64,
    /// Unspent ZCRYPT coins. A send spends at most two, so more than two may need a consolidation.
    pub coins: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoinStore {
    pub version: u32,
    /// The chain id proofs are bound to.
    pub chain_id: String,
    /// The node's earliest block hash when the store was made.
    pub genesis_hash: String,
    /// Every block up to this height has been scanned.
    pub scan_height: u64,
    /// First change sub-key not used yet.
    pub next_change: u32,
    pub coins: Vec<CoinRecord>,
    pub history: Vec<HistoryEntry>,
}

impl CoinStore {
    /// An empty store for the chain `status` and `chain_id` describe (see [`crate::node::chain_id`]).
    /// It scans from genesis, so a restored phrase finds every coin.
    pub fn new(status: &NodeStatus, chain_id: &str) -> Self {
        CoinStore {
            version: STORE_VERSION,
            chain_id: chain_id.to_string(),
            genesis_hash: status.genesis_hash.clone(),
            scan_height: 0,
            next_change: 0,
            coins: Vec::new(),
            history: Vec::new(),
        }
    }

    /// Refuses a node that serves another chain or another generation of it.
    pub fn check_node(&self, status: &NodeStatus, chain_id: &str) -> Result<(), Error> {
        if self.chain_id != chain_id || self.genesis_hash != status.genesis_hash {
            return Err(Error::ChainMismatch {
                store: format!("{}:{}", self.chain_id, self.genesis_hash),
                node: format!("{chain_id}:{}", status.genesis_hash),
            });
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        #[derive(Deserialize)]
        struct Version {
            version: u32,
        }
        let v: Version = serde_json::from_slice(bytes).map_err(|e| Error::Store(e.to_string()))?;
        if v.version != STORE_VERSION {
            return Err(Error::StoreVersion(v.version, STORE_VERSION));
        }
        serde_json::from_slice(bytes).map_err(|e| Error::Store(e.to_string()))
    }

    pub fn balance(&self) -> Balance {
        self.unspent_zcrypt()
            .fold(Balance::default(), |b, c| Balance {
                spendable: b.spendable + c.value,
                coins: b.coins + 1,
            })
    }

    /// Newest first.
    pub fn history(&self) -> Vec<HistoryEntry> {
        let mut h = self.history.clone();
        h.reverse();
        h
    }

    pub(crate) fn unspent_zcrypt(&self) -> impl Iterator<Item = &CoinRecord> {
        self.coins
            .iter()
            .filter(|c| !c.is_spent() && c.asset_id == ASSET_ZCRYPT)
    }

    pub(crate) fn record_received(&mut self, coin: &CoinRecord) {
        if coin.owner == Owner::Receive && coin.asset_id == ASSET_ZCRYPT {
            self.history.push(HistoryEntry::Received {
                height: coin.height,
                amount: coin.value,
                commitment: coin.commitment.clone(),
            });
        }
    }
}
