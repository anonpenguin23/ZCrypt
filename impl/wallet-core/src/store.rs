//! The coin store: the account's coins on one chain generation, the sync height, and history.
//!
//! The store holds no spend secret: a coin's secret comes back from the keys and the coin's owner
//! (receive key or change key i). It does hold each coin's value and blind, which link the coin to
//! the account, so the caller encrypts the bytes at rest ([`CoinStore::to_bytes`]) the way it
//! encrypts any other wallet state. One store belongs to one chain generation
//! ([`crate::node::NodeStatus::chain_tag`]); a node that serves another is refused.
//!
//! A store scans from its birthday ([`birthday_height`]): a wallet that starts ZCrypt now needs
//! no block before it, and a cold scan from genesis downloads every transfer's ~2.1 MB proof.

use serde::{Deserialize, Serialize};
use zcrypt_core::keys::Coin;
use zcrypt_shield::{Blind, ASSET_ZCRYPT};

use crate::keys::Keys;
use crate::node::NodeStatus;
use crate::Error;

/// Version of the store's bytes. A store of another version is refused, and the caller rebuilds
/// it from the chain (the phrase restores every coin).
pub const STORE_VERSION: u32 = 1;

/// Blocks a store started "now" begins below the node's tip, the blocks the node may not have
/// indexed yet included (ZCrypt's own wallet starts a new wallet at tip − 10 too).
pub const BIRTH_MARGIN_BLOCKS: u64 = 10;

/// Most blocks one day can hold: CometBFT's `timeout_commit` on ZCrypt is 1 s, so blocks come at
/// most once a second, and this many blocks back reach at least a day back.
pub const MAX_BLOCKS_PER_DAY: u64 = 86_400;

/// Where a store starts scanning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Birthday {
    /// ZCrypt starts now: nothing was received before.
    Now,
    /// At least this many days back.
    DaysAgo(u64),
    /// From the first block: every coin the phrase ever received.
    Genesis,
}

/// The starts a wallet offers for scanning again, back from the tip: the last day, week and
/// month, and the first block.
pub const RESTART_OFFERS: [Birthday; 4] = [
    Birthday::DaysAgo(1),
    Birthday::DaysAgo(7),
    Birthday::DaysAgo(30),
    Birthday::Genesis,
];

impl Birthday {
    /// The text [`Birthday::parse`] reads.
    pub fn text(&self) -> String {
        match self {
            Birthday::Now => "now".into(),
            Birthday::DaysAgo(days) => format!("days:{days}"),
            Birthday::Genesis => "genesis".into(),
        }
    }

    /// `now`, `days:N` or `genesis`.
    pub fn parse(text: &str) -> Result<Self, Error> {
        match text {
            "now" => Ok(Birthday::Now),
            "genesis" => Ok(Birthday::Genesis),
            other => other
                .strip_prefix("days:")
                .and_then(|n| n.parse().ok())
                .map(Birthday::DaysAgo)
                .ok_or_else(|| Error::Store(format!("an unknown birthday {other:?}"))),
        }
    }
}

/// The first block to scan for `birthday` on a chain whose tip is `tip`. Never below 1.
pub fn birthday_height(birthday: Birthday, tip: u64) -> u64 {
    let back = match birthday {
        Birthday::Now => BIRTH_MARGIN_BLOCKS,
        Birthday::DaysAgo(days) => days
            .saturating_mul(MAX_BLOCKS_PER_DAY)
            .saturating_add(BIRTH_MARGIN_BLOCKS),
        Birthday::Genesis => tip,
    };
    tip.saturating_sub(back).max(1)
}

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
    /// The first block scanned. A store written before birthdays existed scanned from genesis.
    #[serde(default)]
    pub birthday: u64,
    /// The blocks before `birthday` were never scanned and may hold this phrase's coins: a
    /// restored phrase whose store started at the tip. The wallet asks whether to scan them; a
    /// restart from an earlier block, or the person's answer that there is nothing earlier,
    /// clears it (a later restart keeps it).
    #[serde(default)]
    pub earlier_unscanned: bool,
    /// The first block that held something the store knew before its last restart: a scan
    /// again does not find it back at once, so until this scan passes it, no later start is
    /// taken (see [`CoinStore::first_found`]).
    #[serde(default)]
    pub found_floor: Option<u64>,
    /// The receive address of the account this store belongs to, set by the first scan or send
    /// ([`CoinStore::check_account`]). A store written before this field existed reads as
    /// unbound and is bound to the first account that uses it.
    #[serde(default)]
    pub account: Option<String>,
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
        Self::starting_at(status, chain_id, 1)
    }

    /// An empty store that scans from block `birthday` on (see [`birthday_height`]).
    pub fn starting_at(status: &NodeStatus, chain_id: &str, birthday: u64) -> Self {
        Self::empty(chain_id.to_string(), status.genesis_hash.clone(), birthday)
    }

    /// The first block that holds something this store knows and a scan must find again: a coin,
    /// a payment received, a transfer sent (its change comes in that block, its inputs before
    /// it), or, while a scan again has not reached it yet, the first such block before the last
    /// restart ([`CoinStore::found_floor`]). `None` when it knows of nothing.
    pub fn first_found(&self) -> Option<u64> {
        let coins = self.coins.iter().map(|c| c.height);
        let lines = self.history.iter().map(|h| match h {
            HistoryEntry::Received { height, .. } | HistoryEntry::Sent { height, .. } => *height,
        });
        let floor = self.found_floor.filter(|&floor| self.scan_height < floor);
        coins.chain(lines).chain(floor).min()
    }

    /// Whether a scan again from block `birthday` keeps everything this store knows: every coin,
    /// payment and send it knows of is at or after that block, so the scan finds them again. Any
    /// start at or before the store's own qualifies, and a later one when nothing it knows of lies
    /// before it (a store that never found or sent anything may skip ahead to any block).
    pub fn can_restart_at(&self, birthday: u64) -> bool {
        self.first_found()
            .is_none_or(|found| birthday.max(1) <= found)
    }

    /// This store scanned again from block `birthday`: its coins and receipts are found again by
    /// the scan, the transfers it sent are kept (no scan can read them back), and the change keys
    /// it used stay used, so no change key is handed out twice. Refuses a start that would drop
    /// what the store found ([`CoinStore::can_restart_at`]).
    pub fn restarted_at(&self, birthday: u64) -> Result<Self, Error> {
        if let Some(found) = self.first_found().filter(|&found| birthday.max(1) > found) {
            return Err(Error::RestartLater {
                found,
                asked: birthday.max(1),
            });
        }
        let mut store = Self::empty(self.chain_id.clone(), self.genesis_hash.clone(), birthday);
        store.next_change = self.next_change;
        store.account = self.account.clone();
        store.found_floor = self.first_found();
        // Only a start before the store's own scans the blocks it never did.
        store.earlier_unscanned = self.earlier_unscanned && store.birthday >= self.birthday.max(1);
        store.history = self
            .history
            .iter()
            .filter(|h| matches!(h, HistoryEntry::Sent { .. }))
            .cloned()
            .collect();
        Ok(store)
    }

    /// The starts of [`RESTART_OFFERS`] this store can scan again from on a chain whose tip is
    /// `tip`, with their first blocks, one per block: on a young chain a month back is the first
    /// block, and is offered as that.
    pub fn restart_offers(&self, tip: u64) -> Vec<(Birthday, u64)> {
        let mut offers: Vec<(Birthday, u64)> = Vec::new();
        for start in RESTART_OFFERS {
            let height = birthday_height(start, tip);
            if height == self.birthday.max(1) || !self.can_restart_at(height) {
                continue;
            }
            match offers.iter_mut().find(|(_, h)| *h == height) {
                Some(same) => same.0 = start,
                None => offers.push((start, height)),
            }
        }
        offers
    }

    fn empty(chain_id: String, genesis_hash: String, birthday: u64) -> Self {
        let birthday = birthday.max(1);
        CoinStore {
            version: STORE_VERSION,
            chain_id,
            genesis_hash,
            birthday,
            earlier_unscanned: false,
            found_floor: None,
            account: None,
            scan_height: birthday - 1,
            next_change: 0,
            coins: Vec::new(),
            history: Vec::new(),
        }
    }

    /// Binds an unbound store to `keys`' account (when every coin it holds opens under them), and refuses ([`Error::AccountMismatch`]) a store
    /// bound to another one: a store holds one account's coins, so another phrase's keys must not
    /// scan into it or spend from it, whichever file the caller read it from.
    pub fn check_account(&mut self, keys: &Keys) -> Result<(), Error> {
        let address = keys.address();
        match &self.account {
            // A store from before the binding holds some phrase's coins: only that phrase may
            // claim it, so every coin it holds must open under these keys.
            None => {
                if self.coins.iter().any(|c| c.coin(keys).is_err()) {
                    return Err(Error::AccountMismatch);
                }
                self.account = Some(address);
                Ok(())
            }
            Some(bound) if *bound == address => Ok(()),
            Some(_) => Err(Error::AccountMismatch),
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
