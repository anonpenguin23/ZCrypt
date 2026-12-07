//! The account of a recovery phrase.
//!
//! The protocol's own derivation, called rather than re-implemented: BIP-39 seed (64 bytes) ->
//! `SHA3("ZC-SEED", seed)` -> the account seed, from which `zcrypt_core` derives the spend secret,
//! the ML-KEM-768 key pair and the `zc1…` address. It is what the desktop and phone wallet
//! (`wallet/src-tauri`) does on create, restore and unlock, so the same phrase has the same
//! receive address and the same change addresses in every wallet that links this crate. The core scans those; the
//! receive sub-accounts `ZC-RXSTEALTH` that `wallet/src-tauri` also scans are not scanned here yet.
//! There is one account per phrase and no account index.
//!
//! Change goes to HD stealth sub-accounts `stealth(i)` of the same seed, so the phrase restores
//! change too. Randomly seeded stealth accounts (which the phrase cannot restore) are never used.

use zcrypt_core::keys::Account;
use zeroize::Zeroize;

use crate::Error;

/// The account's keys. Holds the spend secret: keep it in the process that unlocked the wallet,
/// derive it per operation and drop it (the seed and spend secret are wiped on drop).
pub struct Keys {
    master: Account,
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Keys")
            .field("master", &"<redacted>")
            .finish()
    }
}

impl Keys {
    /// Keys from a recovery phrase (12 to 24 words) and its BIP-39 passphrase (`""` for none).
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self, Error> {
        let mut seed =
            zcrypt_core::keys::seed_from_mnemonic(phrase, passphrase).ok_or(Error::Mnemonic)?;
        let master = Account::from_seed(seed);
        seed.zeroize();
        Ok(Keys { master })
    }

    /// Keys from the 64-byte BIP-39 seed (PBKDF2 of the phrase and passphrase), for a caller
    /// that keeps the seed rather than the words.
    pub fn from_bip39_seed(seed64: &[u8; 64]) -> Self {
        let mut seed = zcrypt_core::hash::h(b"ZC-SEED", &[seed64]);
        let master = Account::from_seed(seed);
        seed.zeroize();
        Keys { master }
    }

    /// The reusable receive address, `zc1…`, 2,008 characters.
    pub fn address(&self) -> String {
        self.master.normal_address().to_bech32()
    }

    /// The one-time address of change sub-account `index`, the output a transfer's change goes
    /// to. Shown for diagnostics and cross-wallet checks; never hand it out as a receive address.
    pub fn change_address(&self, index: u32) -> String {
        self.change(index).stealth_address().to_bech32()
    }

    pub(crate) fn master(&self) -> &Account {
        &self.master
    }

    /// The `index`-th change sub-account (an HD stealth account of the same seed).
    pub(crate) fn change(&self, index: u32) -> Account {
        self.master.stealth(index)
    }
}
