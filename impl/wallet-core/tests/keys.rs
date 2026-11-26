//! The account of a phrase is the protocol's own: the address equals what wallet/src-tauri
//! derives (`Account::from_mnemonic(phrase, "")` in `restore_wallet` and `unlock_wallet`).

mod common;

use common::*;
use zcrypt_core::keys::Account;
use zcrypt_wallet_core::address;
use zcrypt_wallet_core::keys::Keys;
use zcrypt_wallet_core::Error;

/// Fingerprints of the test phrases' addresses. A change means the derivation or
/// the address format moved: the same phrase would no longer open the same coins.
const ALICE_FINGERPRINT: &str = "B7E6-7714-E095";
const BOB_FINGERPRINT: &str = "FFB2-AB87-2160";

/// The 64-byte BIP-39 seed of a phrase with no passphrase.
fn bip39_seed(phrase: &str) -> [u8; 64] {
    bip39::Mnemonic::parse(phrase).unwrap().to_seed("")
}

#[test]
fn twelve_and_twenty_four_words_give_zcrypts_own_address() {
    for phrase in [ALICE, BOB] {
        let ours = Keys::from_mnemonic(phrase, "").unwrap().address();
        let theirs = Account::from_mnemonic(phrase, "")
            .unwrap()
            .normal_address()
            .to_bech32();
        assert_eq!(ours, theirs);
        assert_eq!(ours.len(), address::ADDRESS_CHARS);
        assert_eq!(ours.len(), 2008);
        assert!(ours.starts_with("zc1"));
    }
    assert_eq!(
        address::describe(&Keys::from_mnemonic(ALICE, "").unwrap().address())
            .unwrap()
            .fingerprint,
        ALICE_FINGERPRINT
    );
    assert_eq!(
        address::describe(&Keys::from_mnemonic(BOB, "").unwrap().address())
            .unwrap()
            .fingerprint,
        BOB_FINGERPRINT
    );
}

#[test]
fn the_bip39_seed_gives_the_same_account_as_the_phrase() {
    for phrase in [ALICE, BOB] {
        let from_phrase = Keys::from_mnemonic(phrase, "").unwrap().address();
        let from_seed = Keys::from_bip39_seed(&bip39_seed(phrase)).address();
        assert_eq!(from_phrase, from_seed);
    }
}

#[test]
fn the_passphrase_changes_the_account() {
    let plain = Keys::from_mnemonic(ALICE, "").unwrap().address();
    let with = Keys::from_mnemonic(ALICE, "TREZOR").unwrap().address();
    assert_ne!(plain, with);
}

#[test]
fn only_valid_phrases() {
    assert!(matches!(
        Keys::from_mnemonic("abandon abandon abandon", ""),
        Err(Error::Mnemonic)
    ));
    assert_eq!(
        Keys::from_mnemonic("abandon abandon abandon", "")
            .unwrap_err()
            .kind(),
        "mnemonic"
    );
    let bad_checksum = ALICE.replace("about", "abandon");
    assert!(matches!(
        Keys::from_mnemonic(&bad_checksum, ""),
        Err(Error::Mnemonic)
    ));
}

#[test]
fn keys_never_print_their_secret() {
    let keys = Keys::from_mnemonic(ALICE, "").unwrap();
    assert_eq!(format!("{keys:?}"), "Keys { master: \"<redacted>\" }");
}
