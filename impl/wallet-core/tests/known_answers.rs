//! Known answers for the key derivation, so a change to it fails here before it reaches a user.
//!
//! The same phrase must open the same coins in every wallet. wallet/src-tauri derives the account
//! with `Account::from_mnemonic(phrase, "")` (`restore_wallet`, `unlock_wallet`) and its change
//! with `account.stealth(i)` (`key_at`, the send paths); this crate's [`Keys`] must give exactly
//! those addresses, and both must give the pinned values below. The vectors were also checked
//! against the wallet's own `restore_wallet` command (see the pull request).

mod common;

use common::{ALICE, BOB};
use sha3::{Digest, Sha3_256};
use zcrypt_core::keys::{seed_from_mnemonic, Account};
use zcrypt_wallet_core::keys::Keys;

struct Vector {
    phrase: &'static str,
    passphrase: &'static str,
    /// `SHA3("ZC-SEED", bip39_seed)`, hex.
    account_seed: &'static str,
    /// SHA3-256 of the receive address text (`zc1…`, 2,008 characters), hex.
    address_sha3: &'static str,
    /// SHA3-256 of the address text of change sub-accounts 0, 1 and 19 (the gap limit's last).
    change_sha3: [(u32, &'static str); 3],
}

const VECTORS: &[Vector] = &[
    Vector {
        phrase: ALICE,
        passphrase: "",
        account_seed: "800688ad297b606361a5bb2acb98504bdb49f188d851ba6161bb1eff29e78b3c",
        address_sha3: "9b075d120d414e543e3f019b3f0e6b7a84500e3b99ec513e052c980d469b7d8c",
        change_sha3: [
            (
                0,
                "759f55cbeabf0e89b3937116f177b75c09213138b3f563a71149d6c0dfed45cd",
            ),
            (
                1,
                "e4f7a3d8453830229616986d7f3d24dcf014bc7bccb72017b5961d0b807b5a2f",
            ),
            (
                19,
                "242ae5fff3910a07473d4fa1ee8bbac376cb69bde827ef3a84ef422d3916fc6f",
            ),
        ],
    },
    Vector {
        phrase: BOB,
        passphrase: "",
        account_seed: "379213433a5b9206fbd5b6eaa50ccfc849230dd0e16a9d99460c7aad6a870147",
        address_sha3: "407b58db8ff7975011ac7f9e0ecd00418d9502edc798f4cf5fe6b228b7cac1f7",
        change_sha3: [
            (
                0,
                "f29ebb02de279571fc0219716c334e5fbb8c68d3b1dace3462327fc789c29776",
            ),
            (
                1,
                "0954f4bda9c3f0795e62a84696bae66a7888233e0c9f494077fc51e3664e41c7",
            ),
            (
                19,
                "52662cdb290bb3696af8322b4ff07b16f108dd904f4cf5f034644d4b00de0719",
            ),
        ],
    },
    Vector {
        phrase: ALICE,
        passphrase: "TREZOR",
        account_seed: "d016a2fc8ad7ba8869319033bc605e7d7df76102979f02b32692eafbcdd2c775",
        address_sha3: "4defe21fca57ffa9466b530bef8afee2d9d5926b7e9fc5ee4c86676c99f29ce7",
        change_sha3: [
            (
                0,
                "cade1140b272d41383721d6bf65ea37601d75655e1debb95af55e91e9c71fb9e",
            ),
            (
                1,
                "4345bb9528f17ae00b486a0ad6a194ed7ba3c1360512cee7cf2faf7cd24ed243",
            ),
            (
                19,
                "6235f13f43880c0ad86b4f07c3be0c7ba3ac225ef4deff93ad890647f7143d65",
            ),
        ],
    },
];

fn sha3_hex(text: &str) -> String {
    hex::encode(Sha3_256::digest(text.as_bytes()))
}

#[test]
fn the_account_seed_is_pinned() {
    for v in VECTORS {
        let seed = seed_from_mnemonic(v.phrase, v.passphrase).unwrap();
        assert_eq!(hex::encode(seed), v.account_seed, "{:?}", v.passphrase);
    }
}

#[test]
fn the_receive_address_is_pinned_and_is_the_wallets() {
    for v in VECTORS {
        let ours = Keys::from_mnemonic(v.phrase, v.passphrase)
            .unwrap()
            .address();
        let wallet = Account::from_mnemonic(v.phrase, v.passphrase)
            .unwrap()
            .normal_address()
            .to_bech32();
        assert_eq!(ours, wallet);
        assert_eq!(sha3_hex(&ours), v.address_sha3, "{:?}", v.passphrase);
    }
}

#[test]
fn the_change_addresses_are_pinned_and_are_the_wallets() {
    for v in VECTORS {
        let keys = Keys::from_mnemonic(v.phrase, v.passphrase).unwrap();
        let wallet = Account::from_mnemonic(v.phrase, v.passphrase).unwrap();
        for (i, want) in v.change_sha3 {
            let ours = keys.change_address(i);
            assert_eq!(ours, wallet.stealth(i).stealth_address().to_bech32());
            assert_eq!(sha3_hex(&ours), want, "change {i}, {:?}", v.passphrase);
        }
    }
}

#[test]
fn the_phrase_and_its_bip39_seed_give_the_same_keys() {
    for v in VECTORS {
        let seed64 = bip39::Mnemonic::parse(v.phrase)
            .unwrap()
            .to_seed(v.passphrase);
        let keys = Keys::from_bip39_seed(&seed64);
        assert_eq!(sha3_hex(&keys.address()), v.address_sha3);
        assert_eq!(sha3_hex(&keys.change_address(0)), v.change_sha3[0].1);
    }
}

#[test]
fn surrounding_whitespace_does_not_change_the_account() {
    // wallet/src-tauri trims the phrase before deriving; so does `seed_from_mnemonic`.
    let padded = format!("  {ALICE}\n");
    assert_eq!(
        sha3_hex(&Keys::from_mnemonic(&padded, "").unwrap().address()),
        VECTORS[0].address_sha3
    );
}
