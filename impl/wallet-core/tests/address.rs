mod common;

use common::*;
use zcrypt_wallet_core::address::{self, ADDRESS_CHARS};
use zcrypt_wallet_core::keys::Keys;
use zcrypt_wallet_core::Error;

#[test]
fn describes_an_address_for_a_screen() {
    let a = Keys::from_mnemonic(ALICE, "").unwrap().address();
    let info = address::describe(&a).unwrap();
    assert_eq!(info.address, a);
    assert_eq!(info.kind, "normal");
    assert!(info.short.starts_with("zc1") && info.short.contains('…'));
    assert_eq!(info.short.chars().count(), 21);
    assert_eq!(info.fingerprint.len(), 14);
    assert!(info
        .fingerprint
        .chars()
        .all(|c| c == '-' || c.is_ascii_hexdigit() && !c.is_ascii_lowercase()));
}

#[test]
fn a_wrapped_copy_still_parses() {
    let a = Keys::from_mnemonic(ALICE, "").unwrap().address();
    let wrapped: String = a
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join("\n  ");
    assert_eq!(address::describe(&wrapped).unwrap().address, a);
}

#[test]
fn refuses_what_is_not_an_address() {
    let a = Keys::from_mnemonic(ALICE, "").unwrap().address();
    assert!(matches!(address::parse(""), Err(Error::Address(_))));
    assert!(matches!(address::parse("bc1qxyz"), Err(Error::Address(_))));
    assert!(matches!(
        address::parse(&a[..ADDRESS_CHARS - 1]),
        Err(Error::Address(_))
    ));
    // One changed character breaks the bech32m checksum.
    let mut typo = a.clone().into_bytes();
    let i = 1000;
    typo[i] = if typo[i] == b'q' { b'p' } else { b'q' };
    assert!(matches!(
        address::parse(std::str::from_utf8(&typo).unwrap()),
        Err(Error::Address(_))
    ));
    // A zcb1 bearer coin is not an address.
    assert!(address::parse("zcb1qqqq").is_err());
}

#[test]
fn different_phrases_have_different_fingerprints() {
    let a = address::describe(&Keys::from_mnemonic(ALICE, "").unwrap().address()).unwrap();
    let b = address::describe(&Keys::from_mnemonic(BOB, "").unwrap().address()).unwrap();
    assert_ne!(a.fingerprint, b.fingerprint);
}
