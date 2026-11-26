//! The `zc1…` address: parsing, and the short forms a person compares.
//!
//! An address is `kind(1) ‖ spend pk(64) ‖ ML-KEM-768 encapsulation key(1184)` in the long-form
//! bech32m, 2,008 characters. Nobody reads that, so screens show [`AddressInfo::short`] and the
//! [`AddressInfo::fingerprint`], a checksum of the whole address that two people can compare.

use serde::Serialize;
use sha3::{Digest, Sha3_256};
use zcrypt_core::keys::{Address, AddressKind};

use crate::Error;

/// Characters in an encoded address.
pub const ADDRESS_CHARS: usize = zcrypt_core::keys::ADDRESS_BECH32_CHARS;
/// Leading and trailing characters [`AddressInfo::short`] keeps.
const SHORT_EDGE: usize = 10;
/// Bytes of the address hash the fingerprint shows (6 bytes = three groups of four hex digits).
const FINGERPRINT_BYTES: usize = 6;

/// What a screen shows of an address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AddressInfo {
    /// The address with whitespace removed, as it is sent and stored.
    pub address: String,
    /// `normal` (reusable, the phrase restores it) or `stealth` (a one-time address).
    pub kind: &'static str,
    /// `zc1` plus the first and last characters, for lists.
    pub short: String,
    /// `XXXX-XXXX-XXXX`: the first bytes of SHA3-256 over the address bytes, upper-case hex.
    pub fingerprint: String,
}

/// Parse an address. Whitespace anywhere is ignored, so a copy that wrapped lines still parses.
pub fn parse(text: &str) -> Result<Address, Error> {
    let s = normalize(text);
    if s.is_empty() {
        return Err(Error::Address("empty".into()));
    }
    if !s.to_ascii_lowercase().starts_with("zc1") {
        return Err(Error::Address("a ZCrypt address starts with zc1".into()));
    }
    if s.len() != ADDRESS_CHARS {
        return Err(Error::Address(format!(
            "{} characters, a ZCrypt address has {ADDRESS_CHARS}",
            s.len()
        )));
    }
    Address::from_bech32(&s).ok_or_else(|| Error::Address("checksum or key check failed".into()))
}

/// Parse an address and describe it for a screen.
pub fn describe(text: &str) -> Result<AddressInfo, Error> {
    let addr = parse(text)?;
    Ok(info(&addr))
}

pub(crate) fn info(addr: &Address) -> AddressInfo {
    let address = addr.to_bech32();
    let short = format!(
        "{}…{}",
        &address[..SHORT_EDGE],
        &address[address.len() - SHORT_EDGE..]
    );
    AddressInfo {
        kind: match addr.kind {
            AddressKind::Normal => "normal",
            AddressKind::Stealth => "stealth",
        },
        short,
        fingerprint: fingerprint(addr),
        address,
    }
}

fn fingerprint(addr: &Address) -> String {
    let digest = Sha3_256::digest(addr.to_bytes());
    let hex = hex::encode_upper(&digest[..FINGERPRINT_BYTES]);
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("-")
}

fn normalize(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}
