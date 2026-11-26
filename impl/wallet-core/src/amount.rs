//! ZCRYPT amounts: atomic units (u64) and their decimal text. 1 ZCRYPT = 10^6 atomic units.

use crate::Error;

/// Decimal places of ZCRYPT.
pub const DECIMALS: u32 = 6;
/// Atomic units in one ZCRYPT.
pub const ATOMIC: u64 = zcrypt_core::emission::ATOMIC;
/// The fee every ZCRYPT transfer burns, 0.01 ZCRYPT (a consensus rule, `emission::MIN_FEE`).
pub const FEE: u64 = zcrypt_core::emission::MIN_FEE;

/// `1234500` -> `"1.2345"`: no trailing zeros, no thousands separator.
pub fn format(atomic: u64) -> String {
    let whole = atomic / ATOMIC;
    let frac = atomic % ATOMIC;
    if frac == 0 {
        return whole.to_string();
    }
    let digits = format!("{frac:0width$}", width = DECIMALS as usize);
    format!("{whole}.{}", digits.trim_end_matches('0'))
}

/// `"1.2345"` -> `1234500`. At most six decimals; no sign, no exponent, no separators.
pub fn parse(text: &str) -> Result<u64, Error> {
    let t = text.trim();
    let bad = || Error::Amount(format!("{t:?}"));
    let (whole, frac) = match t.split_once('.') {
        Some((w, f)) => (w, f),
        None => (t, ""),
    };
    if whole.is_empty() && frac.is_empty() {
        return Err(bad());
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    if frac.len() > DECIMALS as usize {
        return Err(Error::Amount(format!(
            "{t:?} has more than {DECIMALS} decimals"
        )));
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let frac_units: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<width$}", width = DECIMALS as usize)
            .parse()
            .map_err(|_| bad())?
    };
    whole
        .checked_mul(ATOMIC)
        .and_then(|w| w.checked_add(frac_units))
        .ok_or_else(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_without_trailing_zeros() {
        assert_eq!(format(0), "0");
        assert_eq!(format(FEE), "0.01");
        assert_eq!(format(1_234_500), "1.2345");
        assert_eq!(format(5 * ATOMIC), "5");
        assert_eq!(format(1), "0.000001");
    }

    #[test]
    fn parses_decimal_text() {
        assert_eq!(parse("1.2345").unwrap(), 1_234_500);
        assert_eq!(parse(" 5 ").unwrap(), 5 * ATOMIC);
        assert_eq!(parse(".5").unwrap(), 500_000);
        assert_eq!(parse("0.000001").unwrap(), 1);
        for bad in [
            "",
            ".",
            "-1",
            "1e3",
            "1,5",
            "0.0000001",
            "1.2.3",
            "18446744073709551616",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn round_trips() {
        for v in [0, 1, FEE, 999_999, ATOMIC, 21_000_000 * ATOMIC] {
            assert_eq!(parse(&format(v)).unwrap(), v);
        }
    }
}
