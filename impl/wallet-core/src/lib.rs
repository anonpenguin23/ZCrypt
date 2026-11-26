//! ZCrypt wallet core.
//!
//! Everything a wallet needs to hold private ZCRYPT, as a pure library: no network, no file, no
//! thread, no clock. Callers fetch the node's replies over HTTP, hand them in as text or bytes,
//! persist the [`store::CoinStore`] bytes encrypted, and broadcast the bytes
//! [`send::prove_transfer`] returns. Keys stay in the calling process.
//!
//! * [`keys`]: the account of a recovery phrase (`seed_from_mnemonic`, `Account::from_seed`).
//! * [`address`]: the 2,008-character `zc1…` address, its short form and fingerprint.
//! * [`amount`]: ZCRYPT amounts in atomic units and decimal text, the 0.01 fee.
//! * [`node`]: request paths and reply parsers for a ZCrypt node (CometBFT JSON-RPC + ABCI).
//! * [`scan`]: compact transactions and the trial-decrypting scanner.
//! * [`store`]: the coin store, balance and history, versioned bytes.
//! * [`send`]: plan, prove and check a private ZCRYPT transfer (`0x6A`), record it once accepted.
//!
//! Not externally audited, like the circuit and note encryption under it (`running.md`). A
//! soundness bug there can create coins nobody can see, and nothing in this crate can detect it.

pub mod address;
pub mod amount;
mod error;
pub mod keys;
pub mod node;
pub mod scan;
pub mod send;
pub mod store;

pub use error::Error;
pub use zcrypt_shield::Commitment;
