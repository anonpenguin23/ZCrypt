//! The crate's one error type. Every message says what was wrong and, where it helps, what to do.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the recovery phrase is not a valid BIP-39 phrase")]
    Mnemonic,
    #[error("not a ZCrypt address: {0}")]
    Address(String),
    #[error("not a ZCRYPT amount: {0}")]
    Amount(String),
    #[error("malformed node reply: {0}")]
    Node(String),
    #[error("the node refused the request: {0}")]
    NodeRefused(String),
    #[error(
        "this coin store belongs to chain {store}, but the node serves {node}; point the wallet at the right node, or open the store of that chain"
    )]
    ChainMismatch { store: String, node: String },
    #[error("malformed coin store: {0}")]
    Store(String),
    #[error(
        "coin store version {0} is not supported (this build reads version {1}); rebuild the store from the chain"
    )]
    StoreVersion(u32, u32),
    #[error("the amount must be above zero")]
    ZeroAmount,
    #[error("the amount {0} is above the largest coin the circuit can hold ({max})", max = zcrypt_shield::MAX_COIN_VALUE)]
    AmountTooLarge(u64),
    #[error("not enough ZCRYPT: {available} spendable, {needed} needed (amount plus the 0.01 ZCRYPT fee)")]
    InsufficientFunds { available: u64, needed: u64 },
    #[error(
        "the balance covers the send but is spread over more than two coins; consolidate first (a send to yourself of {consolidate} merges the two largest)"
    )]
    NeedsConsolidation { consolidate: u64 },
    #[error("a selected coin is not in the node's commitment tree; sync again before sending")]
    CoinNotOnChain,
    #[error("the commitment tree refused a leaf: {0}")]
    Tree(String),
    #[error(
        "this store found ZCRYPT in block {found}; a scan from block {asked} would skip it, so the start must be block {found} or earlier"
    )]
    RestartLater { found: u64, asked: u64 },
    #[error("this store belongs to another account: it was made for a different recovery phrase")]
    AccountMismatch,
    #[error("the prover could not build the transfer")]
    Prove,
    #[error("the built transfer failed its own check and was not released: {0}")]
    BindCheck(String),
}

impl Error {
    /// A stable kebab-case name of the error's kind, for a native bridge or a UI to branch on
    /// (the message is for people and may change). A refusal to plan carries its numbers in the
    /// variant itself.
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Mnemonic => "mnemonic",
            Error::Address(_) => "address",
            Error::Amount(_) | Error::ZeroAmount | Error::AmountTooLarge(_) => "amount",
            Error::Node(_) | Error::Tree(_) => "node",
            Error::NodeRefused(_) => "node-refused",
            Error::ChainMismatch { .. } => "chain-mismatch",
            Error::Store(_) | Error::StoreVersion(..) => "store",
            Error::InsufficientFunds { .. } => "insufficient-funds",
            Error::NeedsConsolidation { .. } => "needs-consolidation",
            Error::CoinNotOnChain => "coin-not-on-chain",
            Error::RestartLater { .. } => "restart-later",
            Error::AccountMismatch => "account-mismatch",
            Error::Prove => "prove",
            Error::BindCheck(_) => "bind-check",
        }
    }
}
