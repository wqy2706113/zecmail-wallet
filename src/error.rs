use std::path::PathBuf;

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

use crate::params::Network;

pub type Result<T, E = WalletError> = std::result::Result<T, E>;

#[derive(thiserror::Error, Debug)]
pub enum WalletError {
    #[error("wrong passphrase (or the wallet file was modified)")]
    WrongPassphrase,
    #[error("wallet file already exists: {0}")]
    FileExists(PathBuf),
    #[error("wallet is open in another program (GUI or CLI): {0}")]
    WalletInUse(PathBuf),
    #[error("wallet file not found: {0}")]
    FileNotFound(PathBuf),
    #[error("wallet file is corrupt: {0}")]
    CorruptWalletFile(String),
    #[error("unsupported wallet file version {0}")]
    UnsupportedWalletVersion(u32),
    #[error("invalid seed phrase: {0}")]
    InvalidSeedPhrase(String),
    #[error("invalid key: {0}")]
    InvalidKey(String),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("shielded addresses are not supported by this transparent-only wallet: {0}")]
    ShieldedNotSupported(String),
    #[error("address is for {found}, but this wallet is on {expected}")]
    WrongNetwork { expected: Network, found: String },
    #[error("Mainnet is not supported yet: its SLIP-44 coin type is not decided")]
    MainnetNotSupported,
    #[error("invalid amount: {0}")]
    InvalidAmount(String),
    #[error("amount {amount} zats is below the dust threshold of {dust} zats")]
    AmountBelowDust { amount: u64, dust: u64 },
    #[error("insufficient funds: need {needed} zats, spendable {spendable} zats")]
    InsufficientFunds { needed: u64, spendable: u64 },
    #[error("fee {fee} zats exceeds the safety cap of {cap} zats")]
    FeeCapExceeded { fee: u64, cap: u64 },
    #[error("too many inputs; at most {max} per transaction (sweep again for the rest)")]
    TooManyInputs { max: usize },
    #[error("preview is stale: {0}; preview again")]
    PreviewStale(String),
    #[error("node unreachable: {0}")]
    NodeUnreachable(String),
    /// The node (usually the public one) is rate-limiting this wallet; try again shortly.
    #[error("node busy: {0}")]
    NodeBusy(String),
    /// The node, or a proxy in front of it, refused the request as too large (HTTP 413): the
    /// transaction never reached it. Fewer notes per transaction get through.
    #[error("transaction too large for this node: {0}")]
    TooLarge(String),
    #[error("node URL must use https (http only on 127.0.0.1/localhost/[::1]): {0}")]
    InvalidNodeUrl(String),
    #[error("there is no public node for {0} yet; use your own node")]
    NoPublicNode(Network),
    /// Sending needs the wallet scanned up to the node's tip and a node that is synced.
    #[error("not ready to send: {0}")]
    NotSynced(String),
    #[error("cannot read RPC cookie: {0}")]
    CookieUnreadable(String),
    #[error("node is on chain '{node}', wallet is {wallet}")]
    NodeNetworkMismatch { wallet: Network, node: String },
    #[error("RPC URL must be a loopback address (127.0.0.1/localhost/[::1]): {0}")]
    NonLoopbackRpc(String),
    #[error("node RPC error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("could not get the Sapling parameters: {0}")]
    ParamsDownload(String),
    #[error("I/O error: {0}")]
    Io(String),
    /// A check refused the operation (multisig tool: wrong key, altered file, missing
    /// signatures, a consensus rule).
    #[error("refused: {0}")]
    Refused(String),
    /// Shielded-only payments (API v3.2): the network allows transparent outputs only in
    /// coinbase, so this wallet pays only Sapling addresses. The message says what to do.
    #[error("{0}")]
    ShieldedOnly(String),
    /// Orchard only (API v4.3): the network allows no Sapling Spends or Outputs (Mainnet from
    /// height 1), so this wallet pays only unified addresses with an Orchard receiver and keeps
    /// its own funds in Orchard. The message says what to do.
    #[error("{0}")]
    OrchardOnly(String),
    /// A watch-only wallet (API v4.2) was asked to do something that needs a spending key
    /// (send, shield, sign, reveal a seed) or a key it does not have.
    #[error("watch-only wallet: {0}")]
    WatchOnly(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl WalletError {
    pub fn kind(&self) -> &'static str {
        use WalletError::*;
        match self {
            WrongPassphrase => "WrongPassphrase",
            FileExists(_) => "FileExists",
            FileNotFound(_) => "FileNotFound",
            WalletInUse(_) => "WalletInUse",
            CorruptWalletFile(_) => "CorruptWalletFile",
            UnsupportedWalletVersion(_) => "UnsupportedWalletVersion",
            InvalidSeedPhrase(_) => "InvalidSeedPhrase",
            InvalidKey(_) => "InvalidKey",
            InvalidAddress(_) => "InvalidAddress",
            ShieldedNotSupported(_) => "ShieldedNotSupported",
            WrongNetwork { .. } => "WrongNetwork",
            MainnetNotSupported => "MainnetNotSupported",
            InvalidAmount(_) => "InvalidAmount",
            AmountBelowDust { .. } => "AmountBelowDust",
            InsufficientFunds { .. } => "InsufficientFunds",
            FeeCapExceeded { .. } => "FeeCapExceeded",
            TooManyInputs { .. } => "TooManyInputs",
            PreviewStale(_) => "PreviewStale",
            NodeUnreachable(_) => "NodeUnreachable",
            NodeBusy(_) => "NodeBusy",
            TooLarge(_) => "TooLarge",
            InvalidNodeUrl(_) => "InvalidNodeUrl",
            NoPublicNode(_) => "NoPublicNode",
            NotSynced(_) => "NotSynced",
            CookieUnreadable(_) => "CookieUnreadable",
            NodeNetworkMismatch { .. } => "NodeNetworkMismatch",
            NonLoopbackRpc(_) => "NonLoopbackRpc",
            Rpc { .. } => "Rpc",
            ParamsDownload(_) => "ParamsDownload",
            Io(_) => "Io",
            Refused(_) => "Refused",
            ShieldedOnly(_) => "ShieldedOnly",
            OrchardOnly(_) => "OrchardOnly",
            WatchOnly(_) => "WatchOnly",
            Internal(_) => "Internal",
        }
    }
}

impl Serialize for WalletError {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("kind", self.kind())?;
        m.serialize_entry("message", &self.to_string())?;
        match self {
            WalletError::InsufficientFunds { needed, spendable } => {
                m.serialize_entry("needed", needed)?;
                m.serialize_entry("spendable", spendable)?;
            }
            WalletError::FeeCapExceeded { fee, cap } => {
                m.serialize_entry("fee", fee)?;
                m.serialize_entry("cap", cap)?;
            }
            WalletError::Rpc { code, .. } => m.serialize_entry("code", code)?,
            _ => {}
        }
        m.end()
    }
}

impl From<std::io::Error> for WalletError {
    fn from(e: std::io::Error) -> Self {
        WalletError::Io(e.to_string())
    }
}
