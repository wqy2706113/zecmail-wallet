//! Zecnero consensus parameters as the wallet needs them.
//!
//! Sources (zecnerod tree, checked 2026-09-24):
//! - Branch ID `0x01524D5A` ("ZMR\x01"), used as `BranchId::Nu6`:
//!   `zecnerod/vendor/zcash_protocol/src/consensus.rs` (`TryFrom<u32> for BranchId`) and
//!   `zecnerod/zebra-chain/src/parameters/network_upgrade.rs` (`CONSENSUS_BRANCH_IDS`).
//! - Activation: Overwinter..NU6 all at height 1 on Mainnet and Testnet
//!   (`zebra-chain/src/parameters/network_upgrade.rs`, `TESTNET_ACTIVATION_HEIGHTS`), so
//!   every non-genesis transaction is v5 under `0x01524D5A`.
//! - Transparent prefixes: `zecnerod/vendor/zcash_protocol/src/constants/{mainnet,testnet,regtest}.rs`:
//!   Mainnet P2PKH `0x0BD3` ("N1"), P2SH `0x0BD8` ("N3"); Testnet/Regtest P2PKH `0x19C4` ("nm"),
//!   P2SH `0x1959` ("n2"); WIF secret-key prefix `0x80` / `0xEF`.
//! - Coin type: Testnet/Regtest 1 (`constants/testnet.rs`); Mainnet is still Zcash's 133 with a
//!   `TODO(zecnero): decide the SLIP-44 coin type`, so this wallet refuses Mainnet.

use serde::{Deserialize, Serialize};
use zcash_protocol::consensus::{
    BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, Parameters,
};

use crate::error::WalletError;

/// Zecnero's consensus branch identifier, the bytes "ZMR\x01".
pub const ZECNERO_BRANCH_ID: u32 = 0x0152_4D5A;
/// Coinbase maturity (spec §5.3 CoinbaseMaturity; zebra-chain `MIN_TRANSPARENT_COINBASE_MATURITY`).
pub const COINBASE_MATURITY: u32 = 100;
/// Hash of zecnerod's built-in Regtest genesis block (observed from `zecnerod` 6.3.0 Regtest,
/// `getblockchaininfo.bestblockhash` at height 0).
pub const REGTEST_GENESIS_HASH: &str = "5bf29538fd9818a7968137dff4473f053a7220eef1c66ccdb20210be7db179cb";

/// Testnet genesis hash for which zecnerod allows transparent coinbase to be spent to
/// transparent outputs (zecnerod commit 19a186671, `zebra-chain/src/parameters/network/testnet.rs`
/// `should_allow_unshielded_coinbase_spends: true` for the default Testnet;
/// `TESTNET_GENESIS_HASH`). Mainnet keeps the Zcash rule.
// TODO(zecnero): zecnerod still marks this genesis "TODO(zecnero): decide genesis"; update this
// value if the Testnet genesis is re-mined. With a different genesis the wallet falls back to
// shield-only (safe: nothing is selected that the node would reject).
pub const TESTNET_UNSHIELDED_COINBASE_GENESIS: &str =
    "004aa9ae10c69d42dfba2ecd1485aab0881109c73d49796336a5c976461df0a8";

/// Blocks after which an unmined transaction expires.
pub const EXPIRY_DELTA: u32 = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    Testnet,
    Regtest,
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Network::Testnet => "Testnet",
            Network::Regtest => "Regtest",
        })
    }
}

impl std::str::FromStr for Network {
    type Err = WalletError;
    fn from_str(s: &str) -> Result<Self, WalletError> {
        match s.to_ascii_lowercase().as_str() {
            "testnet" | "test" => Ok(Network::Testnet),
            "regtest" => Ok(Network::Regtest),
            "mainnet" | "main" => Err(WalletError::MainnetNotSupported),
            other => Err(WalletError::Internal(format!("unknown network {other}"))),
        }
    }
}

impl Network {
    /// The `chain` field zecnerod reports in `getblockchaininfo`. zecnerod reports "test" for
    /// both Testnet and Regtest (zebra-chain `NetworkKind::bip70_network_name`), so the two are
    /// told apart by the genesis hash, see [`REGTEST_GENESIS_HASH`].
    pub fn node_chain_name(&self) -> &'static str {
        "test"
    }

    pub fn default_rpc_port(&self) -> u16 {
        match self {
            Network::Testnet => 18732,
            // zecnerod's Regtest has no fixed RPC port; tests pass one explicitly.
            Network::Regtest => 18232,
        }
    }

    pub fn params(&self) -> ZecneroParams {
        ZecneroParams(*self)
    }
}

/// `zcash_protocol` consensus parameters with Zecnero's activation heights.
#[derive(Clone, Copy, Debug)]
pub struct ZecneroParams(pub Network);

impl Parameters for ZecneroParams {
    fn network_type(&self) -> NetworkType {
        match self.0 {
            Network::Testnet => NetworkType::Test,
            Network::Regtest => NetworkType::Regtest,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        // Zecnero's single "Genesis" upgrade at height 1 incorporates Overwinter through NU6.
        // Later Zcash upgrades (NU6.1, ...) are not part of Zecnero.
        #[allow(unreachable_patterns)]
        match nu {
            NetworkUpgrade::Overwinter
            | NetworkUpgrade::Sapling
            | NetworkUpgrade::Blossom
            | NetworkUpgrade::Heartwood
            | NetworkUpgrade::Canopy
            | NetworkUpgrade::Nu5
            | NetworkUpgrade::Nu6 => Some(BlockHeight::from_u32(1)),
            _ => None,
        }
    }
}

/// Guards against a build that silently picked up upstream (Zcash) `zcash_protocol`
/// instead of zecnerod's vendored copy: that would sign for Zcash's branch and encode
/// `tm…` addresses. Called before any key derivation or signing.
pub fn check_linked_constants() -> Result<(), WalletError> {
    let branch: u32 = BranchId::Nu6.into();
    let t = ZecneroParams(Network::Testnet);
    if branch != ZECNERO_BRANCH_ID
        || t.b58_pubkey_address_prefix() != [0x19, 0xC4]
        || t.b58_script_address_prefix() != [0x19, 0x59]
        || t.coin_type() != 1
        || BranchId::for_height(&t, BlockHeight::from_u32(1)) != BranchId::Nu6
    {
        return Err(WalletError::Internal(format!(
            "this build is linked against a non-Zecnero zcash_protocol (branch {branch:#010x}); refusing to run"
        )));
    }
    Ok(())
}

/// Branch ID for a transaction to be mined at `height`.
pub fn branch_id_for(network: Network, height: u32) -> BranchId {
    BranchId::for_height(&network.params(), BlockHeight::from_u32(height))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendored_constants_are_zecnero() {
        check_linked_constants().unwrap();
        assert_eq!(u32::from(branch_id_for(Network::Testnet, 5000)), 0x01524D5A);
        assert_eq!(u32::from(branch_id_for(Network::Regtest, 1)), 0x01524D5A);
        let r = Network::Regtest.params();
        assert_eq!(r.b58_pubkey_address_prefix(), [0x19, 0xC4]);
        assert_eq!(r.b58_secret_key_prefix(), [0xEF]);
        assert_eq!(r.coin_type(), 1);
    }
}
