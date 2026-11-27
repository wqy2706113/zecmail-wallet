//! Zecnero consensus parameters as the wallet needs them.
//!
//! Sources (zecnerod tree, checked 2026-09-24):
//! - Branch ID `0x01524D5A` ("ZMR\x01"), used as `BranchId::Nu6`:
//!   `zecnerod/vendor/zcash_protocol/src/consensus.rs` (`TryFrom<u32> for BranchId`) and
//!   `zecnerod/zebra-chain/src/parameters/network_upgrade.rs` (`CONSENSUS_BRANCH_IDS`).
//! - Activation: Overwinter..NU6 all at height 1 on Mainnet and Testnet
//!   (`zebra-chain/src/parameters/network_upgrade.rs`, `TESTNET_ACTIVATION_HEIGHTS`), so
//!   every non-genesis transaction is v5. NU1 (`0x02524D5A`, `BranchId::Nu6_2`) is active on
//!   the Testnet from `TESTNET_NU1_HEIGHT` and NU2 (`0x03524D5A`, `BranchId::Nu6_3`) from
//!   `TESTNET_NU2_HEIGHT`. Mainnet's heights are the vendored `MAIN_NETWORK` ones, so the
//!   Mainnet branch id is set in zecnerod alone. The branch id is always
//!   `branch_id_for(network, height)`, never a fixed number.
//! - NU2 changes the proof of work and makes the Testnet Orchard only; transactions stay v5
//!   ([`TX_VERSION`]) and Orchard stays on the fixed circuit. zcash_primitives suggests v6 for
//!   `Nu6_3` (Zcash's NU6.3), which zecnerod refuses, so every builder sets v5 explicitly.
//! - Transparent prefixes: `zecnerod/vendor/zcash_protocol/src/constants/{mainnet,testnet,regtest}.rs`:
//!   Mainnet P2PKH `0x0BD3` ("N1"), P2SH `0x0BD8` ("N3"); Testnet/Regtest P2PKH `0x19C4` ("nm"),
//!   P2SH `0x1959` ("n2"); WIF secret-key prefix `0x80` / `0xEF`.
//! - Coin type: Testnet/Regtest 1 (`constants/testnet.rs`); Mainnet 8733, Zecnero's SLIP-44 coin
//!   type (`constants/mainnet.rs`, zecnerod 9f2d000a6; test `mainnet_sapling_uses_coin_type_8733`).
//! - Orchard only (docs/plans/shielded-only.md, decided 2026-10-14; zecnerod
//!   `zebra-consensus/src/transaction/check.rs`, `sapling_shielded_allowed`): no transaction,
//!   coinbase included, has a Sapling Spend or Output on Mainnet from height 1, on the Testnet
//!   from NU2 (`TESTNET_NU2_HEIGHT`) and on Regtest from the node's NU2 height. Sapling notes
//!   not moved to Orchard before then can never be spent (see `Wallet::preview_move_to_orchard`).

use serde::{Deserialize, Serialize};
use zcash_primitives::transaction::TxVersion;
use zcash_protocol::consensus::{
    BlockHeight, BranchId, NetworkConstants, NetworkType, NetworkUpgrade, OrchardProtocolRevision, Parameters,
    MAIN_NETWORK, TEST_NETWORK,
};

use crate::error::WalletError;

/// Zecnero's Genesis consensus branch identifier, the bytes "ZMR\x01" (`BranchId::Nu6`):
/// the Testnet below NU1.
pub const ZECNERO_BRANCH_ID: u32 = 0x0152_4D5A;
/// NU1's consensus branch identifier, "ZMR\x02" (`BranchId::Nu6_2`): the Testnet from
/// `TESTNET_NU1_HEIGHT` up to NU2, Regtest from the node's configured "NU6.2" height.
pub const ZECNERO_NU1_BRANCH_ID: u32 = 0x0252_4D5A;
/// NU1's Testnet activation height, from the vendored zcash_protocol (a copy of zebra-chain's
/// `activation_heights::testnet::NU1`).
pub const TESTNET_NU1_HEIGHT: u32 = zcash_protocol::consensus::ZECNERO_TESTNET_NU1_HEIGHT;
/// NU2's consensus branch identifier, "ZMR\x03" (`BranchId::Nu6_3`): Mainnet from height 1,
/// the Testnet from `TESTNET_NU2_HEIGHT`, Regtest from the node's configured "NU6.3" height.
pub const ZECNERO_NU2_BRANCH_ID: u32 = 0x0352_4D5A;
/// NU2's Testnet activation height, from the vendored zcash_protocol (a copy of zebra-chain's
/// `activation_heights::testnet::NU2`). The Testnet is Orchard only from this height. The
/// wallet keeps no copy of its own: the height is re-set in zecnerod at the NU2 freeze.
pub const TESTNET_NU2_HEIGHT: u32 = zcash_protocol::consensus::ZECNERO_TESTNET_NU2_HEIGHT;

/// The only transaction version Zecnero accepts on every network and at every height (NU2
/// included: zecnerod refuses v6). zcash_primitives' `Builder` defaults to v6 for `Nu6_3`, so
/// every builder calls `propose_version(TX_VERSION)`.
pub const TX_VERSION: TxVersion = TxVersion::V5;

/// NU1's Regtest activation height as the node reports it (`getblockchaininfo` "upgrades"),
/// 0 = not known yet / never. Process-wide, because Regtest's height is node configuration
/// and `ZecneroParams` is a plain value; only Regtest reads it.
static REGTEST_NU1_HEIGHT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// NU2's Regtest activation height as the node reports it, as `REGTEST_NU1_HEIGHT`.
static REGTEST_NU2_HEIGHT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Records the Regtest node's NU1 activation height (`None`: not configured).
pub fn set_regtest_nu1_height(h: Option<u32>) {
    REGTEST_NU1_HEIGHT.store(h.unwrap_or(0), std::sync::atomic::Ordering::SeqCst);
}

fn regtest_nu1_height() -> Option<u32> {
    Some(REGTEST_NU1_HEIGHT.load(std::sync::atomic::Ordering::SeqCst)).filter(|h| *h > 0)
}

/// Records the Regtest node's NU2 activation height ("NU6.3"; `None`: not configured). A
/// sync does this from `getblockchaininfo`; a caller that knows the node's configuration
/// (a pool, a faucet, a test) may set it before the first sync.
pub fn set_regtest_nu2_height(h: Option<u32>) {
    REGTEST_NU2_HEIGHT.store(h.unwrap_or(0), std::sync::atomic::Ordering::SeqCst);
}

/// The Regtest NU2 height last recorded (from the node, or from a multisig spend file).
pub fn regtest_nu2_height() -> Option<u32> {
    Some(REGTEST_NU2_HEIGHT.load(std::sync::atomic::Ordering::SeqCst)).filter(|h| *h > 0)
}

/// Unit tests that set or depend on the Regtest NU1 or NU2 height hold this.
#[cfg(test)]
pub(crate) static REGTEST_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Whether `id` is one of Zecnero's consensus branch identifiers.
pub fn is_zecnero_branch(id: u32) -> bool {
    id == ZECNERO_BRANCH_ID || id == ZECNERO_NU1_BRANCH_ID || id == ZECNERO_NU2_BRANCH_ID
}
/// SLIP-44 coin type for Zecnero Mainnet (hardened: 0x8000221D).
pub const MAINNET_COIN_TYPE: u32 = 8733;

/// Coinbase maturity (spec §5.3 CoinbaseMaturity; zebra-chain `MIN_TRANSPARENT_COINBASE_MATURITY`).
pub const COINBASE_MATURITY: u32 = 100;
/// Hash of zecnerod's built-in Regtest genesis block (observed from `zecnerod` 6.3.0 Regtest,
/// `getblockchaininfo.bestblockhash` at height 0).
pub const REGTEST_GENESIS_HASH: &str = "5bf29538fd9818a7968137dff4473f053a7220eef1c66ccdb20210be7db179cb";

/// Shielded-only payments (docs/plans/shielded-only.md) are an NU1 rule: on the Testnet
/// they start at NU1's activation height.
pub const TESTNET_SHIELDED_ONLY_HEIGHT: Option<u32> = Some(TESTNET_NU1_HEIGHT);

/// Blocks after which an unmined transaction expires.
pub const EXPIRY_DELTA: u32 = 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Network {
    Testnet,
    Regtest,
    /// Zecnero Mainnet (API v2.3). Coin type 8733.
    Mainnet,
}

impl std::fmt::Display for Network {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Network::Testnet => "Testnet",
            Network::Regtest => "Regtest",
            Network::Mainnet => "Mainnet",
        })
    }
}

impl std::str::FromStr for Network {
    type Err = WalletError;
    fn from_str(s: &str) -> Result<Self, WalletError> {
        match s.to_ascii_lowercase().as_str() {
            "testnet" | "test" => Ok(Network::Testnet),
            "regtest" => Ok(Network::Regtest),
            "mainnet" | "main" => Ok(Network::Mainnet),
            other => Err(WalletError::Internal(format!("unknown network {other}"))),
        }
    }
}

impl Network {
    /// The `chain` field zecnerod reports in `getblockchaininfo`. zecnerod reports "test" for
    /// both Testnet and Regtest (zebra-chain `NetworkKind::bip70_network_name`), so the two are
    /// told apart by the genesis hash, see [`REGTEST_GENESIS_HASH`].
    pub fn node_chain_name(&self) -> &'static str {
        match self {
            Network::Mainnet => "main",
            _ => "test",
        }
    }

    /// BIP-44 / ZIP-32 coin type. Mainnet: 8733, decided on 2026-09-24 and checked
    /// as unassigned in SLIP-44. zecnerod's vendored `constants/mainnet.rs` `COIN_TYPE` holds the
    /// same value, and `check_linked_constants` refuses a build where the two differ. Testnet
    /// and Regtest: 1, read from the vendored constants.
    pub fn coin_type(&self) -> u32 {
        match self {
            Network::Mainnet => MAINNET_COIN_TYPE,
            Network::Testnet | Network::Regtest => self.params().coin_type(),
        }
    }

    /// First block from which transparent outputs are allowed only in coinbase, so the wallet
    /// pays only shielded addresses: Mainnet 1 (from genesis), Testnet the network upgrade's
    /// activation height. Regtest follows the node's configurable knob, which the wallet
    /// cannot see: `None` here, see `Wallet::set_shielded_only`.
    pub fn shielded_only_height(&self) -> Option<u32> {
        match self {
            Network::Mainnet => Some(1),
            Network::Testnet => TESTNET_SHIELDED_ONLY_HEIGHT,
            Network::Regtest => regtest_nu1_height(),
        }
    }

    /// Whether a transaction mined at `height` may not have transparent outputs.
    pub fn shielded_only_at(&self, height: u32) -> bool {
        self.shielded_only_height().is_some_and(|a| height >= a)
    }

    /// The first height at which no transaction may have a Sapling Spend or Output (Orchard
    /// only): Mainnet 1, the Testnet NU2 (`TESTNET_NU2_HEIGHT`), Regtest the node's NU2 height
    /// once a sync has read it (`None`: Sapling at every height). API v4.4.
    pub fn orchard_only_height(&self) -> Option<u32> {
        match self {
            Network::Mainnet => Some(1),
            Network::Testnet | Network::Regtest => self.nu2_height(),
        }
    }

    /// Whether a transaction mined at `height` may have Sapling Spends or Outputs: below
    /// [`Network::orchard_only_height`]. Mainnet: its genesis block only; the Testnet below
    /// NU2; Regtest below the node's NU2 height, or always while it has none (a Regtest wallet
    /// can also take Mainnet's rule with `Wallet::set_orchard_only`). API v4.3; a height gate
    /// on the Testnet and Regtest since v4.4.
    pub fn sapling_allowed_at(&self, height: u32) -> bool {
        self.orchard_only_height().is_none_or(|h| height < h)
    }

    /// NU1's activation height: Mainnet as the vendored `MAIN_NETWORK` has it (1), the
    /// Testnet `TESTNET_NU1_HEIGHT`, Regtest the node's "NU6.2" height as last read from
    /// `getblockchaininfo` (`None` until a sync has seen it, or when the node has none).
    pub fn nu1_height(&self) -> Option<u32> {
        match self {
            Network::Mainnet => MAIN_NETWORK.activation_height(NetworkUpgrade::Nu6_2).map(u32::from),
            Network::Testnet => Some(TESTNET_NU1_HEIGHT),
            Network::Regtest => regtest_nu1_height(),
        }
    }

    /// NU2's activation height: Mainnet as the vendored `MAIN_NETWORK` has it, the Testnet
    /// `TESTNET_NU2_HEIGHT`, Regtest the node's "NU6.3" height as last read from
    /// `getblockchaininfo` (`None` until a sync has seen it, or when the node has none).
    /// API v4.4.
    pub fn nu2_height(&self) -> Option<u32> {
        match self {
            Network::Mainnet => MAIN_NETWORK.activation_height(NetworkUpgrade::Nu6_3).map(u32::from),
            Network::Testnet => Some(TESTNET_NU2_HEIGHT),
            Network::Regtest => regtest_nu2_height(),
        }
    }

    /// Whether a transaction mined at `height` may carry Orchard (spends, outputs, change):
    /// from NU1 only (API v4.0). Before NU1 the Testnet's older nodes map the Genesis branch
    /// to the pre-NU6.2 Orchard circuit, so the wallet builds no Orchard bundle there: a
    /// shield goes to Sapling, a unified address is paid through its Sapling receiver, and
    /// Orchard notes wait for NU1. A Regtest node without an NU1 height counts as before NU1.
    pub fn orchard_at(&self, height: u32) -> bool {
        self.nu1_height().is_some_and(|a| height >= a)
    }

    pub fn default_rpc_port(&self) -> u16 {
        match self {
            Network::Testnet => 18732,
            // zecnerod's Regtest has no port of its own in the specification;
            // `zecnerod generate --network regtest` uses the Testnet one.
            Network::Regtest => 18732,
            Network::Mainnet => 8732,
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
            Network::Mainnet => NetworkType::Main,
        }
    }

    fn activation_height(&self, nu: NetworkUpgrade) -> Option<BlockHeight> {
        // Mainnet's schedule is the vendored one (a copy of zebra-chain's
        // `MAINNET_ACTIVATION_HEIGHTS`), so Mainnet's initial upgrade, and with it its branch
        // id, is set in zecnerod alone; `check_linked_constants` refuses one that is not NU2.
        if self.0 == Network::Mainnet {
            return MAIN_NETWORK.activation_height(nu);
        }
        // Zecnero's "Genesis" upgrade at height 1 incorporates Overwinter through NU6. NU1
        // (the `Nu6_2` variant, branch 0x02524D5A; `Nu6_1` falls forward to it) activates at
        // TESTNET_NU1_HEIGHT on the Testnet and at the node's configured height on Regtest
        // (docs/plans/nu-upgrade.md). NU2 (the `Nu6_3` variant, branch 0x03524D5A) likewise:
        // TESTNET_NU2_HEIGHT, the node's "NU6.3" on Regtest (docs/plans/nu2-randomx-v2.md).
        let (nu1, nu2) = match self.0 {
            Network::Testnet => (Some(TESTNET_NU1_HEIGHT), Some(TESTNET_NU2_HEIGHT)),
            _ => (regtest_nu1_height(), regtest_nu2_height()),
        };
        #[allow(unreachable_patterns)]
        match nu {
            NetworkUpgrade::Overwinter
            | NetworkUpgrade::Sapling
            | NetworkUpgrade::Blossom
            | NetworkUpgrade::Heartwood
            | NetworkUpgrade::Canopy
            | NetworkUpgrade::Nu5
            | NetworkUpgrade::Nu6 => Some(BlockHeight::from_u32(1)),
            NetworkUpgrade::Nu6_1 | NetworkUpgrade::Nu6_2 => nu1.map(BlockHeight::from_u32),
            NetworkUpgrade::Nu6_3 => nu2.map(BlockHeight::from_u32),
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
    let mainnet_first = u32::from(branch_id_for(Network::Mainnet, 1));
    if branch != ZECNERO_BRANCH_ID
        || t.b58_pubkey_address_prefix() != [0x19, 0xC4]
        || t.b58_script_address_prefix() != [0x19, 0x59]
        || t.coin_type() != 1
        || ZecneroParams(Network::Mainnet).coin_type() != MAINNET_COIN_TYPE
        || ZecneroParams(Network::Mainnet).b58_pubkey_address_prefix() != [0x0B, 0xD3]
        || ZecneroParams(Network::Mainnet).b58_script_address_prefix() != [0x0B, 0xD8]
        || u32::from(BranchId::Nu6_2) != ZECNERO_NU1_BRANCH_ID
        || u32::from(BranchId::Nu6_3) != ZECNERO_NU2_BRANCH_ID
        || BranchId::for_height(&t, BlockHeight::from_u32(1)) != BranchId::Nu6
        || BranchId::for_height(&t, BlockHeight::from_u32(TESTNET_NU1_HEIGHT)) != BranchId::Nu6_2
        || BranchId::for_height(&t, BlockHeight::from_u32(TESTNET_NU2_HEIGHT - 1)) != BranchId::Nu6_2
        || BranchId::for_height(&t, BlockHeight::from_u32(TESTNET_NU2_HEIGHT)) != BranchId::Nu6_3
        || TEST_NETWORK.activation_height(NetworkUpgrade::Nu6_3) != Some(BlockHeight::from_u32(TESTNET_NU2_HEIGHT))
        // NU1 and NU2 keep Orchard on the fixed circuit (no Ironwood revision).
        || BranchId::Nu6_2.orchard_protocol_revision() != BranchId::Nu6.orchard_protocol_revision()
        || BranchId::Nu6_3.orchard_protocol_revision() != BranchId::Nu6.orchard_protocol_revision()
        // v5 is valid under every Zecnero branch.
        || ![BranchId::Nu6, BranchId::Nu6_2, BranchId::Nu6_3].iter().all(|b| TX_VERSION.valid_in_branch(*b))
    {
        return Err(WalletError::Internal(format!(
            "this build is linked against a non-Zecnero zcash_protocol (branch {branch:#010x}); refusing to run"
        )));
    }
    check_mainnet_branch(mainnet_first)?;
    // Zecnero's Genesis branch (`Nu6`) verifies Orchard under the fixed post-NU6.2 circuit
    // only. A zcash_protocol that maps `Nu6` to `InsecureV1` (upstream Zcash, or zecnerod's
    // vendored copy before the fix) would prove every Orchard bundle under the old circuit,
    // which the node refuses: never link one.
    let revision = BranchId::Nu6.orchard_protocol_revision();
    if revision != Some(OrchardProtocolRevision::V2) {
        return Err(WalletError::Internal(format!(
            "this build maps Zecnero's branch to Orchard revision {revision:?}, not the fixed post-NU6.2 circuit (V2); refusing to run"
        )));
    }
    if t.hrp_unified_address() != "nutest" || ZecneroParams(Network::Mainnet).hrp_unified_address() != "nu" {
        return Err(WalletError::Internal("this build is linked against non-Zecnero unified address prefixes; refusing to run".into()));
    }
    Ok(())
}

/// The expiry height for a transaction built for block `target`: `target + EXPIRY_DELTA`,
/// capped so the transaction can never be mined under rules it was not built for:
/// - below any change of consensus branch within the window (as zcashd does at a network
///   upgrade: a transaction signed for one branch is invalid after the next activates);
/// - with transparent outputs, below the shielded-only activation height, so a payment
///   built just before the upgrade expires instead of being mined after it.
///
/// Returns `None` when no valid expiry exists (transparent outputs at or after activation).
pub fn expiry_for(network: Network, target: u32, transparent_outputs: bool) -> Option<u32> {
    let mut expiry = target + EXPIRY_DELTA;
    let branch = branch_id_for(network, target);
    if let Some(h) = (target + 1..=expiry).find(|h| branch_id_for(network, *h) != branch) {
        expiry = h - 1;
    }
    if transparent_outputs {
        if let Some(a) = network.shielded_only_height() {
            if target >= a {
                return None;
            }
            expiry = expiry.min(a - 1);
        }
    }
    Some(expiry)
}

/// `expiry` (from [`expiry_for`]) for a transaction with a Sapling Spend or Output built for
/// block `target`, capped below [`Network::orchard_only_height`] so that it expires instead of
/// being refused there. On the Testnet and Regtest NU2 also changes the branch id, so
/// `expiry_for` caps it already; this keeps the rule where Orchard only starts without a new
/// branch id. `None` from that height on: no Sapling at all. API v4.4.
pub fn sapling_expiry(network: Network, target: u32, expiry: u32) -> Option<u32> {
    match network.orchard_only_height() {
        Some(h) if target >= h => None,
        Some(h) => Some(expiry.min(h - 1)),
        None => Some(expiry),
    }
}

/// Refuses a build whose vendored schedule does not start Mainnet under NU2: Mainnet launches
/// with NU1 and NU2 active from height 1, and the branch in effect there is NU2's (Zecnero spec
/// §6, 2026.1.2). A zecnerod tree from before the testnet gate (founder/gate-v1, the 0.3.2
/// kit's) starts Mainnet under NU1, whose branch id Mainnet nodes refuse from height 1.
fn check_mainnet_branch(first: u32) -> Result<(), WalletError> {
    if first != ZECNERO_NU2_BRANCH_ID {
        return Err(WalletError::Internal(format!(
            "this build signs Mainnet with branch {first:#010x}, not NU2's {ZECNERO_NU2_BRANCH_ID:#010x}; refusing to run"
        )));
    }
    Ok(())
}

/// Branch ID for a transaction to be mined at `height`.
pub fn branch_id_for(network: Network, height: u32) -> BranchId {
    BranchId::for_height(&network.params(), BlockHeight::from_u32(height))
}

/// Every upgrade `ZecneroParams::activation_height` gives a height for (add new ones here).
const KNOWN_UPGRADES: &[NetworkUpgrade] = &[
    NetworkUpgrade::Overwinter,
    NetworkUpgrade::Sapling,
    NetworkUpgrade::Blossom,
    NetworkUpgrade::Heartwood,
    NetworkUpgrade::Canopy,
    NetworkUpgrade::Nu5,
    NetworkUpgrade::Nu6,
    NetworkUpgrade::Nu6_1,
    NetworkUpgrade::Nu6_2,
    NetworkUpgrade::Nu6_3,
];

/// The consensus branch ids this build signs with on `network`: each with the first height
/// it applies from, in height order. Regtest's NU1 and NU2 are listed only once the node's
/// heights are known.
pub fn branch_schedule(network: Network) -> Vec<(u32, BranchId)> {
    let p = network.params();
    let mut heights: Vec<u32> =
        std::iter::once(1).chain(KNOWN_UPGRADES.iter().filter_map(|nu| p.activation_height(*nu)).map(u32::from)).collect();
    heights.sort_unstable();
    heights.dedup();
    let mut out: Vec<(u32, BranchId)> = vec![];
    for h in heights {
        let b = branch_id_for(network, h);
        if out.last().map(|(_, last)| *last) != Some(b) {
            out.push((h, b));
        }
    }
    out
}

/// Zecnero's name for the upgrade that introduced consensus branch `id`.
pub fn upgrade_name(id: u32) -> Option<&'static str> {
    match id {
        ZECNERO_BRANCH_ID => Some("Genesis"),
        ZECNERO_NU1_BRANCH_ID => Some("NU1"),
        ZECNERO_NU2_BRANCH_ID => Some("NU2"),
        _ => None,
    }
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
        assert_eq!(BranchId::Nu6.orchard_protocol_revision(), Some(OrchardProtocolRevision::V2));
    }

    #[test]
    fn orchard_only_from_nu1() {
        let _g = REGTEST_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert!(Network::Mainnet.orchard_at(1));
        assert!(!Network::Testnet.orchard_at(TESTNET_NU1_HEIGHT - 1));
        assert!(Network::Testnet.orchard_at(TESTNET_NU1_HEIGHT));
        assert!(Network::Testnet.orchard_at(TESTNET_NU1_HEIGHT + 1_000));
        set_regtest_nu1_height(None);
        assert!(!Network::Regtest.orchard_at(1_000_000), "no NU1 on the node: no Orchard");
        set_regtest_nu1_height(Some(130));
        assert!(!Network::Regtest.orchard_at(129));
        assert!(Network::Regtest.orchard_at(130));
        set_regtest_nu1_height(None);
    }

    /// Orchard only (API v4.4): Mainnet from block 1, the Testnet from NU2, Regtest from the
    /// node's NU2 height. A Sapling Spend or Output allowed at or above that height, or refused
    /// below it, fails here.
    #[test]
    fn sapling_until_nu2() {
        let _g = REGTEST_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for h in [1, 2, 1_000_000] {
            assert!(!Network::Mainnet.sapling_allowed_at(h), "Mainnet {h}");
        }
        assert_eq!(Network::Mainnet.orchard_only_height(), Some(1));
        let t = Network::Testnet;
        assert_eq!(t.orchard_only_height(), Some(TESTNET_NU2_HEIGHT));
        assert_eq!(t.nu2_height(), Some(TESTNET_NU2_HEIGHT));
        for h in [1, TESTNET_NU1_HEIGHT, TESTNET_NU2_HEIGHT - 1] {
            assert!(t.sapling_allowed_at(h), "Testnet {h}");
        }
        for h in [TESTNET_NU2_HEIGHT, TESTNET_NU2_HEIGHT + 1, TESTNET_NU2_HEIGHT + 1_000_000] {
            assert!(!t.sapling_allowed_at(h), "Testnet {h}");
        }
        // Regtest: Sapling at every height while the node has no NU2; below it once it has.
        set_regtest_nu2_height(None);
        assert_eq!(Network::Regtest.orchard_only_height(), None);
        assert!(Network::Regtest.sapling_allowed_at(1_000_000));
        set_regtest_nu2_height(Some(160));
        assert_eq!(regtest_nu2_height(), Some(160));
        assert!(Network::Regtest.sapling_allowed_at(159));
        assert!(!Network::Regtest.sapling_allowed_at(160));
        // A Sapling transaction built before Orchard only expires below it; none from it.
        assert_eq!(sapling_expiry(Network::Regtest, 100, 140), Some(140));
        assert_eq!(sapling_expiry(Network::Regtest, 130, 170), Some(159));
        assert_eq!(sapling_expiry(Network::Regtest, 159, 199), Some(159));
        assert_eq!(sapling_expiry(Network::Regtest, 160, 200), None);
        assert_eq!(sapling_expiry(t, TESTNET_NU2_HEIGHT - 10, TESTNET_NU2_HEIGHT + 30), Some(TESTNET_NU2_HEIGHT - 1));
        assert_eq!(sapling_expiry(t, TESTNET_NU2_HEIGHT, TESTNET_NU2_HEIGHT + 40), None);
        assert_eq!(sapling_expiry(Network::Mainnet, 1, 41), None);
        set_regtest_nu2_height(None);
        assert_eq!(sapling_expiry(Network::Regtest, 160, 200), Some(200));
        // The vendored constant and the wallet's agree on Mainnet's coin type.
        assert_eq!(
            ZecneroParams(Network::Mainnet).coin_type(),
            MAINNET_COIN_TYPE
        );
        assert_eq!(Network::Mainnet.coin_type(), 8733);
    }

    #[test]
    fn branch_id_per_height() {
        let _g = REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let b = |n: Network, h: u32| u32::from(branch_id_for(n, h));
        // Mainnet: the vendored schedule, NU2 from block 1 (`mainnet_signs_nu2_from_height_1`).
        let mainnet = u32::from(BranchId::for_height(&MAIN_NETWORK, BlockHeight::from_u32(1)));
        assert_eq!(mainnet, ZECNERO_NU2_BRANCH_ID, "{mainnet:#010x}");
        assert_eq!(b(Network::Mainnet, 1), mainnet);
        assert_eq!(b(Network::Mainnet, 1_000_000), mainnet);
        // Testnet: Genesis below NU1, NU1 up to NU2 - 1, NU2 at and above.
        assert_eq!(TESTNET_NU1_HEIGHT, 16_529);
        const { assert!(TESTNET_NU2_HEIGHT > TESTNET_NU1_HEIGHT) };
        assert_eq!(b(Network::Testnet, 1), ZECNERO_BRANCH_ID);
        assert_eq!(b(Network::Testnet, TESTNET_NU1_HEIGHT - 1), ZECNERO_BRANCH_ID);
        assert_eq!(b(Network::Testnet, TESTNET_NU1_HEIGHT), ZECNERO_NU1_BRANCH_ID);
        assert_eq!(b(Network::Testnet, TESTNET_NU2_HEIGHT - 1), ZECNERO_NU1_BRANCH_ID);
        assert_eq!(b(Network::Testnet, TESTNET_NU2_HEIGHT), ZECNERO_NU2_BRANCH_ID);
        assert_eq!(b(Network::Testnet, TESTNET_NU2_HEIGHT + 1_000_000), ZECNERO_NU2_BRANCH_ID);
        // Regtest: the node's heights; unknown means never.
        set_regtest_nu1_height(None);
        set_regtest_nu2_height(None);
        assert_eq!(b(Network::Regtest, 10_000), ZECNERO_BRANCH_ID);
        set_regtest_nu1_height(Some(150));
        assert_eq!((b(Network::Regtest, 149), b(Network::Regtest, 150)), (ZECNERO_BRANCH_ID, ZECNERO_NU1_BRANCH_ID));
        assert_eq!(Network::Regtest.shielded_only_height(), Some(150));
        // No expiry crosses the switch.
        assert_eq!(expiry_for(Network::Regtest, 140, false), Some(149));
        assert_eq!(expiry_for(Network::Regtest, 150, false), Some(150 + EXPIRY_DELTA));
        assert_eq!(branch_schedule(Network::Regtest), [(1, BranchId::Nu6), (150, BranchId::Nu6_2)]);
        // Regtest NU2 ("NU6.3"): NU1 below it, NU2 from it; no expiry crosses it either.
        set_regtest_nu2_height(Some(170));
        assert_eq!(
            (b(Network::Regtest, 150), b(Network::Regtest, 169), b(Network::Regtest, 170)),
            (ZECNERO_NU1_BRANCH_ID, ZECNERO_NU1_BRANCH_ID, ZECNERO_NU2_BRANCH_ID)
        );
        assert_eq!(expiry_for(Network::Regtest, 160, false), Some(169));
        assert_eq!(expiry_for(Network::Regtest, 170, false), Some(170 + EXPIRY_DELTA));
        assert_eq!(
            branch_schedule(Network::Regtest),
            [(1, BranchId::Nu6), (150, BranchId::Nu6_2), (170, BranchId::Nu6_3)]
        );
        set_regtest_nu2_height(None);
        set_regtest_nu1_height(None);
        assert_eq!(branch_schedule(Network::Regtest), [(1, BranchId::Nu6)]);
        // What this build signs Mainnet with: one branch from block 1, never the Genesis one.
        assert_eq!(branch_schedule(Network::Mainnet), [(1, branch_id_for(Network::Mainnet, 1))]);
        assert_eq!(
            branch_schedule(Network::Testnet),
            [(1, BranchId::Nu6), (TESTNET_NU1_HEIGHT, BranchId::Nu6_2), (TESTNET_NU2_HEIGHT, BranchId::Nu6_3)]
        );
        assert_eq!(
            (upgrade_name(ZECNERO_BRANCH_ID), upgrade_name(ZECNERO_NU1_BRANCH_ID), upgrade_name(ZECNERO_NU2_BRANCH_ID)),
            (Some("Genesis"), Some("NU1"), Some("NU2"))
        );
        assert!(is_zecnero_branch(0x0152_4D5A) && is_zecnero_branch(0x0252_4D5A) && is_zecnero_branch(0x0352_4D5A));
        // Zcash's ids for the same variants are not Zecnero's.
        assert!(!is_zecnero_branch(0xc8e7_1055) && !is_zecnero_branch(0x37a5_165b) && !is_zecnero_branch(0x0452_4D5A));
    }

    /// Mainnet signs with NU2's branch id at every height from block 1 (Zecnero spec §6,
    /// 2026.1.2); a build that would start Mainnet under NU1 or the Genesis branch refuses to run.
    #[test]
    fn mainnet_signs_nu2_from_height_1() {
        assert_eq!(branch_id_for(Network::Mainnet, 1), BranchId::Nu6_3);
        assert_eq!(branch_schedule(Network::Mainnet), [(1, BranchId::Nu6_3)]);
        check_mainnet_branch(ZECNERO_NU2_BRANCH_ID).unwrap();
        for id in [ZECNERO_NU1_BRANCH_ID, ZECNERO_BRANCH_ID, 0xc8e7_1055] {
            let e = check_mainnet_branch(id).unwrap_err().to_string();
            assert!(e.contains("not NU2's 0x03524d5a"), "{id:#010x}: {e}");
        }
    }

    /// NU2 at the Testnet boundary and on Mainnet: the wallet's schedule is the vendored
    /// crate's, and the transaction version stays 5 (zcash_primitives would suggest 6 for
    /// `Nu6_3`).
    #[test]
    fn nu2_heights_and_tx_version() {
        let h = |n: u32| BlockHeight::from_u32(n);
        assert_eq!(TEST_NETWORK.activation_height(NetworkUpgrade::Nu6_3), Some(h(TESTNET_NU2_HEIGHT)));
        assert_eq!(
            Network::Mainnet.nu2_height(),
            MAIN_NETWORK.activation_height(NetworkUpgrade::Nu6_3).map(u32::from)
        );
        for (n, height) in [
            (Network::Testnet, TESTNET_NU2_HEIGHT - 1),
            (Network::Testnet, TESTNET_NU2_HEIGHT),
            (Network::Mainnet, 1),
            (Network::Mainnet, 1_000_000),
        ] {
            let vendored = match n {
                Network::Mainnet => BranchId::for_height(&MAIN_NETWORK, h(height)),
                _ => BranchId::for_height(&TEST_NETWORK, h(height)),
            };
            assert_eq!(branch_id_for(n, height), vendored, "{n} {height}");
            assert!(TX_VERSION.valid_in_branch(branch_id_for(n, height)));
        }
        assert_eq!(TX_VERSION, TxVersion::V5);
        assert_eq!(TxVersion::suggested_for_branch(BranchId::Nu6_3), TxVersion::V6, "why the builders set v5");
        assert_eq!(BranchId::Nu6_3.orchard_protocol_revision(), BranchId::Nu6_2.orchard_protocol_revision());
    }

    #[test]
    fn shielded_only_heights_and_expiry() {
        let _g = REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        assert!(Network::Mainnet.shielded_only_at(1));
        assert!(!Network::Regtest.shielded_only_at(1_000_000));
        let a = TESTNET_SHIELDED_ONLY_HEIGHT.expect("set");
        let t = Network::Testnet;
        assert!(!t.shielded_only_at(a - 1) && t.shielded_only_at(a));
        // Far from activation: the usual 40 blocks, with or without transparent outputs.
        assert_eq!(expiry_for(t, 1000, true), Some(1000 + EXPIRY_DELTA));
        assert_eq!(expiry_for(t, 1000, false), Some(1000 + EXPIRY_DELTA));
        // Within 40 blocks of activation, a transparent payment expires just before it.
        assert_eq!(expiry_for(t, a - 10, true), Some(a - 1));
        assert_eq!(expiry_for(t, a - 1, true), Some(a - 1));
        // Without transparent outputs, still never across NU1's branch change.
        assert_eq!(expiry_for(t, a - 10, false), Some(a - 1));
        // Nor across NU2's.
        assert_eq!(expiry_for(t, TESTNET_NU2_HEIGHT - 10, false), Some(TESTNET_NU2_HEIGHT - 1));
        assert_eq!(expiry_for(t, TESTNET_NU2_HEIGHT, false), Some(TESTNET_NU2_HEIGHT + EXPIRY_DELTA));
        // At and after activation: no transparent outputs at all.
        assert_eq!(expiry_for(t, a, true), None);
        assert_eq!(expiry_for(t, a + 5, false), Some(a + 5 + EXPIRY_DELTA));
        assert_eq!(expiry_for(Network::Mainnet, 7, true), None);
        set_regtest_nu1_height(None);
        assert_eq!(expiry_for(Network::Regtest, 7, true), Some(7 + EXPIRY_DELTA));
    }
}
