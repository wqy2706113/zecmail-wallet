//! Viewing keys: export (ZIP-316 unified full and incoming viewing keys, the ZIP-32 Sapling
//! extended full viewing key) and import, for watch-only wallets (API v4.2).
//!
//! Encodings, all with Zecnero's prefixes from the vendored zcash_protocol constants:
//!
//! | key | Mainnet | Testnet | Regtest |
//! |---|---|---|---|
//! | unified full viewing key (UFVK, ZIP-316) | `nuview1…` | `nuviewtest1…` | `nuviewregtest1…` |
//! | unified incoming viewing key (UIVK, ZIP-316) | `nuivk1…` | `nuivktest1…` | `nuivkregtest1…` |
//! | Sapling extended full viewing key (ZIP-32) | `nxviews1…` | `nxviewtestsapling1…` | `nxviewregtestsapling1…` |
//! | Sapling incoming viewing key (spec "Sapling Encodings") | `nivks1…` | `nivktestsapling1…` | `nivkregtestsapling1…` |
//!
//! The HRPs are those of the vendored zcash_protocol constants, except the Sapling incoming
//! viewing key's, which zcash_protocol does not carry: Mainnet and Testnet from the spec's
//! table ("Sapling Encodings", `sec:addressencodings`), Regtest by the same pattern as the
//! other Regtest prefixes. A bare Sapling `ivk` (32 bytes) has no diversifier key, so it can
//! decrypt deposits but can neither make addresses nor say which diversified address was paid:
//! it is exported for other tools, and a watch-only wallet imports the unified incoming viewing
//! key instead (also offered with only its Sapling item: diversifier key and `ivk`, ZIP-316).
//!
//! The keys are those of account 0 (`m_Sapling/32'/coin_type'/0'`, `m_Orchard/32'/coin_type'/0'`;
//! coin type 8733 on Mainnet, 1 on Testnet and Regtest). The transparent (mining) key is not
//! part of any export: transparent addresses only receive coinbase on Zecnero, and an exchange
//! never takes transparent deposits.
//!
//! Mainnet is Orchard only (API v4.3): its keys carry only the Orchard item, it has no Sapling
//! forms, and an imported Mainnet key is used for its Orchard item alone.
//!
//! What each key reveals:
//! - **Full viewing key** (UFVK or Sapling extfvk): every incoming payment (amount, memo,
//!   receiving address) and every outgoing payment (recipient, amount, memo) of the account,
//!   and which notes are spent, so the exact balance. Not the power to spend.
//! - **Incoming viewing key** (UIVK): incoming payments to the account's external addresses
//!   (amount, memo, receiving address) only. Not spends, change, outgoing payments or the
//!   balance after spends. Not the power to spend.

use orchard::keys::{
    FullViewingKey as OrchardFvk, IncomingViewingKey as OrchardIvk,
    OutgoingViewingKey as OrchardOvk, Scope as OScope,
};
use sapling::keys::{NullifierDerivingKey, OutgoingViewingKey, PreparedIncomingViewingKey};
use sapling::zip32::{
    DiversifiableFullViewingKey, ExtendedFullViewingKey, IncomingViewingKey as SaplingIvk,
};
use sapling::PaymentAddress;
use serde::{Deserialize, Serialize};
use zcash_address::unified::{self, Container, Encoding};
use zcash_protocol::consensus::{NetworkConstants, NetworkType, Parameters};
use zip32::Scope;

use crate::error::{Result, WalletError};
use crate::params::Network;

/// A wallet's Sapling viewing capability.
// One per wallet: the size difference between the variants does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum SaplingView {
    /// Full viewing key: both scopes, nullifiers, outgoing recovery.
    Full(DiversifiableFullViewingKey),
    /// Incoming viewing key: external scope only, no nullifiers.
    Incoming(SaplingIvk),
}

/// A wallet's Orchard viewing capability.
#[derive(Clone, Debug)]
pub enum OrchardView {
    Full(OrchardFvk),
    Incoming(OrchardIvk),
}

/// Viewing keys of one account: what a scan, the address book and the history need. A
/// seeded wallet has full keys for both pools; a watch-only wallet has what was imported.
#[derive(Clone, Debug)]
pub struct ViewingKeys {
    pub sapling: Option<SaplingView>,
    pub orchard: Option<OrchardView>,
}

/// What a watch-only wallet can see (API v4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ViewScope {
    /// A full viewing key: incoming, outgoing, spends and the exact balance.
    Full,
    /// An incoming viewing key: incoming payments to external addresses only.
    Incoming,
}

/// The encodings of one account's viewing keys, as `export` returns them (API v4.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ViewingKeyExport {
    pub network: Network,
    /// ZIP-316 unified full viewing key: Sapling and Orchard items (`nuview1…`). `None` for a
    /// watch-only wallet imported from an incoming viewing key.
    pub ufvk: Option<String>,
    /// ZIP-316 unified incoming viewing key: Sapling and Orchard items (`nuivk1…`).
    pub uivk: String,
    /// ZIP-32 Sapling extended full viewing key (`nxviews1…`), the zcashd
    /// `z_exportviewingkey` format. Only from a seeded wallet (it carries the chain code), or
    /// from a watch-only wallet imported from one.
    pub sapling_extfvk: Option<String>,
    /// The Sapling incoming viewing key as a UIVK with only its Sapling item (`nuivk1…`): the
    /// Sapling-only key a watch-only wallet can import.
    pub sapling_uivk: Option<String>,
    /// The bare Sapling incoming viewing key in the spec's encoding (`nivks1…`). It cannot make
    /// addresses or attribute deposits to them, so watch-only wallets do not import it.
    pub sapling_ivk: Option<String>,
}

/// HRP of a bare Sapling incoming viewing key (spec "Sapling Encodings").
pub fn sapling_ivk_hrp(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "nivks",
        Network::Testnet => "nivktestsapling",
        Network::Regtest => "nivkregtestsapling",
    }
}

/// HRP of a bare (non-extended) Sapling full viewing key (spec "Sapling Encodings").
fn sapling_fvk_hrp(network: Network) -> &'static str {
    match network {
        Network::Mainnet => "nviews",
        Network::Testnet => "nviewtestsapling",
        Network::Regtest => "nviewregtestsapling",
    }
}

fn net_type(network: Network) -> NetworkType {
    network.params().network_type()
}

fn bad(m: impl Into<String>) -> WalletError {
    WalletError::InvalidKey(m.into())
}

impl ViewingKeys {
    /// Full keys of a seeded wallet.
    pub fn full(dfvk: DiversifiableFullViewingKey, ofvk: OrchardFvk) -> ViewingKeys {
        ViewingKeys {
            sapling: Some(SaplingView::Full(dfvk)),
            orchard: Some(OrchardView::Full(ofvk)),
        }
    }

    /// The full Orchard key alone: a seeded wallet on a network without Sapling (Mainnet).
    pub fn orchard_only(ofvk: OrchardFvk) -> ViewingKeys {
        ViewingKeys {
            sapling: None,
            orchard: Some(OrchardView::Full(ofvk)),
        }
    }

    /// Full or incoming. A key that is full in one pool and incoming in the other does not
    /// exist in either encoding, so one answer covers both pools.
    pub fn scope(&self) -> ViewScope {
        let full = matches!(self.sapling, Some(SaplingView::Full(_)) | None)
            && matches!(self.orchard, Some(OrchardView::Full(_)) | None);
        if full {
            ViewScope::Full
        } else {
            ViewScope::Incoming
        }
    }

    /// The Sapling full viewing key, if this is one.
    pub fn sapling_dfvk(&self) -> Option<&DiversifiableFullViewingKey> {
        match &self.sapling {
            Some(SaplingView::Full(d)) => Some(d),
            _ => None,
        }
    }

    /// The Orchard full viewing key, if this is one.
    pub fn orchard_fvk(&self) -> Option<&OrchardFvk> {
        match &self.orchard {
            Some(OrchardView::Full(f)) => Some(f),
            _ => None,
        }
    }

    /// Prepared Sapling IVKs to trial-decrypt with: external and internal for a full key,
    /// external only for an incoming key.
    pub fn sapling_ivks(&self) -> Vec<(Scope, PreparedIncomingViewingKey)> {
        match &self.sapling {
            Some(SaplingView::Full(d)) => vec![
                (
                    Scope::External,
                    PreparedIncomingViewingKey::new(&d.to_ivk(Scope::External)),
                ),
                (
                    Scope::Internal,
                    PreparedIncomingViewingKey::new(&d.to_ivk(Scope::Internal)),
                ),
            ],
            Some(SaplingView::Incoming(i)) => vec![(Scope::External, i.prepare())],
            None => vec![],
        }
    }

    /// Sapling nullifier deriving key of `scope` (full keys only).
    pub fn sapling_nk(&self, scope: Scope) -> Option<NullifierDerivingKey> {
        self.sapling_dfvk().map(|d| d.to_nk(scope))
    }

    /// Sapling outgoing viewing key of `scope` (full keys only).
    pub fn sapling_ovk(&self, scope: Scope) -> Option<OutgoingViewingKey> {
        self.sapling_dfvk().map(|d| d.to_ovk(scope))
    }

    /// Orchard IVKs to trial-decrypt with, with their scopes.
    pub fn orchard_ivks(&self) -> Vec<(OScope, OrchardIvk)> {
        match &self.orchard {
            Some(OrchardView::Full(f)) => vec![
                (OScope::External, f.to_ivk(OScope::External)),
                (OScope::Internal, f.to_ivk(OScope::Internal)),
            ],
            Some(OrchardView::Incoming(i)) => vec![(OScope::External, i.clone())],
            None => vec![],
        }
    }

    /// Orchard outgoing viewing keys (full keys only).
    pub fn orchard_ovks(&self) -> Vec<OrchardOvk> {
        self.orchard_fvk()
            .map(|f| vec![f.to_ovk(OScope::External), f.to_ovk(OScope::Internal)])
            .unwrap_or_default()
    }

    /// The external Sapling address at the first valid diversifier index >= `j`.
    pub fn sapling_address_from(&self, j: u128) -> Result<(u128, PaymentAddress)> {
        let idx = zip32::DiversifierIndex::try_from(j)
            .map_err(|_| WalletError::Internal("diversifier index".into()))?;
        let found = match &self.sapling {
            Some(SaplingView::Full(d)) => d.find_address(idx),
            Some(SaplingView::Incoming(i)) => i.find_address(idx),
            None => {
                return Err(WalletError::WatchOnly(
                    "this watch-only wallet has no Sapling key".into(),
                ))
            }
        };
        let (i, a) = found.ok_or_else(|| WalletError::Internal("no diversifier found".into()))?;
        Ok((u128::from(i), a))
    }

    /// The external Orchard address at diversifier index `j` (every index is valid).
    pub fn orchard_address(&self, j: u128) -> Option<orchard::Address> {
        let idx = zip32::DiversifierIndex::try_from(j).ok()?;
        match &self.orchard {
            Some(OrchardView::Full(f)) => Some(f.address_at(idx, OScope::External)),
            Some(OrchardView::Incoming(i)) => Some(i.address_at(idx)),
            None => None,
        }
    }

    /// Diversifier index and scope of one of this account's Sapling addresses.
    pub fn sapling_index_of(&self, a: &PaymentAddress) -> Option<(u128, Scope)> {
        match &self.sapling {
            Some(SaplingView::Full(d)) => d.decrypt_diversifier(a).map(|(j, s)| (u128::from(j), s)),
            Some(SaplingView::Incoming(i)) => i
                .decrypt_diversifier(a)
                .map(|j| (u128::from(j), Scope::External)),
            None => None,
        }
    }

    /// Diversifier index and scope of one of this account's Orchard addresses.
    pub fn orchard_index_of(&self, a: &orchard::Address) -> Option<(u128, OScope)> {
        for (scope, ivk) in self.orchard_ivks() {
            if let Some(j) = ivk.diversifier_index(a) {
                return Some((u128::from(j), scope));
            }
        }
        None
    }

    /// The Sapling change (internal) address, full keys only.
    pub fn sapling_change_address(&self) -> Option<PaymentAddress> {
        self.sapling_dfvk().map(|d| d.change_address().1)
    }

    /// The Orchard change (internal) address, full keys only.
    pub fn orchard_change_address(&self) -> Option<orchard::Address> {
        self.orchard_fvk()
            .map(|f| f.address_at(0u32, OScope::Internal))
    }

    /// ZIP-316 unified full viewing key, if both parts are full keys.
    pub fn encode_ufvk(&self, network: Network) -> Option<String> {
        if self.scope() != ViewScope::Full {
            return None;
        }
        let mut items = vec![];
        if let Some(f) = self.orchard_fvk() {
            items.push(unified::Fvk::Orchard(f.to_bytes()));
        }
        if let Some(d) = self.sapling_dfvk() {
            items.push(unified::Fvk::Sapling(d.to_bytes()));
        }
        unified::Ufvk::try_from_items(items)
            .ok()
            .map(|u| u.encode(&net_type(network)))
    }

    fn sapling_ivk(&self) -> Option<SaplingIvk> {
        match &self.sapling {
            Some(SaplingView::Full(d)) => Some(d.to_external_ivk()),
            Some(SaplingView::Incoming(i)) => Some(i.clone()),
            None => None,
        }
    }

    fn orchard_ivk(&self) -> Option<OrchardIvk> {
        match &self.orchard {
            Some(OrchardView::Full(f)) => Some(f.to_ivk(OScope::External)),
            Some(OrchardView::Incoming(i)) => Some(i.clone()),
            None => None,
        }
    }

    /// ZIP-316 unified incoming viewing key (external scope).
    pub fn encode_uivk(&self, network: Network) -> Result<String> {
        let mut items = vec![];
        if let Some(i) = self.orchard_ivk() {
            items.push(unified::Ivk::Orchard(i.to_bytes()));
        }
        if let Some(i) = self.sapling_ivk() {
            items.push(unified::Ivk::Sapling(i.to_bytes()));
        }
        let u = unified::Uivk::try_from_items(items)
            .map_err(|e| WalletError::Internal(format!("unified IVK: {e}")))?;
        Ok(u.encode(&net_type(network)))
    }

    /// The Sapling incoming viewing key as a UIVK with only a Sapling item.
    pub fn encode_sapling_uivk(&self, network: Network) -> Option<String> {
        let i = self.sapling_ivk()?;
        unified::Uivk::try_from_items(vec![unified::Ivk::Sapling(i.to_bytes())])
            .ok()
            .map(|u| u.encode(&net_type(network)))
    }

    /// The bare Sapling incoming viewing key, `nivks1…` (32 bytes, Bech32).
    pub fn encode_sapling_ivk(&self, network: Network) -> Option<String> {
        let i = self.sapling_ivk()?;
        let hrp = bech32::Hrp::parse(sapling_ivk_hrp(network)).expect("valid HRP");
        bech32::encode::<bech32::Bech32>(hrp, &i.to_bytes()[32..]).ok()
    }

    /// The same keys reduced to incoming viewing keys (what a deposit watcher needs).
    pub fn to_incoming(&self) -> ViewingKeys {
        ViewingKeys {
            sapling: self.sapling_ivk().map(SaplingView::Incoming),
            orchard: self.orchard_ivk().map(OrchardView::Incoming),
        }
    }
}

/// Encodes a ZIP-32 Sapling extended full viewing key with the network's HRP (Bech32, as
/// zcashd's `z_exportviewingkey`).
pub fn encode_sapling_extfvk(network: Network, xfvk: &ExtendedFullViewingKey) -> String {
    let mut v = vec![];
    xfvk.write(&mut v).expect("vec write");
    let hrp = bech32::Hrp::parse(network.params().hrp_sapling_extended_full_viewing_key())
        .expect("valid HRP");
    bech32::encode::<bech32::Bech32>(hrp, &v).expect("length within Bech32 limits")
}

/// What `decode` found.
#[derive(Clone, Debug)]
pub struct DecodedKey {
    pub keys: ViewingKeys,
    /// "ufvk", "uivk" or "sapling-extfvk".
    pub encoding: &'static str,
}

/// Parses a viewing key of `network`: a unified full or incoming viewing key, or a Sapling
/// extended full viewing key. Refuses Zcash keys, other Zecnero networks' keys, spending keys
/// and keys with no shielded item this wallet can scan.
pub fn decode(network: Network, s: &str) -> Result<DecodedKey> {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    if lower.contains("secret") {
        return Err(bad("this is a spending key, not a viewing key; a watch-only wallet never holds a spending key"));
    }
    for (p, what) in [
        ("uview", "unified full viewing key"),
        ("uivk", "unified incoming viewing key"),
        ("zxview", "Sapling viewing key"),
    ] {
        if lower.starts_with(p) {
            return Err(bad(format!(
                "this is a Zcash {what}; Zecnero viewing keys start with nuview, nuivk or nxview (see `viewing-key`)"
            )));
        }
    }
    let want = net_type(network);
    let found_name = |n: NetworkType| match n {
        NetworkType::Main => "Mainnet",
        NetworkType::Test => "Testnet",
        NetworkType::Regtest => "Regtest",
    };
    if let Ok((net, ufvk)) = unified::Ufvk::decode(s) {
        if net != want {
            return Err(WalletError::WrongNetwork {
                expected: network,
                found: found_name(net).into(),
            });
        }
        let mut k = ViewingKeys {
            sapling: None,
            orchard: None,
        };
        for item in ufvk.items() {
            match item {
                unified::Fvk::Sapling(b) => {
                    k.sapling = Some(SaplingView::Full(
                        DiversifiableFullViewingKey::from_bytes(&b)
                            .ok_or_else(|| bad("invalid Sapling item"))?,
                    ))
                }
                unified::Fvk::Orchard(b) => {
                    k.orchard = Some(OrchardView::Full(
                        OrchardFvk::from_bytes(&b).ok_or_else(|| bad("invalid Orchard item"))?,
                    ))
                }
                // Transparent (mining) and unknown items are not scanned.
                _ => {}
            }
        }
        return checked(network, k, "ufvk");
    }
    if let Ok((net, uivk)) = unified::Uivk::decode(s) {
        if net != want {
            return Err(WalletError::WrongNetwork {
                expected: network,
                found: found_name(net).into(),
            });
        }
        let mut k = ViewingKeys {
            sapling: None,
            orchard: None,
        };
        for item in uivk.items() {
            match item {
                unified::Ivk::Sapling(b) => {
                    k.sapling = Some(SaplingView::Incoming(
                        Option::from(SaplingIvk::from_bytes(&b))
                            .ok_or_else(|| bad("invalid Sapling item"))?,
                    ))
                }
                unified::Ivk::Orchard(b) => {
                    k.orchard = Some(OrchardView::Incoming(
                        Option::from(OrchardIvk::from_bytes(&b))
                            .ok_or_else(|| bad("invalid Orchard item"))?,
                    ))
                }
                _ => {}
            }
        }
        return checked(network, k, "uivk");
    }
    if let Ok(parsed) = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(s) {
        let hrp = parsed.hrp().to_string();
        for n in [Network::Mainnet, Network::Testnet, Network::Regtest] {
            if hrp == sapling_ivk_hrp(n) || hrp == sapling_fvk_hrp(n) {
                return Err(bad(format!(
                    "a bare Sapling {} key ({hrp}…) has no diversifier key, so a watch-only wallet could neither make \
                     deposit addresses nor attribute deposits to them; import the unified {} viewing key \
                     (`viewing-key{}` on the wallet that holds the seed) instead",
                    if hrp.starts_with("nivk") { "incoming viewing" } else { "full viewing" },
                    if hrp.starts_with("nivk") { "incoming" } else { "full" },
                    if hrp.starts_with("nivk") { " --incoming" } else { "" },
                )));
            }
            if hrp == n.params().hrp_sapling_extended_full_viewing_key() {
                if n != network {
                    return Err(WalletError::WrongNetwork {
                        expected: network,
                        found: n.to_string(),
                    });
                }
                let bytes: Vec<u8> = parsed.byte_iter().collect();
                let x = ExtendedFullViewingKey::read(&bytes[..])
                    .map_err(|_| bad("invalid Sapling extended full viewing key"))?;
                let k = ViewingKeys {
                    sapling: Some(SaplingView::Full(x.to_diversifiable_full_viewing_key())),
                    orchard: None,
                };
                return checked(network, k, "sapling-extfvk");
            }
        }
    }
    Err(bad(
        "not a Zecnero viewing key (expected nuview…, nuivk… or nxview…)",
    ))
}

fn checked(network: Network, mut k: ViewingKeys, encoding: &'static str) -> Result<DecodedKey> {
    // No Sapling note can exist on a network without Sapling: its Sapling item is not scanned.
    if !network.sapling_allowed_at(1) {
        k.sapling = None;
        if k.orchard.is_none() {
            return Err(bad(format!(
                "Zecnero {network} is Orchard only and this key has no Orchard item; import the unified viewing key \
                 (`viewing-key`) of a {network} wallet"
            )));
        }
    }
    if k.sapling.is_none() && k.orchard.is_none() {
        return Err(bad(
            "the key has no Sapling or Orchard item; transparent viewing keys are not supported",
        ));
    }
    Ok(DecodedKey { keys: k, encoding })
}

/// The warnings the CLI prints before a viewing key (API v4.2).
pub const FULL_KEY_WARNING: &str = "A FULL viewing key shows everything this wallet receives and sends: every \
incoming and outgoing amount, memo and address, and the exact balance, now and for all past and future \
transactions. It cannot spend. Anyone who has it can watch this wallet forever: give it only to systems you \
control (an exchange's cold watch-only view, an auditor), never paste it into a website, and store it like a \
password.";

pub const INCOMING_KEY_WARNING: &str = "An INCOMING viewing key shows every payment this wallet receives on its \
addresses (amount, memo, receiving address), now and for all past and future transactions. It does not show \
spends, change or outgoing payments, and it cannot spend. Use it for a deposit watcher; keep it private, as \
it reveals every deposit.";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::orchard_pool::OrchardKeys;
    use crate::sapling::SaplingKeys;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    fn keys(net: Network) -> (SaplingKeys, OrchardKeys, ViewingKeys) {
        let seed = crate::keys::SeedPhrase::parse(ABANDON).unwrap().to_seed();
        let s = SaplingKeys::from_seed(net, &seed[..]);
        let o = OrchardKeys::from_seed(net, &seed[..]).unwrap();
        let v = ViewingKeys::full(s.dfvk.clone(), o.fvk.clone());
        (s, o, v)
    }

    #[test]
    fn prefixes_per_network() {
        for (net, f, i, x) in [
            (Network::Mainnet, "nuview1", "nuivk1", "nxviews1"),
            (
                Network::Testnet,
                "nuviewtest1",
                "nuivktest1",
                "nxviewtestsapling1",
            ),
            (
                Network::Regtest,
                "nuviewregtest1",
                "nuivkregtest1",
                "nxviewregtestsapling1",
            ),
        ] {
            let (s, _, v) = keys(net);
            let ufvk = v.encode_ufvk(net).unwrap();
            let uivk = v.encode_uivk(net).unwrap();
            #[allow(deprecated)]
            let xfvk = encode_sapling_extfvk(net, &s.xsk.to_extended_full_viewing_key());
            assert!(ufvk.starts_with(f), "{ufvk}");
            assert!(uivk.starts_with(i), "{uivk}");
            assert!(xfvk.starts_with(x), "{xfvk}");
            assert!(v.encode_sapling_uivk(net).unwrap().starts_with(i));
            let bare = v.encode_sapling_ivk(net).unwrap();
            assert!(
                bare.starts_with(&format!("{}1", sapling_ivk_hrp(net))),
                "{bare}"
            );
            // Not importable: no diversifier key.
            assert!(
                matches!(decode(net, &bare), Err(WalletError::InvalidKey(m)) if m.contains("diversifier"))
            );
        }
        // The spec's HRPs for Mainnet and the Testnet.
        assert_eq!(
            (
                sapling_ivk_hrp(Network::Mainnet),
                sapling_ivk_hrp(Network::Testnet)
            ),
            ("nivks", "nivktestsapling")
        );
    }

    #[test]
    fn roundtrip_full_and_incoming() {
        let net = Network::Testnet;
        let (s, o, v) = keys(net);
        // UFVK: both pools, full; same addresses, nullifier keys and change addresses.
        let d = decode(net, &v.encode_ufvk(net).unwrap()).unwrap();
        assert_eq!(d.encoding, "ufvk");
        assert_eq!(d.keys.scope(), ViewScope::Full);
        assert_eq!(d.keys.sapling_dfvk().unwrap().to_bytes(), s.dfvk.to_bytes());
        assert_eq!(d.keys.orchard_fvk().unwrap().to_bytes(), o.fvk.to_bytes());
        for j in [0u128, 1, 7, 1000] {
            assert_eq!(
                d.keys.sapling_address_from(j).unwrap(),
                s.address_from(j).unwrap()
            );
            assert_eq!(d.keys.orchard_address(j).unwrap(), o.address(j).unwrap());
        }
        assert_eq!(d.keys.sapling_change_address(), Some(s.change_address()));
        // UIVK: incoming only, same external addresses, attribution by index works, no change
        // address, no nullifier key, no outgoing keys.
        let d = decode(net, &v.encode_uivk(net).unwrap()).unwrap();
        assert_eq!((d.encoding, d.keys.scope()), ("uivk", ViewScope::Incoming));
        let (j, a) = s.address_from(5).unwrap();
        assert_eq!(d.keys.sapling_address_from(5).unwrap(), (j, a));
        assert_eq!(d.keys.sapling_index_of(&a), Some((j, Scope::External)));
        assert_eq!(
            d.keys.sapling_index_of(&s.change_address()),
            None,
            "an IVK does not see change"
        );
        assert_eq!(
            d.keys.orchard_index_of(&o.address(9).unwrap()).map(|x| x.0),
            Some(9)
        );
        assert!(
            d.keys.sapling_change_address().is_none()
                && d.keys.sapling_nk(Scope::External).is_none()
        );
        assert!(d.keys.orchard_ovks().is_empty() && d.keys.encode_ufvk(net).is_none());
        // Re-exporting the imported IVK gives the same string.
        assert_eq!(
            d.keys.encode_uivk(net).unwrap(),
            v.encode_uivk(net).unwrap()
        );
        assert_eq!(
            v.to_incoming().encode_uivk(net).unwrap(),
            v.encode_uivk(net).unwrap()
        );
        // Sapling extfvk (zcashd format): Sapling only.
        #[allow(deprecated)]
        let x = encode_sapling_extfvk(net, &s.xsk.to_extended_full_viewing_key());
        let d = decode(net, &x).unwrap();
        assert_eq!(d.encoding, "sapling-extfvk");
        assert_eq!(d.keys.sapling_dfvk().unwrap().to_bytes(), s.dfvk.to_bytes());
        assert!(d.keys.orchard.is_none());
        // Sapling-only UIVK.
        let d = decode(net, &v.encode_sapling_uivk(net).unwrap()).unwrap();
        assert!(d.keys.orchard.is_none() && d.keys.sapling.is_some());
        // The bare Sapling IVK is the 32-byte ivk of the external scope, as in the UIVK item.
        let bare = v.encode_sapling_ivk(net).unwrap();
        let p = bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(&bare).unwrap();
        let bytes: Vec<u8> = p.byte_iter().collect();
        assert_eq!(bytes, s.dfvk.to_external_ivk().to_bytes()[32..].to_vec());
        assert_eq!(bytes, s.dfvk.to_ivk(Scope::External).to_repr().to_vec());
    }

    #[test]
    fn refusals() {
        let (s, _, v) = keys(Network::Testnet);
        let t = v.encode_ufvk(Network::Testnet).unwrap();
        assert!(matches!(
            decode(Network::Mainnet, &t),
            Err(WalletError::WrongNetwork { .. })
        ));
        assert!(matches!(
            decode(Network::Regtest, &v.encode_uivk(Network::Testnet).unwrap()),
            Err(WalletError::WrongNetwork { .. })
        ));
        #[allow(deprecated)]
        let x = encode_sapling_extfvk(Network::Testnet, &s.xsk.to_extended_full_viewing_key());
        assert!(matches!(
            decode(Network::Mainnet, &x),
            Err(WalletError::WrongNetwork { .. })
        ));
        for z in [
            "uview1qqqqqqqqqqqqq",
            "uivk1abc",
            "zxviews1qqqqqq",
            "zmr-secret-extended-key-main1qqqq",
            "nmH2sBPxwa1KyUGqPf37WMsk9ZQrWM7uZ67",
            "",
        ] {
            assert!(
                matches!(decode(Network::Mainnet, z), Err(WalletError::InvalidKey(_))),
                "{z}"
            );
        }
        // A one-character change breaks the checksum.
        let mut broken = t.clone();
        let last = broken.pop().unwrap();
        broken.push(if last == 'q' { 'p' } else { 'q' });
        assert!(decode(Network::Testnet, &broken).is_err());
    }

    /// Fixed vectors for the BIP-39 "abandon … about" seed (Mainnet, coin type 8733), so a
    /// change of derivation or encoding cannot pass unnoticed. Generated by this code (there
    /// is no independent Zecnero implementation); the Sapling and Orchard parts are checked
    /// against the library's own ZIP-32 derivation in `roundtrip_full_and_incoming`.
    #[test]
    fn mainnet_keys_are_used_for_orchard_only() {
        let net = Network::Mainnet;
        let (_, o, v) = keys(net);
        // A Mainnet key with a Sapling item is used for its Orchard item alone.
        for s in [v.encode_ufvk(net).unwrap(), v.encode_uivk(net).unwrap()] {
            let d = decode(net, &s).unwrap();
            assert!(d.keys.sapling.is_none(), "{s}");
            assert_eq!(d.keys.orchard_address(3), Some(o.address(3).unwrap()));
        }
        // Sapling-only keys have nothing to scan on Mainnet.
        assert!(matches!(
            decode(net, &v.encode_sapling_uivk(net).unwrap()),
            Err(WalletError::InvalidKey(_))
        ));
        #[allow(deprecated)]
        let x = encode_sapling_extfvk(net, &keys(net).0.xsk.to_extended_full_viewing_key());
        assert!(matches!(decode(net, &x), Err(WalletError::InvalidKey(_))));
        // The Orchard-only export round-trips with one item.
        let only = ViewingKeys::orchard_only(o.fvk.clone());
        let u = only.encode_ufvk(net).unwrap();
        let (_, parsed) = unified::Ufvk::decode(&u).unwrap();
        assert_eq!(parsed.items().len(), 1);
        assert!(only.encode_sapling_uivk(net).is_none() && only.encode_sapling_ivk(net).is_none());
        // The Testnet keeps both items.
        let t = keys(Network::Testnet).2;
        assert!(
            decode(Network::Testnet, &t.encode_ufvk(Network::Testnet).unwrap())
                .unwrap()
                .keys
                .sapling
                .is_some()
        );
    }

    #[test]
    fn mainnet_vectors_are_stable() {
        let (_, _, v) = keys(Network::Mainnet);
        assert_eq!(v.encode_ufvk(Network::Mainnet).unwrap(), MAINNET_UFVK);
        assert_eq!(v.encode_uivk(Network::Mainnet).unwrap(), MAINNET_UIVK);
    }

    const MAINNET_UFVK: &str = "nuview1d8kw0xps6tdc00v90ymhape75yt28tuwwxm6qwh3wx3q0dl2pgakdwa8wejezjqtc9e9mtjl6035su93dv4vd8drq7dek53lgkmp6u6c8yhv0m7fwn2n64s207w06uuknn57fmm65nmfxjahatledcqjfdk5kl2y2f997c3fdhlqtl2n34nyyxskrrp9n8q3lwdfmk79uxppvhalltjmug64a3zdshdxhfpveyjmgyupxueta6fdcc0uf9gc4yp4t4jadtadypkhtk9kgh8qx3lmf5npznty09zqmql7ht67zrk293j9d9pa3qm00209xs7a9lzrjcd2vqly9ss5ryfs9zdf4w5jxkqfa6cs3669gcg9q9m0m0znmu2prar9d0fs9zcflrzw2";
    const MAINNET_UIVK: &str = "nuivk184cykq03ssp00rezjc2gej5pa7v6xkemj4uzjey6wwzndsv2xjyqvy6vesm630mxg3x6kslpvpqkzy3qcctzhqq5exe206x0p73l4e9nq57fsswqs6jw6kgzcpl6d7pyu3uatpzv0n4tuj7mdq8ccsprejqk69sy7nck5qcgdp0au7l3nmn25cjzfcwwy2k87jex5hqr3vd2l9tyqej3l2vndre4244rd33easglye4lg8n623p";
}
