//! Orchard: ZIP-32 keys, unified addresses (ZIP-316), note records and the note
//! commitment tree.
//!
//! Keys: one Orchard account per wallet, `m_Orchard/32'/coin_type'/0'` (coin type 1 on
//! Testnet and Regtest, 8733 on Mainnet), from the same BIP-39 seed as the transparent and
//! Sapling keys. Change goes to the account's internal-scope address.
//!
//! Tree and witnesses: the wallet keeps the Orchard note commitment tree as an
//! `incrementalmerkletree` frontier and one incremental witness per unspent note, exactly
//! as it does for Sapling. Both live in the same scan checkpoints (see `sapling::ScanPoint`),
//! so a reorg rewinds the two pools together to the same block. Proofs are made under the
//! fixed post-NU6.2 circuit: `params::check_linked_constants` refuses to run otherwise.

use incrementalmerkletree::frontier::CommitmentTree;
use incrementalmerkletree::witness::IncrementalWitness;
use orchard::keys::{FullViewingKey, IncomingViewingKey, OutgoingViewingKey, Scope, SpendAuthorizingKey, SpendingKey};
use orchard::note::{NoteVersion, RandomSeed, Rho};
use orchard::tree::MerkleHashOrchard;
use orchard::value::NoteValue;
use orchard::{Address, Note};
use serde::{Deserialize, Serialize};
use zcash_address::unified::{self, Container, Encoding};
use zcash_primitives::merkle_tree::{
    read_commitment_tree, read_incremental_witness, write_commitment_tree, write_incremental_witness,
};
use zcash_protocol::consensus::Parameters;

use crate::error::{Result, WalletError};
use crate::params::Network;

pub type OrchardTree = CommitmentTree<MerkleHashOrchard, 32>;
pub type OrchardWitness = IncrementalWitness<MerkleHashOrchard, 32>;

// ----------------------------------------------------------------------------- keys

pub struct OrchardKeys {
    sk: SpendingKey,
    pub fvk: FullViewingKey,
}

impl OrchardKeys {
    /// ZIP-32 `m_Orchard/32'/coin_type'/0'`.
    pub fn from_seed(network: Network, seed: &[u8]) -> Result<OrchardKeys> {
        let sk = SpendingKey::from_zip32_seed(seed, network.coin_type(), zip32::AccountId::ZERO)
            .map_err(|e| WalletError::Internal(format!("orchard zip32: {e:?}")))?;
        let fvk = FullViewingKey::from(&sk);
        Ok(OrchardKeys { sk, fvk })
    }

    pub fn ask(&self) -> SpendAuthorizingKey {
        SpendAuthorizingKey::from(&self.sk)
    }

    /// The external address at diversifier index `j` (every index is valid for Orchard).
    pub fn address(&self, j: u128) -> Result<Address> {
        let idx = zip32::DiversifierIndex::try_from(j).map_err(|_| WalletError::Internal("diversifier index".into()))?;
        Ok(self.fvk.address_at(idx, Scope::External))
    }

    /// The change (internal-scope) address.
    pub fn change_address(&self) -> Address {
        self.fvk.address_at(0u32, Scope::Internal)
    }

    pub fn ovk(&self, scope: Scope) -> OutgoingViewingKey {
        self.fvk.to_ovk(scope)
    }
}

/// Viewing keys for the scan: external and internal IVKs.
pub fn ivks(fvk: &FullViewingKey) -> [IncomingViewingKey; 2] {
    [fvk.to_ivk(Scope::External), fvk.to_ivk(Scope::Internal)]
}

// ----------------------------------------------------------------------------- addresses

/// A unified address (ZIP-316) with an Orchard receiver and, when given, Sapling and P2PKH
/// receivers. HRP `nu` / `nutest` / `nuregtest` from the vendored constants.
pub fn encode_unified(network: Network, orchard: &Address, sapling: Option<&sapling::PaymentAddress>, p2pkh: Option<[u8; 20]>) -> Result<String> {
    let mut items = vec![unified::Receiver::Orchard(orchard.to_raw_address_bytes())];
    if let Some(s) = sapling {
        items.push(unified::Receiver::Sapling(s.to_bytes()));
    }
    if let Some(h) = p2pkh {
        items.push(unified::Receiver::P2pkh(h));
    }
    let ua = unified::Address::try_from_items(items).map_err(|e| WalletError::Internal(format!("unified address: {e}")))?;
    Ok(ua.encode(&network.params().network_type()))
}

/// The receivers of a decoded unified address that this wallet can pay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedReceivers {
    pub orchard: Option<Address>,
    pub sapling: Option<sapling::PaymentAddress>,
    pub p2pkh: Option<[u8; 20]>,
    pub p2sh: Option<[u8; 20]>,
}

/// Decodes a unified address. `Ok(None)`: not a unified address at all. A unified address
/// of another network is `WrongNetwork`; Zcash's `u1…` / `utest1…` are refused like Zcash
/// t-addresses, because their HRPs are not Zecnero's.
pub fn decode_unified(network: Network, s: &str) -> Result<Option<UnifiedReceivers>> {
    let s = s.trim();
    let (net, ua) = match unified::Address::decode(s) {
        Ok(x) => x,
        Err(_) => {
            // Zcash unified addresses (u1…, utest1…, uregtest1…) do not decode under the
            // vendored HRPs: say so instead of "invalid address".
            let lower = s.to_ascii_lowercase();
            if lower.starts_with("u1") || lower.starts_with("utest1") || lower.starts_with("uregtest1") {
                return Err(WalletError::InvalidAddress(format!(
                    "{s} is a Zcash unified address; Zecnero unified addresses start with nu1 (Mainnet), nutest1 or nuregtest1"
                )));
            }
            return Ok(None);
        }
    };
    let want = network.params().network_type();
    if net != want {
        let found = match net {
            zcash_protocol::consensus::NetworkType::Main => "Mainnet",
            zcash_protocol::consensus::NetworkType::Test => "Testnet",
            zcash_protocol::consensus::NetworkType::Regtest => "Regtest",
        };
        return Err(WalletError::WrongNetwork { expected: network, found: found.into() });
    }
    let mut r = UnifiedReceivers { orchard: None, sapling: None, p2pkh: None, p2sh: None };
    for item in ua.items() {
        match item {
            unified::Receiver::Orchard(b) => {
                r.orchard = Some(
                    Option::from(Address::from_raw_address_bytes(&b))
                        .ok_or_else(|| WalletError::InvalidAddress(format!("{s}: invalid Orchard receiver")))?,
                )
            }
            unified::Receiver::Sapling(b) => {
                r.sapling = Some(
                    sapling::PaymentAddress::from_bytes(&b)
                        .ok_or_else(|| WalletError::InvalidAddress(format!("{s}: invalid Sapling receiver")))?,
                )
            }
            unified::Receiver::P2pkh(h) => r.p2pkh = Some(h),
            unified::Receiver::P2sh(h) => r.p2sh = Some(h),
            unified::Receiver::Unknown { .. } => {}
        }
    }
    Ok(Some(r))
}

/// A unified address with only this Orchard receiver (for showing Orchard recipients).
pub fn encode_orchard_only(network: Network, a: &Address) -> String {
    encode_unified(network, a, None, None).unwrap_or_else(|_| hex::encode(a.to_raw_address_bytes()))
}

// ----------------------------------------------------------------------------- notes

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct OrchardNoteRec {
    pub txid: String,
    pub action_index: u32,
    pub height: u32,
    pub value: u64,
    pub internal: bool,
    /// `Address::to_raw_address_bytes`, hex.
    pub recipient: String,
    /// 32 bytes, hex.
    pub rho: String,
    /// 32 bytes, hex.
    pub rseed: String,
    pub nullifier: String,
    pub memo: String,
    /// Serialized incremental witness, hex (empty once spent).
    pub witness: String,
    pub spent_in: Option<String>,
    pub spent_height: Option<u32>,
}

fn corrupt(what: &str) -> WalletError {
    WalletError::CorruptWalletFile(format!("orchard note {what}"))
}

fn arr32(s: &str, what: &str) -> Result<[u8; 32]> {
    hex::decode(s).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| corrupt(what))
}

impl OrchardNoteRec {
    #[allow(clippy::too_many_arguments)]
    pub fn new(txid: String, action_index: u32, height: u32, note: &Note, internal: bool, nf: [u8; 32], memo: &[u8; 512]) -> Self {
        OrchardNoteRec {
            txid,
            action_index,
            height,
            value: note.value().inner(),
            internal,
            recipient: hex::encode(note.recipient().to_raw_address_bytes()),
            rho: hex::encode(note.rho().to_bytes()),
            rseed: hex::encode(note.rseed().as_bytes()),
            nullifier: hex::encode(nf),
            memo: hex::encode(memo),
            witness: String::new(),
            spent_in: None,
            spent_height: None,
        }
    }

    /// Rebuilds the note. Only V2 (ZIP-212) notes exist in v5 Orchard bundles.
    pub fn note(&self) -> Result<Note> {
        let rb = hex::decode(&self.recipient).map_err(|_| corrupt("recipient"))?;
        let ra: [u8; 43] = rb.try_into().map_err(|_| corrupt("recipient"))?;
        let recipient: Address = Option::from(Address::from_raw_address_bytes(&ra)).ok_or_else(|| corrupt("recipient"))?;
        let rho: Rho = Option::from(Rho::from_bytes(&arr32(&self.rho, "rho")?)).ok_or_else(|| corrupt("rho"))?;
        let rseed: RandomSeed =
            Option::from(RandomSeed::from_bytes(arr32(&self.rseed, "rseed")?, &rho)).ok_or_else(|| corrupt("rseed"))?;
        let note: Note = Option::from(Note::from_parts(recipient, NoteValue::from_raw(self.value), rho, rseed, NoteVersion::V2))
            .ok_or_else(|| corrupt("parts"))?;
        Ok(note)
    }

    pub fn witness(&self) -> Result<OrchardWitness> {
        let b = hex::decode(&self.witness).map_err(|_| corrupt("witness"))?;
        read_incremental_witness::<MerkleHashOrchard, _, 32>(&b[..]).map_err(|_| corrupt("witness"))
    }
}

pub fn tree_hex(t: &OrchardTree) -> String {
    let mut v = vec![];
    write_commitment_tree(t, &mut v).expect("vec write");
    hex::encode(v)
}

pub fn tree_from_hex(s: &str) -> Result<OrchardTree> {
    let b = hex::decode(s).map_err(|_| corrupt("tree"))?;
    read_commitment_tree::<MerkleHashOrchard, _, 32>(&b[..]).map_err(|_| corrupt("tree"))
}

pub fn witness_hex(w: &OrchardWitness) -> String {
    let mut v = vec![];
    write_incremental_witness(w, &mut v).expect("vec write");
    hex::encode(v)
}

/// Hex of a tree root as zecnerod prints the Orchard `finalRoot` of `z_gettreestate`: the
/// serialized bytes in order. (Sapling's `finalRoot` is byte-reversed; Orchard's is not.)
pub fn root_rpc_hex(t: &OrchardTree) -> String {
    hex::encode(t.root().to_bytes())
}

/// Recovers `(recipient, value)` of every Orchard action of `bundle` with the first of `ovks`
/// that opens it; `None` for actions none of them opens.
pub fn recover_outputs<A: orchard::bundle::Authorization, V>(
    bundle: &orchard::Bundle<A, V>,
    ovks: &[OutgoingViewingKey],
) -> Vec<Option<(Address, u64, [u8; 512])>> {
    (0..bundle.actions().len())
        .map(|i| ovks.iter().find_map(|k| bundle.recover_output_with_ovk(i, k)).map(|(n, a, m)| (a, n.value().inner(), m)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    #[test]
    fn orchard_keys_use_the_network_coin_type() {
        let seed = crate::keys::SeedPhrase::parse(ABANDON).unwrap().to_seed();
        for (net, coin) in [(Network::Testnet, 1u32), (Network::Regtest, 1), (Network::Mainnet, 8733)] {
            let k = OrchardKeys::from_seed(net, &seed[..]).unwrap();
            let manual = SpendingKey::from_zip32_seed(&seed[..], coin, zip32::AccountId::ZERO).unwrap();
            assert_eq!(k.sk.to_bytes(), manual.to_bytes(), "{net}");
        }
        let t = OrchardKeys::from_seed(Network::Testnet, &seed[..]).unwrap();
        let m = OrchardKeys::from_seed(Network::Mainnet, &seed[..]).unwrap();
        assert_ne!(t.sk.to_bytes(), m.sk.to_bytes());
        // Deterministic, and the change address is internal-scope.
        let t2 = OrchardKeys::from_seed(Network::Testnet, &seed[..]).unwrap();
        assert_eq!(t.address(0).unwrap(), t2.address(0).unwrap());
        assert_eq!(t.fvk.scope_for_address(&t.change_address()), Some(Scope::Internal));
        assert_eq!(t.fvk.scope_for_address(&t.address(5).unwrap()), Some(Scope::External));
    }

    #[test]
    fn unified_address_roundtrip_and_network_checks() {
        let seed = [7u8; 64];
        let o = OrchardKeys::from_seed(Network::Testnet, &seed).unwrap();
        let s = crate::sapling::SaplingKeys::from_seed(Network::Testnet, &seed);
        let (_, sa) = s.address_from(0).unwrap();
        let oa = o.address(0).unwrap();
        for (net, hrp) in [(Network::Testnet, "nutest1"), (Network::Regtest, "nuregtest1"), (Network::Mainnet, "nu1")] {
            let ua = encode_unified(net, &oa, Some(&sa), Some([3u8; 20])).unwrap();
            assert!(ua.starts_with(hrp), "{ua}");
            let r = decode_unified(net, &ua).unwrap().unwrap();
            assert_eq!(r.orchard, Some(oa));
            assert_eq!(r.sapling, Some(sa));
            assert_eq!(r.p2pkh, Some([3u8; 20]));
        }
        let ua_t = encode_unified(Network::Testnet, &oa, None, None).unwrap();
        assert!(matches!(decode_unified(Network::Mainnet, &ua_t), Err(WalletError::WrongNetwork { .. })));
        assert!(matches!(decode_unified(Network::Testnet, "nmH2sBPxwa1KyUGqPf37WMsk9ZQrWM7uZ67"), Ok(None)));
        // A Zcash Mainnet unified address (ZIP-316 test vector style prefix) is refused.
        let zcash_ua = "u1l8xunezsvhq8fgzfl7404m450nwnd76zshscn6nfys7vyz2ywyh4cc5daaq0c7q2su5lqfh23sp7fkf3kt27ve5948mzpfdvckzaect2jtte308mkwlycj2u0eac077wu70vqcetkxf";
        assert!(matches!(decode_unified(Network::Mainnet, zcash_ua), Err(WalletError::InvalidAddress(_))));
    }

    #[test]
    fn note_record_roundtrip() {
        let o = OrchardKeys::from_seed(Network::Regtest, &[9u8; 64]).unwrap();
        let rho = Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = (0u8..=255).find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option()).unwrap();
        let note = Note::from_parts(o.address(0).unwrap(), NoteValue::from_raw(12345), rho, rseed, NoteVersion::V2).unwrap();
        let nf = note.nullifier(&o.fvk).to_bytes();
        let rec = OrchardNoteRec::new("ab".into(), 1, 7, &note, false, nf, &[0u8; 512]);
        let back = rec.note().unwrap();
        assert_eq!(orchard::note::ExtractedNoteCommitment::from(back.commitment()).to_bytes(), orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes());
        assert_eq!(back.nullifier(&o.fvk).to_bytes(), nf);
        let mut tree = OrchardTree::empty();
        tree.append(MerkleHashOrchard::from_cmx(&note.commitment().into())).unwrap();
        let t2 = tree_from_hex(&tree_hex(&tree)).unwrap();
        assert_eq!(t2.root(), tree.root());
        assert_eq!(tree_from_hex("000000").unwrap().size(), 0);
    }

    /// `z_gettreestate 110` on a Regtest zecnerod (ws-a NU1) after ten Orchard commitments:
    /// the frontier parses and its root is `finalRoot` as printed, bytes not reversed.
    #[test]
    fn node_tree_state_vector() {
        let state = "0130c520be91f5401e99ff3a0b33d7572d366169f8fc1c0cabfb1538581152d01c01c028aa24185e7de1f7c34eb35ef91beb7a3620004135e51810c0f7f233d7e6201f0000012b14a50f521b3a2757d9537f2833c586fec0adfc5503e2192cb1135eb994333200000000000000000000000000000000000000000000000000000000";
        let t = tree_from_hex(state).unwrap();
        assert_eq!(t.size(), 10);
        assert_eq!(root_rpc_hex(&t), "b8d265c33bd4a46b35306b6ac5f47091f16e168d988f5a5b8a56e3be2b0d9506");
        assert_eq!(tree_hex(&t), state);
    }
}
