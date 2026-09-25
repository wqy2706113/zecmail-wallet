//! Sapling: ZIP-32 keys, full-node note scanning, witnesses, and Groth16 parameters.
//!
//! Scanning reads whole blocks from the local zecnerod (`getblock <h> 0`), so there is
//! no light-wallet server. For every Sapling output in chain order the note commitment is
//! appended to the wallet's copy of the Sapling commitment tree and to every witness the
//! wallet holds; outputs that decrypt with the wallet's external or internal IVK become
//! notes with a fresh witness. Spends are recognized by nullifier.
//!
//! Reorgs: the state after each of the last `REORG_DEPTH + 1` blocks is kept, with the
//! block hash. If the node's hash at the scanned height differs, the wallet rewinds to
//! the newest checkpoint still on the node's chain (zecnerod refuses reorgs deeper than
//! 20 blocks, spec "Reorg limit").

use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};

use incrementalmerkletree::frontier::CommitmentTree;
use incrementalmerkletree::witness::IncrementalWitness;
use sapling::keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey};
use sapling::note_encryption::{try_sapling_note_decryption, try_sapling_output_recovery, Zip212Enforcement};
use sapling::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};
use sapling::{Node, Note, PaymentAddress, Rseed};
use serde::{Deserialize, Serialize};
use zcash_primitives::merkle_tree::{
    read_commitment_tree, read_incremental_witness, write_commitment_tree, write_incremental_witness,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BranchId, NetworkConstants, Parameters};
use zip32::{AccountId, ChildIndex, Scope};

use crate::error::{Result, WalletError};
use crate::params::Network;
use crate::rpc::Rpc;

pub const REORG_DEPTH: u32 = 20;

/// Scan progress readable from another thread while `sync`/`rescan` runs (API v2.2).
#[derive(Debug, Default)]
pub struct ScanProgress {
    pub scanned: std::sync::atomic::AtomicU32,
    pub target: std::sync::atomic::AtomicU32,
}
pub type Tree = CommitmentTree<Node, 32>;
pub type Witness = IncrementalWitness<Node, 32>;

// ----------------------------------------------------------------------------- keys

pub struct SaplingKeys {
    pub xsk: ExtendedSpendingKey,
    pub xsk_internal: ExtendedSpendingKey,
    pub dfvk: DiversifiableFullViewingKey,
}

impl SaplingKeys {
    /// ZIP-32 `m_Sapling/32'/coin_type'/0'`.
    pub fn from_seed(network: Network, seed: &[u8]) -> SaplingKeys {
        let coin = network.coin_type();
        let master = ExtendedSpendingKey::master(seed);
        let xsk = ExtendedSpendingKey::from_path(
            &master,
            &[
                ChildIndex::hardened(32),
                ChildIndex::hardened(coin),
                ChildIndex::hardened(u32::from(AccountId::ZERO)),
            ],
        );
        let xsk_internal = xsk.derive_internal();
        let dfvk = xsk.to_diversifiable_full_viewing_key();
        SaplingKeys { xsk, xsk_internal, dfvk }
    }

    pub fn fvk(&self, scope: Scope) -> FullViewingKey {
        match scope {
            Scope::External => self.dfvk.fvk().clone(),
            Scope::Internal => self.dfvk.to_internal_fvk(),
        }
    }

    pub fn ivks(&self) -> [(Scope, PreparedIncomingViewingKey); 2] {
        [
            (Scope::External, PreparedIncomingViewingKey::new(&self.dfvk.to_ivk(Scope::External))),
            (Scope::Internal, PreparedIncomingViewingKey::new(&self.dfvk.to_ivk(Scope::Internal))),
        ]
    }

    pub fn ovk(&self, scope: Scope) -> OutgoingViewingKey {
        self.dfvk.to_ovk(scope)
    }

    /// The external address at the first valid diversifier index >= `j`.
    pub fn address_from(&self, j: u128) -> Result<(u128, PaymentAddress)> {
        let idx = zip32::DiversifierIndex::try_from(j).map_err(|_| WalletError::Internal("diversifier index".into()))?;
        let (i, a) = self
            .dfvk
            .find_address(idx)
            .ok_or_else(|| WalletError::Internal("no diversifier found".into()))?;
        Ok((u128::from(i), a))
    }

    pub fn change_address(&self) -> PaymentAddress {
        self.dfvk.change_address().1
    }
}

pub fn encode_address(network: Network, a: &PaymentAddress) -> String {
    use zcash_address::ToAddress;
    zcash_address::ZcashAddress::from_sapling(network.params().network_type(), a.to_bytes()).encode()
}

/// Parses a Sapling payment address for `network` (HRP from the vendored constants:
/// `ntestsapling` on Testnet, `nregtestsapling` on Regtest).
pub fn decode_address(network: Network, s: &str) -> Option<PaymentAddress> {
    let data = s.trim();
    let hrp = network.params().hrp_sapling_payment_address();
    let (h, bytes) = bech32::decode(data).ok()?;
    if h.as_str() != hrp || bytes.len() != 43 {
        return None;
    }
    let arr: [u8; 43] = bytes.try_into().ok()?;
    PaymentAddress::from_bytes(&arr)
}

// ----------------------------------------------------------------------------- state

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct NoteRec {
    pub txid: String,
    pub output_index: u32,
    pub height: u32,
    pub value: u64,
    pub internal: bool,
    /// `PaymentAddress::to_bytes`, hex.
    pub recipient: String,
    /// 1 byte (ZIP-212 flag: 2 = AfterZip212) + 32 bytes rseed, hex.
    pub rseed: String,
    pub nullifier: String,
    pub memo: String,
    /// Serialized incremental witness, hex.
    pub witness: String,
    pub spent_in: Option<String>,
    pub spent_height: Option<u32>,
}

impl NoteRec {
    pub fn note(&self) -> Result<Note> {
        let rb = hex::decode(&self.recipient).map_err(|_| corrupt("recipient"))?;
        let ra: [u8; 43] = rb.try_into().map_err(|_| corrupt("recipient"))?;
        let recipient = PaymentAddress::from_bytes(&ra).ok_or_else(|| corrupt("recipient"))?;
        let rs = hex::decode(&self.rseed).map_err(|_| corrupt("rseed"))?;
        if rs.len() != 33 {
            return Err(corrupt("rseed"));
        }
        let mut r = [0u8; 32];
        r.copy_from_slice(&rs[1..]);
        let rseed = match rs[0] {
            2 => Rseed::AfterZip212(r),
            1 => Rseed::BeforeZip212(
                Option::from(jubjub::Fr::from_bytes(&r)).ok_or_else(|| corrupt("rseed"))?,
            ),
            _ => return Err(corrupt("rseed")),
        };
        Ok(Note::from_parts(recipient, sapling::value::NoteValue::from_raw(self.value), rseed))
    }

    pub fn witness(&self) -> Result<Witness> {
        let b = hex::decode(&self.witness).map_err(|_| corrupt("witness"))?;
        read_incremental_witness::<Node, _, 32>(&b[..]).map_err(|_| corrupt("witness"))
    }
}

fn corrupt(what: &str) -> WalletError {
    WalletError::CorruptWalletFile(format!("sapling note {what}"))
}

fn rseed_hex(r: &Rseed) -> String {
    let mut v = Vec::with_capacity(33);
    match r {
        Rseed::AfterZip212(b) => {
            v.push(2);
            v.extend_from_slice(b);
        }
        Rseed::BeforeZip212(fr) => {
            v.push(1);
            v.extend_from_slice(&fr.to_bytes());
        }
    }
    hex::encode(v)
}

fn tree_hex(t: &Tree) -> String {
    let mut v = vec![];
    write_commitment_tree(t, &mut v).expect("vec write");
    hex::encode(v)
}

fn tree_from_hex(s: &str) -> Result<Tree> {
    let b = hex::decode(s).map_err(|_| corrupt("tree"))?;
    read_commitment_tree::<Node, _, 32>(&b[..]).map_err(|_| corrupt("tree"))
}

fn witness_hex(w: &Witness) -> String {
    let mut v = vec![];
    write_incremental_witness(w, &mut v).expect("vec write");
    hex::encode(v)
}

/// The scan cursor: everything the wallet knows after block `height`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ScanPoint {
    pub height: u32,
    pub block_hash: String,
    pub tree: String,
    pub notes: Vec<NoteRec>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SaplingState {
    pub birthday: u32,
    pub next_diversifier: u128,
    /// Diversifier index of the most recently handed-out address (None: the default one).
    #[serde(default)]
    pub current_diversifier: Option<u128>,
    /// None until the first scan.
    pub tip: Option<ScanPoint>,
    /// States after the previous blocks, newest last, at most REORG_DEPTH + 1.
    pub history: VecDeque<ScanPoint>,
}

impl SaplingState {
    pub fn new(birthday: u32) -> SaplingState {
        SaplingState { birthday: birthday.max(1), next_diversifier: 0, current_diversifier: None, tip: None, history: VecDeque::new() }
    }

    pub fn notes(&self) -> &[NoteRec] {
        self.tip.as_ref().map(|t| &t.notes[..]).unwrap_or(&[])
    }

    pub fn scanned_height(&self) -> Option<u32> {
        self.tip.as_ref().map(|t| t.height)
    }

    /// Anchor (tree root) at the scanned tip.
    pub fn anchor(&self) -> Result<sapling::Anchor> {
        let t = self.tip.as_ref().ok_or_else(|| WalletError::Internal("not scanned".into()))?;
        Ok(sapling::Anchor::from(tree_from_hex(&t.tree)?.root()))
    }
}

/// Outcome of a scan.
#[derive(Debug, Default)]
pub struct ScanReport {
    pub scanned_to: u32,
    pub rewound_from: Option<u32>,
    pub new_notes: u32,
}

/// Minimal Zecnero block parser: 140-byte header, empty Equihash solution (a single 0x00
/// compact size, spec "Header"), then the transactions.
pub fn parse_block_txs(raw: &[u8]) -> Result<Vec<Transaction>> {
    let mut r = raw;
    let mut hdr = [0u8; 140];
    r.read_exact(&mut hdr).map_err(|_| WalletError::Internal("short block".into()))?;
    let sol = read_compact(&mut r)?;
    let mut skip = vec![0u8; sol as usize];
    r.read_exact(&mut skip).map_err(|_| WalletError::Internal("short block".into()))?;
    let n = read_compact(&mut r)?;
    let mut txs = Vec::with_capacity(n as usize);
    for _ in 0..n {
        txs.push(Transaction::read(&mut r, BranchId::Nu6).map_err(|e| WalletError::Internal(format!("tx parse: {e}")))?);
    }
    if !r.is_empty() {
        return Err(WalletError::Internal("trailing bytes in block".into()));
    }
    Ok(txs)
}

fn read_compact(r: &mut &[u8]) -> Result<u64> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).map_err(|_| WalletError::Internal("short block".into()))?;
    Ok(match b[0] {
        0xfd => {
            let mut x = [0u8; 2];
            r.read_exact(&mut x).map_err(|_| WalletError::Internal("short block".into()))?;
            u16::from_le_bytes(x) as u64
        }
        0xfe => {
            let mut x = [0u8; 4];
            r.read_exact(&mut x).map_err(|_| WalletError::Internal("short block".into()))?;
            u32::from_le_bytes(x) as u64
        }
        0xff => {
            let mut x = [0u8; 8];
            r.read_exact(&mut x).map_err(|_| WalletError::Internal("short block".into()))?;
            u64::from_le_bytes(x)
        }
        v => v as u64,
    })
}

fn block_hash_at(rpc: &Rpc, h: u32) -> Result<String> {
    rpc.call("getblockhash", serde_json::json!([h]))?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| WalletError::Internal("getblockhash".into()))
}

/// Initial tree state before block `birthday` (the node's `z_gettreestate` at
/// `birthday - 1`).
fn initial_point(rpc: &Rpc, birthday: u32) -> Result<ScanPoint> {
    let h = birthday - 1;
    let v = rpc.call("z_gettreestate", serde_json::json!([h.to_string()]))?;
    let state = v
        .pointer("/sapling/commitments/finalState")
        .and_then(|s| s.as_str())
        .unwrap_or("000000");
    let tree = tree_from_hex(state)?;
    // Cross-check the root the node reports.
    if let Some(root) = v.pointer("/sapling/commitments/finalRoot").and_then(|s| s.as_str()) {
        let mut ours = [0u8; 32];
        ours.copy_from_slice(&tree.root().to_bytes());
        ours.reverse();
        if hex::encode(ours) != root {
            return Err(WalletError::Internal(format!("tree root mismatch at {h}: node {root}")));
        }
    }
    Ok(ScanPoint { height: h, block_hash: block_hash_at(rpc, h)?, tree: tree_hex(&tree), notes: vec![] })
}

/// Brings `state` up to `tip`, handling reorgs up to REORG_DEPTH.
pub fn scan(
    state: &mut SaplingState,
    keys: &SaplingKeys,
    rpc: &Rpc,
    tip: u32,
    progress: &ScanProgress,
) -> Result<ScanReport> {
    use std::sync::atomic::Ordering::Relaxed;
    progress.target.store(tip, Relaxed);
    let mut report = ScanReport::default();
    if state.tip.is_none() {
        state.tip = Some(initial_point(rpc, state.birthday)?);
    }
    // Reorg check: walk back until our recorded hash matches the node's.
    loop {
        let cur = state.tip.as_ref().expect("set");
        if cur.height > tip || block_hash_at(rpc, cur.height)? != cur.block_hash {
            let from = cur.height;
            match state.history.pop_back() {
                Some(prev) => {
                    report.rewound_from.get_or_insert(from);
                    state.tip = Some(prev);
                }
                None => {
                    return Err(WalletError::Internal(format!(
                        "chain reorganized deeper than {REORG_DEPTH} blocks below height {from}; rescan from the birthday"
                    )))
                }
            }
        } else {
            break;
        }
    }

    let ivks = keys.ivks();
    let nks = [
        (Scope::External, keys.dfvk.to_nk(Scope::External)),
        (Scope::Internal, keys.dfvk.to_nk(Scope::Internal)),
    ];
    let cur = state.tip.clone().expect("set");
    let mut tree = tree_from_hex(&cur.tree)?;
    let mut notes = cur.notes.clone();
    let mut witnesses: Vec<Option<Witness>> =
        notes.iter().map(|n| if n.spent_in.is_none() { n.witness().ok() } else { None }).collect();

    for h in cur.height + 1..=tip {
        let raw_hex = rpc.call("getblock", serde_json::json!([h.to_string(), 0]))?;
        let raw = hex::decode(raw_hex.as_str().unwrap_or("")).map_err(|_| WalletError::Internal("getblock hex".into()))?;
        let txs = parse_block_txs(&raw)?;
        for tx in &txs {
            let txid = tx.txid().to_string();
            let Some(bundle) = tx.sapling_bundle() else { continue };
            for sp in bundle.shielded_spends() {
                let nf = hex::encode(sp.nullifier().0);
                for (i, n) in notes.iter_mut().enumerate() {
                    if n.nullifier == nf && n.spent_in.is_none() {
                        n.spent_in = Some(txid.clone());
                        n.spent_height = Some(h);
                        witnesses[i] = None;
                    }
                }
            }
            for (oi, out) in bundle.shielded_outputs().iter().enumerate() {
                let node = Node::from_cmu(out.cmu());
                tree.append(node).map_err(|_| WalletError::Internal("tree full".into()))?;
                for w in witnesses.iter_mut().flatten() {
                    w.append(node).map_err(|_| WalletError::Internal("witness full".into()))?;
                }
                for (scope, ivk) in &ivks {
                    if let Some((note, _addr, memo)) = try_sapling_note_decryption(ivk, out, Zip212Enforcement::On) {
                        let w = Witness::from_tree(tree.clone()).ok_or_else(|| WalletError::Internal("witness".into()))?;
                        let pos = u64::from(w.witnessed_position());
                        let nk = &nks.iter().find(|(s, _)| s == scope).expect("both scopes").1;
                        let nf = note.nf(nk, pos);
                        notes.push(NoteRec {
                            txid: txid.clone(),
                            output_index: oi as u32,
                            height: h,
                            value: note.value().inner(),
                            internal: *scope == Scope::Internal,
                            recipient: hex::encode(note.recipient().to_bytes()),
                            rseed: rseed_hex(note.rseed()),
                            nullifier: hex::encode(nf.0),
                            memo: hex::encode(memo),
                            witness: witness_hex(&w),
                            spent_in: None,
                            spent_height: None,
                        });
                        witnesses.push(Some(w));
                        report.new_notes += 1;
                        break;
                    }
                }
            }
        }
        for (n, w) in notes.iter_mut().zip(&witnesses) {
            if let Some(w) = w {
                n.witness = witness_hex(w);
            }
        }
        progress.scanned.store(h, Relaxed);
        let point = ScanPoint { height: h, block_hash: block_hash_at(rpc, h)?, tree: tree_hex(&tree), notes: notes.clone() };
        if let Some(old) = state.tip.replace(point) {
            state.history.push_back(old);
            while state.history.len() > REORG_DEPTH as usize + 1 {
                state.history.pop_front();
            }
        }
    }
    report.scanned_to = state.tip.as_ref().map(|t| t.height).unwrap_or(0);
    Ok(report)
}

/// Decodes a 512-byte memo into text if it is a text memo.
pub fn memo_text(memo_hex: &str) -> Option<String> {
    let b = hex::decode(memo_hex).ok()?;
    let mb = zcash_protocol::memo::MemoBytes::from_bytes(&b).ok()?;
    match zcash_protocol::memo::Memo::try_from(mb).ok()? {
        zcash_protocol::memo::Memo::Text(t) => Some(t.to_string()),
        _ => None,
    }
}

/// Recovers `(recipient, value, memo)` of every Sapling output of `tx` with `ovk`.
pub fn recover_outputs(tx: &Transaction, ovk: &OutgoingViewingKey) -> Vec<Option<(PaymentAddress, u64, [u8; 512])>> {
    let Some(b) = tx.sapling_bundle() else { return vec![] };
    b.shielded_outputs()
        .iter()
        .map(|o| try_sapling_output_recovery(ovk, o, Zip212Enforcement::On).map(|(n, a, m)| (a, n.value().inner(), m)))
        .collect()
}

// ----------------------------------------------------------------------------- params

/// BLAKE2b-512 of the Sapling Groth16 parameters, as pinned in zcash_proofs 0.30.0
/// `src/lib.rs:50-51` (`SAPLING_SPEND_HASH`, `SAPLING_OUTPUT_HASH`).
pub const SAPLING_SPEND_HASH: &str = "8270785a1a0d0bc77196f000ee6d221c9c9894f55307bd9357c3f0105d31ca63991ab91324160d8f53e2bbd3c2633a6eb8bdf5205d822e7f3f73edac51b2b70c";
pub const SAPLING_OUTPUT_HASH: &str = "657e3d38dbb5cb5e7dd2970e8b03d69b4787dd907285b5a7f0790dcc8072f60bf593b32cc2d1c030e00ff5ae64bf84c5c3beb84ddc841d48264b4a171744d028";
pub const PARAMS_MIRROR: &str = "https://downloads.zecnero.org";

fn blake2b_hex(b: &[u8]) -> String {
    blake2b_simd::Params::new().hash_length(64).hash(b).to_hex().to_string()
}

fn read_verified(p: &Path, hash: &str) -> Option<Vec<u8>> {
    let b = std::fs::read(p).ok()?;
    (blake2b_hex(&b) == hash).then_some(b)
}

pub fn params_dirs() -> Vec<PathBuf> {
    let mut v = vec![];
    if let Some(d) = zcash_proofs::default_params_folder() {
        v.push(d);
    }
    if let Some(d) = dirs::data_dir() {
        v.push(d.join("zecnero-wallet").join("params"));
    }
    // Beside the executable (the GUI zip's offline fallback).
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            v.push(d.to_path_buf());
            v.push(d.join("params"));
        }
    }
    v
}

/// Loads the Sapling prover. Looks in the params folders, then downloads from the
/// Zecnero mirror. Every byte used is BLAKE2b-verified against the pinned hashes.
pub fn load_prover() -> Result<zcash_proofs::prover::LocalTxProver> {
    let find = |name: &str, hash: &str| params_dirs().into_iter().find_map(|d| read_verified(&d.join(name), hash));
    let spend = match find("sapling-spend.params", SAPLING_SPEND_HASH) {
        Some(b) => b,
        None => download("sapling-spend.params", SAPLING_SPEND_HASH)?,
    };
    let output = match find("sapling-output.params", SAPLING_OUTPUT_HASH) {
        Some(b) => b,
        None => download("sapling-output.params", SAPLING_OUTPUT_HASH)?,
    };
    Ok(zcash_proofs::prover::LocalTxProver::from_bytes(&spend, &output))
}

fn download(name: &str, hash: &str) -> Result<Vec<u8>> {
    let dir = dirs::data_dir()
        .map(|d| d.join("zecnero-wallet").join("params"))
        .ok_or_else(|| WalletError::ParamsDownload("no data directory to store the parameters in".into()))?;
    download_to(PARAMS_MIRROR, name, hash, &dir)
}

/// Downloads `base/name`, checks its BLAKE2b-512 against `hash`, and only then stores it
/// atomically as `dir/name`. Any failure is `ParamsDownload`, never a node error.
pub fn download_to(base: &str, name: &str, hash: &str, dir: &Path) -> Result<Vec<u8>> {
    let url = format!("{base}/{name}");
    let err = |m: String| WalletError::ParamsDownload(m);
    let resp = ureq::get(&url)
        .timeout(std::time::Duration::from_secs(900))
        .call()
        .map_err(|e| err(format!("downloading {url}: {e}")))?;
    let mut b = Vec::new();
    resp.into_reader()
        .take(200 * 1024 * 1024)
        .read_to_end(&mut b)
        .map_err(|e| err(format!("reading {url}: {e}")))?;
    if blake2b_hex(&b) != hash {
        return Err(err(format!("{name} from {url} failed its BLAKE2b check ({} bytes); not used", b.len())));
    }
    crate::storage::atomic_write(&dir.join(name), &b).map_err(|e| err(format!("saving {name}: {e}")))?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sapling_address_hrp_and_roundtrip() {
        let seed = [7u8; 64];
        let k = SaplingKeys::from_seed(Network::Testnet, &seed);
        let (_, a) = k.address_from(0).unwrap();
        let s = encode_address(Network::Testnet, &a);
        assert!(s.starts_with("ntestsapling1"), "{s}");
        assert_eq!(decode_address(Network::Testnet, &s), Some(a));
        assert_eq!(decode_address(Network::Regtest, &s), None);
        let r = encode_address(Network::Regtest, &a);
        assert!(r.starts_with("nregtestsapling1"), "{r}");
    }

    #[test]
    fn mainnet_sapling_uses_coin_type_8733() {
        let seed = [7u8; 64];
        let k = SaplingKeys::from_seed(Network::Mainnet, &seed);
        let manual = ExtendedSpendingKey::from_path(
            &ExtendedSpendingKey::master(&seed),
            &[ChildIndex::hardened(32), ChildIndex::hardened(8733), ChildIndex::hardened(0)],
        );
        assert_eq!(k.xsk.to_bytes(), manual.to_bytes());
        let t = SaplingKeys::from_seed(Network::Testnet, &seed);
        assert_ne!(k.xsk.to_bytes(), t.xsk.to_bytes());
        let (_, a) = k.address_from(0).unwrap();
        let s = encode_address(Network::Mainnet, &a);
        assert!(s.starts_with("ns1"), "{s}");
        assert_eq!(decode_address(Network::Mainnet, &s), Some(a));
        assert_eq!(decode_address(Network::Testnet, &s), None);
    }

    #[test]
    fn empty_tree_state_parses() {
        let t = tree_from_hex("000000").unwrap();
        assert_eq!(t.size(), 0);
    }

    /// Real download from the Zecnero mirror into an empty directory. Network test.
    #[test]
    #[ignore = "downloads ~51 MB from downloads.zecnero.org"]
    fn params_download_from_mirror_verifies() {
        let dir = tempfile::tempdir().unwrap();
        for (name, hash) in [("sapling-output.params", SAPLING_OUTPUT_HASH), ("sapling-spend.params", SAPLING_SPEND_HASH)] {
            let b = download_to(PARAMS_MIRROR, name, hash, dir.path()).unwrap();
            println!("{name}: {} bytes, BLAKE2b ok", b.len());
            assert!(read_verified(&dir.path().join(name), hash).is_some());
        }
        // A wrong hash is refused and nothing is stored.
        let d2 = tempfile::tempdir().unwrap();
        let e = download_to(PARAMS_MIRROR, "sapling-output.params", SAPLING_SPEND_HASH, d2.path()).unwrap_err();
        assert!(matches!(e, WalletError::ParamsDownload(_)), "{e:?}");
        assert!(!d2.path().join("sapling-output.params").exists());
        // An unreachable mirror is a ParamsDownload error, not a node error.
        let e = download_to("https://127.0.0.1:9", "sapling-output.params", SAPLING_OUTPUT_HASH, d2.path()).unwrap_err();
        assert!(matches!(e, WalletError::ParamsDownload(_)), "{e:?}");
    }

    #[test]
    fn local_params_verify_if_present() {
        // ~/.zcash-params on the build machine; skipped if absent.
        if let Some(d) = zcash_proofs::default_params_folder() {
            if d.join("sapling-output.params").exists() {
                assert!(read_verified(&d.join("sapling-output.params"), SAPLING_OUTPUT_HASH).is_some());
                assert!(read_verified(&d.join("sapling-output.params"), SAPLING_SPEND_HASH).is_none());
            }
        }
    }
}
