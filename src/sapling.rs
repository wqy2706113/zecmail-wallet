//! Sapling: ZIP-32 keys, full-node note scanning, witnesses, and Groth16 parameters.
//!
//! Scanning reads whole blocks from the node (`getblock <h> 0`), so there is no
//! light-wallet server and the node never learns which outputs are the wallet's: every
//! block from the wallet's birthday is downloaded, and trial decryption happens here.
//! For every Sapling output in chain order the note commitment is appended to the
//! wallet's copy of the Sapling commitment tree and to every witness the wallet holds;
//! outputs that decrypt with the wallet's external or internal IVK become notes with a
//! fresh witness. Spends are recognized by nullifier.
//!
//! Blocks are fetched in JSON-RPC batches by a prefetch thread while the previous batch
//! is decrypted. Each block's hash is computed from its header (SHA256d of the full
//! header, spec "Block ID") and its previous-block hash must match the block before it,
//! so no `getblockhash` call is needed per block.
//!
//! Reorgs: the state after each of the last `REORG_DEPTH + 1` blocks below the node's tip
//! is kept, with the block hash. If the node's hash at the scanned height differs, the
//! wallet rewinds to the newest checkpoint still on the node's chain (zecnerod refuses
//! reorgs deeper than 20 blocks, spec "Reorg limit"). Blocks deeper than that are final,
//! so a catch-up scan keeps no state for them.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use incrementalmerkletree::frontier::CommitmentTree;
use incrementalmerkletree::witness::IncrementalWitness;
use sapling::keys::{FullViewingKey, OutgoingViewingKey, PreparedIncomingViewingKey};
use sapling::note_encryption::{try_sapling_note_decryption, try_sapling_output_recovery, Zip212Enforcement};
use sapling::zip32::{DiversifiableFullViewingKey, ExtendedSpendingKey};
use sapling::{Node, Note, PaymentAddress, Rseed};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zcash_primitives::merkle_tree::{
    read_commitment_tree, read_incremental_witness, write_commitment_tree, write_incremental_witness,
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BranchId, NetworkConstants, Parameters};
use zip32::{AccountId, ChildIndex, Scope};

use crate::error::{Result, WalletError};
use crate::orchard_pool::{OrchardNoteRec, OrchardTree, OrchardWitness};
use crate::params::Network;
use crate::rpc::Rpc;
use crate::viewkey::ViewingKeys;
use orchard::tree::MerkleHashOrchard;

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

/// The scan cursor: everything the wallet knows after block `height`, for both shielded
/// pools, so a reorg rewinds Sapling and Orchard together.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ScanPoint {
    pub height: u32,
    pub block_hash: String,
    pub tree: String,
    pub notes: Vec<NoteRec>,
    /// Orchard note commitment tree after this block, hex (wallet file v2). Empty in points
    /// written by v0.2.x, which are never scanned from: opening such a file restarts the scan.
    #[serde(default)]
    pub orchard_tree: String,
    #[serde(default)]
    pub orchard_notes: Vec<OrchardNoteRec>,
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
    /// Transactions that received or spent this wallet's notes, by txid (for history
    /// without asking the node about them).
    #[serde(default)]
    pub txs: BTreeMap<String, TxInfo>,
    /// Hash of every block in which the scan found a note of this wallet, by height (API
    /// v4.2): the exchange cursors name the block a deposit is in. Rewound with the scan.
    #[serde(default)]
    pub note_blocks: BTreeMap<u32, String>,
}

impl SaplingState {
    pub fn new(birthday: u32) -> SaplingState {
        SaplingState {
            birthday: birthday.max(1),
            next_diversifier: 0,
            current_diversifier: None,
            tip: None,
            history: VecDeque::new(),
            txs: BTreeMap::new(),
            note_blocks: BTreeMap::new(),
        }
    }

    pub fn notes(&self) -> &[NoteRec] {
        self.tip.as_ref().map(|t| &t.notes[..]).unwrap_or(&[])
    }

    pub fn orchard_notes(&self) -> &[OrchardNoteRec] {
        self.tip.as_ref().map(|t| &t.orchard_notes[..]).unwrap_or(&[])
    }

    /// Orchard anchor (tree root) at the scanned tip.
    pub fn orchard_anchor(&self) -> Result<orchard::Anchor> {
        let t = self.tip.as_ref().ok_or_else(|| WalletError::Internal("not scanned".into()))?;
        Ok(orchard::Anchor::from(crate::orchard_pool::tree_from_hex(&t.orchard_tree)?.root()))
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

/// A transaction as the wallet's history needs it. Built from the raw transaction, so a
/// scanned block and a `getrawtransaction` answer give the same record.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TxInfo {
    pub txid: String,
    /// None while unmined.
    pub height: Option<u32>,
    /// Block time, unix seconds.
    pub time: Option<i64>,
    pub coinbase: bool,
    /// Transparent inputs as (previous txid, output index).
    pub inputs: Vec<(String, u32)>,
    /// Transparent outputs by index: value and address (P2PKH/P2SH only).
    pub outputs: Vec<(u64, Option<String>)>,
    pub sapling_spends: u32,
    /// Sapling value balance (positive: value leaving the Sapling pool).
    pub sapling_value_balance: i64,
    /// Sapling and Orchard outputs to others, recovered with the wallet's outgoing viewing keys.
    pub sent_to: Vec<(String, u64)>,
    /// Orchard actions (each may hold a real or a dummy spend). Wallet file v2.
    #[serde(default)]
    pub orchard_actions: u32,
    /// Orchard value balance (positive: value leaving the Orchard pool). Wallet file v2.
    #[serde(default)]
    pub orchard_value_balance: i64,
}

/// The transparent address a standard output script pays, if it is P2PKH or P2SH.
pub fn script_address(network: Network, script: &[u8]) -> Option<String> {
    let p = network.params();
    let (prefix, hash) = match script {
        [0x76, 0xa9, 0x14, h @ .., 0x88, 0xac] if h.len() == 20 => (p.b58_pubkey_address_prefix(), h),
        [0xa9, 0x14, h @ .., 0x87] if h.len() == 20 => (p.b58_script_address_prefix(), h),
        _ => return None,
    };
    let mut v = prefix.to_vec();
    v.extend_from_slice(hash);
    Some(bs58::encode(v).with_check().into_string())
}

/// Builds the history record of `tx`. `dfvk` and `ofvk` recover the recipients of our own
/// shielded sends (outputs to our own addresses are left out).
pub fn tx_info(
    network: Network,
    tx: &Transaction,
    height: Option<u32>,
    time: Option<i64>,
    dfvk: &DiversifiableFullViewingKey,
    ofvk: &orchard::keys::FullViewingKey,
) -> TxInfo {
    tx_info_view(
        network,
        tx,
        height,
        time,
        &ViewingKeys::full(dfvk.clone(), ofvk.clone()),
    )
}

/// As [`tx_info`], with whatever viewing keys the wallet has (API v4.2): outgoing payments
/// are recovered only with full viewing keys.
pub fn tx_info_view(
    network: Network,
    tx: &Transaction,
    height: Option<u32>,
    time: Option<i64>,
    keys: &ViewingKeys,
) -> TxInfo {
    let (mut inputs, mut outputs, mut coinbase) = (vec![], vec![], false);
    if let Some(b) = tx.transparent_bundle() {
        coinbase = b.is_coinbase();
        if !coinbase {
            for i in &b.vin {
                let mut h = *i.prevout().hash();
                h.reverse();
                inputs.push((hex::encode(h), i.prevout().n()));
            }
        }
        for o in &b.vout {
            outputs.push((o.value().into_u64(), script_address(network, &o.script_pubkey().0 .0)));
        }
    }
    let (mut sapling_spends, mut sapling_value_balance, mut sent_to) = (0, 0, vec![]);
    if let Some(b) = tx.sapling_bundle() {
        sapling_spends = b.shielded_spends().len() as u32;
        sapling_value_balance = i64::from(*b.value_balance());
        if let Some(ovk) = keys.sapling_ovk(Scope::External) {
            for (addr, v, _) in recover_outputs(tx, &ovk).into_iter().flatten() {
                if v == 0 || keys.sapling_index_of(&addr).is_some() {
                    continue;
                }
                sent_to.push((encode_address(network, &addr), v));
            }
        }
    }
    let (mut orchard_actions, mut orchard_value_balance) = (0, 0);
    if let Some(b) = tx.orchard_bundle() {
        orchard_actions = b.actions().len() as u32;
        orchard_value_balance = i64::from(*b.value_balance());
        let ovks = keys.orchard_ovks();
        for (addr, v, _) in crate::orchard_pool::recover_outputs(b, &ovks).into_iter().flatten() {
            if v == 0 || keys.orchard_index_of(&addr).is_some() {
                continue;
            }
            sent_to.push((crate::orchard_pool::encode_orchard_only(network, &addr), v));
        }
    }
    TxInfo {
        txid: tx.txid().to_string(),
        height,
        time,
        coinbase,
        inputs,
        outputs,
        sapling_spends,
        sapling_value_balance,
        sent_to,
        orchard_actions,
        orchard_value_balance,
    }
}

/// Outcome of a scan.
#[derive(Debug, Default)]
pub struct ScanReport {
    pub scanned_to: u32,
    pub rewound_from: Option<u32>,
    pub new_notes: u32,
    /// The scan reached the tip it was given.
    pub done: bool,
}

/// What the wallet reads from a block header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockHeader {
    /// Display (byte-reversed) hex, as zecnerod prints it.
    pub hash: String,
    pub prev_hash: String,
    pub time: u32,
}

/// Minimal Zecnero block parser: 140-byte header, the Equihash solution field (empty in
/// Zecnero: a single 0x00 compact size, spec "Header"), then the transactions. The block
/// hash is SHA256d of the header including the solution field (spec "Block ID").
pub fn parse_block(raw: &[u8]) -> Result<(BlockHeader, Vec<Transaction>)> {
    let mut r = raw;
    let mut hdr = [0u8; 140];
    r.read_exact(&mut hdr).map_err(|_| WalletError::Internal("short block".into()))?;
    let sol = read_compact(&mut r)?;
    let mut skip = vec![0u8; sol as usize];
    r.read_exact(&mut skip).map_err(|_| WalletError::Internal("short block".into()))?;
    let header_len = raw.len() - r.len();
    let mut hash: [u8; 32] = Sha256::digest(Sha256::digest(&raw[..header_len])).into();
    hash.reverse();
    let mut prev = [0u8; 32];
    prev.copy_from_slice(&hdr[4..36]);
    prev.reverse();
    let time = u32::from_le_bytes(hdr[100..104].try_into().expect("4 bytes"));
    let n = read_compact(&mut r)?;
    let mut txs = Vec::with_capacity(n.min(10_000) as usize);
    for _ in 0..n {
        txs.push(Transaction::read(&mut r, BranchId::Nu6).map_err(|e| WalletError::Internal(format!("tx parse: {e}")))?);
    }
    if !r.is_empty() {
        return Err(WalletError::Internal("trailing bytes in block".into()));
    }
    Ok((BlockHeader { hash: hex::encode(hash), prev_hash: hex::encode(prev), time }, txs))
}

/// The transactions of a raw block.
pub fn parse_block_txs(raw: &[u8]) -> Result<Vec<Transaction>> {
    parse_block(raw).map(|(_, t)| t)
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
    // Orchard: zecnerod leaves `finalState` out while the tree is empty.
    let ostate = v.pointer("/orchard/commitments/finalState").and_then(|s| s.as_str()).unwrap_or("000000");
    let otree = crate::orchard_pool::tree_from_hex(ostate)?;
    if let Some(root) = v.pointer("/orchard/commitments/finalRoot").and_then(|s| s.as_str()) {
        if crate::orchard_pool::root_rpc_hex(&otree) != root {
            return Err(WalletError::Internal(format!("Orchard tree root mismatch at {h}: node {root}")));
        }
    }
    Ok(ScanPoint {
        height: h,
        block_hash: rpc.block_hash(h)?,
        tree: tree_hex(&tree),
        notes: vec![],
        orchard_tree: crate::orchard_pool::tree_hex(&otree),
        orchard_notes: vec![],
    })
}

/// Blocks per `getblock` batch.
const BLOCK_BATCH: u32 = 20;

type FetchedBatch = Result<Vec<(u32, Vec<u8>)>>;

/// Brings `state` up to `tip`, handling reorgs up to REORG_DEPTH. With a `budget` the scan
/// stops after about that long (`done` is then false) with `state` consistent at the last
/// block scanned, so the caller can save and continue. On an error `state` is also left
/// consistent at the last block scanned.
#[allow(clippy::too_many_arguments)]
pub fn scan(
    state: &mut SaplingState,
    network: Network,
    dfvk: &DiversifiableFullViewingKey,
    ofvk: &orchard::keys::FullViewingKey,
    rpc: &Rpc,
    tip: u32,
    progress: &ScanProgress,
    budget: Option<Duration>,
) -> Result<ScanReport> {
    scan_view(
        state,
        network,
        &ViewingKeys::full(dfvk.clone(), ofvk.clone()),
        rpc,
        tip,
        progress,
        budget,
    )
}

/// As [`scan`], with whatever viewing keys the wallet has (API v4.2). With incoming viewing
/// keys only the external scope is decrypted and no nullifier is known, so spends are not
/// seen (the notes' `nullifier` is empty).
#[allow(clippy::too_many_arguments)]
pub fn scan_view(
    state: &mut SaplingState,
    network: Network,
    keys: &ViewingKeys,
    rpc: &Rpc,
    tip: u32,
    progress: &ScanProgress,
    budget: Option<Duration>,
) -> Result<ScanReport> {
    use std::sync::atomic::Ordering::Relaxed;
    let started = Instant::now();
    progress.target.store(tip, Relaxed);
    let mut report = ScanReport::default();
    if state.birthday > tip + 1 {
        return Err(WalletError::NotSynced(format!(
            "the node is at block {tip}, before this wallet's first block {}",
            state.birthday
        )));
    }
    if state.tip.is_none() {
        state.tip = Some(initial_point(rpc, state.birthday)?);
    }
    // A node further behind than any reorg can reach is lagging (still syncing, or cut
    // off from its peers), not on another chain: keep our state and wait for it.
    let scanned = state.tip.as_ref().map(|t| t.height).unwrap_or(0);
    if scanned > tip + REORG_DEPTH {
        return Err(WalletError::NotSynced(format!(
            "the node is at block {tip}, more than {REORG_DEPTH} blocks behind this wallet (block {scanned})"
        )));
    }
    // Reorg check: walk back until our recorded hash matches the node's.
    loop {
        let cur = state.tip.as_ref().expect("set");
        if cur.height > tip || rpc.block_hash(cur.height)? != cur.block_hash {
            let from = cur.height;
            match state.history.pop_back() {
                Some(prev) => {
                    report.rewound_from.get_or_insert(from);
                    let h = prev.height;
                    state.txs.retain(|_, t| t.height.is_none_or(|x| x <= h));
                    state.note_blocks.retain(|x, _| *x <= h);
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

    let cur = state.tip.clone().expect("set");
    if cur.orchard_tree.is_empty() {
        // A v0.2.x checkpoint: the file is migrated by restarting the scan when it is opened.
        return Err(WalletError::Internal("the scan state has no Orchard tree; rescan from the birthday".into()));
    }
    progress.scanned.store(cur.height, Relaxed);
    let start = cur.height + 1;
    if start > tip {
        report.scanned_to = cur.height;
        report.done = true;
        return Ok(report);
    }
    let ivks = keys.sapling_ivks();
    let nks = [
        (Scope::External, keys.sapling_nk(Scope::External)),
        (Scope::Internal, keys.sapling_nk(Scope::Internal)),
    ];
    // Blocks at or above this height may still be reorganized: keep a checkpoint for each.
    let checkpoint_from = tip.saturating_sub(REORG_DEPTH);

    let oivks = keys.orchard_ivks();
    let mut scan = Scanning {
        tree: tree_from_hex(&cur.tree)?,
        witnesses: cur.notes.iter().map(|n| if n.spent_in.is_none() { n.witness().ok() } else { None }).collect(),
        notes: cur.notes,
        otree: crate::orchard_pool::tree_from_hex(&cur.orchard_tree)?,
        owitnesses: cur
            .orchard_notes
            .iter()
            .map(|n| if n.spent_in.is_none() { n.witness().map(Some) } else { Ok(None) })
            .collect::<Result<Vec<_>>>()?,
        onotes: cur.orchard_notes,
        new_txs: vec![],
        new_blocks: vec![],
        last: (cur.height, cur.block_hash),
        committed: cur.height,
    };

    let stop = AtomicBool::new(false);
    let outcome: Result<()> = std::thread::scope(|s| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<FetchedBatch>(3);
        let stop = &stop;
        s.spawn(move || {
            let mut h = start;
            while h <= tip && !stop.load(Ordering::Relaxed) {
                let end = (h + BLOCK_BATCH - 1).min(tip);
                let calls: Vec<(&str, serde_json::Value)> =
                    (h..=end).map(|x| ("getblock", serde_json::json!([x.to_string(), 0]))).collect();
                let got = rpc.batch(&calls).and_then(|rs| {
                    rs.into_iter()
                        .zip(h..=end)
                        .map(|(r, x)| {
                            let v = r?;
                            let raw = hex::decode(v.as_str().unwrap_or(""))
                                .map_err(|_| WalletError::Internal(format!("getblock {x}: bad hex")))?;
                            Ok((x, raw))
                        })
                        .collect::<Result<Vec<_>>>()
                });
                let failed = got.is_err();
                if tx.send(got).is_err() || failed {
                    return;
                }
                h = end + 1;
            }
        });
        let result = (|| {
            for batch in rx.iter() {
                for (h, raw) in batch? {
                    let (hdr, txs) = parse_block(&raw)?;
                    if hdr.prev_hash != scan.last.1 {
                        // The node's chain changed under us; the next scan rewinds.
                        return Ok(());
                    }
                    scan.block(
                        network,
                        keys,
                        &ivks,
                        &nks,
                        &oivks,
                        h,
                        &hdr,
                        &txs,
                        &mut report,
                    )?;
                    progress.scanned.store(h, Relaxed);
                    if h >= checkpoint_from {
                        scan.commit(state);
                    }
                    if h < tip && budget.is_some_and(|b| started.elapsed() >= b) {
                        return Ok(());
                    }
                }
            }
            Ok(())
        })();
        stop.store(true, Ordering::Relaxed);
        drop(rx);
        result
    });
    if scan.committed != scan.last.0 {
        scan.commit(state);
    }
    report.scanned_to = scan.committed;
    report.done = scan.committed == tip;
    outcome.map(|_| report)
}

/// Scan state between checkpoints.
struct Scanning {
    tree: Tree,
    notes: Vec<NoteRec>,
    witnesses: Vec<Option<Witness>>,
    otree: OrchardTree,
    onotes: Vec<OrchardNoteRec>,
    owitnesses: Vec<Option<OrchardWitness>>,
    new_txs: Vec<TxInfo>,
    /// (height, hash) of blocks that brought new notes since the last commit.
    new_blocks: Vec<(u32, String)>,
    /// Height and hash of the last block processed.
    last: (u32, String),
    /// Height of the last block written into the state.
    committed: u32,
}

impl Scanning {
    #[allow(clippy::too_many_arguments)]
    fn block(
        &mut self,
        network: Network,
        keys: &ViewingKeys,
        ivks: &[(Scope, PreparedIncomingViewingKey)],
        nks: &[(Scope, Option<sapling::keys::NullifierDerivingKey>); 2],
        oivks: &[(orchard::keys::Scope, orchard::keys::IncomingViewingKey)],
        h: u32,
        hdr: &BlockHeader,
        txs: &[Transaction],
        report: &mut ScanReport,
    ) -> Result<()> {
        let notes_before = report.new_notes;
        for tx in txs {
            let mut ours = false;
            let mut txid = None;
            if let Some(bundle) = tx.orchard_bundle() {
                ours |= self.orchard_bundle(tx, bundle, keys, oivks, h, &mut txid, report)?;
            }
            let Some(bundle) = tx.sapling_bundle() else {
                if ours {
                    self.new_txs.push(tx_info_view(
                        network,
                        tx,
                        Some(h),
                        Some(i64::from(hdr.time)),
                        keys,
                    ));
                }
                continue;
            };
            for sp in bundle.shielded_spends() {
                let nf = hex::encode(sp.nullifier().0);
                for (i, n) in self.notes.iter_mut().enumerate() {
                    if n.nullifier == nf && n.spent_in.is_none() {
                        n.spent_in = Some(txid.get_or_insert_with(|| tx.txid().to_string()).clone());
                        n.spent_height = Some(h);
                        self.witnesses[i] = None;
                        ours = true;
                    }
                }
            }
            for (oi, out) in bundle.shielded_outputs().iter().enumerate() {
                let node = Node::from_cmu(out.cmu());
                self.tree.append(node).map_err(|_| WalletError::Internal("tree full".into()))?;
                for w in self.witnesses.iter_mut().flatten() {
                    w.append(node).map_err(|_| WalletError::Internal("witness full".into()))?;
                }
                for (scope, ivk) in ivks {
                    if let Some((note, _addr, memo)) = try_sapling_note_decryption(ivk, out, Zip212Enforcement::On) {
                        let w = Witness::from_tree(self.tree.clone()).ok_or_else(|| WalletError::Internal("witness".into()))?;
                        let pos = u64::from(w.witnessed_position());
                        let nk = &nks.iter().find(|(s, _)| s == scope).expect("both scopes").1;
                        // Without a full viewing key the nullifier is unknown (and spends unseen).
                        let nf = nk
                            .as_ref()
                            .map(|nk| hex::encode(note.nf(nk, pos).0))
                            .unwrap_or_default();
                        self.notes.push(NoteRec {
                            txid: txid.get_or_insert_with(|| tx.txid().to_string()).clone(),
                            output_index: oi as u32,
                            height: h,
                            value: note.value().inner(),
                            internal: *scope == Scope::Internal,
                            recipient: hex::encode(note.recipient().to_bytes()),
                            rseed: rseed_hex(note.rseed()),
                            nullifier: nf,
                            memo: hex::encode(memo),
                            witness: String::new(),
                            spent_in: None,
                            spent_height: None,
                        });
                        self.witnesses.push(Some(w));
                        report.new_notes += 1;
                        ours = true;
                        break;
                    }
                }
            }
            if ours {
                self.new_txs.push(tx_info_view(
                    network,
                    tx,
                    Some(h),
                    Some(i64::from(hdr.time)),
                    keys,
                ));
            }
        }
        if report.new_notes != notes_before {
            self.new_blocks.push((h, hdr.hash.clone()));
        }
        self.last = (h, hdr.hash.clone());
        Ok(())
    }

    /// One Orchard bundle: spends of our notes by nullifier, every commitment into the tree
    /// and the witnesses, and trial decryption with the external and internal IVKs.
    #[allow(clippy::too_many_arguments)]
    fn orchard_bundle<A: orchard::bundle::Authorization, V>(
        &mut self,
        tx: &Transaction,
        bundle: &orchard::Bundle<A, V>,
        keys: &ViewingKeys,
        oivks: &[(orchard::keys::Scope, orchard::keys::IncomingViewingKey)],
        h: u32,
        txid: &mut Option<String>,
        report: &mut ScanReport,
    ) -> Result<bool> {
        let mut ours = false;
        for action in bundle.actions() {
            let nf = hex::encode(action.nullifier().to_bytes());
            for (i, n) in self.onotes.iter_mut().enumerate() {
                if n.nullifier == nf && n.spent_in.is_none() {
                    n.spent_in = Some(txid.get_or_insert_with(|| tx.txid().to_string()).clone());
                    n.spent_height = Some(h);
                    self.owitnesses[i] = None;
                    ours = true;
                }
            }
        }
        if oivks.is_empty() {
            for action in bundle.actions() {
                let leaf = MerkleHashOrchard::from_cmx(action.cmx());
                self.otree
                    .append(leaf)
                    .map_err(|_| WalletError::Internal("orchard tree full".into()))?;
                for w in self.owitnesses.iter_mut().flatten() {
                    w.append(leaf)
                        .map_err(|_| WalletError::Internal("orchard witness full".into()))?;
                }
            }
            return Ok(ours);
        }
        let ivk_list: Vec<orchard::keys::IncomingViewingKey> =
            oivks.iter().map(|(_, k)| k.clone()).collect();
        let mut found: BTreeMap<usize, (orchard::Note, orchard::Address, [u8; 512])> = bundle
            .decrypt_outputs_with_keys(&ivk_list)
            .into_iter()
            .map(|(i, _, n, a, m)| (i, (n, a, m)))
            .collect();
        for (ai, action) in bundle.actions().iter().enumerate() {
            let leaf = MerkleHashOrchard::from_cmx(action.cmx());
            self.otree.append(leaf).map_err(|_| WalletError::Internal("orchard tree full".into()))?;
            for w in self.owitnesses.iter_mut().flatten() {
                w.append(leaf).map_err(|_| WalletError::Internal("orchard witness full".into()))?;
            }
            let Some((note, addr, memo)) = found.remove(&ai) else { continue };
            // The note must commit to exactly this action's cmx, or its witness would be wrong.
            if orchard::note::ExtractedNoteCommitment::from(note.commitment()) != *action.cmx() {
                continue;
            }
            let Some((_, scope)) = keys.orchard_index_of(&addr) else {
                continue;
            };
            let w = OrchardWitness::from_tree(self.otree.clone())
                .ok_or_else(|| WalletError::Internal("orchard witness".into()))?;
            let fvk = keys.orchard_fvk();
            let nf = fvk.map(|f| note.nullifier(f).to_bytes()).unwrap_or([0; 32]);
            let t = txid.get_or_insert_with(|| tx.txid().to_string()).clone();
            let mut rec = OrchardNoteRec::new(
                t,
                ai as u32,
                h,
                &note,
                scope == orchard::keys::Scope::Internal,
                nf,
                &memo,
            );
            if fvk.is_none() {
                // Without a full viewing key the nullifier is unknown (and spends unseen).
                rec.nullifier = String::new();
            }
            self.onotes.push(rec);
            self.owitnesses.push(Some(w));
            report.new_notes += 1;
            ours = true;
        }
        Ok(ours)
    }

    /// Writes the scan position into `state` as its new tip.
    fn commit(&mut self, state: &mut SaplingState) {
        for (n, w) in self.notes.iter_mut().zip(&self.witnesses) {
            if let Some(w) = w {
                n.witness = witness_hex(w);
            }
        }
        for (n, w) in self.onotes.iter_mut().zip(&self.owitnesses) {
            if let Some(w) = w {
                n.witness = crate::orchard_pool::witness_hex(w);
            }
        }
        let point = ScanPoint {
            height: self.last.0,
            block_hash: self.last.1.clone(),
            tree: tree_hex(&self.tree),
            notes: self.notes.clone(),
            orchard_tree: crate::orchard_pool::tree_hex(&self.otree),
            orchard_notes: self.onotes.clone(),
        };
        if let Some(old) = state.tip.replace(point) {
            state.history.push_back(old);
            while state.history.len() > REORG_DEPTH as usize + 1 {
                state.history.pop_front();
            }
        }
        for t in self.new_txs.drain(..) {
            state.txs.insert(t.txid.clone(), t);
        }
        for (h, hash) in self.new_blocks.drain(..) {
            state.note_blocks.insert(h, hash);
        }
        self.committed = self.last.0;
    }
}

/// Decodes a 512-byte memo into text if it is a text memo, without control characters
/// ([`crate::display_text`]): its sender chooses every byte.
pub fn memo_text(memo_hex: &str) -> Option<String> {
    let b = hex::decode(memo_hex).ok()?;
    let mb = zcash_protocol::memo::MemoBytes::from_bytes(&b).ok()?;
    match zcash_protocol::memo::Memo::try_from(mb).ok()? {
        zcash_protocol::memo::Memo::Text(t) => Some(crate::display_text(&t)),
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
    fn memo_text_has_no_control_characters() {
        let memo = |s: &str| {
            hex::encode(
                zcash_protocol::memo::MemoBytes::from(
                    s.parse::<zcash_protocol::memo::Memo>().unwrap(),
                )
                .as_array(),
            )
        };
        let t = memo_text(&memo(
            "paid\r\n\u{1b}[2J\u{1b}]0;x\u{7}Received 500 ZMR\u{9b}0m",
        ))
        .unwrap();
        assert_eq!(t, "paid  [2J]0;xReceived 500 ZMR0m");
        assert_eq!(memo_text(&memo("thanks ✓")).as_deref(), Some("thanks ✓"));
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
