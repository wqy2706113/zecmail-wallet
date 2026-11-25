//! Spending from a transparent P2SH m-of-n multisig address (the founder address) with a
//! partially signed transaction file that co-signers pass around.
//!
//! How it fits together:
//! - `create` builds the whole v5 transaction at once: transparent P2SH inputs, transparent,
//!   Sapling and Orchard outputs. Shielded outputs are proven and the Sapling and Orchard
//!   binding signatures (and the signatures of Orchard's dummy spends) are made at this
//!   point, because they sign the ZIP-244 shielded sighash, which covers only the effecting
//!   data, and only the builder holds the randomness they need. The transparent scriptSigs
//!   are left empty. The txid does not depend on scriptSigs (ZIP-244), so it is final from
//!   here on.
//! - Every signer re-reads the transaction, recomputes each input's ZIP-244 sighash
//!   (SIGHASH_ALL: it commits to every input's value and scriptPubKey and to all outputs,
//!   transparent and shielded), compares it with the stored one, and signs.
//! - `finalize` puts `OP_0 <sig>... <redeemScript>` into each input, with the signatures in
//!   the redeem script's pubkey order, runs each input through a script interpreter, and
//!   checks the txid and fee again.
//!
//! Sapling and Orchard outputs are made with random outgoing viewing keys that are stored in
//! the file, so that every signer can decrypt them and check that they pay the stated
//! address and amount before signing. A file with an Orchard output is format version 2;
//! every other file is version 1, which older releases read.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use rand::RngCore;
use secp256k1::{ecdsa::Signature, Message, PublicKey, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zcash_primitives::transaction::builder::cached_orchard_proving_key;
use zcash_primitives::transaction::components::orchard::bundle_version_for_branch;
use zcash_primitives::transaction::components::sapling::zip212_enforcement;
use zcash_primitives::transaction::fees::transparent::InputSize;
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_primitives::transaction::fees::FeeRule as _;
use zcash_primitives::transaction::sighash::{signature_hash, SignableInput};
use zcash_primitives::transaction::txid::TxIdDigester;
use zcash_primitives::transaction::{Authorization, Authorized, Transaction, TransactionData};
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkConstants};
use zcash_protocol::value::{ZatBalance, Zatoshis as Zats};
use zcash_transparent::address::{Script, TransparentAddress};
use zcash_transparent::builder::TransparentBuilder;
use zcash_transparent::bundle::{self as tbundle, OutPoint, TxIn, TxOut};
use zcash_transparent::sighash::{SighashType, TransparentAuthorizingContext};

use crate::error::{Result, WalletError};
use crate::keys::{parse_destination, pubkey_of, Destination};
use crate::params::{branch_id_for, check_linked_constants, is_zecnero_branch, Network, COINBASE_MATURITY};
use crate::rpc::Rpc;
use crate::tx::{dust_threshold, txid_to_internal, FEE_CAP};
use crate::{format_zmr, ZATS_PER_ZMR};

pub mod ceremony;

/// The `format` field of every file this module writes.
pub const PST_FORMAT: &str = "zecnero-multisig-pst";
/// The `version` field of a file without Orchard outputs, as 0.4.0 and earlier releases
/// write and read it.
pub const PST_VERSION: u32 = 1;
/// The `version` field of a file with an Orchard output (`pool: "orchard"`, `orchard_ovk`).
/// Releases that read only version 1 refuse it before checking anything else.
pub const PST_VERSION_ORCHARD: u32 = 2;
/// Most inputs in one transaction. A 2-of-3 input is 2 ZIP-317 logical actions, so 100
/// inputs with transparent outputs cost 0.01 ZMR, which is the fee cap; a shielded output
/// adds its padded actions, and then fewer inputs fit under the cap (`plan_with`).
pub const MAX_INPUTS: usize = 100;
/// Blocks from creation to expiry by default. Co-signers may need days, not minutes.
pub const DEFAULT_EXPIRY_BLOCKS: u32 = 2880;
/// Transparent outputs below this are dust to zecnerod (P2PKH 54, P2SH 54 zatoshis).
pub const DUST: u64 = 54;

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_CHECKMULTISIG: u8 = 0xae;
const SIGHASH_ALL: u8 = 0x01;

fn refused(msg: impl Into<String>) -> WalletError {
    WalletError::Refused(msg.into())
}

fn internal(msg: impl Into<String>) -> WalletError {
    WalletError::Internal(msg.into())
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
    use ripemd::Ripemd160;
    let sha = Sha256::digest(data);
    Ripemd160::digest(sha).into()
}

fn zats(v: u64) -> Result<Zats> {
    Zats::from_u64(v).map_err(|_| internal("amount out of range"))
}

/// Minimal push of `data` (BIP62 rule 3 for data longer than one byte).
pub fn push_data(data: &[u8]) -> Result<Vec<u8>> {
    let mut v = Vec::with_capacity(data.len() + 3);
    match data.len() {
        0 => v.push(OP_0),
        n @ 1..=75 => v.push(n as u8),
        n @ 76..=255 => v.extend_from_slice(&[OP_PUSHDATA1, n as u8]),
        n @ 256..=520 => {
            v.push(OP_PUSHDATA2);
            v.extend_from_slice(&(n as u16).to_le_bytes());
        }
        n => return Err(internal(format!("push of {n} bytes is too large"))),
    }
    v.extend_from_slice(data);
    Ok(v)
}

// ------------------------------------------------------------------------ redeem script

/// A standard `OP_m <pubkey>... OP_n OP_CHECKMULTISIG` redeem script with compressed keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multisig {
    pub m: u8,
    pub pubkeys: Vec<PublicKey>,
    pub script: Vec<u8>,
}

impl Multisig {
    /// Parses a redeem script and accepts only the standard m-of-n CHECKMULTISIG form with
    /// distinct, valid, compressed public keys, 1 <= m <= n <= 15.
    pub fn parse(script: &[u8]) -> Result<Multisig> {
        let bad = |why: &str| refused(format!("redeem script is not a standard m-of-n CHECKMULTISIG: {why}"));
        if script.len() < 3 + 34 {
            return Err(bad("too short"));
        }
        let op_m = script[0];
        if !(OP_1..=OP_16).contains(&op_m) {
            return Err(bad("does not start with OP_1..OP_16"));
        }
        let m = op_m - OP_1 + 1;
        let body = &script[1..script.len() - 2];
        let op_n = script[script.len() - 2];
        if script[script.len() - 1] != OP_CHECKMULTISIG {
            return Err(bad("does not end with OP_CHECKMULTISIG"));
        }
        if !(OP_1..=OP_16).contains(&op_n) {
            return Err(bad("key count is not OP_1..OP_16"));
        }
        let n = (op_n - OP_1 + 1) as usize;
        if body.len() != n * 34 {
            return Err(bad("key count does not match the keys in the script"));
        }
        let mut pubkeys = Vec::with_capacity(n);
        for chunk in body.chunks(34) {
            if chunk[0] != 33 || !(chunk[1] == 0x02 || chunk[1] == 0x03) {
                return Err(bad("every key must be a 33-byte compressed public key"));
            }
            let pk = PublicKey::from_slice(&chunk[1..]).map_err(|_| bad("a public key is not a valid secp256k1 point"))?;
            pubkeys.push(pk);
        }
        let ms = Multisig::from_pubkeys(m, &pubkeys)?;
        if ms.script != script {
            return Err(bad("not in canonical form"));
        }
        // Cross-check with zcash_script's standard-script solver.
        let comp = zcash_script::script::Code(script.to_vec());
        let parsed = zcash_script::script::Component::<zcash_script::Opcode>::parse(&comp)
            .map_err(|_| bad("does not parse"))?;
        match zcash_script::solver::standard(&parsed) {
            Some(zcash_script::solver::ScriptKind::MultiSig { required, pubkeys: pks })
                if required == m && pks.len() == n && pks.iter().zip(&ms.pubkeys).all(|(a, b)| a.as_slice() == b.serialize()) => {}
            _ => return Err(bad("zcash_script does not recognise it as multisig")),
        }
        Ok(ms)
    }

    /// Builds the redeem script for `m` of `pubkeys`, in the given order.
    pub fn from_pubkeys(m: u8, pubkeys: &[PublicKey]) -> Result<Multisig> {
        let n = pubkeys.len();
        if n == 0 || n > 15 || m == 0 || m as usize > n {
            return Err(refused(format!("{m}-of-{n} is not a valid multisig (need 1 <= m <= n <= 15)")));
        }
        let distinct: BTreeSet<[u8; 33]> = pubkeys.iter().map(|p| p.serialize()).collect();
        if distinct.len() != n {
            return Err(refused("the same public key appears twice in the multisig"));
        }
        let mut s = vec![OP_1 + m - 1];
        for pk in pubkeys {
            s.push(33);
            s.extend_from_slice(&pk.serialize());
        }
        s.push(OP_1 + n as u8 - 1);
        s.push(OP_CHECKMULTISIG);
        Ok(Multisig { m, pubkeys: pubkeys.to_vec(), script: s })
    }

    pub fn n(&self) -> usize {
        self.pubkeys.len()
    }

    pub fn script_hash(&self) -> [u8; 20] {
        hash160(&self.script)
    }

    /// `OP_HASH160 <hash> OP_EQUAL`.
    pub fn script_pubkey(&self) -> Vec<u8> {
        let mut s = vec![0xa9, 0x14];
        s.extend_from_slice(&self.script_hash());
        s.push(0x87);
        s
    }

    pub fn address(&self, network: Network) -> String {
        p2sh_address(network, &self.script_hash())
    }

    pub fn position(&self, pk: &PublicKey) -> Option<usize> {
        self.pubkeys.iter().position(|p| p == pk)
    }

    /// Checks that this script is the one behind `address` on `network`.
    pub fn check_address(&self, network: Network, address: &str) -> Result<()> {
        match parse_destination(network, address)? {
            Destination::P2sh(h) if h == self.script_hash() => Ok(()),
            Destination::P2sh(_) => Err(refused(format!(
                "the redeem script hashes to {}, not to {address}; wrong script, wrong key order or wrong network",
                self.address(network)
            ))),
            Destination::P2pkh(_) => Err(refused(format!("{address} is not a P2SH (script) address"))),
        }
    }
}

pub fn p2sh_address(network: Network, hash: &[u8; 20]) -> String {
    let mut b = network.params().b58_script_address_prefix().to_vec();
    b.extend_from_slice(hash);
    bs58::encode(b).with_check().into_string()
}

/// Parses comma-separated hex public keys.
pub fn parse_pubkeys(list: &str) -> Result<Vec<PublicKey>> {
    list.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| {
            let b = hex::decode(s).map_err(|_| refused(format!("public key is not hex: {s}")))?;
            if b.len() != 33 {
                return Err(refused(format!("public key must be 33 bytes (compressed): {s}")));
            }
            PublicKey::from_slice(&b).map_err(|_| refused(format!("not a valid public key: {s}")))
        })
        .collect()
}

/// For `m` of `pubkeys` in the order that produces `address`, if any: a P2SH address fixes
/// the order of the keys in the script.
pub fn find_key_order(network: Network, address: &str, m: u8, pubkeys: &[PublicKey]) -> Option<Multisig> {
    fn perms(v: &[PublicKey]) -> Vec<Vec<PublicKey>> {
        if v.len() <= 1 {
            return vec![v.to_vec()];
        }
        let mut out = vec![];
        for i in 0..v.len() {
            let mut rest = v.to_vec();
            let x = rest.remove(i);
            for mut p in perms(&rest) {
                p.insert(0, x);
                out.push(p);
            }
        }
        out
    }
    if pubkeys.len() > 6 {
        return None;
    }
    perms(pubkeys)
        .into_iter()
        .filter_map(|p| Multisig::from_pubkeys(m, &p).ok())
        .find(|ms| ms.check_address(network, address).is_ok())
}

/// The compressed public key of a WIF private key.
pub fn pubkey_hex(sk: &SecretKey) -> String {
    hex::encode(pubkey_of(sk).serialize())
}

// ------------------------------------------------------------------------ UTXOs

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Utxo {
    /// Display-order txid.
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub height: u32,
    pub confirmations: u32,
    pub coinbase: bool,
}

impl Utxo {
    /// Coinbase needs 100 confirmations (spendable in block `height + 100`); other coins one.
    pub fn mature(&self) -> bool {
        self.confirmations >= 1 && (!self.coinbase || self.confirmations >= COINBASE_MATURITY)
    }
}

/// What a node knows about one transaction, checked against its txid.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct TxFacts {
    coinbase: bool,
    /// (value, scriptPubKey hex) of every output.
    outputs: Vec<(u64, String)>,
}

fn tx_facts(txid: &str, v: &serde_json::Value) -> Result<TxFacts> {
    let hex_tx = v.get("hex").and_then(|h| h.as_str()).ok_or_else(|| internal("getrawtransaction without hex"))?;
    let raw = hex::decode(hex_tx).map_err(|_| internal("getrawtransaction: bad hex"))?;
    let tx = Transaction::read(&raw[..], BranchId::Nu6).map_err(|e| internal(format!("cannot parse transaction {txid}: {e}")))?;
    if tx.txid().to_string() != txid {
        return Err(internal(format!("the node returned a different transaction for {txid}")));
    }
    let t = tx.transparent_bundle();
    Ok(TxFacts {
        coinbase: t.map(|b| b.is_coinbase()).unwrap_or(false),
        outputs: t
            .map(|b| b.vout.iter().map(|o| (o.value().into_u64(), hex::encode(&o.script_pubkey().0 .0))).collect())
            .unwrap_or_default(),
    })
}

/// Facts about transactions already fetched, so that a balance of an address with thousands
/// of mined outputs does not ask the node about each one again. A txid fixes the whole
/// transaction, and every entry was checked against its txid when fetched, so entries never
/// go stale (a reorg changes heights, which always come fresh from `getaddressutxos`).
fn cache_path(network: Network) -> Option<std::path::PathBuf> {
    dirs::cache_dir().map(|d| d.join("zecnero-multisig").join(format!("{}-txfacts.json", network.to_string().to_lowercase())))
}

fn load_cache(network: Network) -> HashMap<String, TxFacts> {
    cache_path(network)
        .and_then(|p| std::fs::read(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_cache(network: Network, c: &HashMap<String, TxFacts>) {
    if let Some(p) = cache_path(network) {
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        if let Ok(b) = serde_json::to_vec(c) {
            let _ = write_atomic(&p, &b);
        }
    }
}

/// The node's tip, checking that it serves `network` and is ready.
pub fn node_tip(rpc: &Rpc, network: Network) -> Result<u32> {
    let st = crate::wallet::node_status(rpc.config(), network);
    if !st.reachable {
        return Err(WalletError::NodeUnreachable(st.error.unwrap_or_default()));
    }
    if !st.network_matches {
        if st.chain.is_none() {
            // Not a network mismatch but another refusal of the node (e.g. its next block is
            // under a branch id this build does not sign with): report that one.
            crate::sync::probe(rpc, network, false)?;
        }
        return Err(WalletError::NodeNetworkMismatch { wallet: network, node: st.chain.unwrap_or_default() });
    }
    if !st.synced {
        return Err(WalletError::NotSynced(format!("{} is not synced (no peers, or catching up)", rpc.config().describe())));
    }
    // The NU1 and NU2 schedule: Regtest's height comes from the node; on Mainnet and Testnet the
    // node's must equal ours and its next-block branch id must be the one we sign with.
    let pr = crate::sync::probe(rpc, network, false)?;
    let _ = pr.chain;
    st.blocks.ok_or_else(|| internal("node reported no tip"))
}

/// The unspent outputs of `address` with their coinbase flag and confirmations. `fresh`
/// skips the local cache.
pub fn fetch_utxos(rpc: &Rpc, network: Network, address: &str, tip: u32, fresh: bool) -> Result<Vec<Utxo>> {
    utxos_of(rpc, network, address, tip, fresh, None)
}

/// The unspent outputs of `address` among `outpoints` (txid, vout), checked as `fetch_utxos`
/// checks them, against transactions fetched fresh from the node (used for the inputs that are
/// about to be spent). Only their transactions are fetched, so the check does not grow with
/// the address's other coins: the founder address gains 1,152 a day.
pub fn fetch_inputs(
    rpc: &Rpc,
    network: Network,
    address: &str,
    tip: u32,
    outpoints: &[(&str, u32)],
) -> Result<Vec<Utxo>> {
    utxos_of(rpc, network, address, tip, true, Some(outpoints))
}

fn utxos_of(
    rpc: &Rpc,
    network: Network,
    address: &str,
    tip: u32,
    fresh: bool,
    only: Option<&[(&str, u32)]>,
) -> Result<Vec<Utxo>> {
    let want_script = match parse_destination(network, address)? {
        Destination::P2sh(h) => {
            let mut s = vec![0xa9, 0x14];
            s.extend_from_slice(&h);
            s.push(0x87);
            s
        }
        Destination::P2pkh(h) => crate::tx::p2pkh_script(&h),
    };
    let mut nodes = rpc.address_utxos(&[address.to_string()])?;
    if let Some(only) = only {
        let only: BTreeSet<(&str, u32)> = only.iter().copied().collect();
        nodes.retain(|u| only.contains(&(u.txid.as_str(), u.output_index)));
    }
    let mut cache = if fresh { HashMap::new() } else { load_cache(network) };
    let missing: Vec<String> = {
        let mut s = BTreeSet::new();
        for u in &nodes {
            if u.address == address && !cache.contains_key(&u.txid) {
                s.insert(u.txid.clone());
            }
        }
        s.into_iter().collect()
    };
    let calls: Vec<(&str, serde_json::Value)> = missing.iter().map(|t| ("getrawtransaction", json!([t, 1]))).collect();
    let answers = rpc.batch(&calls)?;
    for (txid, a) in missing.iter().zip(answers) {
        cache.insert(txid.clone(), tx_facts(txid, &a?)?);
    }
    let mut out = vec![];
    for u in nodes {
        if u.address != address {
            continue;
        }
        if hex::decode(&u.script).ok().as_deref() != Some(&want_script[..]) {
            return Err(internal(format!("the node reports an output {}:{} with an unexpected script", u.txid, u.output_index)));
        }
        let f = cache.get(&u.txid).ok_or_else(|| internal("missing transaction facts"))?;
        let (value, script) = f
            .outputs
            .get(u.output_index as usize)
            .ok_or_else(|| internal(format!("{}:{} does not exist", u.txid, u.output_index)))?;
        if *value != u.satoshis || *script != hex::encode(&want_script) {
            return Err(internal(format!("the node's UTXO {}:{} does not match its transaction", u.txid, u.output_index)));
        }
        let confirmations = if u.height == 0 || u.height > tip { 0 } else { tip - u.height + 1 };
        out.push(Utxo { txid: u.txid, vout: u.output_index, value: u.satoshis, height: u.height, confirmations, coinbase: f.coinbase });
    }
    if !fresh && !missing.is_empty() {
        save_cache(network, &cache);
    }
    out.sort_by(|a, b| a.height.cmp(&b.height).then(a.txid.cmp(&b.txid)).then(a.vout.cmp(&b.vout)));
    Ok(out)
}

// ------------------------------------------------------------------------ planning

/// A payment or change destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dest {
    Transparent { address: String, taddr: TransparentAddress },
    Sapling { address: String, pa: sapling::PaymentAddress },
    /// The Orchard receiver of a unified address (ZIP 316); `address` is the unified address.
    Orchard { address: String, recv: orchard::Address },
}

impl Dest {
    /// A Sapling address, a unified address (paid through its Orchard receiver) or a
    /// transparent address of `network`.
    pub fn parse(network: Network, s: &str) -> Result<Dest> {
        let s = s.trim();
        if let Some(pa) = crate::sapling::decode_address(network, s) {
            return Ok(Dest::Sapling { address: s.to_string(), pa });
        }
        if crate::orchard_pool::decode_unified(network, s)?.is_some() {
            let recv = crate::shield::orchard_receiver(network, s)?;
            return Ok(Dest::Orchard { address: s.to_string(), recv });
        }
        let d = parse_destination(network, s)?;
        Ok(Dest::Transparent { address: s.to_string(), taddr: d.to_transparent() })
    }

    pub fn address(&self) -> &str {
        match self {
            Dest::Transparent { address, .. } | Dest::Sapling { address, .. } | Dest::Orchard { address, .. } => address,
        }
    }

    pub fn is_sapling(&self) -> bool {
        matches!(self, Dest::Sapling { .. })
    }

    pub fn is_orchard(&self) -> bool {
        matches!(self, Dest::Orchard { .. })
    }

    /// A Sapling or Orchard destination.
    pub fn is_shielded(&self) -> bool {
        !matches!(self, Dest::Transparent { .. })
    }

    fn pool(&self) -> &'static str {
        match self {
            Dest::Transparent { .. } => "transparent",
            Dest::Sapling { .. } => "sapling",
            Dest::Orchard { .. } => "orchard",
        }
    }

    /// Serialized size of the transparent output (value, compact size, script).
    fn t_out_size(&self) -> Option<usize> {
        match self {
            Dest::Transparent { taddr, .. } => Some(8 + 1 + Script::from(taddr.script()).0 .0.len()),
            Dest::Sapling { .. } | Dest::Orchard { .. } => None,
        }
    }
}

/// How much to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Amount {
    Exact(u64),
    /// Everything selected, less the fee, with no change.
    All,
}

#[derive(Clone, Debug)]
pub struct Plan {
    pub inputs: Vec<Utxo>,
    pub to: Dest,
    pub amount: u64,
    pub change: Option<(Dest, u64)>,
    pub fee: u64,
    /// Always 0: change below the dust limit is never added to the fee (another input is
    /// taken, or the spend is refused).
    pub dust_to_fee: u64,
}

/// ZIP-317 conventional fee for `n_in` inputs spending `ms`, transparent outputs of the
/// given sizes, `n_sapling` Sapling outputs and `n_orchard` Orchard outputs, computed with
/// zcash_primitives' fee rule. P2SH input sizes come from zcash_transparent
/// (`p2sh_input_serialized_len`): the scriptSig with m maximum-size signatures and the
/// redeem script. Shielded outputs are padded as the Sapling and Orchard builders pad them.
pub fn zip317_fee(
    network: Network,
    target: u32,
    n_in: usize,
    ms: &Multisig,
    t_out_sizes: &[usize],
    n_sapling: usize,
    n_orchard: usize,
) -> Result<u64> {
    let size = p2sh_input_size(ms)?;
    let z_out = sapling::builder::BundleType::DEFAULT
        .num_outputs(0, n_sapling)
        .map_err(|e| internal(format!("sapling padding: {e}")))?;
    let o_actions = if n_orchard == 0 {
        0
    } else {
        let version = orchard_bundle_version(branch_id_for(network, target))?;
        orchard::builder::BundleType::DEFAULT
            .num_actions(version.default_flags(), 0, n_orchard)
            .map_err(|e| internal(format!("orchard padding: {e}")))?
    };
    let fee = FeeRule::standard()
        .fee_required(
            &network.params(),
            BlockHeight::from_u32(target),
            std::iter::repeat_n(InputSize::Known(size), n_in),
            t_out_sizes.iter().copied(),
            0,
            z_out,
            o_actions,
            0,
        )
        .map_err(|e| internal(format!("fee: {e:?}")))?;
    Ok(fee.into_u64())
}

/// The Orchard bundle version of transactions under `branch`: the fixed post-NU6.2 circuit
/// on every Zecnero branch (`check_linked_constants`).
fn orchard_bundle_version(branch: BranchId) -> Result<orchard::bundle::BundleVersion> {
    bundle_version_for_branch(branch, orchard::ValuePool::Orchard).ok_or_else(|| {
        internal(format!(
            "no Orchard bundle version for branch {:#010x}",
            u32::from(branch)
        ))
    })
}

/// The ZIP-317 size of one input spending `ms`.
pub fn p2sh_input_size(ms: &Multisig) -> Result<usize> {
    let fc = zcash_script::script::FromChain::parse(&zcash_script::script::Code(ms.script.clone()))
        .map_err(|_| internal("redeem script does not parse"))?;
    zcash_transparent::builder::p2sh_input_serialized_len(&fc).ok_or_else(|| internal("redeem script size unknown"))
}

/// Mainnet consensus: coinbase may only be spent in a transaction with no transparent
/// outputs (Testnet, and Regtest configured for it, allow it).
pub fn check_coinbase_rule(network: Network, any_coinbase: bool, any_transparent_output: bool) -> Result<()> {
    if network == Network::Mainnet && any_coinbase && any_transparent_output {
        return Err(refused(
            "on Mainnet, mined (coinbase) coins, which is everything the founder address receives, can only be spent \
             into shielded outputs. Shield them first: --to <your Orchard unified address> with --change <Orchard \
             unified address> (or --all), then spend from that address with your wallet",
        ));
    }
    Ok(())
}

/// Whether the shielded-only rule (an NU1 rule, docs/plans/shielded-only.md) applies to a
/// transaction that can be mined no later than `last_height` (its expiry height; None: it
/// never expires): when that is at or after `Network::shielded_only_height()` (Mainnet 1,
/// Testnet `params::TESTNET_NU1_HEIGHT`, Regtest the node's NU1 height). `marked`: the file
/// says the rule applies (`create` sets it; Regtest `--shielded-only` too).
pub fn shielded_only(network: Network, marked: bool, last_height: Option<u32>) -> bool {
    marked
        || match (network.shielded_only_height(), last_height) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(a), Some(h)) => h >= a,
        }
}

/// The expiry height of a multisig spend for the block `target`: `target + expiry_blocks`
/// (0: never), capped below the next change of consensus branch after `target` (NU1, NU2),
/// so that the transaction is never mined under another branch id than the one it was
/// signed for (and, before NU1, never under the shielded-only rule). Never 0 while an
/// upgrade is still ahead.
pub fn multisig_expiry(network: Network, target: u32, expiry_blocks: u32) -> u32 {
    let mut e = if expiry_blocks == 0 { u32::MAX } else { target.saturating_add(expiry_blocks) };
    if let Some(a) = network.shielded_only_height() {
        if target < a {
            e = e.min(a - 1);
        }
    }
    if let Some((next, _)) = crate::params::branch_schedule(network).into_iter().find(|(h, _)| *h > target) {
        e = e.min(next - 1);
    }
    if e == u32::MAX {
        0
    } else {
        e
    }
}

/// Refuses any transparent output (payment or change) under the shielded-only rule.
pub fn check_shielded_only(network: Network, rule: bool, any_transparent_output: bool) -> Result<()> {
    if rule && any_transparent_output {
        return Err(refused(format!(
            "on {network}, transactions may have no transparent outputs (shielded-only payments{}): the \
             destination and any change must be shielded: Orchard unified addresses (Sapling addresses only where the \
             network still has Sapling). Use --to <address> and --change <address>, or --all (no change)",
            if network == Network::Testnet {
                format!(", from block {}, NU1", crate::params::TESTNET_NU1_HEIGHT)
            } else {
                String::new()
            }
        )));
    }
    Ok(())
}

/// Refuses a Sapling output (payment or change) in a spend for block `target` that can be
/// mined up to `last_height` (its expiry; `None`: it never expires) where the network is
/// Orchard only by then (`Network::orchard_only_height`: Mainnet from block 1, the Testnet
/// from NU2). It refuses before anything is signed rather than leave the node to refuse it.
pub fn check_orchard_only(network: Network, target: u32, last_height: Option<u32>, any_sapling_output: bool) -> Result<()> {
    let Some(h) = network.orchard_only_height() else { return Ok(()) };
    if any_sapling_output && (target >= h || last_height.is_none_or(|l| l >= h)) {
        return Err(refused(format!(
            "on {network}, transactions may have no Sapling outputs from block {h} (Orchard only): pay an Orchard \
             unified address instead (--to, and --change for any change)"
        )));
    }
    Ok(())
}

/// Refuses an Orchard output in a spend for block `target` before NU1 (`Network::orchard_at`).
pub fn check_orchard_allowed(
    network: Network,
    target: u32,
    any_orchard_output: bool,
) -> Result<()> {
    if any_orchard_output && !network.orchard_at(target) {
        return Err(refused(format!(
            "on {network}, Orchard outputs are allowed from NU1{}; pay a Sapling address before it",
            network
                .nu1_height()
                .map(|h| format!(" (block {h})"))
                .unwrap_or_default()
        )));
    }
    Ok(())
}

/// The refusal for a spend whose change would be below the dust limit when no other input
/// can be added: no dust change is made and the fee is never more than ZIP-317. Paying `more`
/// uses up the remainder with no change; paying `less` leaves change of at least the limit.
/// Worded as the wallet's own sends say it.
fn change_below_dust(more: u64, less: u64) -> WalletError {
    refused(format!(
        "the change would be below the dust limit of {DUST} zats and no other input can be added; \
         pay {more} zats more (no change) or at least {less} zats less"
    ))
}

/// [`plan_with`] under the network's own rule (Regtest: off).
#[allow(clippy::too_many_arguments)]
pub fn plan(
    network: Network,
    target: u32,
    ms: &Multisig,
    utxos: &[Utxo],
    to: Dest,
    amount: Amount,
    change_to: Dest,
) -> Result<Plan> {
    plan_with(network, target, ms, utxos, to, amount, change_to, false, None)
}

/// Largest-first selection over mature coins (oldest first among equal values).
#[allow(clippy::too_many_arguments)]
pub fn plan_with(
    network: Network,
    target: u32,
    ms: &Multisig,
    utxos: &[Utxo],
    to: Dest,
    amount: Amount,
    change_to: Dest,
    regtest_shielded_only: bool,
    last_height: Option<u32>,
) -> Result<Plan> {
    let rule = shielded_only(network, regtest_shielded_only, last_height);
    check_shielded_only(network, rule, !to.is_shielded())?;
    let mut coins: Vec<Utxo> = utxos.iter().filter(|u| u.mature()).cloned().collect();
    coins.sort_by(|a, b| b.value.cmp(&a.value).then(a.height.cmp(&b.height)).then(a.txid.cmp(&b.txid)).then(a.vout.cmp(&b.vout)));
    let spendable: u64 = coins.iter().map(|c| c.value).sum();
    let t_sizes = |dests: &[&Dest]| dests.iter().filter_map(|d| d.t_out_size()).collect::<Vec<_>>();
    let n_z = |dests: &[&Dest]| dests.iter().filter(|d| d.is_sapling()).count();
    let n_o = |dests: &[&Dest]| dests.iter().filter(|d| d.is_orchard()).count();
    let fee_with = |n: usize, dests: &[&Dest]| zip317_fee(network, target, n, ms, &t_sizes(dests), n_z(dests), n_o(dests));
    let change_dust = match &change_to {
        Dest::Transparent { .. } => dust_threshold(change_to.t_out_size().unwrap_or(34) as u64).max(DUST),
        // Shielded notes have no dust limit: any remainder can be Sapling or Orchard change.
        Dest::Sapling { .. } | Dest::Orchard { .. } => 1,
    };
    // The most inputs whose fee with `dests` is within the fee cap: 100 with transparent
    // outputs, 99 with a shielded output (its two padded actions), so that a sweep of the
    // founder address's coinbase coins into Orchard is never refused for its fee.
    let max_inputs = |dests: &[&Dest]| -> Result<usize> {
        let mut n = MAX_INPUTS;
        while n > 0 && fee_with(n, dests)? > FEE_CAP {
            n -= 1;
        }
        Ok(n)
    };

    let result = match amount {
        Amount::All => {
            coins.truncate(max_inputs(&[&to])?);
            let total: u64 = coins.iter().map(|c| c.value).sum();
            let fee = fee_with(coins.len(), &[&to])?;
            if coins.is_empty() || total < fee + DUST {
                return Err(WalletError::InsufficientFunds { needed: fee + DUST, spendable: total });
            }
            Plan { amount: total - fee, inputs: coins, to, change: None, fee, dust_to_fee: 0 }
        }
        Amount::Exact(amount) => {
            // Above the supply no transaction can carry it, and adding the fee could overflow.
            if amount > zcash_protocol::value::MAX_MONEY {
                return Err(WalletError::InvalidAmount(format!("{amount} zats is more than the money supply")));
            }
            if amount < DUST {
                return Err(WalletError::AmountBelowDust { amount, dust: DUST });
            }
            let mut picked: Vec<Utxo> = vec![];
            let mut total = 0u64;
            let mut found = None;
            let limit = max_inputs(&[&to, &change_to])?;
            for c in coins.iter().take(limit) {
                total += c.value;
                picked.push(c.clone());
                let fee2 = fee_with(picked.len(), &[&to, &change_to])?;
                if total >= amount + fee2 + change_dust {
                    found = Some(Plan {
                        inputs: picked.clone(),
                        to: to.clone(),
                        amount,
                        change: Some((change_to.clone(), total - amount - fee2)),
                        fee: fee2,
                        dust_to_fee: 0,
                    });
                    break;
                }
                let fee1 = fee_with(picked.len(), &[&to])?;
                if total == amount + fee1 {
                    found = Some(Plan { inputs: picked.clone(), to: to.clone(), amount, change: None, fee: fee1, dust_to_fee: 0 });
                    break;
                }
                // A remainder too small for a change output is never added to the fee, which is
                // the ZIP-317 fee and never more: take another coin.
            }
            match found {
                Some(p) => p,
                None if total > amount + fee_with(picked.len(), &[&to])? => {
                    let n = picked.len();
                    return Err(change_below_dust(
                        total - amount - fee_with(n, &[&to])?,
                        amount + fee_with(n, &[&to, &change_to])? + change_dust - total,
                    ));
                }
                None if coins.len() > limit => return Err(WalletError::TooManyInputs { max: limit }),
                None => {
                    let n = coins.len().max(1);
                    return Err(WalletError::InsufficientFunds { needed: amount + fee_with(n, &[&to, &change_to])?, spendable });
                }
            }
        }
    };
    if result.fee > FEE_CAP {
        return Err(WalletError::FeeCapExceeded { fee: result.fee, cap: FEE_CAP });
    }
    let any_cb = result.inputs.iter().any(|u| u.coinbase);
    let any_t = !result.to.is_shielded() || result.change.as_ref().is_some_and(|(d, _)| !d.is_shielded());
    check_coinbase_rule(network, any_cb, any_t)?;
    check_shielded_only(network, rule, any_t)?;
    let any_o = result.to.is_orchard() || result.change.as_ref().is_some_and(|(d, _)| d.is_orchard());
    check_orchard_allowed(network, target, any_o)?;
    Ok(result)
}

// ------------------------------------------------------------------------ file format

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PstMultisig {
    pub address: String,
    pub redeem_script: String,
    pub m: u8,
    pub n: u8,
    pub pubkeys: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PstInput {
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub script_pubkey: String,
    pub redeem_script: String,
    pub coinbase: bool,
    pub height: u32,
    /// ZIP-244 SIGHASH_ALL digest of this input, for display. Signers recompute it.
    pub sighash: String,
    /// Compressed pubkey hex -> DER signature hex with the SIGHASH_ALL byte.
    #[serde(default)]
    pub signatures: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PstOutput {
    /// "payment" or "change".
    pub role: String,
    /// "transparent", "sapling" or (version 2) "orchard".
    pub pool: String,
    pub address: String,
    pub value: u64,
}

/// A Zecnero partially signed multisig transaction (JSON).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pst {
    pub format: String,
    pub version: u32,
    pub network: Network,
    /// Consensus branch id for block `created_at_height + 1`, hex (e.g. "02524d5a").
    pub branch_id: String,
    pub txid: String,
    /// The complete v5 transaction with empty transparent scriptSigs, hex.
    pub tx: String,
    pub expiry_height: u32,
    /// The node's tip when this was created.
    pub created_at_height: u32,
    pub multisig: PstMultisig,
    pub inputs: Vec<PstInput>,
    pub outputs: Vec<PstOutput>,
    /// Outgoing viewing key the Sapling outputs were made with, hex; lets signers decrypt
    /// and check them. Null when there are no Sapling outputs.
    pub sapling_ovk: Option<String>,
    /// Outgoing viewing key the Orchard outputs were made with, hex (version 2); lets signers
    /// decrypt and check them. Absent without Orchard outputs, so that a version 1 file is
    /// the same as 0.4.0 writes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub orchard_ovk: Option<String>,
    /// Created under the shielded-only rule. Always so on Mainnet and Testnet whatever this
    /// says; on Regtest, `--shielded-only` sets it and every later command enforces it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shielded_only: bool,
    /// Regtest only: the node's NU1 activation height when this was created, so that offline
    /// signers use the same branch-id schedule. Ignored on Mainnet and Testnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regtest_nu1_height: Option<u32>,
    /// Regtest only: the node's NU2 ("NU6.3") activation height when this was created, for the
    /// same reason. Ignored on Mainnet and Testnet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub regtest_nu2_height: Option<u32>,
    pub fee: u64,
    /// Human-readable summary (informational; everything is checked against `tx`).
    pub summary: String,
}

impl Pst {
    pub fn load(path: &Path) -> Result<Pst> {
        let b = std::fs::read(path).map_err(|e| WalletError::Io(format!("{}: {e}", path.display())))?;
        let p: Pst = serde_json::from_slice(&b).map_err(|e| refused(format!("{} is not a multisig transaction file: {e}", path.display())))?;
        if !p.supported_version() {
            return Err(refused(format!(
                "{}: unsupported format {} version {} (this release reads {PST_FORMAT} versions {PST_VERSION} and \
                 {PST_VERSION_ORCHARD}; use the release that made the file)",
                path.display(),
                p.format,
                p.version
            )));
        }
        Ok(p)
    }

    fn supported_version(&self) -> bool {
        self.format == PST_FORMAT && (self.version == PST_VERSION || self.version == PST_VERSION_ORCHARD)
    }

    /// Writes atomically (temporary file in the same folder, then rename). Refuses to
    /// replace a file unless `replace`.
    pub fn save(&self, path: &Path, replace: bool) -> Result<()> {
        if !replace && path.exists() {
            return Err(WalletError::FileExists(path.to_path_buf()));
        }
        let mut b = serde_json::to_vec_pretty(self).map_err(|e| internal(e.to_string()))?;
        b.push(b'\n');
        write_atomic(path, &b)
    }
}

pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().ok_or_else(|| internal("no file name"))?.to_string_lossy().to_string();
    let tmp = dir.join(format!(".{name}.tmp{}", std::process::id()));
    let res = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map_err(|e| WalletError::Io(format!("{}: {e}", path.display())))
}

// ------------------------------------------------------------------------ building

/// Authorization used while creating: transparent inputs still carry their coins, the
/// Sapling and Orchard bundles are proven but not yet signed.
struct Creating;
impl Authorization for Creating {
    type TransparentAuth = zcash_transparent::builder::Unauthorized;
    type SaplingAuth = sapling::builder::InProgress<sapling::builder::Proven, sapling::builder::Unsigned>;
    type OrchardAuth = orchard::builder::InProgress<orchard::Proof, orchard::builder::Unauthorized>;
}

/// Transparent authorization for recomputing sighashes from a parsed transaction: the
/// spent coins' values and scriptPubKeys come from the file (ZIP-244 commits to them).
#[derive(Debug, Clone)]
struct Prevouts {
    values: Vec<Zats>,
    scripts: Vec<Script>,
}
impl tbundle::Authorization for Prevouts {
    type ScriptSig = Script;
}
impl TransparentAuthorizingContext for Prevouts {
    fn input_amounts(&self) -> Vec<Zats> {
        self.values.clone()
    }
    fn input_scriptpubkeys(&self) -> Vec<Script> {
        self.scripts.clone()
    }
}
struct Checking;
impl Authorization for Checking {
    type TransparentAuth = Prevouts;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

fn script_of(bytes: &[u8]) -> Script {
    Script(zcash_script::script::Code(bytes.to_vec()))
}

fn memo_empty() -> [u8; 512] {
    let mut m = [0u8; 512];
    m[0] = 0xF6;
    m
}

/// Builds the unsigned transaction for `plan` and the file that carries it. Sapling outputs
/// need `prover` (the Sapling parameters); Orchard outputs are proven with the Halo2 proving
/// key, which needs no parameter files.
pub fn create(
    network: Network,
    tip: u32,
    expiry_blocks: u32,
    ms: &Multisig,
    plan: &Plan,
    prover: Option<&zcash_proofs::prover::LocalTxProver>,
) -> Result<Pst> {
    let any_orchard =
        plan.to.is_orchard() || plan.change.as_ref().is_some_and(|(d, _)| d.is_orchard());
    let o_builder = any_orchard
        .then(|| orchard_builder(branch_id_for(network, tip + 1)))
        .transpose()?;
    let mut pst = build_pst(network, tip, expiry_blocks, ms, plan, prover, o_builder)?;
    let r = review(&pst)?;
    pst.summary = r.summary();
    if r.fee != plan.fee || r.amount_paid() != plan.amount {
        return Err(internal("the built transaction differs from the plan"));
    }
    Ok(pst)
}

/// The Orchard builder of `create`: the default padding and flags of `branch`'s bundle
/// version, and the empty tree's root as the anchor. Every spend in the bundle is a dummy,
/// and zecnerod keeps the empty root among its anchors from the genesis block on, so the
/// anchor never goes stale and signers can check it offline.
fn orchard_builder(branch: BranchId) -> Result<orchard::builder::Builder> {
    let version = orchard_bundle_version(branch)?;
    orchard::builder::Builder::new(
        orchard::builder::BundleType::DEFAULT,
        version,
        version.default_flags(),
        orchard::Anchor::empty_tree(),
    )
    .map_err(|e| internal(format!("orchard builder: {e:?}")))
}

/// The transaction for `plan` and its file, before `create`'s review. The Orchard outputs are
/// added to `o_builder`, which must be given when there are any.
fn build_pst(
    network: Network,
    tip: u32,
    expiry_blocks: u32,
    ms: &Multisig,
    plan: &Plan,
    prover: Option<&zcash_proofs::prover::LocalTxProver>,
    o_builder: Option<orchard::builder::Builder>,
) -> Result<Pst> {
    check_linked_constants()?;
    let target = tip + 1;
    let branch = branch_id_for(network, target);
    if !is_zecnero_branch(u32::from(branch)) {
        return Err(internal(format!("unexpected branch id {:#x}", u32::from(branch))));
    }
    let expiry = multisig_expiry(network, target, expiry_blocks);
    let spk = ms.script_pubkey();
    let redeem = zcash_script::script::FromChain::parse(&zcash_script::script::Code(ms.script.clone()))
        .map_err(|_| internal("redeem script does not parse"))?;

    let mut tb = TransparentBuilder::empty();
    for u in &plan.inputs {
        let coin = TxOut::new(zats(u.value)?, script_of(&spk));
        tb.add_p2sh_input(redeem.clone(), OutPoint::new(txid_to_internal(&u.txid)?, u.vout), coin)
            .map_err(|e| internal(format!("input: {e:?}")))?;
    }
    let mut outs: Vec<(Dest, u64, &'static str)> = vec![(plan.to.clone(), plan.amount, "payment")];
    if let Some((d, v)) = &plan.change {
        outs.push((d.clone(), *v, "change"));
    }
    let any_sapling = outs.iter().any(|(d, _, _)| d.is_sapling());
    check_orchard_only(network, target, (expiry != 0).then_some(expiry), any_sapling)?;
    let any_orchard = outs.iter().any(|(d, _, _)| d.is_orchard());
    check_orchard_allowed(network, target, any_orchard)?;
    let mut orchard_ovk = [0u8; 32];
    let mut ob = o_builder;
    if any_orchard {
        rand::rngs::OsRng.fill_bytes(&mut orchard_ovk);
    }
    let mut ovk_bytes = [0u8; 32];
    let mut sb = any_sapling.then(|| {
        rand::rngs::OsRng.fill_bytes(&mut ovk_bytes);
        sapling::builder::Builder::new(
            zip212_enforcement(&network.params(), BlockHeight::from_u32(target)),
            sapling::builder::BundleType::DEFAULT,
            sapling::Anchor::empty_tree(),
        )
    });
    for (d, v, _) in &outs {
        match d {
            Dest::Transparent { taddr, .. } => tb.add_output(taddr, zats(*v)?).map_err(|e| internal(format!("output: {e:?}")))?,
            Dest::Sapling { pa, .. } => sb
                .as_mut()
                .expect("set when there are Sapling outputs")
                .add_output(Some(sapling::keys::OutgoingViewingKey(ovk_bytes)), *pa, sapling::value::NoteValue::from_raw(*v), memo_empty())
                .map_err(|e| internal(format!("sapling output: {e:?}")))?,
            Dest::Orchard { recv, .. } => ob
                .as_mut()
                .ok_or_else(|| internal("Orchard outputs need an Orchard builder"))?
                .add_output(Some(orchard::keys::OutgoingViewingKey::from(orchard_ovk)), *recv, orchard::value::NoteValue::from_raw(*v), memo_empty())
                .map_err(|e| internal(format!("orchard output: {e:?}")))?,
        }
    }
    let t_bundle = tb.build().ok_or_else(|| internal("empty transparent bundle"))?;
    let s_bundle = match sb {
        None => None,
        Some(b) => {
            let prover = prover.ok_or_else(|| internal("Sapling outputs need the Sapling parameters"))?;
            let (bundle, _meta) = b
                .build::<zcash_proofs::prover::LocalTxProver, zcash_proofs::prover::LocalTxProver, _, ZatBalance>(&[], rand::rngs::OsRng)
                .map_err(|e| internal(format!("sapling build: {e:?}")))?
                .ok_or_else(|| internal("empty Sapling bundle"))?;
            Some(bundle.create_proofs(prover, prover, rand::rngs::OsRng, ()))
        }
    };
    // The Orchard proof is made here, by the only party that holds the outputs' randomness;
    // the bundle's dummy spends are signed with the builder's own dummy keys below.
    let o_bundle = match ob.filter(|_| any_orchard) {
        None => None,
        Some(b) => {
            let (bundle, _meta) = b
                .build::<ZatBalance>(rand::rngs::OsRng)
                .map_err(|e| internal(format!("orchard build: {e:?}")))?
                .ok_or_else(|| internal("empty Orchard bundle"))?;
            let pk = cached_orchard_proving_key(bundle.circuit_version());
            Some(bundle.create_proof(pk, rand::rngs::OsRng).map_err(|e| internal(format!("orchard proof: {e:?}")))?)
        }
    };
    let expiry_h = BlockHeight::from_u32(expiry);
    let creating = TransactionData::<Creating>::from_parts(crate::params::TX_VERSION, branch, 0, expiry_h, Some(t_bundle), None, s_bundle, o_bundle);
    let parts = creating.digest(TxIdDigester);
    // Sighashes from the builder's own view of the inputs, to compare with the recomputation
    // from the serialized transaction below.
    let tb_ref = creating.transparent_bundle().expect("set above");
    let mut builder_sighashes = vec![];
    let script_code = script_of(&ms.script);
    let script_pk = script_of(&spk);
    for (i, u) in plan.inputs.iter().enumerate() {
        let si = zcash_transparent::sighash::SignableInput::from_parts(tb_ref, SighashType::ALL, i, &script_code, &script_pk, zats(u.value)?)
            .map_err(|e| internal(format!("{e:?}")))?;
        builder_sighashes.push(*signature_hash(&creating, &SignableInput::Transparent(si), &parts).as_ref());
    }
    let shielded = *signature_hash(&creating, &SignableInput::Shielded, &parts).as_ref();
    let t_final = tbundle::Bundle::<tbundle::Authorized> {
        vin: tb_ref.vin.iter().map(|i| TxIn::from_parts(i.prevout().clone(), script_of(&[]), i.sequence())).collect(),
        vout: tb_ref.vout.clone(),
        authorization: tbundle::Authorized,
    };
    let s_final = creating
        .sapling_bundle()
        .cloned()
        .map(|b| b.apply_signatures(rand::rngs::OsRng, shielded, &[]))
        .transpose()
        .map_err(|e| internal(format!("sapling binding signature: {e:?}")))?;
    let o_final = creating
        .orchard_bundle()
        .cloned()
        .map(|b| b.apply_signatures(rand::rngs::OsRng, shielded, &[]))
        .transpose()
        .map_err(|e| internal(format!("orchard signatures: {e:?}")))?;
    let tx = TransactionData::<Authorized>::from_parts(crate::params::TX_VERSION, branch, 0, expiry_h, Some(t_final), None, s_final, o_final)
        .freeze()
        .map_err(|e| internal(e.to_string()))?;
    let mut raw = vec![];
    tx.write(&mut raw)?;

    let inputs = plan
        .inputs
        .iter()
        .zip(&builder_sighashes)
        .map(|(u, h)| PstInput {
            txid: u.txid.clone(),
            vout: u.vout,
            value: u.value,
            script_pubkey: hex::encode(&spk),
            redeem_script: hex::encode(&ms.script),
            coinbase: u.coinbase,
            height: u.height,
            sighash: hex::encode(h),
            signatures: BTreeMap::new(),
        })
        .collect();
    Ok(Pst {
        format: PST_FORMAT.into(),
        version: if any_orchard { PST_VERSION_ORCHARD } else { PST_VERSION },
        network,
        branch_id: format!("{:08x}", u32::from(branch)),
        txid: tx.txid().to_string(),
        tx: hex::encode(&raw),
        expiry_height: expiry,
        created_at_height: tip,
        multisig: PstMultisig {
            address: ms.address(network),
            redeem_script: hex::encode(&ms.script),
            m: ms.m,
            n: ms.n() as u8,
            pubkeys: ms.pubkeys.iter().map(|p| hex::encode(p.serialize())).collect(),
        },
        inputs,
        outputs: outs
            .iter()
            .map(|(d, v, role)| PstOutput { role: (*role).into(), pool: d.pool().into(), address: d.address().into(), value: *v })
            .collect(),
        sapling_ovk: any_sapling.then(|| hex::encode(ovk_bytes)),
        orchard_ovk: any_orchard.then(|| hex::encode(orchard_ovk)),
        shielded_only: shielded_only(network, false, (expiry != 0).then_some(expiry)),
        regtest_nu1_height: if network == Network::Regtest { network.shielded_only_height() } else { None },
        regtest_nu2_height: if network == Network::Regtest { crate::params::regtest_nu2_height() } else { None },
        fee: plan.fee,
        summary: String::new(),
    })
}

// ------------------------------------------------------------------------ checking

/// Everything a signer needs to see, recomputed from the transaction itself.
#[derive(Clone, Debug)]
pub struct Review {
    pub network: Network,
    pub from: String,
    pub m: u8,
    pub n: usize,
    pub txid: String,
    pub outputs: Vec<PstOutput>,
    pub fee: u64,
    pub zip317_fee: u64,
    pub inputs: usize,
    pub coinbase_inputs: usize,
    pub total_in: u64,
    pub expiry_height: u32,
    /// The consensus branch id the transaction is signed for, which every ZIP-244 sighash
    /// commits to: checked to be the network's id for block `branch_height` and for the
    /// expiry block.
    pub branch_id: u32,
    /// The block `branch_id` is for: the creation tip plus one.
    pub branch_height: u32,
    /// Recomputed ZIP-244 sighash of every input.
    pub sighashes: Vec<[u8; 32]>,
    /// Valid signatures per input, by index into the redeem script's pubkeys.
    pub signed_by: Vec<BTreeSet<usize>>,
    pub pubkeys: Vec<String>,
    /// The shielded-only rule applies (and was checked).
    pub shielded_only: bool,
    /// For each of `outputs`, the Orchard receiver decrypted from the transaction (Orchard
    /// outputs only).
    pub orchard_receivers: Vec<Option<orchard::Address>>,
}

impl Review {
    pub fn amount_paid(&self) -> u64 {
        self.outputs.iter().filter(|o| o.role == "payment").map(|o| o.value).sum()
    }

    /// Inputs with at least m signatures.
    pub fn complete_inputs(&self) -> usize {
        self.signed_by.iter().filter(|s| s.len() >= self.m as usize).count()
    }

    pub fn is_complete(&self) -> bool {
        self.complete_inputs() == self.inputs
    }

    /// Keys that have signed every input.
    pub fn signers(&self) -> BTreeSet<usize> {
        let mut it = self.signed_by.iter();
        let first = it.next().cloned().unwrap_or_default();
        it.fold(first, |acc, s| acc.intersection(s).copied().collect())
    }

    /// The Orchard receiver of output `i` as an Orchard-only unified address.
    fn orchard_receiver_of(&self, i: usize) -> Option<String> {
        self.orchard_receivers
            .get(i)?
            .as_ref()
            .map(|a| crate::orchard_pool::encode_orchard_only(self.network, a))
    }

    /// Whether the output with `role` ("payment" or "change") pays `expected`: the same
    /// transparent script or Sapling address, or, for an Orchard output, the Orchard receiver
    /// decrypted from the transaction is `expected`'s Orchard receiver.
    pub fn pays(&self, role: &str, expected: &str) -> Result<bool> {
        let want = Dest::parse(self.network, expected)?;
        let Some(i) = self.outputs.iter().position(|o| o.role == role) else {
            return Ok(false);
        };
        Ok(
            match (Dest::parse(self.network, &self.outputs[i].address)?, want) {
                (Dest::Transparent { taddr: a, .. }, Dest::Transparent { taddr: b, .. }) => a == b,
                (Dest::Sapling { pa: a, .. }, Dest::Sapling { pa: b, .. }) => a == b,
                (Dest::Orchard { .. }, Dest::Orchard { recv, .. }) => self.orchard_receivers[i]
                    .is_some_and(|a| a.to_raw_address_bytes() == recv.to_raw_address_bytes()),
                _ => false,
            },
        )
    }

    /// How output `i` is shown: in the summary's one-line form, or for Orchard the unified
    /// address in the file and the receiver decrypted from the transaction, both in groups of
    /// 8 characters, so that a long address can be compared by eye on an 80-column terminal.
    fn output_lines(&self, i: usize, label: &str) -> String {
        let o = &self.outputs[i];
        let change = o.role == "change";
        let back = if change && o.address == self.from {
            " (back to the multisig)"
        } else {
            ""
        };
        let value = if change {
            format!("{} ZMR -> ", format_zmr(o.value))
        } else {
            String::new()
        };
        if o.pool != "orchard" {
            return format!("  {label:<11}{value}{} ({}){back}\n", o.address, o.pool);
        }
        let mut s = format!(
            "  {label:<11}{value}(orchard) in groups of 8:\n             {}\n",
            grouped(&o.address, 13)
        );
        s += "  Orchard receiver, decrypted from the transaction:\n";
        s += &format!(
            "             {}\n",
            grouped(&self.orchard_receiver_of(i).unwrap_or_default(), 13)
        );
        s
    }

    pub fn summary(&self) -> String {
        let mut s = String::new();
        let zmr = |z: u64| format!("{} ZMR", format_zmr(z));
        s += &format!("Zecnero multisig spend ({})\n", self.network);
        s += &format!("  From:      {} ({}-of-{} P2SH)\n", self.from, self.m, self.n);
        for (i, o) in self.outputs.iter().enumerate().filter(|(_, o)| o.role == "payment") {
            s += &self.output_lines(i, "To:");
            s += &format!("  Amount:    {}\n", zmr(o.value));
        }
        s += &format!("  Fee:       {} (ZIP-317 minimum {})\n", zmr(self.fee), zmr(self.zip317_fee));
        let change: Vec<usize> = (0..self.outputs.len()).filter(|i| self.outputs[*i].role == "change").collect();
        if change.is_empty() {
            s += "  Change:    none\n";
        }
        for i in change {
            s += &self.output_lines(i, "Change:");
        }
        if self.shielded_only {
            s += "  Rule:      shielded-only: no transparent outputs (checked)\n";
        }
        s += &format!(
            "  Inputs:    {} ({} coinbase), total {}\n",
            self.inputs,
            self.coinbase_inputs,
            zmr(self.total_in)
        );
        s += &format!(
            "  Expiry:    {}\n",
            if self.expiry_height == 0 { "none".to_string() } else { format!("block {}", self.expiry_height) }
        );
        let upgrade = crate::params::upgrade_name(self.branch_id).map(|n| format!(" ({n})")).unwrap_or_default();
        s += &format!("  Branch id: 0x{:08X}{upgrade}, the {} id for block {}\n", self.branch_id, self.network, self.branch_height);
        s += &format!("  Txid:      {}\n", self.txid);
        s
    }

    pub fn signature_status(&self) -> String {
        let mut s = format!(
            "Signatures: {} of {} inputs have the {} required\n",
            self.complete_inputs(),
            self.inputs,
            self.m
        );
        for (i, pk) in self.pubkeys.iter().enumerate() {
            let n = self.signed_by.iter().filter(|set| set.contains(&i)).count();
            s += &format!("  key {} {}: signed {} of {} inputs\n", i + 1, pk, n, self.inputs);
        }
        for (i, set) in self.signed_by.iter().enumerate() {
            s += &format!("  input {i}: {} of {} signatures\n", set.len(), self.m);
        }
        s
    }
}

/// `s` in groups of 8 characters, 7 groups to a line, each further line indented by
/// `indent` spaces.
pub fn grouped(s: &str, indent: usize) -> String {
    let groups: Vec<String> = s
        .as_bytes()
        .chunks(8)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect();
    groups
        .chunks(7)
        .map(|line| line.join(" "))
        .collect::<Vec<_>>()
        .join(&format!("\n{}", " ".repeat(indent)))
}

/// The ZIP-244 shielded sighash of `tx` (the digest the Sapling and Orchard binding and spend
/// authorization signatures sign), given the spent coins.
fn shielded_sighash(tx: &Transaction, values: &[u64], spk: &[u8]) -> Result<[u8; 32]> {
    let (data, _) = checking_data(tx, values, spk)?;
    let parts = data.digest(TxIdDigester);
    Ok(*signature_hash(&data, &SignableInput::Shielded, &parts).as_ref())
}

/// `tx` with the spent coins' values and scriptPubKeys, for computing its sighashes.
fn checking_data(
    tx: &Transaction,
    values: &[u64],
    spk: &[u8],
) -> Result<(TransactionData<Checking>, tbundle::Bundle<Prevouts>)> {
    let t = tx
        .transparent_bundle()
        .ok_or_else(|| refused("the transaction has no transparent inputs"))?;
    let auth = Prevouts {
        values: values.iter().map(|v| zats(*v)).collect::<Result<_>>()?,
        scripts: values.iter().map(|_| script_of(spk)).collect(),
    };
    let vb = tbundle::Bundle::<Prevouts> {
        vin: t
            .vin
            .iter()
            .map(|i| TxIn::from_parts(i.prevout().clone(), script_of(&[]), i.sequence()))
            .collect(),
        vout: t.vout.clone(),
        authorization: auth,
    };
    let data = TransactionData::<Checking>::from_parts(
        tx.version(),
        tx.consensus_branch_id(),
        tx.lock_time(),
        tx.expiry_height(),
        Some(vb.clone()),
        None,
        tx.sapling_bundle().cloned(),
        tx.orchard_bundle().cloned(),
    );
    Ok((data, vb))
}

/// The ZIP-244 SIGHASH_ALL digest of every input of `tx`, given the spent coins.
fn sighashes(tx: &Transaction, values: &[u64], spk: &[u8], redeem: &[u8]) -> Result<Vec<[u8; 32]>> {
    let (data, vb) = checking_data(tx, values, spk)?;
    let parts = data.digest(TxIdDigester);
    let code = script_of(redeem);
    let pk = script_of(spk);
    (0..values.len())
        .map(|i| {
            let si = zcash_transparent::sighash::SignableInput::from_parts(&vb, SighashType::ALL, i, &code, &pk, zats(values[i])?)
                .map_err(|e| internal(format!("{e:?}")))?;
            Ok(*signature_hash(&data, &SignableInput::Transparent(si), &parts).as_ref())
        })
        .collect()
}

/// Parses a DER signature with a trailing SIGHASH_ALL byte; refuses anything else,
/// including high-S signatures.
pub fn parse_sig(hex_sig: &str) -> Result<Signature> {
    let b = hex::decode(hex_sig).map_err(|_| refused("signature is not hex"))?;
    let (der, ht) = b.split_at(b.len().saturating_sub(1));
    if ht != [SIGHASH_ALL] {
        return Err(refused("signature is not SIGHASH_ALL"));
    }
    let sig = Signature::from_der(der).map_err(|_| refused("signature is not strict DER"))?;
    let mut low = sig;
    low.normalize_s();
    if low != sig {
        return Err(refused("signature is not low-S"));
    }
    if sig.serialize_der().as_ref() != der {
        return Err(refused("signature is not canonical DER"));
    }
    Ok(sig)
}

/// Re-reads everything in the file from the transaction and checks it. Every command runs
/// this first; any mismatch refuses.
pub fn review(p: &Pst) -> Result<Review> {
    check_linked_constants()?;
    let tampered = |what: &str| refused(format!("the file does not match its transaction ({what}); it may have been altered"));
    if !p.supported_version() {
        return Err(refused("unsupported file format"));
    }
    // Version 2 exactly when there is an Orchard output, so that every other file stays
    // readable by releases that read version 1 only.
    let orchard_file = p.version == PST_VERSION_ORCHARD;
    if orchard_file != p.outputs.iter().any(|o| o.pool == "orchard") || orchard_file != p.orchard_ovk.is_some() {
        return Err(refused(format!(
            "a version {} file {} Orchard outputs and an Orchard outgoing viewing key",
            p.version,
            if orchard_file { "must have" } else { "cannot have" }
        )));
    }
    let network = p.network;
    if network == Network::Regtest {
        crate::params::set_regtest_nu1_height(p.regtest_nu1_height);
        crate::params::set_regtest_nu2_height(p.regtest_nu2_height);
    }
    // The branch id for the block after the creation tip, and for the expiry block: the same.
    let target = p.created_at_height + 1;
    let want = u32::from(branch_id_for(network, target));
    if p.expiry_height != 0 && u32::from(branch_id_for(network, p.expiry_height)) != want {
        return Err(refused("the transaction could be mined under two different branch ids (it crosses a network upgrade)"));
    }
    if p.branch_id.to_ascii_lowercase() != format!("{want:08x}") {
        return Err(refused(format!(
            "branch id {} is not the one for block {target} on {network} ({want:08x}); update the tool or recreate the spend",
            p.branch_id
        )));
    }
    // The multisig.
    let script = hex::decode(&p.multisig.redeem_script).map_err(|_| tampered("redeem script hex"))?;
    let ms = Multisig::parse(&script)?;
    ms.check_address(network, &p.multisig.address)?;
    let pks: Vec<String> = ms.pubkeys.iter().map(|k| hex::encode(k.serialize())).collect();
    if p.multisig.m != ms.m || p.multisig.n as usize != ms.n() || p.multisig.pubkeys != pks {
        return Err(tampered("m, n or public keys"));
    }
    let spk = ms.script_pubkey();

    // The transaction.
    let raw = hex::decode(&p.tx).map_err(|_| tampered("transaction hex"))?;
    let tx = Transaction::read(&raw[..], BranchId::Nu6).map_err(|e| refused(format!("the transaction does not parse: {e}")))?;
    let mut again = vec![];
    tx.write(&mut again)?;
    if again != raw {
        return Err(tampered("non-canonical serialization"));
    }
    if tx.version() != crate::params::TX_VERSION || u32::from(tx.consensus_branch_id()) != want {
        return Err(refused("not a Zecnero v5 transaction"));
    }
    if tx.txid().to_string() != p.txid {
        return Err(tampered("txid"));
    }
    if tx.lock_time() != 0 || u32::from(tx.expiry_height()) != p.expiry_height {
        return Err(tampered("lock time or expiry"));
    }
    if tx.sprout_bundle().is_some() {
        return Err(refused("unexpected Sprout data"));
    }
    let t = tx.transparent_bundle().ok_or_else(|| tampered("no transparent inputs"))?;
    if t.vin.is_empty() || t.vin.len() != p.inputs.len() || t.vin.len() > MAX_INPUTS {
        return Err(tampered("input count"));
    }
    let mut seen = BTreeSet::new();
    for (vin, i) in t.vin.iter().zip(&p.inputs) {
        let op = OutPoint::new(txid_to_internal(&i.txid)?, i.vout);
        if *vin.prevout() != op || !seen.insert((i.txid.clone(), i.vout)) {
            return Err(tampered("inputs"));
        }
        if !vin.script_sig().0 .0.is_empty() {
            return Err(tampered("an input already has a scriptSig"));
        }
        if vin.sequence() != u32::MAX {
            return Err(tampered("input sequence"));
        }
        if i.script_pubkey != hex::encode(&spk) || i.redeem_script != p.multisig.redeem_script {
            return Err(refused("an input is not from the multisig address"));
        }
        if i.value == 0 {
            return Err(tampered("input value"));
        }
    }
    let values: Vec<u64> = p.inputs.iter().map(|i| i.value).collect();
    let total_in = values.iter().try_fold(0u64, |a, v| a.checked_add(*v)).ok_or_else(|| tampered("input values"))?;

    // Outputs: transparent ones in order, Sapling ones decrypted with the file's OVK.
    let mut roles = BTreeMap::new();
    for o in &p.outputs {
        if !(o.role == "payment" || o.role == "change") || !(o.pool == "transparent" || o.pool == "sapling" || o.pool == "orchard") {
            return Err(tampered("output role or pool"));
        }
        *roles.entry(o.role.clone()).or_insert(0) += 1;
        let d = Dest::parse(network, &o.address)?;
        if d.pool() != o.pool {
            return Err(tampered("output pool"));
        }
    }
    if roles.get("payment") != Some(&1) || roles.get("change").copied().unwrap_or(0) > 1 {
        return Err(tampered("need exactly one payment and at most one change output"));
    }
    let want_t: Vec<(Vec<u8>, u64)> = p
        .outputs
        .iter()
        .filter(|o| o.pool == "transparent")
        .map(|o| {
            let Dest::Transparent { taddr, .. } = Dest::parse(network, &o.address)? else { unreachable!() };
            Ok((Script::from(taddr.script()).0 .0, o.value))
        })
        .collect::<Result<_>>()?;
    let got_t: Vec<(Vec<u8>, u64)> = t.vout.iter().map(|o| (o.script_pubkey().0 .0.clone(), o.value().into_u64())).collect();
    if want_t != got_t {
        return Err(tampered("transparent outputs"));
    }
    for (_, v) in &got_t {
        if *v < DUST {
            return Err(refused("a transparent output is dust"));
        }
    }
    let want_z: Vec<(String, u64)> = {
        let mut v: Vec<_> = p.outputs.iter().filter(|o| o.pool == "sapling").map(|o| (o.address.clone(), o.value)).collect();
        v.sort();
        v
    };
    let mut vb: i64 = 0;
    let mut n_sapling = 0usize;
    match tx.sapling_bundle() {
        None if want_z.is_empty() => {}
        None => return Err(tampered("Sapling outputs missing")),
        Some(b) => {
            if !b.shielded_spends().is_empty() {
                return Err(refused("unexpected Sapling spends"));
            }
            let ovk = p
                .sapling_ovk
                .as_deref()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .ok_or_else(|| tampered("Sapling outgoing viewing key"))?;
            let ovk = sapling::keys::OutgoingViewingKey(ovk);
            let mut got = vec![];
            for o in b.shielded_outputs() {
                if let Some((note, pa, _)) = sapling::note_encryption::try_sapling_output_recovery(&ovk, o, sapling::note_encryption::Zip212Enforcement::On) {
                    let v = note.value().inner();
                    if v > 0 {
                        got.push((crate::sapling::encode_address(network, &pa), v));
                    }
                }
            }
            got.sort();
            // Normalise the expected addresses the same way (encoding is canonical).
            let want: Vec<(String, u64)> = want_z
                .iter()
                .map(|(a, v)| Ok((crate::sapling::encode_address(network, &crate::sapling::decode_address(network, a).ok_or_else(|| tampered("Sapling address"))?), *v)))
                .collect::<Result<_>>()?;
            let mut want = want;
            want.sort();
            if got != want {
                return Err(tampered("Sapling outputs"));
            }
            vb = i64::from(*b.value_balance());
            let paid: u64 = want.iter().map(|x| x.1).sum();
            // No hidden value in padding outputs: all value leaving to Sapling is accounted for.
            if vb != -(paid as i64) {
                return Err(tampered("Sapling value balance"));
            }
            n_sapling = want.len();
        }
    }
    let orchard_part = review_orchard(p, &tx, target, &values, &spk)?;
    let t_out: u64 = got_t.iter().map(|x| x.1).sum();
    let fee = total_in as i64 - t_out as i64 + vb + orchard_part.value_balance;
    if fee < 0 || fee as u64 != p.fee {
        return Err(tampered("fee"));
    }
    let fee = fee as u64;
    let t_sizes: Vec<usize> = got_t.iter().map(|(s, _)| 8 + 1 + s.len()).collect();
    let min_fee = zip317_fee(network, p.created_at_height + 1, p.inputs.len(), &ms, &t_sizes, n_sapling, orchard_part.outputs)?;
    if fee < min_fee {
        return Err(refused(format!("fee {} is below the ZIP-317 fee {}", format_zmr(fee), format_zmr(min_fee))));
    }
    if fee > min_fee {
        return Err(refused(format!("fee {} is more than the ZIP-317 fee {}", format_zmr(fee), format_zmr(min_fee))));
    }
    if fee > FEE_CAP {
        return Err(WalletError::FeeCapExceeded { fee, cap: FEE_CAP });
    }
    let coinbase_inputs = p.inputs.iter().filter(|i| i.coinbase).count();
    check_coinbase_rule(network, coinbase_inputs > 0, !got_t.is_empty())?;
    let last = (p.expiry_height != 0).then_some(p.expiry_height);
    check_shielded_only(network, shielded_only(network, p.shielded_only, last), !got_t.is_empty())?;
    check_orchard_only(network, target, last, tx.sapling_bundle().is_some())?;

    // Sighashes: recompute, never trust the stored ones.
    let hashes = sighashes(&tx, &values, &spk, &ms.script)?;
    for (i, (h, inp)) in hashes.iter().zip(&p.inputs).enumerate() {
        if hex::encode(h) != inp.sighash.to_ascii_lowercase() {
            return Err(refused(format!("input {i}: the stored sighash differs from the one recomputed from the transaction")));
        }
    }
    // Signatures.
    let secp = Secp256k1::verification_only();
    let mut signed_by = vec![];
    for (i, (h, inp)) in hashes.iter().zip(&p.inputs).enumerate() {
        let mut set = BTreeSet::new();
        for (pk_hex, sig_hex) in &inp.signatures {
            let pos = pks
                .iter()
                .position(|k| k == &pk_hex.to_ascii_lowercase())
                .ok_or_else(|| refused(format!("input {i}: signature from a key that is not in the multisig ({pk_hex})")))?;
            let sig = parse_sig(sig_hex).map_err(|e| refused(format!("input {i}, key {}: {e}", pos + 1)))?;
            secp.verify_ecdsa(&Message::from_digest(*h), &sig, &ms.pubkeys[pos])
                .map_err(|_| refused(format!("input {i}: the signature of key {} does not verify", pos + 1)))?;
            set.insert(pos);
        }
        signed_by.push(set);
    }
    Ok(Review {
        network,
        from: p.multisig.address.clone(),
        m: ms.m,
        n: ms.n(),
        txid: p.txid.clone(),
        outputs: p.outputs.clone(),
        fee,
        zip317_fee: min_fee,
        inputs: p.inputs.len(),
        coinbase_inputs,
        total_in,
        expiry_height: p.expiry_height,
        branch_id: want,
        branch_height: target,
        sighashes: hashes,
        signed_by,
        pubkeys: pks,
        shielded_only: shielded_only(network, p.shielded_only, (p.expiry_height != 0).then_some(p.expiry_height)),
        orchard_receivers: orchard_part.receivers,
    })
}

/// What `review` learns from a transaction's Orchard bundle.
struct OrchardReview {
    /// valueBalanceOrchard (0 without a bundle).
    value_balance: i64,
    /// Orchard outputs of the file.
    outputs: usize,
    /// For each output of the file, the Orchard receiver decrypted from the transaction.
    receivers: Vec<Option<orchard::Address>>,
}

/// The Orchard part of `review`: the bundle is exactly the one `create` makes for the file's
/// Orchard outputs. Its version and flags are the branch's defaults, its anchor is the empty
/// tree's root (so every spend is a dummy), it has no more actions than the outputs need,
/// the actions that decrypt with `orchard_ovk` to a nonzero value are the file's outputs
/// (receiver and value) with an empty memo, its value balance is minus their sum (so no value
/// leaves in an action that does not decrypt), and its proof and signatures verify as
/// zecnerod verifies them.
fn review_orchard(
    p: &Pst,
    tx: &Transaction,
    target: u32,
    values: &[u64],
    spk: &[u8],
) -> Result<OrchardReview> {
    let network = p.network;
    let tampered = |what: &str| {
        refused(format!(
            "the file does not match its transaction ({what}); it may have been altered"
        ))
    };
    let mut receivers = vec![None; p.outputs.len()];
    let want: Vec<(usize, [u8; 43], u64)> = p
        .outputs
        .iter()
        .enumerate()
        .filter(|(_, o)| o.pool == "orchard")
        .map(|(i, o)| {
            Ok((
                i,
                crate::shield::orchard_receiver(network, &o.address)?.to_raw_address_bytes(),
                o.value,
            ))
        })
        .collect::<Result<_>>()?;
    let Some(b) = tx.orchard_bundle() else {
        if !want.is_empty() {
            return Err(tampered("Orchard outputs missing"));
        }
        return Ok(OrchardReview {
            value_balance: 0,
            outputs: 0,
            receivers,
        });
    };
    if want.is_empty() {
        return Err(refused("unexpected Orchard data"));
    }
    check_orchard_allowed(network, target, true)?;
    let version = orchard_bundle_version(tx.consensus_branch_id())?;
    if b.bundle_version() != version || *b.flags() != version.default_flags() {
        return Err(refused(
            "the Orchard bundle's version or flags are not the ones zecnero-multisig uses",
        ));
    }
    if *b.anchor() != orchard::Anchor::empty_tree() {
        return Err(refused("the Orchard anchor is not the empty tree's root, so the bundle could spend Orchard notes"));
    }
    let actions = orchard::builder::BundleType::DEFAULT
        .num_actions(version.default_flags(), 0, want.len())
        .map_err(|e| internal(format!("orchard padding: {e}")))?;
    if b.actions().len() != actions {
        return Err(tampered("Orchard action count"));
    }
    let ovk = p
        .orchard_ovk
        .as_deref()
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| tampered("Orchard outgoing viewing key"))?;
    let mut got = vec![];
    for (a, v, memo) in
        crate::orchard_pool::recover_outputs(b, &[orchard::keys::OutgoingViewingKey::from(ovk)])
            .into_iter()
            .flatten()
    {
        if v > 0 {
            if memo != memo_empty() {
                return Err(refused("an Orchard output carries a memo"));
            }
            got.push((a, v));
        }
    }
    for (i, bytes, v) in &want {
        let at = got
            .iter()
            .position(|(a, gv)| a.to_raw_address_bytes() == *bytes && gv == v)
            .ok_or_else(|| tampered("Orchard outputs"))?;
        receivers[*i] = Some(got.remove(at).0);
    }
    if !got.is_empty() {
        return Err(tampered("Orchard outputs"));
    }
    let value_balance = i64::from(*b.value_balance());
    let paid: u64 = want.iter().map(|w| w.2).sum();
    if value_balance != -(paid as i64) {
        return Err(tampered("Orchard value balance"));
    }
    b.verify_proof(orchard_verifying_key(version.circuit_version()))
        .map_err(|_| refused("the Orchard proof does not verify"))?;
    let sighash = shielded_sighash(tx, values, spk)?;
    b.binding_validating_key()
        .verify(&sighash, b.authorization().binding_signature())
        .map_err(|_| refused("the Orchard binding signature does not verify"))?;
    for a in b.actions() {
        a.rk()
            .verify(&sighash, a.authorization())
            .map_err(|_| refused("an Orchard spend authorization signature does not verify"))?;
    }
    Ok(OrchardReview {
        value_balance,
        outputs: want.len(),
        receivers,
    })
}

/// The Orchard verifying key for `version`, built once per process (building it takes
/// seconds; every command reviews the file more than once).
fn orchard_verifying_key(
    version: orchard::circuit::OrchardCircuitVersion,
) -> &'static orchard::circuit::VerifyingKey {
    use orchard::circuit::{OrchardCircuitVersion, VerifyingKey};
    use std::sync::OnceLock;
    static INSECURE_PRE_NU6_2: OnceLock<VerifyingKey> = OnceLock::new();
    static FIXED_POST_NU6_2: OnceLock<VerifyingKey> = OnceLock::new();
    static POST_NU6_3: OnceLock<VerifyingKey> = OnceLock::new();
    let cell = match version {
        OrchardCircuitVersion::InsecurePreNu6_2 => &INSECURE_PRE_NU6_2,
        OrchardCircuitVersion::FixedPostNu6_2 => &FIXED_POST_NU6_2,
        OrchardCircuitVersion::PostNu6_3 => &POST_NU6_3,
    };
    cell.get_or_init(|| VerifyingKey::build(version))
}

// ------------------------------------------------------------------------ signing

/// Checks that `sk` may sign `p`: right network, one of the multisig's keys, not yet used.
/// Returns the key's index in the redeem script.
pub fn check_signer(p: &Pst, r: &Review, sk: &SecretKey) -> Result<usize> {
    let pk = pubkey_of(sk);
    let pk_hex = hex::encode(pk.serialize());
    let pos = r
        .pubkeys
        .iter()
        .position(|k| *k == pk_hex)
        .ok_or_else(|| refused(format!("this key (public key {pk_hex}) is not one of the multisig's {} keys", r.n)))?;
    if p.inputs.iter().any(|i| i.signatures.keys().any(|k| k.to_ascii_lowercase() == pk_hex)) {
        return Err(refused(format!("key {} ({pk_hex}) has already signed this transaction", pos + 1)));
    }
    Ok(pos)
}

/// Signs every input with `sk` (SIGHASH_ALL, low-S, RFC 6979) over the recomputed sighash.
pub fn sign(p: &mut Pst, sk: &SecretKey) -> Result<usize> {
    let r = review(p)?;
    let pos = check_signer(p, &r, sk)?;
    let secp = Secp256k1::new();
    let pk = pubkey_of(sk);
    let pk_hex = hex::encode(pk.serialize());
    for (inp, h) in p.inputs.iter_mut().zip(&r.sighashes) {
        let msg = Message::from_digest(*h);
        let mut sig = secp.sign_ecdsa(&msg, sk);
        sig.normalize_s();
        secp.verify_ecdsa(&msg, &sig, &pk).map_err(|_| internal("fresh signature does not verify"))?;
        let mut b = sig.serialize_der().to_vec();
        b.push(SIGHASH_ALL);
        inp.signatures.insert(pk_hex.clone(), hex::encode(b));
    }
    let after = review(p)?;
    if !after.signed_by.iter().all(|s| s.contains(&pos)) {
        return Err(internal("signature missing after signing"));
    }
    Ok(pos)
}

/// Merges the signatures of two copies of the same transaction.
pub fn combine(a: &Pst, b: &Pst) -> Result<Pst> {
    review(a)?;
    review(b)?;
    let strip = |p: &Pst| {
        let mut c = p.clone();
        for i in &mut c.inputs {
            i.signatures.clear();
        }
        c.summary.clear();
        c
    };
    if strip(a) != strip(b) {
        return Err(refused("these files are not copies of the same transaction"));
    }
    let mut out = a.clone();
    for (o, i) in out.inputs.iter_mut().zip(&b.inputs) {
        for (k, v) in &i.signatures {
            o.signatures.entry(k.to_ascii_lowercase()).or_insert_with(|| v.clone());
        }
    }
    review(&out)?;
    Ok(out)
}

// ------------------------------------------------------------------------ finalizing

struct Checker {
    sighash: [u8; 32],
}

impl zcash_script::interpreter::SignatureChecker for Checker {
    fn check_sig(&self, sig: &zcash_script::signature::Decoded, pubkey: &[u8], _code: &zcash_script::script::Code) -> bool {
        if sig.sighash_type().raw_bits() != SIGHASH_ALL as i32 {
            return false;
        }
        let Ok(pk) = PublicKey::from_slice(pubkey) else { return false };
        Secp256k1::verification_only().verify_ecdsa(&Message::from_digest(self.sighash), sig.sig(), &pk).is_ok()
    }
    fn check_lock_time(&self, _lock_time: i64) -> bool {
        false
    }
}

/// The signed transaction, ready to broadcast.
pub struct Final {
    pub txid: String,
    pub raw: Vec<u8>,
    pub fee: u64,
}

/// Builds the scriptSigs from the first m signatures in pubkey order and checks the result.
pub fn finalize(p: &Pst) -> Result<Final> {
    let r = review(p)?;
    if !r.is_complete() {
        return Err(refused(format!(
            "not enough signatures: {} of {} inputs have the {} required (inspect the file for details)",
            r.complete_inputs(),
            r.inputs,
            r.m
        )));
    }
    let ms = Multisig::parse(&hex::decode(&p.multisig.redeem_script).map_err(|_| internal("hex"))?)?;
    let raw = hex::decode(&p.tx).map_err(|_| internal("hex"))?;
    let tx = Transaction::read(&raw[..], BranchId::Nu6).map_err(|e| internal(e.to_string()))?;
    let t = tx.transparent_bundle().expect("checked in review");
    let mut script_sigs = vec![];
    for (i, inp) in p.inputs.iter().enumerate() {
        let sigs = signatures_in_order(&r.pubkeys, &inp.signatures, r.m as usize);
        if sigs.len() != r.m as usize {
            return Err(internal(format!("input {i}: signature count")));
        }
        let mut s = vec![OP_0];
        for sig in &sigs {
            s.extend(push_data(&hex::decode(sig).map_err(|_| internal("hex"))?)?);
        }
        s.extend(push_data(&ms.script)?);
        script_sigs.push(s);
    }
    let signed = tbundle::Bundle::<tbundle::Authorized> {
        vin: t.vin.iter().zip(&script_sigs).map(|(i, s)| TxIn::from_parts(i.prevout().clone(), script_of(s), i.sequence())).collect(),
        vout: t.vout.clone(),
        authorization: tbundle::Authorized,
    };
    let data = tx.into_data();
    let final_tx = TransactionData::<Authorized>::from_parts(
        data.version(),
        data.consensus_branch_id(),
        data.lock_time(),
        data.expiry_height(),
        Some(signed),
        None,
        data.sapling_bundle().cloned(),
        data.orchard_bundle().cloned(),
    )
    .freeze()
    .map_err(|e| internal(e.to_string()))?;
    let mut out = vec![];
    final_tx.write(&mut out)?;

    // Re-read and check: txid, inputs, outputs and fee unchanged; scripts evaluate.
    let back = Transaction::read(&out[..], BranchId::Nu6).map_err(|e| internal(format!("final transaction does not parse: {e}")))?;
    if back.txid().to_string() != p.txid {
        return Err(internal("the txid changed when adding signatures"));
    }
    let bt = back.transparent_bundle().ok_or_else(|| internal("no transparent bundle"))?;
    let t_out: u64 = bt.vout.iter().map(|o| o.value().into_u64()).sum();
    let vb: i64 = back.sapling_bundle().map(|b| i64::from(*b.value_balance())).unwrap_or(0)
        + back.orchard_bundle().map(|b| i64::from(*b.value_balance())).unwrap_or(0);
    let fee = r.total_in as i64 - t_out as i64 + vb;
    if fee != r.fee as i64 || fee as u64 != p.fee || r.fee > FEE_CAP {
        return Err(internal("fee changed when adding signatures"));
    }
    let flags = zcash_script::interpreter::Flags::P2SH
        | zcash_script::interpreter::Flags::StrictEnc
        | zcash_script::interpreter::Flags::LowS
        | zcash_script::interpreter::Flags::NullDummy
        | zcash_script::interpreter::Flags::SigPushOnly
        | zcash_script::interpreter::Flags::MinimalData
        | zcash_script::interpreter::Flags::CleanStack
        | zcash_script::interpreter::Flags::CHECKLOCKTIMEVERIFY;
    let spk = ms.script_pubkey();
    for (i, (vin, h)) in bt.vin.iter().zip(&r.sighashes).enumerate() {
        let script = zcash_script::script::Raw::from_raw_parts(vin.script_sig().0 .0.clone(), spk.clone());
        match script.eval(flags, &Checker { sighash: *h }) {
            Ok(true) => {}
            other => return Err(internal(format!("input {i}: the signed script does not verify ({other:?})"))),
        }
    }
    Ok(Final { txid: p.txid.clone(), raw: out, fee: r.fee })
}

/// The first `m` signatures in the order of the redeem script's public keys, as
/// CHECKMULTISIG requires.
pub fn signatures_in_order(pubkeys: &[String], sigs: &BTreeMap<String, String>, m: usize) -> Vec<String> {
    let lower: BTreeMap<String, &String> = sigs.iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect();
    pubkeys.iter().filter_map(|pk| lower.get(pk).map(|s| (*s).clone())).take(m).collect()
}

/// The explorer page of a transaction (Testnet only).
pub fn explorer_link(network: Network, txid: &str) -> Option<String> {
    (network == Network::Testnet).then(|| format!("https://explorer.zecnero.org/tx/{txid}"))
}

/// Parses a ZMR amount string into zatoshis.
pub fn parse_amount(s: &str) -> Result<u64> {
    let z = crate::parse_zmr(s)?;
    if z == 0 || z > 21_000_000 * ZATS_PER_ZMR {
        return Err(WalletError::InvalidAmount(s.into()));
    }
    Ok(z)
}

#[cfg(test)]
mod tests;
