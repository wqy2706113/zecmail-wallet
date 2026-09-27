//! Transactions that touch the Sapling pool, built with zcash_primitives' `Builder`,
//! proven with zcash_proofs' `LocalTxProver`, and ZIP-317 fees from the library's
//! `zip317::FeeRule`. After building, the transaction is re-read and every output is
//! checked against the plan: transparent outputs by script and value, Sapling outputs by
//! decrypting them with the wallet's outgoing viewing keys. Change always goes to the
//! wallet's Sapling internal (change) address.

use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
use zcash_primitives::transaction::fees::zip317::FeeRule;
use zcash_primitives::transaction::{Transaction, TxVersion};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis as Zats;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::builder::TransparentSigningSet;
use zcash_transparent::bundle::{OutPoint, TxOut};
use zip32::Scope;

use crate::error::{Result, WalletError};
use crate::keys::{hash160, pubkey_of, Destination};
use crate::params::Network;
use crate::sapling::{NoteRec, SaplingKeys};
use crate::tx::{txid_to_internal, Coin, FEE_CAP};

/// Where the payment goes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Recipient {
    Transparent(String),
    /// Sapling address string plus memo (512 bytes, hex).
    Sapling { address: String, memo_hex: String },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShieldedPlan {
    pub t_inputs: Vec<Coin>,
    pub notes: Vec<NoteRecKey>,
    /// None for shielding (everything goes to the wallet's own Sapling address).
    pub recipient: Option<Recipient>,
    /// What `recipient` receives. The payments in `more` are on top of it.
    pub amount: u64,
    /// Further payments in the same transaction, after `recipient` (API v2.4).
    #[serde(default)]
    pub more: Vec<PlannedPayment>,
    /// To the wallet's Sapling internal address.
    pub change: u64,
    pub fee: u64,
}

impl ShieldedPlan {
    /// Every payment of the plan, `recipient` first. Empty for a shield.
    pub fn payments(&self) -> Vec<PlannedPayment> {
        let mut all = vec![];
        if let Some(r) = &self.recipient {
            all.push(PlannedPayment { recipient: r.clone(), amount: self.amount });
        }
        all.extend(self.more.iter().cloned());
        all
    }

    /// What the plan pays out, change and fee excluded.
    pub fn paid(&self) -> u64 {
        self.amount + self.more.iter().map(|p| p.amount).sum::<u64>()
    }
}

/// One payment of a multi-recipient plan (API v2.4).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PlannedPayment {
    pub recipient: Recipient,
    pub amount: u64,
}

/// Identifies a note by its nullifier.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteRecKey {
    pub nullifier: String,
    pub value: u64,
}

pub struct Built {
    pub txid: String,
    pub raw: Vec<u8>,
    pub expiry_height: u32,
}

fn zats(v: u64) -> Result<Zats> {
    Zats::from_u64(v).map_err(|_| WalletError::Internal("amount out of range".into()))
}

fn builder(network: Network, target: u32, anchor: sapling::Anchor) -> Builder<crate::params::ZecneroParams, ()> {
    Builder::new(
        network.params(),
        BlockHeight::from_u32(target),
        BuildConfig::Standard {
            sapling_anchor: Some(anchor),
            orchard_anchor: None,
            ironwood_anchor: None,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    )
}

/// The ZIP-317 fee zcash_primitives computes for a transaction of this shape (it counts
/// Sapling padding too). Uses dummy Sapling notes/outputs of the right count.
pub fn zip317_fee_for(
    network: Network,
    target: u32,
    keys: &SaplingKeys,
    t_inputs: &[Coin],
    n_notes: usize,
    t_outputs: usize,
    z_outputs: usize,
) -> Result<u64> {
    let mut b = builder(network, target, sapling::Anchor::empty_tree());
    let dummy_pk = pubkey_of(&SecretKey::from_slice(&[1u8; 32]).expect("valid"));
    for (i, c) in t_inputs.iter().enumerate() {
        let coin = TxOut::new(zats(c.value)?, TransparentAddress::PublicKeyHash(hash160(&dummy_pk)).script().into());
        b.add_transparent_p2pkh_input(dummy_pk, OutPoint::new([i as u8; 32], i as u32), coin)
            .map_err(|e| WalletError::Internal(format!("{e:?}")))?;
    }
    for _ in 0..t_outputs {
        b.add_transparent_output(&TransparentAddress::PublicKeyHash([0; 20]), Zats::const_from_u64(1000))
            .map_err(|e| WalletError::Internal(format!("{e:?}")))?;
    }
    let addr = keys.change_address();
    for _ in 0..z_outputs {
        b.add_sapling_output::<std::convert::Infallible>(None, addr, Zats::const_from_u64(1000), MemoBytes::empty())
            .map_err(|e| WalletError::Internal(format!("{e:?}")))?;
    }
    // Spends: count them without real witnesses by asking the rule directly.
    let fee = if n_notes == 0 {
        b.get_fee(&FeeRule::standard()).map_err(|e| WalletError::Internal(format!("fee: {e:?}")))?
    } else {
        use zcash_primitives::transaction::fees::FeeRule as _;
        let t_in: Vec<zcash_primitives::transaction::fees::transparent::InputSize> = t_inputs
            .iter()
            .map(|_| zcash_primitives::transaction::fees::transparent::InputSize::STANDARD_P2PKH)
            .collect();
        let t_out: Vec<usize> = (0..t_outputs).map(|_| 34).collect();
        // Sapling padding, exactly as Builder::get_fee counts it.
        let z_out = sapling::builder::BundleType::DEFAULT
            .num_outputs(n_notes, z_outputs)
            .map_err(|e| WalletError::Internal(format!("padding: {e}")))?;
        FeeRule::standard()
            .fee_required(
                &network.params(),
                BlockHeight::from_u32(target),
                t_in,
                t_out,
                n_notes,
                z_out,
                0,
                0,
            )
            .map_err(|e| WalletError::Internal(format!("fee: {e:?}")))?
    };
    Ok(fee.into_u64())
}

/// Builds, proves, signs and verifies a Sapling-touching transaction.
#[allow(clippy::too_many_arguments)]
pub fn build(
    network: Network,
    target: u32,
    expiry: u32,
    plan: &ShieldedPlan,
    notes: &[NoteRec],
    anchor: sapling::Anchor,
    keys: &SaplingKeys,
    t_key_for: &dyn Fn(&str) -> Option<SecretKey>,
    prover: &zcash_proofs::prover::LocalTxProver,
) -> Result<Built> {
    let in_total: u64 = plan.t_inputs.iter().map(|c| c.value).sum::<u64>() + plan.notes.iter().map(|n| n.value).sum::<u64>();
    if in_total != plan.paid() + plan.change + plan.fee {
        return Err(WalletError::Internal("shielded plan does not balance".into()));
    }
    if plan.fee > FEE_CAP {
        return Err(WalletError::FeeCapExceeded { fee: plan.fee, cap: FEE_CAP });
    }
    if expiry < target {
        return Err(WalletError::Internal("expiry before the target block".into()));
    }
    let mut b = builder(network, target, anchor).with_expiry_height(BlockHeight::from_u32(expiry));
    let mut signing = TransparentSigningSet::new();
    for c in &plan.t_inputs {
        let sk = t_key_for(&c.address).ok_or_else(|| WalletError::Internal(format!("no key for {}", c.address)))?;
        let pk = pubkey_of(&sk);
        signing.add_key(sk);
        let coin = TxOut::new(zats(c.value)?, TransparentAddress::PublicKeyHash(hash160(&pk)).script().into());
        b.add_transparent_p2pkh_input(pk, OutPoint::new(txid_to_internal(&c.txid)?, c.vout), coin)
            .map_err(|e| WalletError::Internal(format!("input: {e:?}")))?;
    }
    for k in &plan.notes {
        let rec = notes
            .iter()
            .find(|n| n.nullifier == k.nullifier && n.spent_in.is_none())
            .ok_or_else(|| WalletError::PreviewStale("a shielded note is no longer spendable".into()))?;
        let w = rec.witness()?;
        if sapling::Anchor::from(w.root()) != anchor {
            return Err(WalletError::Internal("note witness does not match the anchor".into()));
        }
        let path = w.path().ok_or_else(|| WalletError::Internal("empty witness".into()))?;
        let scope = if rec.internal { Scope::Internal } else { Scope::External };
        b.add_sapling_spend::<std::convert::Infallible>(keys.fvk(scope), rec.note()?, path)
            .map_err(|e| WalletError::Internal(format!("spend: {e:?}")))?;
    }
    let ext_ovk = keys.ovk(Scope::External);
    let int_ovk = keys.ovk(Scope::Internal);
    let own = keys.change_address();
    if plan.recipient.is_none() {
        b.add_sapling_output::<std::convert::Infallible>(Some(int_ovk), own, zats(plan.amount)?, MemoBytes::empty())
            .map_err(|e| WalletError::Internal(format!("output: {e:?}")))?;
    }
    for p in plan.payments() {
        match &p.recipient {
            Recipient::Transparent(a) => {
                let d = crate::keys::parse_destination(network, a)?;
                b.add_transparent_output(&d.to_transparent(), zats(p.amount)?)
                    .map_err(|e| WalletError::Internal(format!("output: {e:?}")))?;
            }
            Recipient::Sapling { address, memo_hex } => {
                let to = crate::sapling::decode_address(network, address)
                    .ok_or_else(|| WalletError::InvalidAddress(address.clone()))?;
                let memo = MemoBytes::from_bytes(&hex::decode(memo_hex).map_err(|_| WalletError::Internal("memo".into()))?)
                    .map_err(|_| WalletError::Internal("memo".into()))?;
                b.add_sapling_output::<std::convert::Infallible>(Some(ext_ovk), to, zats(p.amount)?, memo)
                    .map_err(|e| WalletError::Internal(format!("output: {e:?}")))?;
            }
        }
    }
    if plan.change > 0 {
        b.add_sapling_output::<std::convert::Infallible>(Some(int_ovk), own, zats(plan.change)?, MemoBytes::empty())
            .map_err(|e| WalletError::Internal(format!("change: {e:?}")))?;
    }
    let lib_fee = b.get_fee(&FeeRule::standard()).map_err(|e| WalletError::Internal(format!("fee: {e:?}")))?.into_u64();
    if lib_fee != plan.fee {
        return Err(WalletError::Internal(format!("fee {} differs from ZIP-317 fee {lib_fee}", plan.fee)));
    }
    let res = b
        .build(
            &signing,
            &[keys.xsk.clone(), keys.xsk_internal.clone()],
            &[],
            rand::rngs::OsRng,
            prover,
            prover,
            &FeeRule::standard(),
        )
        .map_err(|e| WalletError::Internal(format!("build: {e:?}")))?;
    let tx = res.transaction();
    let mut raw = Vec::new();
    tx.write(&mut raw)?;
    if u32::from(tx.expiry_height()) != expiry {
        return Err(WalletError::Internal("expiry height differs from the plan".into()));
    }
    verify(network, target, &raw, plan, keys)?;
    Ok(Built { txid: tx.txid().to_string(), raw, expiry_height: u32::from(tx.expiry_height()) })
}

/// Re-reads the transaction and checks it pays exactly the plan.
fn verify(network: Network, target: u32, raw: &[u8], plan: &ShieldedPlan, keys: &SaplingKeys) -> Result<()> {
    let tx = Transaction::read(raw, BranchId::Nu6).map_err(|e| WalletError::Internal(format!("reparse: {e}")))?;
    // The branch of the target block; the expiry cap keeps it valid until the tx expires.
    let want = crate::params::branch_id_for(network, target);
    if tx.consensus_branch_id() != want || crate::params::branch_id_for(network, u32::from(tx.expiry_height())) != want || tx.version() != TxVersion::V5 {
        return Err(WalletError::Internal("wrong version/branch".into()));
    }
    if tx.orchard_bundle().is_some() {
        return Err(WalletError::Internal("unexpected Orchard bundle".into()));
    }
    let t_out: Vec<(Vec<u8>, u64)> = tx
        .transparent_bundle()
        .map(|t| {
            t.vout
                .iter()
                .map(|o| {
                    let mut s = vec![];
                    o.script_pubkey().write(&mut s).expect("vec");
                    (s, o.value().into_u64())
                })
                .collect()
        })
        .unwrap_or_default();
    let t_in = tx.transparent_bundle().map(|t| t.vin.len()).unwrap_or(0);
    if t_in != plan.t_inputs.len() {
        return Err(WalletError::Internal("transparent input count mismatch".into()));
    }
    // Expected transparent outputs, in the order they were added.
    let mut want_t = vec![];
    for p in plan.payments() {
        if let Recipient::Transparent(a) = &p.recipient {
            let d: Destination = crate::keys::parse_destination(network, a)?;
            let script: zcash_transparent::address::Script = d.to_transparent().script().into();
            let mut s = vec![];
            script.write(&mut s).expect("vec");
            want_t.push((s, p.amount));
        }
    }
    if t_out != want_t {
        return Err(WalletError::Internal("transparent outputs differ from the plan".into()));
    }
    if !t_out.is_empty() {
        let expiry = u32::from(tx.expiry_height());
        if network.shielded_only_height().is_some_and(|a| expiry >= a) {
            return Err(WalletError::ShieldedOnly("transparent outputs after the shielded-only activation".into()));
        }
    }
    // Sapling outputs: every non-dummy output must be recoverable with our OVKs, and the
    // multiset of (recipient, value) must equal the plan's.
    let own = keys.change_address();
    let mut want_z: Vec<(sapling::PaymentAddress, u64)> = vec![];
    if plan.recipient.is_none() {
        want_z.push((own, plan.amount));
    }
    for p in plan.payments() {
        if let Recipient::Sapling { address, .. } = &p.recipient {
            want_z.push((
                crate::sapling::decode_address(network, address).ok_or_else(|| WalletError::InvalidAddress(address.clone()))?,
                p.amount,
            ));
        }
    }
    if plan.change > 0 {
        want_z.push((own, plan.change));
    }
    let mut got_z = vec![];
    for ovk in [keys.ovk(Scope::External), keys.ovk(Scope::Internal)] {
        for (a, v, _) in crate::sapling::recover_outputs(&tx, &ovk).into_iter().flatten() {
            if v > 0 {
                got_z.push((a, v));
            }
        }
    }
    let key = |x: &(sapling::PaymentAddress, u64)| (x.0.to_bytes(), x.1);
    let mut w: Vec<_> = want_z.iter().map(key).collect();
    let mut g: Vec<_> = got_z.iter().map(key).collect();
    w.sort();
    g.sort();
    g.dedup();
    if w != g {
        return Err(WalletError::Internal("shielded outputs differ from the plan".into()));
    }
    // Value balance: fee = transparent in - transparent out + sapling value balance.
    let sapling_vb: i64 = tx.sapling_bundle().map(|b| i64::from(*b.value_balance())).unwrap_or(0);
    let t_in_sum: u64 = plan.t_inputs.iter().map(|c| c.value).sum();
    let t_out_sum: u64 = t_out.iter().map(|x| x.1).sum();
    let fee = t_in_sum as i64 - t_out_sum as i64 + sapling_vb;
    if fee != plan.fee as i64 || plan.fee > FEE_CAP {
        return Err(WalletError::Internal(format!("fee after build is {fee}, plan says {}", plan.fee)));
    }
    Ok(())
}
