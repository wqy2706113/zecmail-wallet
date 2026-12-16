//! Fee computation, coin selection, v5 transaction construction and signing.

use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use zcash_primitives::transaction::{
    sighash::{signature_hash, SignableInput},
    txid::TxIdDigester,
    Authorization, Authorized, Transaction, TransactionData,
};
use zcash_protocol::consensus::{BlockHeight, BranchId};
use zcash_protocol::value::Zatoshis as Zats;
use zcash_transparent::address::TransparentAddress;
use zcash_transparent::builder::{TransparentBuilder, TransparentSigningSet};
use zcash_transparent::bundle::{OutPoint, TxOut};

use crate::error::{Result, WalletError};
use crate::keys::{hash160, pubkey_of, Destination};
use crate::params::{branch_id_for, Network};

/// Hard safety cap on any fee this wallet will pay: 0.01 ZMR.
pub const FEE_CAP: u64 = 1_000_000;
/// Keeps the ZIP-317 fee (5000 per input) well under `FEE_CAP` and the tx small.
pub const MAX_INPUTS: usize = 150;
/// ZIP-317 constants (checked against zcash_primitives in tests).
pub const MARGINAL_FEE: u64 = 5_000;
pub const GRACE_ACTIONS: u64 = 2;
pub const P2PKH_INPUT_SIZE: u64 = 150;
pub const P2PKH_OUTPUT_SIZE: u64 = 34;

/// zecnerod's dust rule (zebra-chain `transparent::Output::is_dust`):
/// `value < 3 * (100 * (serialized_output_size + 148) / 1000)`. For a P2PKH output (34 bytes)
/// and a P2SH output (32 bytes) this is 54 zatoshis.
pub fn dust_threshold(output_size: u64) -> u64 {
    3 * (100 * (output_size + 148) / 1000)
}
pub const DUST: u64 = 54;

/// ZIP-317 conventional fee for a transaction with `n_in` P2PKH inputs and `n_out`
/// P2PKH/P2SH outputs (no shielded parts).
pub fn zip317_fee(n_in: usize, n_out: usize) -> u64 {
    let in_actions = (n_in as u64 * P2PKH_INPUT_SIZE).div_ceil(P2PKH_INPUT_SIZE);
    let out_actions = (n_out as u64 * P2PKH_OUTPUT_SIZE).div_ceil(P2PKH_OUTPUT_SIZE);
    MARGINAL_FEE * GRACE_ACTIONS.max(in_actions.max(out_actions))
}

/// A spendable coin owned by the wallet.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Coin {
    /// Display-order (RPC) txid hex.
    pub txid: String,
    pub vout: u32,
    pub value: u64,
    pub address: String,
    pub height: u32,
}

impl Coin {
    pub fn outpoint_key(&self) -> String {
        format!("{}:{}", self.txid, self.vout)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Plan {
    pub inputs: Vec<Coin>,
    pub amount: u64,
    pub fee: u64,
    pub change: u64,
    pub dust_added_to_fee: u64,
}

/// Largest-first selection. `coins` must be spendable. Change (if any) goes to a wallet
/// address chosen by the caller.
pub fn select(coins: &[Coin], amount: u64) -> Result<Plan> {
    select_at_most(coins, amount, MAX_INPUTS)
}

/// As [`select`], spending at most `max_inputs` coins (1 to `MAX_INPUTS`): the wallet's input
/// cap once a node refused a transaction as too large (API v4.5).
pub fn select_at_most(coins: &[Coin], amount: u64, max_inputs: usize) -> Result<Plan> {
    let max = max_inputs.clamp(1, MAX_INPUTS);
    // Above the supply no transaction can carry it, and adding the fee could overflow.
    if amount > zcash_protocol::value::MAX_MONEY {
        return Err(WalletError::InvalidAmount(format!("{amount} zats is more than the money supply")));
    }
    if amount < DUST {
        return Err(WalletError::AmountBelowDust { amount, dust: DUST });
    }
    let mut sorted = coins.to_vec();
    sorted.sort_by(|a, b| b.value.cmp(&a.value).then(a.outpoint_key().cmp(&b.outpoint_key())));
    let spendable: u64 = sorted.iter().take(max).map(|c| c.value).sum();
    let mut total = 0u64;
    let mut picked = Vec::new();
    for c in sorted.into_iter().take(max) {
        total = total.checked_add(c.value).ok_or_else(|| WalletError::Internal("overflow".into()))?;
        picked.push(c);
        let n = picked.len();
        let fee2 = zip317_fee(n, 2);
        if total >= amount + fee2 + DUST {
            let change = total - amount - fee2;
            return finish(Plan { inputs: picked, amount, fee: fee2, change, dust_added_to_fee: 0 });
        }
        let fee1 = zip317_fee(n, 1);
        if total == amount + fee1 {
            return finish(Plan { inputs: picked, amount, fee: fee1, change: 0, dust_added_to_fee: 0 });
        }
        // Change below dust would be refused by the node, and the fee is never more than
        // ZIP-317: take another coin.
    }
    let n = coins.len().clamp(1, max);
    if spendable > amount + zip317_fee(n, 1) {
        return Err(change_below_dust(
            spendable - amount - zip317_fee(n, 1),
            amount + zip317_fee(n, 2) + DUST - spendable,
        ));
    }
    if coins.len() > max {
        return Err(WalletError::TooManyInputs { max });
    }
    Err(WalletError::InsufficientFunds { needed: amount + zip317_fee(n, 2), spendable })
}

/// Everything (up to MAX_INPUTS coins, largest first) to one output.
pub fn select_sweep(coins: &[Coin]) -> Result<Plan> {
    select_sweep_at_most(coins, MAX_INPUTS)
}

/// As [`select_sweep`], with at most `max_inputs` coins (1 to `MAX_INPUTS`).
pub fn select_sweep_at_most(coins: &[Coin], max_inputs: usize) -> Result<Plan> {
    let mut sorted = coins.to_vec();
    sorted.sort_by(|a, b| b.value.cmp(&a.value).then(a.outpoint_key().cmp(&b.outpoint_key())));
    sorted.truncate(max_inputs.clamp(1, MAX_INPUTS));
    let total: u64 = sorted.iter().map(|c| c.value).sum();
    let fee = zip317_fee(sorted.len(), 1);
    if sorted.is_empty() || total < fee + DUST {
        return Err(WalletError::InsufficientFunds { needed: fee + DUST, spendable: total });
    }
    finish(Plan { amount: total - fee, inputs: sorted, fee, change: 0, dust_added_to_fee: 0 })
}

/// The refusal for a payment whose change would be below [`DUST`] when no other input can be
/// added: the wallet makes no dust change and never pays more than the ZIP-317 fee. Paying
/// `more` uses up the remainder with no change; paying `less` leaves change of at least `DUST`.
pub(crate) fn change_below_dust(more: u64, less: u64) -> WalletError {
    WalletError::Refused(format!(
        "the change would be below the dust limit of {DUST} zats and no other input can be added; \
         pay {more} zats more (no change) or at least {less} zats less"
    ))
}

/// As [`change_below_dust`], for a shielded payment whose remainder is more than the fee without
/// change but less than the fee with a change output. `less` leaves change of at least 1 zat.
pub(crate) fn change_unaffordable(more: u64, less: u64) -> WalletError {
    WalletError::Refused(format!(
        "the remainder does not pay the fee of a change output and no other input can be added; \
         pay {more} zats more (no change) or at least {less} zats less"
    ))
}

fn finish(p: Plan) -> Result<Plan> {
    check_plan(&p)?;
    Ok(p)
}

/// Invariants every plan must satisfy before it can be signed.
pub fn check_plan(p: &Plan) -> Result<()> {
    let total: u64 = p.inputs.iter().map(|c| c.value).sum();
    let n_out = if p.change > 0 { 2 } else { 1 };
    if p.inputs.is_empty() || p.inputs.len() > MAX_INPUTS {
        return Err(WalletError::Internal("bad input count".into()));
    }
    if total != p.amount + p.fee + p.change {
        return Err(WalletError::Internal("plan does not balance".into()));
    }
    if p.fee != zip317_fee(p.inputs.len(), n_out) {
        return Err(WalletError::Internal("fee is not the ZIP-317 fee".into()));
    }
    if p.fee > FEE_CAP {
        return Err(WalletError::FeeCapExceeded { fee: p.fee, cap: FEE_CAP });
    }
    if p.amount < DUST || (p.change > 0 && p.change < DUST) {
        return Err(WalletError::AmountBelowDust { amount: p.amount.min(p.change.max(p.amount)), dust: DUST });
    }
    let mut seen = std::collections::HashSet::new();
    if !p.inputs.iter().all(|c| seen.insert(c.outpoint_key())) {
        return Err(WalletError::Internal("duplicate input".into()));
    }
    Ok(())
}

pub fn p2pkh_script(hash: &[u8; 20]) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(hash);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

pub fn txid_to_internal(hex_display: &str) -> Result<[u8; 32]> {
    let mut b: [u8; 32] = hex::decode(hex_display)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| WalletError::Internal(format!("bad txid {hex_display}")))?;
    b.reverse();
    Ok(b)
}

struct Unsigned;
impl Authorization for Unsigned {
    type TransparentAuth = zcash_transparent::builder::Unauthorized;
    type SaplingAuth = sapling::bundle::Authorized;
    type OrchardAuth = orchard::bundle::Authorized;
}

pub struct Signed {
    pub txid: String,
    pub raw: Vec<u8>,
}

/// Builds and signs a v5 transparent transaction for `plan`. `key_for(address)` must
/// return the secret key controlling a wallet address. `change_hash` is the P2PKH hash of
/// a wallet change address.
pub fn build_and_sign(
    network: Network,
    target_height: u32,
    expiry_height: u32,
    plan: &Plan,
    dest: &Destination,
    change_hash: Option<[u8; 20]>,
    key_for: &dyn Fn(&str) -> Option<SecretKey>,
) -> Result<Signed> {
    check_plan(plan)?;
    // Shielded-only payments: once active, transparent outputs exist only in coinbase, so
    // this builder (transparent in, transparent out) refuses any transaction that could be
    // mined at or after the activation height.
    if let Some(a) = network.shielded_only_height() {
        if target_height >= a || expiry_height >= a {
            return Err(WalletError::ShieldedOnly(format!(
                "transparent payments are not allowed on {network} from block {a}; pay a Sapling address"
            )));
        }
    }
    let branch = branch_id_for(network, target_height);
    if !crate::params::is_zecnero_branch(u32::from(branch)) || branch_id_for(network, expiry_height) != branch {
        return Err(WalletError::Internal(format!("unexpected branch id {:#x}", u32::from(branch))));
    }
    let zats = |v: u64| Zats::from_u64(v).map_err(|_| WalletError::Internal("amount out of range".into()));

    let mut tb = TransparentBuilder::empty();
    let mut signing = TransparentSigningSet::new();
    for c in &plan.inputs {
        let sk = key_for(&c.address)
            .ok_or_else(|| WalletError::Internal(format!("no key for {}", c.address)))?;
        let pk = pubkey_of(&sk);
        let h = hash160(&pk);
        signing.add_key(sk);
        let coin = TxOut::new(zats(c.value)?, TransparentAddress::PublicKeyHash(h).script().into());
        tb.add_p2pkh_input(pk, OutPoint::new(txid_to_internal(&c.txid)?, c.vout), coin)
            .map_err(|e| WalletError::Internal(format!("input: {e:?}")))?;
    }
    tb.add_output(&dest.to_transparent(), zats(plan.amount)?)
        .map_err(|e| WalletError::Internal(format!("output: {e:?}")))?;
    if plan.change > 0 {
        let ch = change_hash.ok_or_else(|| WalletError::Internal("change without change address".into()))?;
        tb.add_output(&TransparentAddress::PublicKeyHash(ch), zats(plan.change)?)
            .map_err(|e| WalletError::Internal(format!("change: {e:?}")))?;
    }
    let bundle = tb.build().ok_or_else(|| WalletError::Internal("empty bundle".into()))?;
    let expiry = BlockHeight::from_u32(expiry_height);

    let unsigned = TransactionData::<Unsigned>::from_parts(
        crate::params::TX_VERSION, branch, 0, expiry, Some(bundle), None, None, None,
    );
    let txid_parts = unsigned.digest(TxIdDigester);
    let tbundle = unsigned.transparent_bundle().expect("set above").clone();
    let signed_bundle = tbundle
        .apply_signatures(
            |input| *signature_hash(&unsigned, &SignableInput::Transparent(input), &txid_parts).as_ref(),
            &signing,
        )
        .map_err(|e| WalletError::Internal(format!("signing: {e:?}")))?;
    let authed = TransactionData::<Authorized>::from_parts(
        crate::params::TX_VERSION, branch, 0, expiry, Some(signed_bundle), None, None, None,
    );
    let tx = authed.freeze().map_err(|e| WalletError::Internal(e.to_string()))?;
    let mut raw = Vec::new();
    tx.write(&mut raw)?;
    let txid = tx.txid().to_string();

    verify_serialized(&raw, plan, dest, change_hash)?;
    Ok(Signed { txid, raw })
}

/// Re-parses the serialized transaction and checks it pays exactly what the plan says.
fn verify_serialized(raw: &[u8], plan: &Plan, dest: &Destination, change: Option<[u8; 20]>) -> Result<()> {
    let tx = Transaction::read(raw, BranchId::Nu6).map_err(|e| WalletError::Internal(format!("reparse: {e}")))?;
    if !crate::params::is_zecnero_branch(u32::from(tx.consensus_branch_id())) || tx.version() != crate::params::TX_VERSION {
        return Err(WalletError::Internal("reparsed tx has wrong version/branch".into()));
    }
    if tx.sapling_bundle().is_some() || tx.orchard_bundle().is_some() {
        return Err(WalletError::Internal("unexpected shielded data".into()));
    }
    let t = tx.transparent_bundle().ok_or_else(|| WalletError::Internal("no transparent bundle".into()))?;
    if t.vin.len() != plan.inputs.len() {
        return Err(WalletError::Internal("input count mismatch".into()));
    }
    let mut expected = vec![(dest.to_transparent().script(), plan.amount)];
    if plan.change > 0 {
        expected.push((TransparentAddress::PublicKeyHash(change.expect("checked")).script(), plan.change));
    }
    if t.vout.len() != expected.len() {
        return Err(WalletError::Internal("output count mismatch".into()));
    }
    let mut out_sum = 0u64;
    for (o, (script, value)) in t.vout.iter().zip(expected) {
        let want: zcash_transparent::address::Script = script.into();
        if o.value().into_u64() != value || *o.script_pubkey() != want {
            return Err(WalletError::Internal("output mismatch after signing".into()));
        }
        out_sum += value;
    }
    let in_sum: u64 = plan.inputs.iter().map(|c| c.value).sum();
    if in_sum - out_sum != plan.fee || plan.fee > FEE_CAP {
        return Err(WalletError::Internal("fee mismatch after signing".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn coin(v: u64, i: u32) -> Coin {
        Coin { txid: format!("{:064x}", i + 1), vout: 0, value: v, address: "a".into(), height: 1 }
    }

    #[test]
    fn zip317_matches_library() {
        use zcash_primitives::transaction::fees::zip317 as z;
        assert_eq!(z::MARGINAL_FEE.into_u64(), MARGINAL_FEE);
        assert_eq!(z::GRACE_ACTIONS as u64, GRACE_ACTIONS);
        assert_eq!(z::P2PKH_STANDARD_INPUT_SIZE as u64, P2PKH_INPUT_SIZE);
        assert_eq!(z::P2PKH_STANDARD_OUTPUT_SIZE as u64, P2PKH_OUTPUT_SIZE);
        assert_eq!(zip317_fee(1, 1), 10_000);
        assert_eq!(zip317_fee(1, 2), 10_000);
        assert_eq!(zip317_fee(3, 2), 15_000);
        assert_eq!(zip317_fee(MAX_INPUTS, 2), 750_000);
        assert!(zip317_fee(MAX_INPUTS, 2) <= FEE_CAP);
        assert_eq!(dust_threshold(34), DUST);
        assert_eq!(dust_threshold(32), DUST);
    }

    #[test]
    fn selection_with_change() {
        let p = select(&[coin(100_000, 0), coin(50_000, 1)], 60_000).unwrap();
        assert_eq!(p.inputs.len(), 1);
        assert_eq!(p.fee, 10_000);
        assert_eq!(p.change, 30_000);
    }

    /// 50 zats over the fee is neither dust change nor fee: another coin is taken, and with none
    /// left the payment is refused.
    #[test]
    fn selection_never_pays_dust_as_fee() {
        let p = select(&[coin(70_050, 0), coin(20_000, 1)], 60_000).unwrap();
        assert_eq!(
            (p.inputs.len(), p.fee, p.change, p.dust_added_to_fee),
            (2, 10_000, 20_050, 0)
        );
        let e = select(&[coin(70_050, 0)], 60_000).unwrap_err();
        assert!(
            matches!(&e, WalletError::Refused(m) if m.contains("pay 50 zats more") && m.contains("at least 4 zats less")),
            "{e}"
        );
        let p = select(&[coin(70_000, 0)], 60_000).unwrap();
        assert_eq!((p.change, p.fee), (0, 10_000));
    }

    #[test]
    fn selection_insufficient_and_dust() {
        assert!(matches!(select(&[coin(60_000, 0)], 55_000), Err(WalletError::InsufficientFunds { .. })));
        assert!(matches!(select(&[coin(60_000, 0)], 10), Err(WalletError::AmountBelowDust { .. })));
        let s = select_sweep(&[coin(60_000, 0), coin(5_000, 1)]).unwrap();
        assert_eq!((s.amount, s.fee, s.change), (55_000, 10_000, 0));
    }

    /// Selection spends at most `MAX_INPUTS` coins, largest first: a payment those cover takes
    /// no more than it needs (with no change when the remainder is exactly the fee); one they
    /// do not is `TooManyInputs` when there are more coins, and `InsufficientFunds` when there
    /// are not. A sweep takes the largest `MAX_INPUTS`.
    #[test]
    fn selection_spends_at_most_max_inputs() {
        let n = MAX_INPUTS as u32;
        let mut many: Vec<Coin> = (0..=n).map(|i| coin(10_000, i)).collect();
        many[7].value = 9_000;
        // 5,000 zats of each 10,000-zat coin pays its ZIP-317 share of the fee.
        let p = select(&many, 700_001).unwrap();
        assert_eq!((p.inputs.len(), p.fee, p.change), (141, 705_000, 4_999));
        assert!(p.inputs.iter().all(|c| c.value == 10_000));
        let p = select(&many, 750_000).unwrap();
        assert_eq!((p.inputs.len(), p.fee, p.change), (MAX_INPUTS, 750_000, 0));
        assert!(matches!(
            select(&many, 750_001),
            Err(WalletError::TooManyInputs { max: MAX_INPUTS })
        ));
        many.remove(7);
        many.truncate(MAX_INPUTS);
        assert!(matches!(
            select(&many, 750_001),
            Err(WalletError::InsufficientFunds {
                needed: 1_500_001,
                spendable: 1_500_000
            })
        ));
        let mut more = many.clone();
        more.push(coin(1, n + 1));
        let s = select_sweep(&more).unwrap();
        assert_eq!(
            (s.inputs.len(), s.amount, s.fee),
            (MAX_INPUTS, 750_000, 750_000)
        );
        assert!(s.inputs.iter().all(|c| c.value == 10_000));
        assert!(matches!(
            select_sweep(&[]),
            Err(WalletError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            select_sweep(&[coin(10_053, 0)]),
            Err(WalletError::InsufficientFunds {
                needed: 10_054,
                spendable: 10_053
            })
        ));
        assert_eq!(select_sweep(&[coin(10_054, 0)]).unwrap().amount, DUST);
    }

    /// `check_plan` refuses every plan `select` never makes: no inputs or more than
    /// `MAX_INPUTS`, an input twice, a plan that does not balance, a fee other than the ZIP-317
    /// fee, a payment or change below dust.
    #[test]
    fn plans_select_never_makes_are_refused() {
        let ok = select(&[coin(100_000, 0), coin(50_000, 1)], 120_000).unwrap();
        assert_eq!((ok.inputs.len(), ok.fee, ok.change), (2, 10_000, 20_000));
        check_plan(&ok).unwrap();
        type Edit = fn(&mut Plan);
        let check = |f: Edit| {
            let mut p = ok.clone();
            f(&mut p);
            check_plan(&p)
        };
        let internal: [(&str, Edit); 5] = [
            ("no inputs", |p| p.inputs.clear()),
            ("an input twice", |p| {
                p.inputs[1] = p.inputs[0].clone();
                p.change += 50_000;
            }),
            ("not balanced", |p| p.change += 1),
            ("fee below ZIP-317", |p| {
                p.fee -= 1;
                p.change += 1;
            }),
            ("fee above ZIP-317", |p| {
                p.fee += 1;
                p.change -= 1;
            }),
        ];
        for (what, f) in internal {
            assert!(matches!(check(f), Err(WalletError::Internal(_))), "{what}");
        }
        let mut too_many = ok.clone();
        too_many.inputs = (0..=MAX_INPUTS as u32).map(|i| coin(10_000, i)).collect();
        too_many.change = 10_000 * (MAX_INPUTS as u64 + 1) - too_many.amount - too_many.fee;
        assert!(matches!(
            check_plan(&too_many),
            Err(WalletError::Internal(_))
        ));
        let dust: [(&str, Edit); 2] = [
            ("change below dust", |p| {
                p.amount += p.change - (DUST - 1);
                p.change = DUST - 1;
            }),
            ("payment below dust", |p| {
                p.change += p.amount - (DUST - 1);
                p.amount = DUST - 1;
            }),
        ];
        for (what, f) in dust {
            assert!(
                matches!(check(f), Err(WalletError::AmountBelowDust { .. })),
                "{what}"
            );
        }
    }

    /// A payment above the money supply (21 million ZMR, `MAX_MONEY`) is refused before it is
    /// added to a fee and a dust limit, which overflows: a panic in a debug build, and in a
    /// release build a wrapped sum that makes a plan for an amount no transaction can carry.
    #[test]
    fn payments_above_the_supply_are_refused() {
        use zcash_protocol::value::MAX_MONEY;
        let coins = [coin(100_000, 0)];
        for amount in [u64::MAX, u64::MAX - 10_000, MAX_MONEY + 1] {
            let r = std::panic::catch_unwind(|| select(&coins, amount));
            assert!(
                matches!(r, Ok(Err(WalletError::InvalidAmount(_)))),
                "{amount}: {r:?}"
            );
        }
    }

    #[test]
    fn plan_invariants() {
        let mut p = select(&[coin(100_000, 0)], 60_000).unwrap();
        p.fee = 2_000_000;
        p.change = 0;
        assert!(check_plan(&p).is_err());
        let mut p = select(&[coin(100_000, 0)], 60_000).unwrap();
        p.fee += 50;
        p.change -= 50;
        assert!(check_plan(&p).is_err());
    }

    #[test]
    fn signed_v5_tx_has_zecnero_branch_and_valid_signature() {
        let _g = crate::params::REGTEST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());

        use crate::keys::{address_of, parse_wif};
        let net = Network::Regtest;
        let sk = parse_wif(net, "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA").unwrap();
        let addr = address_of(net, &sk);
        let c = Coin { txid: "11".repeat(32), vout: 1, value: 625_000_000, address: addr.clone(), height: 5 };
        let plan = select(&[c], 100_000_000).unwrap();
        let dest = crate::keys::parse_destination(net, "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND").unwrap();
        let change = [9u8; 20];
        let s = build_and_sign(net, 200, 240, &plan, &dest, Some(change), &|a| (a == addr).then_some(sk)).unwrap();
        // header: fOverwintered|v5, v5 version group id, branch id 0x01524D5A (LE), locktime 0, expiry 240
        assert_eq!(&s.raw[0..4], &[0x05, 0x00, 0x00, 0x80]);
        assert_eq!(&s.raw[4..8], &0x26A7270Au32.to_le_bytes());
        assert_eq!(&s.raw[8..12], &[0x5a, 0x4d, 0x52, 0x01]);
        assert_eq!(&s.raw[16..20], &240u32.to_le_bytes());

        // Independently verify the ECDSA signature over the v5 sighash.
        let tx = Transaction::read(&s.raw[..], BranchId::Nu6).unwrap();
        assert_eq!(tx.txid().to_string(), s.txid);
        let t = tx.transparent_bundle().unwrap();
        let script_sig = &t.vin[0].script_sig().0 .0;
        let sig_len = script_sig[0] as usize;
        let der = &script_sig[1..sig_len]; // strip the trailing SIGHASH_ALL byte
        assert_eq!(script_sig[sig_len], 0x01);
        let pk_bytes = &script_sig[sig_len + 2..];
        let pk = secp256k1::PublicKey::from_slice(pk_bytes).unwrap();
        assert_eq!(pk, pubkey_of(&sk));
        let script_code: zcash_transparent::address::Script =
            TransparentAddress::PublicKeyHash(hash160(&pk)).script().into();
        let value = Zats::from_u64(625_000_000).unwrap();
        // Rebuild the transaction data under an authorization that supplies the prevout
        // amount/script (as a verifier does), then recompute the v5 sighash from the
        // serialized bytes and check the ECDSA signature against it.
        #[derive(Debug, Clone)]
        struct VCtx(Vec<Zats>, Vec<zcash_transparent::address::Script>);
        impl zcash_transparent::bundle::Authorization for VCtx {
            type ScriptSig = zcash_transparent::address::Script;
        }
        impl zcash_transparent::sighash::TransparentAuthorizingContext for VCtx {
            fn input_amounts(&self) -> Vec<Zats> { self.0.clone() }
            fn input_scriptpubkeys(&self) -> Vec<zcash_transparent::address::Script> { self.1.clone() }
        }
        struct VAuth;
        impl Authorization for VAuth {
            type TransparentAuth = VCtx;
            type SaplingAuth = sapling::bundle::Authorized;
            type OrchardAuth = orchard::bundle::Authorized;
        }
        let vb = zcash_transparent::bundle::Bundle::<VCtx> {
            vin: t.vin.iter().map(|i| zcash_transparent::bundle::TxIn::from_parts(i.prevout().clone(), i.script_sig().clone(), i.sequence())).collect(),
            vout: t.vout.clone(),
            authorization: VCtx(vec![value], vec![script_code.clone()]),
        };
        let vtx = TransactionData::<VAuth>::from_parts(
            zcash_primitives::transaction::TxVersion::V5, tx.consensus_branch_id(), tx.lock_time(), tx.expiry_height(), Some(vb.clone()), None, None, None,
        );
        let parts = vtx.digest(TxIdDigester);
        let si = zcash_transparent::sighash::SignableInput::from_parts(
            &vb, zcash_transparent::sighash::SighashType::ALL, 0, &script_code, &script_code, value,
        ).unwrap();
        let h = signature_hash(&vtx, &SignableInput::Transparent(si), &parts);
        let msg = secp256k1::Message::from_digest(*h.as_ref());
        let sig = secp256k1::ecdsa::Signature::from_der(der).unwrap();
        secp256k1::Secp256k1::verification_only().verify_ecdsa(&msg, &sig, &pk).unwrap();
        // Outputs: amount to dest, change to our change hash, fee = ZIP-317.
        assert_eq!(t.vout.len(), 2);
        assert_eq!(t.vout[0].value().into_u64(), 100_000_000);
        assert_eq!(t.vout[1].value().into_u64(), 625_000_000 - 100_000_000 - 10_000);
    }
}
