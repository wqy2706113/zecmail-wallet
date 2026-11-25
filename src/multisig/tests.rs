use super::*;
use crate::keys::encode_p2pkh;
use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};

const NET: Network = Network::Regtest;

fn sk(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).unwrap()
}

fn ms_123() -> Multisig {
    Multisig::from_pubkeys(2, &[pubkey_of(&sk(1)), pubkey_of(&sk(2)), pubkey_of(&sk(3))]).unwrap()
}

fn coin(i: u32, value: u64, confirmations: u32, coinbase: bool) -> Utxo {
    Utxo { txid: format!("{:064x}", 0xabc0 + i), vout: i % 3, value, height: 1000 - confirmations + 1, confirmations, coinbase }
}

fn t_dest(network: Network, h: u8) -> Dest {
    Dest::parse(network, &encode_p2pkh(network, &[h; 20])).unwrap()
}

fn fixture(to: Dest, amount: u64) -> (Multisig, Pst) {
    let ms = ms_123();
    let from = Dest::parse(NET, &ms.address(NET)).unwrap();
    let utxos = vec![coin(1, 18_750_000, 150, true), coin(2, 18_750_000, 120, true), coin(3, 18_750_000, 20, true)];
    let p = plan(NET, 1001, &ms, &utxos, to, Amount::Exact(amount), from).unwrap();
    let pst = create(NET, 1000, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
    (ms, pst)
}

#[test]
fn redeem_script_parsing() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let ms = ms_123();
    assert_eq!(ms.script.len(), 105);
    assert_eq!((ms.script[0], ms.script[104], ms.script[103]), (0x52, 0xae, 0x53));
    let back = Multisig::parse(&ms.script).unwrap();
    assert_eq!(back, ms);
    assert_eq!((back.m, back.n()), (2, 3));

    let bad = |s: &[u8]| assert!(matches!(Multisig::parse(s), Err(WalletError::Refused(_))), "{}", hex::encode(s));
    // Truncated, trailing byte, CHECKSIG instead of CHECKMULTISIG, m > n, n mismatch.
    bad(&ms.script[..104]);
    bad(&[ms.script.clone(), vec![0x00]].concat());
    let mut s = ms.script.clone();
    s[104] = 0xac;
    bad(&s);
    let mut s = ms.script.clone();
    s[0] = 0x54;
    bad(&s);
    let mut s = ms.script.clone();
    s[103] = 0x52;
    bad(&s);
    // Uncompressed-looking prefix, invalid point.
    let mut s = ms.script.clone();
    s[2] = 0x04;
    bad(&s);
    let mut s = ms.script.clone();
    s[3..35].copy_from_slice(&[0xff; 32]);
    bad(&s);
    // Duplicate keys.
    assert!(Multisig::from_pubkeys(2, &[pubkey_of(&sk(1)), pubkey_of(&sk(1)), pubkey_of(&sk(3))]).is_err());
    assert!(Multisig::from_pubkeys(0, &[pubkey_of(&sk(1))]).is_err());
    let many: Vec<PublicKey> = (1..=16u8).map(|i| pubkey_of(&sk(i))).collect();
    assert!(Multisig::from_pubkeys(2, &many).is_err());
    // A 1-of-1 is still the standard form.
    let one = Multisig::from_pubkeys(1, &[pubkey_of(&sk(9))]).unwrap();
    assert_eq!(Multisig::parse(&one.script).unwrap(), one);
}

#[test]
fn address_match() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let ms = ms_123();
    let addr = ms.address(NET);
    assert!(addr.starts_with("n2"), "{addr}");
    assert_eq!(p2sh_address(Network::Mainnet, &ms.script_hash())[..2].to_string(), "N3");
    // Same hash and encoding as zcash_transparent and the wallet's own script decoder.
    let spk = script_of(&ms.script_pubkey());
    let out = TxOut::new(Zats::const_from_u64(1000), spk);
    assert_eq!(out.recipient_address(), Some(TransparentAddress::ScriptHash(ms.script_hash())));
    assert_eq!(crate::sapling::script_address(NET, &ms.script_pubkey()).as_deref(), Some(addr.as_str()));
    ms.check_address(NET, &addr).unwrap();

    // Another key order is another address; find_key_order recovers the right order.
    let swapped = Multisig::from_pubkeys(2, &[pubkey_of(&sk(2)), pubkey_of(&sk(1)), pubkey_of(&sk(3))]).unwrap();
    assert!(matches!(swapped.check_address(NET, &addr), Err(WalletError::Refused(_))));
    let found = find_key_order(NET, &addr, 2, &swapped.pubkeys).unwrap();
    assert_eq!(found, ms);
    assert!(find_key_order(NET, &addr, 3, &swapped.pubkeys).is_none());
    // A P2PKH address or another network's address is refused.
    assert!(ms.check_address(NET, &encode_p2pkh(NET, &[7; 20])).is_err());
    assert!(ms.check_address(NET, &ms.address(Network::Mainnet)).is_err());
    // Public keys from text.
    let list = ms.pubkeys.iter().map(|p| hex::encode(p.serialize())).collect::<Vec<_>>().join(",");
    assert_eq!(parse_pubkeys(&list).unwrap(), ms.pubkeys);
    assert!(parse_pubkeys("02aa").is_err());
}

#[test]
fn fee_math_matches_zcash_primitives() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let ms = ms_123();
    // OP_0, 2 x (push of a 73-byte maximum signature), OP_PUSHDATA1 105-byte script:
    // 1 + 148 + 107 = 256 bytes, compact size 3, plus outpoint 36 and sequence 4.
    assert_eq!(p2sh_input_size(&ms).unwrap(), 299);
    let t = |n_in: usize, outs: &[usize], z: usize| zip317_fee(NET, 1001, n_in, &ms, outs, z, 0).unwrap();
    let o = |n_in: usize, n_orchard: usize| zip317_fee(NET, 1001, n_in, &ms, &[], 0, n_orchard).unwrap();
    // One input is 2 logical actions (ceil(299 / 150)); 2 outputs (34 + 32 bytes) are 2.
    assert_eq!(t(1, &[34, 32], 0), 10_000);
    assert_eq!(t(1, &[34], 0), 10_000);
    assert_eq!(t(2, &[34, 32], 0), 20_000); // ceil(598 / 150) = 4
    assert_eq!(t(3, &[34, 32], 0), 30_000); // ceil(897 / 150) = 6
    assert_eq!(t(100, &[34, 32], 0), 1_000_000); // 200 actions: exactly the fee cap
    assert_eq!(t(1, &[32], 1), 20_000); // t->z: 2 transparent + 2 Sapling (padded) actions
    assert_eq!(t(1, &[], 1), 20_000);
    assert_eq!(t(1, &[], 2), 20_000);
    assert_eq!(t(1, &[], 3), 25_000);
    // t->Orchard: 2 transparent + 2 Orchard actions (padded); a third output is a third action.
    assert_eq!((o(1, 1), o(1, 2), o(1, 3), o(3, 2)), (20_000, 20_000, 25_000, 40_000));

    // Same numbers from zcash_primitives' Builder with real P2SH inputs.
    let redeem = zcash_script::script::FromChain::parse(&zcash_script::script::Code(ms.script.clone())).unwrap();
    let orchard_to = crate::orchard_pool::OrchardKeys::from_seed(NET, &[5; 64]).unwrap().address(0).unwrap();
    for (n_in, n_t, n_z, n_o) in
        [(1usize, 2usize, 0usize, 0usize), (3, 2, 0, 0), (7, 1, 0, 0), (1, 1, 1, 0), (2, 0, 3, 0), (100, 2, 0, 0), (1, 0, 0, 1), (2, 0, 0, 2), (3, 0, 0, 3)]
    {
        let mut b = Builder::new(
            NET.params(),
            BlockHeight::from_u32(1001),
            BuildConfig::Standard {
                sapling_anchor: Some(sapling::Anchor::empty_tree()),
                orchard_anchor: Some(orchard::Anchor::empty_tree()),
                ironwood_anchor: None,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        );
        for i in 0..n_in {
            let c = TxOut::new(Zats::const_from_u64(100_000_000), script_of(&ms.script_pubkey()));
            b.add_transparent_p2sh_input(redeem.clone(), OutPoint::new([i as u8; 32], i as u32), c).unwrap();
        }
        let mut sizes = vec![];
        for i in 0..n_t {
            let a = if i == 0 { TransparentAddress::PublicKeyHash([1; 20]) } else { TransparentAddress::ScriptHash(ms.script_hash()) };
            sizes.push(if i == 0 { 34 } else { 32 });
            b.add_transparent_output(&a, Zats::const_from_u64(1000)).unwrap();
        }
        let keys = crate::sapling::SaplingKeys::from_seed(NET, &[5; 64]);
        for _ in 0..n_z {
            b.add_sapling_output::<std::convert::Infallible>(None, keys.change_address(), Zats::const_from_u64(1000), zcash_protocol::memo::MemoBytes::empty()).unwrap();
        }
        for _ in 0..n_o {
            b.add_orchard_output::<std::convert::Infallible>(None, orchard_to, Zats::const_from_u64(1000), zcash_protocol::memo::MemoBytes::empty()).unwrap();
        }
        let lib = b.get_fee(&FeeRule::standard()).unwrap().into_u64();
        let ours = zip317_fee(NET, 1001, n_in, &ms, &sizes, n_z, n_o).unwrap();
        assert_eq!(ours, lib, "{n_in} in, {n_t} t out, {n_z} z out, {n_o} Orchard out");
    }
}

#[test]
fn selection_change_dust_and_cap() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let ms = ms_123();
    let from = Dest::parse(NET, &ms.address(NET)).unwrap();
    let to = t_dest(NET, 1);
    let utxos = vec![coin(1, 18_750_000, 150, true), coin(2, 18_750_000, 120, true), coin(3, 18_750_000, 99, true), coin(4, 5_000, 1, false)];
    // Only mature coins: the 99-confirmation coinbase is immature, the 1-conf change is fine.
    let p = plan(NET, 1001, &ms, &utxos, to.clone(), Amount::Exact(20_000_000), from.clone()).unwrap();
    assert_eq!(p.inputs.len(), 2);
    assert_eq!(p.fee, 20_000);
    assert_eq!(p.change.as_ref().unwrap().1, 37_500_000 - 20_000_000 - 20_000);
    assert_eq!(p.change.as_ref().unwrap().0, from);
    assert!(p.inputs.iter().all(|u| u.mature()));
    // Exactly everything: no change output.
    let p = plan(NET, 1001, &ms, &utxos, to.clone(), Amount::Exact(37_500_000 - 20_000), from.clone()).unwrap();
    assert_eq!((p.inputs.len(), p.change.is_none(), p.fee), (2, true, 20_000));
    // 5000 zatoshis left over is change, not dust.
    let p = plan(NET, 1001, &ms, &utxos, to.clone(), Amount::Exact(37_500_000 - 25_000), from.clone()).unwrap();
    assert_eq!((p.inputs.len(), p.change.as_ref().unwrap().1, p.fee), (2, 5_000, 20_000));
    // A remainder under dust is not added to the fee: another coin is taken.
    let p = plan(NET, 1001, &ms, &utxos, to.clone(), Amount::Exact(18_750_000 - 10_000 - 50), from.clone()).unwrap();
    assert_eq!((p.inputs.len(), p.fee, p.change.as_ref().unwrap().1, p.dust_to_fee), (2, 20_000, 18_740_050, 0));
    // All.
    let p = plan(NET, 1001, &ms, &utxos, to.clone(), Amount::All, from.clone()).unwrap();
    assert_eq!((p.inputs.len(), p.amount, p.fee), (3, 37_505_000 - 30_000, 30_000));
    // Insufficient (immature coins do not count).
    assert!(matches!(
        plan(NET, 1001, &ms, &utxos, to.clone(), Amount::Exact(40_000_000), from.clone()),
        Err(WalletError::InsufficientFunds { .. })
    ));
    // More than 100 inputs needed.
    let many: Vec<Utxo> = (0..150).map(|i| coin(i, 100_000, 200, true)).collect();
    assert!(matches!(plan(NET, 1001, &ms, &many, to, Amount::Exact(12_000_000), from), Err(WalletError::TooManyInputs { .. })));
}

/// A 2-of-3 P2SH input is 2 ZIP-317 logical actions, so 100 of them with a shielded output
/// (two padded Orchard actions) cost 202 actions, over the fee cap. Selection takes no more
/// inputs than the cap pays for: on Mainnet, where every spend pays Orchard and the founder
/// address holds one coin per block, `--all` spends 99 coins and a larger amount is refused
/// as too many inputs, not as a fee over the cap.
#[test]
fn inputs_stay_within_the_fee_cap_with_shielded_outputs() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let net = Network::Mainnet;
    let ms = ms_123();
    let (to, change) = (o_dest(net, 1), o_dest(net, 2));
    let coins: Vec<Utxo> = (0..150).map(|i| coin(i, 18_750_000, 200, true)).collect();
    assert_eq!(zip317_fee(net, 1001, 99, &ms, &[], 0, 1).unwrap(), FEE_CAP);
    assert!(zip317_fee(net, 1001, 100, &ms, &[], 0, 1).unwrap() > FEE_CAP);

    let all = plan(
        net,
        1001,
        &ms,
        &coins,
        to.clone(),
        Amount::All,
        change.clone(),
    )
    .unwrap();
    assert_eq!(
        (all.inputs.len(), all.fee, all.amount),
        (99, FEE_CAP, 99 * 18_750_000 - FEE_CAP)
    );
    let p = plan(
        net,
        1001,
        &ms,
        &coins,
        to.clone(),
        Amount::Exact(98 * 18_750_000),
        change.clone(),
    )
    .unwrap();
    assert_eq!((p.inputs.len(), p.fee), (99, FEE_CAP));
    assert!(matches!(
        plan(
            net,
            1001,
            &ms,
            &coins,
            to,
            Amount::Exact(99 * 18_750_000),
            change
        ),
        Err(WalletError::TooManyInputs { max: 99 })
    ));
}

#[test]
fn mainnet_coinbase_rule() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let net = Network::Mainnet;
    let ms = ms_123();
    let from = Dest::parse(net, &ms.address(net)).unwrap();
    let keys = crate::sapling::SaplingKeys::from_seed(net, &[3; 64]);
    let z = Dest::parse(net, &crate::sapling::encode_address(net, &keys.address_from(0).unwrap().1)).unwrap();
    let cb = vec![coin(1, 18_750_000, 150, true)];
    let refuse = |r: Result<Plan>| assert!(matches!(r, Err(WalletError::Refused(ref m)) if m.contains("shielded")), "{:?}", r.map(|p| p.fee));
    // Transparent destination, or Sapling destination with transparent change: refused.
    refuse(plan(net, 1001, &ms, &cb, t_dest(net, 1), Amount::Exact(1_000_000), from.clone()));
    refuse(plan(net, 1001, &ms, &cb, z.clone(), Amount::Exact(1_000_000), from.clone()));
    refuse(plan(net, 1001, &ms, &cb, t_dest(net, 1), Amount::All, from.clone()));
    // Shielding: all to Sapling, change shielded too, or everything with no change.
    let p = plan(net, 1001, &ms, &cb, z.clone(), Amount::Exact(1_000_000), z.clone()).unwrap();
    assert_eq!(p.fee, 20_000);
    let p = plan(net, 1001, &ms, &cb, z.clone(), Amount::All, from.clone()).unwrap();
    assert_eq!((p.amount, p.change.is_none()), (18_750_000 - 20_000, true));
    // Shielded-only payments: no transparent output for any input, on Mainnet and Testnet.
    let plain = vec![coin(1, 18_750_000, 150, false)];
    let e = plan(net, 1001, &ms, &plain, t_dest(net, 1), Amount::Exact(1_000_000), from.clone()).unwrap_err();
    assert!(e.to_string().contains("shielded-only"), "{e}");
    let e = plan(net, 1001, &ms, &plain, z.clone(), Amount::Exact(1_000_000), from.clone()).unwrap_err();
    assert!(e.to_string().contains("shielded-only"), "transparent change: {e}");
    plan(net, 1001, &ms, &plain, z.clone(), Amount::Exact(1_000_000), z.clone()).unwrap();
    // Exact amount + fee: no change, so no change address is needed.
    let exact = plan(net, 1001, &ms, &plain, z.clone(), Amount::Exact(18_750_000 - 20_000), from.clone()).unwrap();
    assert!(exact.change.is_none());
    // Testnet: the rule applies to transactions that could be mined at or after the upgrade.
    let tnet = Network::Testnet;
    let h = crate::params::TESTNET_NU1_HEIGHT;
    let tfrom = Dest::parse(tnet, &ms.address(tnet)).unwrap();
    let tp = |last: Option<u32>| plan_with(tnet, 1001, &ms, &plain, t_dest(tnet, 1), Amount::Exact(1_000_000), tfrom.clone(), false, last);
    assert!(tp(Some(h - 1)).is_ok(), "expires before the upgrade: allowed");
    assert!(tp(Some(h)).is_err(), "could be mined at the upgrade height");
    assert!(tp(None).is_err(), "never expires");
    assert!(plan(tnet, 1001, &ms, &cb, t_dest(tnet, 1), Amount::Exact(1_000_000), tfrom.clone()).is_err(), "plan() assumes no expiry");
    assert!(!shielded_only(tnet, false, Some(h - 1)) && shielded_only(tnet, false, Some(h)) && shielded_only(tnet, true, Some(1)));
    // Regtest: only when asked.
    let rfrom = Dest::parse(Network::Regtest, &ms.address(Network::Regtest)).unwrap();
    plan(Network::Regtest, 1001, &ms, &plain, t_dest(Network::Regtest, 1), Amount::Exact(1_000_000), rfrom.clone()).unwrap();
    assert!(plan_with(Network::Regtest, 1001, &ms, &plain, t_dest(Network::Regtest, 1), Amount::Exact(1_000_000), rfrom, true, None).is_err());
    assert!(shielded_only(Network::Mainnet, false, Some(1)) && shielded_only(Network::Mainnet, false, None));
    assert!(!shielded_only(Network::Regtest, false, None) && shielded_only(Network::Regtest, true, None));
    // The same rule is checked again on every file (a signer on Mainnet refuses it).
    assert!(check_coinbase_rule(net, true, true).is_err());
    assert!(check_coinbase_rule(net, true, false).is_ok());
    assert!(check_coinbase_rule(net, false, true).is_ok());
    assert!(check_coinbase_rule(Network::Testnet, true, true).is_ok());
}

#[test]
fn signature_ordering() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let ms = ms_123();
    let pks: Vec<String> = ms.pubkeys.iter().map(|p| hex::encode(p.serialize())).collect();
    let mut sigs = BTreeMap::new();
    sigs.insert(pks[2].clone(), "33".to_string());
    sigs.insert(pks[0].clone(), "11".to_string());
    assert_eq!(signatures_in_order(&pks, &sigs, 2), vec!["11", "33"]);
    sigs.insert(pks[1].to_uppercase(), "22".to_string());
    assert_eq!(signatures_in_order(&pks, &sigs, 2), vec!["11", "22"]);
    // Minimal pushes.
    assert_eq!(push_data(&[7; 72]).unwrap()[..1], [72]);
    assert_eq!(push_data(&[7; 105]).unwrap()[..2], [0x4c, 105]);
    assert_eq!(push_data(&[7; 300]).unwrap()[..3], [0x4d, 0x2c, 0x01]);
    assert!(push_data(&[7; 521]).is_err());
}

#[test]
fn create_sign_combine_finalize() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let to = t_dest(NET, 1);
    let (ms, pst) = fixture(to.clone(), 20_000_000);
    let r = review(&pst).unwrap();
    assert_eq!((r.inputs, r.fee, r.amount_paid(), r.complete_inputs()), (2, 20_000, 20_000_000, 0));
    assert_eq!(r.outputs[1].address, ms.address(NET));
    assert!(r.summary().contains("back to the multisig"));
    assert!(matches!(finalize(&pst), Err(WalletError::Refused(ref m)) if m.contains("not enough signatures")));

    // Key 3 and key 1 sign separate copies; combine; key 3 is listed last in the scriptSig.
    let mut a = pst.clone();
    let mut b = pst.clone();
    assert_eq!(sign(&mut a, &sk(3)).unwrap(), 2);
    assert_eq!(review(&a).unwrap().signers(), BTreeSet::from([2]));
    // One signature is not enough.
    assert!(matches!(finalize(&a), Err(WalletError::Refused(_))));
    // The same key again is refused; a key outside the multisig is refused.
    assert!(matches!(sign(&mut a, &sk(3)), Err(WalletError::Refused(ref m)) if m.contains("already signed")));
    assert!(matches!(sign(&mut a, &sk(4)), Err(WalletError::Refused(ref m)) if m.contains("not one of")));
    sign(&mut b, &sk(1)).unwrap();
    let c = combine(&a, &b).unwrap();
    let rc = review(&c).unwrap();
    assert!(rc.is_complete());
    assert_eq!(rc.signers(), BTreeSet::from([0, 2]));
    let f = finalize(&c).unwrap();
    assert_eq!(f.txid, pst.txid);
    assert_eq!(f.fee, 20_000);
    let tx = Transaction::read(&f.raw[..], BranchId::Nu6).unwrap();
    let ss = &tx.transparent_bundle().unwrap().vin[0].script_sig().0 .0;
    let pks: Vec<String> = ms.pubkeys.iter().map(|p| hex::encode(p.serialize())).collect();
    let s1 = hex::decode(&c.inputs[0].signatures[&pks[0]]).unwrap();
    let s3 = hex::decode(&c.inputs[0].signatures[&pks[2]]).unwrap();
    let want = [vec![0u8], push_data(&s1).unwrap(), push_data(&s3).unwrap(), push_data(&ms.script).unwrap()].concat();
    assert_eq!(ss, &want);
    // Header: v5, Zecnero branch id.
    assert_eq!(&f.raw[0..4], &[0x05, 0x00, 0x00, 0x80]);
    assert_eq!(&f.raw[8..12], &[0x5a, 0x4d, 0x52, 0x01]);

    // Three signatures: still the first two in key order.
    let mut d = c.clone();
    sign(&mut d, &sk(2)).unwrap();
    let f2 = finalize(&d).unwrap();
    let ss2 = &Transaction::read(&f2.raw[..], BranchId::Nu6).unwrap().transparent_bundle().unwrap().vin[0].script_sig().0 .0.clone();
    let s2 = hex::decode(&d.inputs[0].signatures[&pks[1]]).unwrap();
    assert_eq!(ss2, &[vec![0u8], push_data(&s1).unwrap(), push_data(&s2).unwrap(), push_data(&ms.script).unwrap()].concat());

    // Copies of another transaction do not combine.
    let (_, other) = fixture(to, 20_000_001);
    assert!(combine(&a, &other).is_err());
}

#[test]
fn tampered_files_are_refused() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (_, pst) = fixture(t_dest(NET, 1), 20_000_000);
    let mut signed = pst.clone();
    sign(&mut signed, &sk(1)).unwrap();
    let refused_ = |p: &Pst, what: &str| {
        assert!(matches!(review(p), Err(WalletError::Refused(_)) | Err(WalletError::InvalidAddress(_))), "{what} accepted");
        let mut q = p.clone();
        assert!(sign(&mut q, &sk(2)).is_err(), "{what}: signed");
    };
    let mut p = pst.clone();
    p.outputs[0].value += 1;
    refused_(&p, "output value");
    let mut p = pst.clone();
    p.outputs[0].address = encode_p2pkh(NET, &[2; 20]);
    refused_(&p, "output address");
    let mut p = pst.clone();
    p.outputs[1].address = encode_p2pkh(NET, &[2; 20]);
    refused_(&p, "change address");
    let mut p = pst.clone();
    p.inputs[0].value -= 10_000;
    p.fee -= 10_000;
    refused_(&p, "input value (sighash differs)");
    let mut p = pst.clone();
    p.inputs[1].sighash = "00".repeat(32);
    refused_(&p, "stored sighash");
    let mut p = pst.clone();
    p.fee += 1;
    refused_(&p, "fee");
    let mut p = pst.clone();
    p.txid = "00".repeat(32);
    refused_(&p, "txid");
    let mut p = pst.clone();
    p.inputs.swap(0, 1);
    refused_(&p, "input order");
    // One byte of the transaction (the payment's value) changed.
    let mut p = pst.clone();
    let mut raw = hex::decode(&p.tx).unwrap();
    let pay = 20_000_000u64.to_le_bytes();
    let at = raw.windows(8).position(|w| w == pay).unwrap();
    raw[at] ^= 1;
    p.tx = hex::encode(raw);
    refused_(&p, "transaction bytes");
    // A different redeem script (key order) is not the address.
    let mut p = pst.clone();
    let swapped = Multisig::from_pubkeys(2, &[pubkey_of(&sk(2)), pubkey_of(&sk(1)), pubkey_of(&sk(3))]).unwrap();
    p.multisig.redeem_script = hex::encode(&swapped.script);
    refused_(&p, "redeem script");
    // A signature moved to another key, or corrupted, or high-S.
    let pk1 = hex::encode(pubkey_of(&sk(1)).serialize());
    let pk2 = hex::encode(pubkey_of(&sk(2)).serialize());
    let mut p = signed.clone();
    let s = p.inputs[0].signatures.remove(&pk1).unwrap();
    p.inputs[0].signatures.insert(pk2, s);
    assert!(review(&p).is_err());
    let mut p = signed.clone();
    let s = p.inputs[1].signatures.get_mut(&pk1).unwrap();
    s.replace_range(20..22, if &s[20..22] == "00" { "01" } else { "00" });
    assert!(review(&p).is_err());
    let mut p = signed.clone();
    let sig = parse_sig(&p.inputs[0].signatures[&pk1]).unwrap();
    let mut compact = sig.serialize_compact();
    // s -> n - s
    let n = secp256k1::constants::CURVE_ORDER;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let v = n[i] as i16 - compact[32 + i] as i16 - borrow;
        borrow = if v < 0 { 1 } else { 0 };
        compact[32 + i] = (v + 256 * borrow) as u8;
    }
    let high = Signature::from_compact(&compact).unwrap();
    let mut b = high.serialize_der().to_vec();
    b.push(1);
    p.inputs[0].signatures.insert(pk1.clone(), hex::encode(b));
    assert!(matches!(review(&p), Err(WalletError::Refused(ref m)) if m.contains("low-S")));
    // A SIGHASH_NONE signature is refused.
    let mut p = signed.clone();
    let s = p.inputs[0].signatures.get_mut(&pk1).unwrap();
    s.replace_range(s.len() - 2.., "02");
    assert!(review(&p).is_err());
    // Unchanged files still pass.
    review(&pst).unwrap();
    review(&signed).unwrap();
}

#[test]
fn file_round_trip_and_atomic_save() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (_, pst) = fixture(t_dest(NET, 1), 5_000_000);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("spend.psbt");
    pst.save(&path, false).unwrap();
    assert!(matches!(pst.save(&path, false), Err(WalletError::FileExists(_))));
    let back = Pst::load(&path).unwrap();
    assert_eq!(back, pst);
    let mut s = back.clone();
    sign(&mut s, &sk(2)).unwrap();
    s.save(&path, true).unwrap();
    assert_eq!(Pst::load(&path).unwrap(), s);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1, "no temporary file left behind");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(v["format"], "zecnero-multisig-pst");
    assert_eq!(v["branch_id"], "01524d5a");
    assert_eq!(v["network"], "Regtest");
    assert!(v["inputs"][0]["sighash"].as_str().unwrap().len() == 64);
}

/// A Regtest file marked shielded-only is refused by every later command if it has a
/// transparent output; unmarked it passes.
#[test]
fn shielded_only_mark_is_enforced_on_review() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let (_, mut p) = fixture(t_dest(NET, 9), 1_000_000);
    assert!(!p.shielded_only);
    assert!(review(&p).is_ok());
    p.shielded_only = true;
    let e = review(&p).unwrap_err();
    assert!(e.to_string().contains("shielded-only"), "{e}");
}

/// Testnet across NU1: a spend created before it is signed for the Genesis branch with its
/// expiry capped below NU1 (so a transparent payment is still allowed); one created at NU1
/// uses the NU1 branch and may not pay a transparent address. Mainnet is NU1 from block 1.
#[test]
fn branch_ids_and_expiry_across_nu1() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tnet = Network::Testnet;
    let h = crate::params::TESTNET_NU1_HEIGHT;
    let ms = ms_123();
    let from = Dest::parse(tnet, &ms.address(tnet)).unwrap();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    let p = plan_with(tnet, h - 10, &ms, &utxos, t_dest(tnet, 9), Amount::Exact(1_000_000), from.clone(), false, Some(h - 1)).unwrap();
    let pst = create(tnet, h - 11, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
    assert_eq!((pst.branch_id.as_str(), pst.expiry_height), ("01524d5a", h - 1));
    assert!(!pst.shielded_only);
    assert!(review(&pst).is_ok());
    let mut marked = pst.clone();
    marked.shielded_only = true;
    assert!(review(&marked).is_err());
    // A file claiming the other branch id is refused.
    let mut other = pst.clone();
    other.branch_id = "02524d5a".into();
    assert!(review(&other).is_err());
    // Created at NU1: transparent refused; to Sapling it is NU1's branch.
    let e = create(tnet, h - 1, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap_err();
    assert!(e.to_string().contains("shielded-only"), "{e}");
    let keys = crate::sapling::SaplingKeys::from_seed(tnet, &[3; 64]);
    let z = Dest::parse(tnet, &crate::sapling::encode_address(tnet, &keys.address_from(0).unwrap().1)).unwrap();
    let pz = plan_with(tnet, h, &ms, &utxos, z.clone(), Amount::Exact(1_000_000), z, false, None).unwrap();
    let prover = crate::sapling::load_prover();
    if let Ok(prover) = prover {
        let zp = create(tnet, h - 1, DEFAULT_EXPIRY_BLOCKS, &ms, &pz, Some(&prover)).unwrap();
        assert_eq!((zp.branch_id.as_str(), zp.expiry_height), ("02524d5a", h + DEFAULT_EXPIRY_BLOCKS));
        assert!(zp.shielded_only && review(&zp).is_ok());
    }
    // Expiry arithmetic.
    assert_eq!(multisig_expiry(tnet, h - 100, 2880), h - 1);
    assert_eq!(multisig_expiry(tnet, h - 100, 0), h - 1, "no 'never' while NU1 is ahead");
    assert_eq!(multisig_expiry(tnet, h, 2880), h + 2880);
    let nu2 = crate::params::TESTNET_NU2_HEIGHT;
    assert_eq!(multisig_expiry(tnet, h, 0), nu2 - 1, "no 'never' while NU2 is ahead");
    assert_eq!(multisig_expiry(tnet, nu2, 0), 0);
    assert_eq!(multisig_expiry(Network::Mainnet, 5, 2880), 2885);
    assert_eq!(multisig_expiry(Network::Mainnet, 5, 0), 0);
    let mainnet = u32::from(crate::params::branch_id_for(Network::Mainnet, 1));
    assert!(mainnet == 0x0252_4D5A || mainnet == 0x0352_4D5A, "{mainnet:#010x}");
}

/// Testnet NU2: a spend created before NU2 is signed for NU1's branch, expires before NU2
/// and is v5. From NU2 the Testnet is Orchard only, and this tool pays Sapling and
/// transparent addresses only: a Sapling spend for NU2's first block is refused by `create`,
/// and a file whose Sapling output could be mined from NU2 is refused by `review`.
#[test]
fn branch_ids_and_expiry_across_nu2() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let tnet = Network::Testnet;
    let h = crate::params::TESTNET_NU2_HEIGHT;
    // Expiry arithmetic: never across NU2's branch change.
    assert_eq!(multisig_expiry(tnet, h - 100, 2880), h - 1);
    assert_eq!(multisig_expiry(tnet, h - 100, 50), h - 50);
    assert_eq!(multisig_expiry(tnet, h, 2880), h + 2880);
    // The Orchard-only check on its own.
    assert!(check_orchard_only(tnet, h - 10, Some(h - 1), true).is_ok());
    assert!(check_orchard_only(tnet, h - 10, Some(h), true).is_err());
    assert!(check_orchard_only(tnet, h - 10, None, true).is_err());
    assert!(check_orchard_only(tnet, h, Some(h + 10), true).is_err());
    assert!(check_orchard_only(tnet, h, Some(h + 10), false).is_ok());
    assert!(check_orchard_only(Network::Mainnet, 1, Some(41), true).is_err());
    let Ok(prover) = crate::sapling::load_prover() else {
        eprintln!("Sapling parameters missing: Testnet NU2 create not exercised");
        return;
    };
    let ms = ms_123();
    let keys = crate::sapling::SaplingKeys::from_seed(tnet, &[3; 64]);
    let z = Dest::parse(tnet, &crate::sapling::encode_address(tnet, &keys.address_from(0).unwrap().1)).unwrap();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    let tip = h - 12;
    let p = plan_with(tnet, tip + 1, &ms, &utxos, z.clone(), Amount::Exact(1_000_000), z.clone(), false, None).unwrap();
    let mut pst = create(tnet, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, Some(&prover)).unwrap();
    assert_eq!((pst.branch_id.as_str(), pst.expiry_height), ("02524d5a", h - 1));
    assert!(pst.shielded_only && review(&pst).is_ok());
    // A file claiming another Zecnero branch id is refused.
    for other in ["01524d5a", "03524d5a"] {
        let mut f = pst.clone();
        f.branch_id = other.into();
        assert!(review(&f).is_err(), "{other} accepted");
    }
    // A file whose expiry was moved to NU2 is refused (it would also be a different
    // transaction).
    let mut late = pst.clone();
    late.expiry_height = h;
    assert!(review(&late).is_err());
    sign(&mut pst, &sk(1)).unwrap();
    sign(&mut pst, &sk(3)).unwrap();
    let tx = Transaction::read(&hex::decode(&pst.tx).unwrap()[..], BranchId::Nu6).unwrap();
    assert_eq!(u32::from(tx.consensus_branch_id()), 0x0252_4D5A);
    assert_eq!(tx.version(), zcash_primitives::transaction::TxVersion::V5);
    // For NU2's first block: Orchard only, so a Sapling destination is refused.
    let p = plan_with(tnet, h, &ms, &utxos, z.clone(), Amount::Exact(1_000_000), z.clone(), false, None).unwrap();
    let e = create(tnet, h - 1, DEFAULT_EXPIRY_BLOCKS, &ms, &p, Some(&prover)).unwrap_err();
    assert!(matches!(e, WalletError::Refused(ref m) if m.contains("Orchard only")), "{e}");
}

/// Mainnet is Orchard only from block 1 and signs under the vendored schedule's branch id
/// (NU1 or NU2 from block 1, never the Genesis branch). This tool pays Sapling and
/// transparent addresses only, so `create` refuses a Mainnet spend to Sapling at any tip.
#[test]
fn mainnet_spends_to_sapling_are_refused() {
    let _g = crate::params::REGTEST_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let net = Network::Mainnet;
    assert_ne!(u32::from(crate::params::branch_id_for(net, 1)), 0x0152_4D5A);
    let Ok(prover) = crate::sapling::load_prover() else {
        eprintln!("Sapling parameters missing: Mainnet create not exercised");
        return;
    };
    let ms = ms_123();
    let keys = crate::sapling::SaplingKeys::from_seed(net, &[3; 64]);
    let z = Dest::parse(net, &crate::sapling::encode_address(net, &keys.address_from(0).unwrap().1)).unwrap();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    for tip in [0, 1000] {
        let p = plan_with(net, tip + 1, &ms, &utxos, z.clone(), Amount::Exact(1_000_000), z.clone(), false, None).unwrap();
        let e = create(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, Some(&prover)).unwrap_err();
        assert!(matches!(e, WalletError::Refused(ref m) if m.contains("Orchard only")), "tip {tip}: {e}");
    }
}

/// An Orchard-only unified address of `network`, from a throwaway seed.
fn o_dest(network: Network, seed: u8) -> Dest {
    let k = crate::orchard_pool::OrchardKeys::from_seed(network, &[seed; 64]).unwrap();
    let ua =
        crate::orchard_pool::encode_unified(network, &k.address(0).unwrap(), None, None).unwrap();
    Dest::parse(network, &ua).unwrap()
}

fn orchard_recv(d: &Dest) -> orchard::Address {
    match d {
        Dest::Orchard { recv, .. } => *recv,
        _ => panic!("not an Orchard destination"),
    }
}

/// A Mainnet founder spend pays a unified address's Orchard receiver (Mainnet is Orchard
/// only). The receiver of the Orchard-only Mainnet vector of ZIP 316 (zcash-test-vectors
/// `unified_address.py`, `u1ddnjsdcp…`), re-encoded under Zecnero's Mainnet HRP `nu`, is
/// `Dest::Orchard` with that receiver; the vector's own Zcash encoding is refused.
#[test]
fn mainnet_orchard_destination_parses() {
    use zcash_address::unified::{self, Encoding};
    const RECEIVER: [u8; 43] = [
        0xe3, 0x40, 0x63, 0x65, 0x42, 0xec, 0xe1, 0xc8, 0x12, 0x85, 0xed, 0x4e, 0xab, 0x44, 0x8a,
        0xdb, 0xb5, 0xa8, 0xc0, 0xf4, 0xd3, 0x86, 0xee, 0xff, 0x33, 0x7e, 0x88, 0xe6, 0x91, 0x5f,
        0x6c, 0x3e, 0xc1, 0xb6, 0xea, 0x83, 0x5a, 0x88, 0xd5, 0x66, 0x12, 0xd2, 0xbd,
    ];
    let ua = unified::Address::try_from_items(vec![unified::Receiver::Orchard(RECEIVER)])
        .unwrap()
        .encode(&zcash_protocol::consensus::NetworkType::Main);
    assert!(ua.starts_with("nu1"), "{ua}");
    match Dest::parse(Network::Mainnet, &ua) {
        Ok(Dest::Orchard { address, recv }) => {
            assert_eq!(address, ua);
            assert_eq!(recv.to_raw_address_bytes(), RECEIVER);
        }
        other => panic!("{ua}: {other:?}"),
    }
    let zcash = "u1ddnjsdcpm36r6aq79n3s68shjweksnmwtdltrh046s8m6xcws9ygyawalxx8n6hg6vegk0wh8zjnafxgh6msppjsljvyt0ynece3lvm0";
    assert!(Dest::parse(Network::Mainnet, zcash).is_err());
}

/// The ZIP-317 fee zcash_primitives' `Builder` computes for P2SH inputs `inputs` and Orchard
/// outputs of the given values.
fn builder_fee(
    network: Network,
    target: u32,
    ms: &Multisig,
    inputs: &[Utxo],
    orchard_outputs: &[(&Dest, u64)],
) -> u64 {
    let config = BuildConfig::Standard {
        sapling_anchor: None,
        orchard_anchor: Some(orchard::Anchor::empty_tree()),
        ironwood_anchor: None,
        orchard_padding: BundlePadding::DEFAULT,
        ironwood_padding: BundlePadding::DEFAULT,
    };
    let mut b = crate::shield::new_builder(network, target, config).unwrap();
    let redeem =
        zcash_script::script::FromChain::parse(&zcash_script::script::Code(ms.script.clone()))
            .unwrap();
    for u in inputs {
        let c = TxOut::new(
            Zats::from_u64(u.value).unwrap(),
            script_of(&ms.script_pubkey()),
        );
        b.add_transparent_p2sh_input(
            redeem.clone(),
            OutPoint::new(txid_to_internal(&u.txid).unwrap(), u.vout),
            c,
        )
        .unwrap();
    }
    for (d, v) in orchard_outputs {
        b.add_orchard_output::<std::convert::Infallible>(
            None,
            orchard_recv(d),
            Zats::from_u64(*v).unwrap(),
            zcash_protocol::memo::MemoBytes::empty(),
        )
        .unwrap();
    }
    b.get_fee(&FeeRule::standard()).unwrap().into_u64()
}

/// A founder spend to an Orchard address, with Orchard change and with `--all`: created (the
/// Orchard proof and signatures made online), signed by two keys, finalized. On the Testnet
/// under NU1's branch (NU1 to NU2 - 1, the expiry capped below NU2) and NU2's (from NU2),
/// and on Mainnet under the vendored schedule's branch at tips 0 and 1000. The result is v5
/// with no Sapling bundle and two Orchard actions, its fee is zcash_primitives' for the same
/// shape, and the file is version 2.
#[test]
fn orchard_spends_sign_and_finalize() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let nu2 = crate::params::TESTNET_NU2_HEIGHT;
    let mainnet = u32::from(branch_id_for(Network::Mainnet, 1));
    let ms = ms_123();
    let utxos = vec![
        coin(1, 18_750_000, 150, true),
        coin(2, 18_750_000, 120, false),
    ];
    let cases = [
        (Network::Testnet, nu2 - 12, 0x0252_4D5A, nu2 - 1),
        (
            Network::Testnet,
            nu2 - 1,
            0x0352_4D5A,
            nu2 + DEFAULT_EXPIRY_BLOCKS,
        ),
        (Network::Mainnet, 0, mainnet, 1 + DEFAULT_EXPIRY_BLOCKS),
        (
            Network::Mainnet,
            1000,
            mainnet,
            1001 + DEFAULT_EXPIRY_BLOCKS,
        ),
    ];
    for (net, tip, branch, expiry) in cases {
        let (to, change) = (o_dest(net, 1), o_dest(net, 2));
        for amount in [Amount::Exact(20_000_000), Amount::All] {
            let what = format!("{net} tip {tip} {amount:?}");
            let p = plan_with(
                net,
                tip + 1,
                &ms,
                &utxos,
                to.clone(),
                amount,
                change.clone(),
                false,
                None,
            )
            .unwrap();
            let mut pst = create(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
            assert_eq!(
                (pst.version, pst.branch_id.clone(), pst.expiry_height),
                (PST_VERSION_ORCHARD, format!("{branch:08x}"), expiry),
                "{what}"
            );
            assert!(
                pst.orchard_ovk.is_some() && pst.sapling_ovk.is_none() && pst.shielded_only,
                "{what}"
            );
            assert!(pst.outputs.iter().all(|o| o.pool == "orchard"), "{what}");
            let r = review(&pst).unwrap();
            assert!(
                r.pays("payment", to.address()).unwrap()
                    && !r.pays("payment", change.address()).unwrap(),
                "{what}"
            );
            if p.change.is_some() {
                assert!(r.pays("change", change.address()).unwrap(), "{what}");
            }
            let shown = r.summary();
            assert!(
                shown.contains("(orchard) in groups of 8:")
                    && shown.contains(&grouped(to.address(), 13)),
                "{shown}"
            );
            assert!(
                shown.contains(&grouped(
                    &crate::orchard_pool::encode_orchard_only(net, &orchard_recv(&to)),
                    13
                )),
                "{shown}"
            );
            let name = crate::params::upgrade_name(branch).unwrap();
            let want = format!(
                "  Branch id: 0x{branch:08X} ({name}), the {net} id for block {}\n",
                tip + 1
            );
            assert!(shown.contains(&want), "{shown}");
            sign(&mut pst, &sk(1)).unwrap();
            sign(&mut pst, &sk(3)).unwrap();
            let f = finalize(&pst).unwrap();
            let tx = Transaction::read(&f.raw[..], BranchId::Nu6).unwrap();
            assert_eq!(
                (tx.version(), u32::from(tx.consensus_branch_id())),
                (zcash_primitives::transaction::TxVersion::V5, branch),
                "{what}"
            );
            assert_eq!(tx.txid().to_string(), pst.txid, "{what}");
            assert!(
                tx.sapling_bundle().is_none() && tx.transparent_bundle().unwrap().vout.is_empty(),
                "{what}"
            );
            let b = tx.orchard_bundle().expect("an Orchard bundle");
            assert_eq!(
                (b.actions().len(), *b.anchor()),
                (2, orchard::Anchor::empty_tree()),
                "{what}"
            );
            let outs: Vec<(&Dest, u64)> = std::iter::once((&to, p.amount))
                .chain(p.change.as_ref().map(|(d, v)| (d, *v)))
                .collect();
            assert_eq!(
                f.fee,
                builder_fee(net, tip + 1, &ms, &p.inputs, &outs),
                "{what}"
            );
            assert_eq!(
                i64::from(*b.value_balance()),
                -(outs.iter().map(|o| o.1).sum::<u64>() as i64),
                "{what}"
            );
        }
    }
}

/// What a dishonest creator or a changed file could do to an Orchard spend, refused by
/// `review` (and so by `sign`), next to the honest file built the same way.
#[test]
fn orchard_files_changed_or_forged_are_refused() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let net = Network::Testnet;
    let tip = crate::params::TESTNET_NU2_HEIGHT;
    let ms = ms_123();
    let utxos = vec![
        coin(1, 18_750_000, 150, true),
        coin(2, 18_750_000, 120, false),
    ];
    let (to, change, other) = (o_dest(net, 1), o_dest(net, 2), o_dest(net, 3));
    let p = plan_with(
        net,
        tip + 1,
        &ms,
        &utxos,
        to.clone(),
        Amount::Exact(20_000_000),
        change.clone(),
        false,
        None,
    )
    .unwrap();
    let pst = create(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
    let refused_ = |p: &Pst, what: &str, why: &str| {
        let e = review(p).expect_err(what);
        assert!(e.to_string().contains(why), "{what}: {e}");
        let mut q = p.clone();
        assert!(sign(&mut q, &sk(2)).is_err(), "{what}: signed");
    };

    // The file changed.
    let mut f = pst.clone();
    f.outputs[0].address = other.address().into();
    refused_(&f, "payment address", "Orchard outputs");
    let mut f = pst.clone();
    f.outputs[0].value += 1;
    refused_(&f, "payment value", "Orchard outputs");
    let mut f = pst.clone();
    f.outputs[1].address = other.address().into();
    refused_(&f, "change address", "Orchard outputs");
    let mut f = pst.clone();
    f.orchard_ovk = Some("07".repeat(32));
    refused_(&f, "another Orchard OVK", "Orchard outputs");
    let mut f = pst.clone();
    f.orchard_ovk = None;
    refused_(&f, "no Orchard OVK", "must have Orchard outputs");
    let mut f = pst.clone();
    f.version = PST_VERSION;
    refused_(
        &f,
        "a version 1 file with Orchard outputs",
        "cannot have Orchard outputs",
    );
    let mut f = pst.clone();
    f.version = PST_VERSION;
    f.orchard_ovk = None;
    f.outputs.iter_mut().for_each(|o| o.pool = "sapling".into());
    refused_(&f, "Orchard outputs called Sapling", "output pool");

    // Files a dishonest creator could make: the same plan, with a changed Orchard builder.
    let version = orchard_bundle_version(branch_id_for(net, tip + 1)).unwrap();
    let forge = |plan: &Plan,
                 flags: orchard::bundle::Flags,
                 anchor: orchard::Anchor,
                 hidden: Option<u64>| {
        let mut b = orchard::builder::Builder::new(
            orchard::builder::BundleType::DEFAULT,
            version,
            flags,
            anchor,
        )
        .unwrap();
        if let Some(v) = hidden {
            // An output nobody can recover with the file's outgoing viewing key.
            b.add_output(
                None,
                orchard_recv(&other),
                orchard::value::NoteValue::from_raw(v),
                memo_empty(),
            )
            .unwrap();
        }
        build_pst(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, plan, None, Some(b)).unwrap()
    };
    let (flags, empty) = (version.default_flags(), orchard::Anchor::empty_tree());
    review(&forge(&p, flags, empty, None)).expect("the honest builder");
    refused_(
        &forge(&p, flags, empty, Some(0)),
        "a third action",
        "Orchard action count",
    );
    refused_(
        &forge(&p, orchard::bundle::Flags::SPENDS_DISABLED, empty, None),
        "other flags",
        "version or flags",
    );
    let mut tree = crate::orchard_pool::OrchardTree::empty();
    tree.append(orchard::tree::MerkleHashOrchard::from_bytes(&[0; 32]).unwrap())
        .unwrap();
    refused_(
        &forge(&p, flags, orchard::Anchor::from(tree.root()), None),
        "another anchor",
        "anchor",
    );
    // `--all`: one output, padded to two actions; a hidden 1-zatoshi output takes the
    // padding's place, so only the value balance shows it.
    let all = plan_with(
        net,
        tip + 1,
        &ms,
        &utxos,
        to.clone(),
        Amount::All,
        change.clone(),
        false,
        None,
    )
    .unwrap();
    review(&forge(&all, flags, empty, None)).expect("the honest builder");
    refused_(
        &forge(&all, flags, empty, Some(1)),
        "value balance off by one",
        "Orchard value balance",
    );

    // What `sign --expect-to` and `--expect-change` compare.
    let r = review(&pst).unwrap();
    assert!(r.pays("payment", to.address()).unwrap());
    assert!(!r.pays("payment", other.address()).unwrap());
    assert!(!r.pays("payment", change.address()).unwrap());
    assert!(r.pays("change", change.address()).unwrap());
    assert!(!r.pays("change", to.address()).unwrap());
    // The same Orchard receiver in a unified address with a Sapling receiver too.
    let zk = crate::sapling::SaplingKeys::from_seed(net, &[1; 64]);
    let za = zk.address_from(0).unwrap().1;
    let with_sapling =
        crate::orchard_pool::encode_unified(net, &orchard_recv(&to), Some(&za), None).unwrap();
    assert!(r.pays("payment", &with_sapling).unwrap());
    assert!(!r
        .pays("payment", &crate::sapling::encode_address(net, &za))
        .unwrap());
    review(&pst).unwrap();
}

/// ZIP 244: every input's SIGHASH_ALL digest covers each Orchard action's note commitment and
/// both ciphertexts, so the founder signatures commit to them; the proof is not covered (it
/// is authorizing data), so changing it leaves the txid and sighashes alone but fails
/// `review`. A recomputation that left the Orchard bundle out would differ from the stored
/// sighashes on every input.
#[test]
fn orchard_sighash_covers_the_actions_not_the_proof() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let net = Network::Testnet;
    let tip = crate::params::TESTNET_NU2_HEIGHT;
    let ms = ms_123();
    let utxos = vec![
        coin(1, 18_750_000, 150, true),
        coin(2, 18_750_000, 120, false),
    ];
    let p = plan_with(
        net,
        tip + 1,
        &ms,
        &utxos,
        o_dest(net, 1),
        Amount::Exact(20_000_000),
        o_dest(net, 2),
        false,
        None,
    )
    .unwrap();
    let pst = create(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
    let raw = hex::decode(&pst.tx).unwrap();
    let tx = Transaction::read(&raw[..], BranchId::Nu6).unwrap();
    let values: Vec<u64> = pst.inputs.iter().map(|i| i.value).collect();
    let spk = ms.script_pubkey();
    let base = sighashes(&tx, &values, &spk, &ms.script).unwrap();
    assert_eq!(base.len(), 2);
    assert!(base
        .iter()
        .zip(&pst.inputs)
        .all(|(h, i)| hex::encode(h) == i.sighash));

    let data = tx.into_data();
    let without = TransactionData::<Authorized>::from_parts(
        data.version(),
        data.consensus_branch_id(),
        data.lock_time(),
        data.expiry_height(),
        data.transparent_bundle().cloned(),
        None,
        data.sapling_bundle().cloned(),
        None,
    )
    .freeze()
    .unwrap();
    let h = sighashes(&without, &values, &spk, &ms.script).unwrap();
    assert!(
        h.iter().zip(&base).all(|(a, b)| a != b),
        "the Orchard bundle is in every sighash"
    );
    let tx = Transaction::read(&raw[..], BranchId::Nu6).unwrap();
    let b = tx.orchard_bundle().unwrap();

    let flip = |bytes: &[u8]| {
        let at = raw
            .windows(bytes.len())
            .position(|w| w == bytes)
            .expect("in the transaction");
        let mut r = raw.clone();
        r[at] ^= 1;
        Transaction::read(&r[..], BranchId::Nu6).unwrap()
    };
    for (i, a) in b.actions().iter().enumerate() {
        for (what, bytes) in [
            ("cmx", a.cmx().to_bytes().to_vec()),
            (
                "enc_ciphertext",
                a.encrypted_note().enc_ciphertext[..32].to_vec(),
            ),
            (
                "out_ciphertext",
                a.encrypted_note().out_ciphertext[..32].to_vec(),
            ),
        ] {
            let t = flip(&bytes);
            let h = sighashes(&t, &values, &spk, &ms.script).unwrap();
            assert!(
                h.iter().zip(&base).all(|(a, b)| a != b),
                "action {i} {what}: every sighash changes"
            );
            assert_ne!(t.txid(), tx.txid(), "action {i} {what}");
        }
    }
    let t = flip(&b.authorization().proof().as_ref()[..32]);
    assert_eq!(
        (t.txid(), sighashes(&t, &values, &spk, &ms.script).unwrap()),
        (tx.txid(), base)
    );
    let mut f = pst.clone();
    let mut bad = vec![];
    t.write(&mut bad).unwrap();
    f.tx = hex::encode(bad);
    let e = review(&f).unwrap_err();
    assert!(
        e.to_string().contains("Orchard proof does not verify"),
        "{e}"
    );
    review(&pst).unwrap();
}

/// Files of version 1 (no Orchard output) are written as 0.4.0 wrote them, field for field
/// and in the same layout (only the informational summary differs: it now names the branch
/// id), and 0.4.0's files load, review, take a signature from this release and finalize. A
/// version 2 file says so in its `version` field, which releases that read only version 1
/// refuse before anything else; this release refuses a version it does not know, and a
/// copy whose version was changed does not combine.
#[test]
fn file_versions_both_ways() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    const V1_TRANSPARENT: &str = include_str!("../../tests/vectors/multisig-v1-transparent.json");
    const V1_SAPLING_KEY1: &str =
        include_str!("../../tests/vectors/multisig-v1-sapling-signed-key1.json");
    crate::params::set_regtest_nu1_height(None);
    crate::params::set_regtest_nu2_height(None);
    let dir = tempfile::tempdir().unwrap();

    // The same spend as 0.4.0's fixture, created and saved by this release: the same file
    // but for the summary's branch id line.
    let (_, pst) = fixture(t_dest(NET, 1), 20_000_000);
    let path = dir.path().join("t.psbt");
    pst.save(&path, false).unwrap();
    let ours = std::fs::read_to_string(&path).unwrap();
    let theirs: Pst = serde_json::from_str(V1_TRANSPARENT).unwrap();
    let branch_line = ours
        .find("  Branch id: ")
        .map(|a| &ours[a..a + ours[a..].find("\\n").unwrap() + 2])
        .unwrap();
    assert_eq!(ours.replacen(branch_line, "", 1), V1_TRANSPARENT);
    assert_eq!(
        Pst {
            summary: String::new(),
            ..pst.clone()
        },
        Pst {
            summary: String::new(),
            ..theirs
        }
    );
    assert_eq!(pst.version, PST_VERSION);

    // 0.4.0's Sapling spend (Regtest NU1 2, NU2 140), signed there by key 1: key 3 signs here.
    let path = dir.path().join("z.psbt");
    std::fs::write(&path, V1_SAPLING_KEY1).unwrap();
    let mut z = Pst::load(&path).unwrap();
    assert_eq!(
        (z.version, z.regtest_nu2_height, z.orchard_ovk.is_none()),
        (PST_VERSION, Some(140), true)
    );
    assert_eq!(review(&z).unwrap().signers(), BTreeSet::from([0]));
    sign(&mut z, &sk(3)).unwrap();
    let f = finalize(&z).unwrap();
    assert_eq!(f.txid, z.txid);
    z.save(&path, true).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(v["version"], 1);
    assert!(
        v.get("orchard_ovk").is_none(),
        "no new field in a version 1 file"
    );

    // A version 2 file.
    let net = Network::Testnet;
    let tip = crate::params::TESTNET_NU2_HEIGHT;
    let ms = ms_123();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    let p = plan_with(
        net,
        tip + 1,
        &ms,
        &utxos,
        o_dest(net, 1),
        Amount::All,
        o_dest(net, 2),
        false,
        None,
    )
    .unwrap();
    let o = create(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
    let path = dir.path().join("o.psbt");
    o.save(&path, false).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        (v["version"].as_u64(), v["outputs"][0]["pool"].as_str()),
        (Some(2), Some("orchard"))
    );
    assert_eq!(v["orchard_ovk"].as_str().map(|s| s.len()), Some(64));
    assert_eq!(Pst::load(&path).unwrap(), o);

    // A version this release does not know.
    let mut w = v.clone();
    w["version"] = 3.into();
    std::fs::write(&path, serde_json::to_vec(&w).unwrap()).unwrap();
    let e = Pst::load(&path).unwrap_err().to_string();
    assert!(
        e.contains("unsupported format zecnero-multisig-pst version 3")
            && e.contains("versions 1 and 2"),
        "{e}"
    );

    // Copies of different versions.
    let mut o1 = o.clone();
    o1.version = PST_VERSION;
    assert!(combine(&o, &o1).is_err());
    crate::params::set_regtest_nu1_height(None);
    crate::params::set_regtest_nu2_height(None);
}

/// Before NU1 there is no Orchard: a spend to an Orchard address is refused when planned.
#[test]
fn orchard_before_nu1_is_refused() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let net = Network::Testnet;
    let h = crate::params::TESTNET_NU1_HEIGHT;
    let ms = ms_123();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    let e = plan_with(
        net,
        h - 10,
        &ms,
        &utxos,
        o_dest(net, 1),
        Amount::All,
        o_dest(net, 2),
        false,
        Some(h - 1),
    )
    .unwrap_err();
    assert!(
        e.to_string()
            .contains("Orchard outputs are allowed from NU1"),
        "{e}"
    );
    assert!(plan_with(
        net,
        h,
        &ms,
        &utxos,
        o_dest(net, 1),
        Amount::All,
        o_dest(net, 2),
        false,
        None
    )
    .is_ok());
}

/// Every screen that shows a spend (`create`, `sign` before the seed or key is typed,
/// `combine`, `inspect`, `broadcast`) names the consensus branch id the spend is signed for,
/// its upgrade and the block it is the network's id for: ZIP 244 commits every sighash to it,
/// so the offline signer checks it like the amounts.
#[test]
fn review_shows_the_branch_id() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::params::set_regtest_nu1_height(None);
    let (_, pst) = fixture(t_dest(NET, 9), 1_000_000);
    let r = review(&pst).unwrap();
    assert_eq!((r.branch_id, r.branch_height), (0x0152_4D5A, 1001));
    assert!(
        r.summary()
            .contains("  Branch id: 0x01524D5A (Genesis), the Regtest id for block 1001\n"),
        "{}",
        r.summary()
    );
    assert_eq!(pst.summary, r.summary(), "the file's summary shows it too");

    // The Testnet before NU1: the Genesis id; a file claiming NU1's is refused.
    let tnet = Network::Testnet;
    let h = crate::params::TESTNET_NU1_HEIGHT;
    let ms = ms_123();
    let from = Dest::parse(tnet, &ms.address(tnet)).unwrap();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    let p = plan_with(
        tnet,
        h - 10,
        &ms,
        &utxos,
        t_dest(tnet, 9),
        Amount::Exact(1_000_000),
        from,
        false,
        Some(h - 1),
    )
    .unwrap();
    let pst = create(tnet, h - 11, DEFAULT_EXPIRY_BLOCKS, &ms, &p, None).unwrap();
    let want = format!(
        "  Branch id: 0x01524D5A (Genesis), the Testnet id for block {}\n",
        h - 10
    );
    assert!(
        review(&pst).unwrap().summary().contains(&want),
        "{}",
        pst.summary
    );
    let mut other = pst.clone();
    other.branch_id = "02524d5a".into();
    assert!(review(&other).is_err());

    // From NU1 (Sapling outputs, so with the Sapling parameters): NU1's id on the Testnet,
    // before NU2. Orchard spends under NU1's and NU2's ids and on Mainnet show theirs too
    // (orchard_spends_sign_and_finalize).
    let Ok(prover) = crate::sapling::load_prover() else {
        eprintln!("Sapling parameters missing: NU1 screens not exercised");
        return;
    };
    let (net, tip) = (tnet, h + 100);
    let keys = crate::sapling::SaplingKeys::from_seed(net, &[3; 64]);
    let z = Dest::parse(
        net,
        &crate::sapling::encode_address(net, &keys.address_from(0).unwrap().1),
    )
    .unwrap();
    let p = plan_with(
        net,
        tip + 1,
        &ms,
        &utxos,
        z.clone(),
        Amount::Exact(1_000_000),
        z,
        false,
        None,
    )
    .unwrap();
    let mut pst = create(net, tip, DEFAULT_EXPIRY_BLOCKS, &ms, &p, Some(&prover)).unwrap();
    sign(&mut pst, &sk(2)).unwrap();
    let r = review(&pst).unwrap();
    let want = format!(
        "  Branch id: 0x02524D5A (NU1), the {net} id for block {}\n",
        tip + 1
    );
    assert!(r.summary().contains(&want), "{net}: {}", r.summary());
}

/// Change below the dust limit is never added to the fee, which is the ZIP-317 fee and never
/// more: another coin is taken, and with none left the spend is refused, saying how much more
/// or less to pay (the wallet's words). Shielded change has no dust limit, so a small
/// remainder becomes Sapling change. A spend whose fee is above ZIP-317 is refused by `create`
/// and by every later command.
#[test]
fn change_below_dust_never_goes_to_the_fee() {
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::params::set_regtest_nu1_height(None);
    let ms = ms_123();
    let from = Dest::parse(NET, &ms.address(NET)).unwrap();
    let to = t_dest(NET, 1);
    let one = vec![coin(1, 18_750_000, 150, true)];
    // 50 zats over the amount and the fee, and no other coin: refused.
    let e = plan(
        NET,
        1001,
        &ms,
        &one,
        to.clone(),
        Amount::Exact(18_750_000 - 10_050),
        from.clone(),
    )
    .unwrap_err();
    assert!(
        matches!(&e, WalletError::Refused(m) if m.contains("pay 50 zats more (no change) or at least 4 zats less")),
        "{e}"
    );
    // Either way out works, at the ZIP-317 fee.
    let p = plan(
        NET,
        1001,
        &ms,
        &one,
        to.clone(),
        Amount::Exact(18_750_000 - 10_000),
        from.clone(),
    )
    .unwrap();
    assert_eq!(
        (p.change.is_none(), p.fee, p.dust_to_fee),
        (true, 10_000, 0)
    );
    let p = plan(
        NET,
        1001,
        &ms,
        &one,
        to.clone(),
        Amount::Exact(18_750_000 - 10_054),
        from.clone(),
    )
    .unwrap();
    assert_eq!((p.change.as_ref().unwrap().1, p.fee), (54, 10_000));

    // Sapling payment and Sapling change: 20 zats left over is Sapling change, not fee.
    let keys = crate::sapling::SaplingKeys::from_seed(NET, &[3; 64]);
    let z = Dest::parse(
        NET,
        &crate::sapling::encode_address(NET, &keys.address_from(0).unwrap().1),
    )
    .unwrap();
    let p = plan(
        NET,
        1001,
        &ms,
        &one,
        z.clone(),
        Amount::Exact(18_750_000 - 20_000 - 20),
        z.clone(),
    )
    .unwrap();
    assert_eq!(
        (p.change.as_ref().unwrap().1, p.fee, p.dust_to_fee),
        (20, 20_000, 0)
    );

    // A spend paying 50 zats more than the ZIP-317 fee (as older releases made one) is refused.
    let mut over = plan(
        NET,
        1001,
        &ms,
        &one,
        to,
        Amount::Exact(18_750_000 - 10_000),
        from,
    )
    .unwrap();
    over.amount -= 50;
    over.fee += 50;
    let e = create(NET, 1000, DEFAULT_EXPIRY_BLOCKS, &ms, &over, None).unwrap_err();
    assert!(
        e.to_string().contains("is more than the ZIP-317 fee"),
        "{e}"
    );
}

/// `fetch_utxos` takes nothing on the node's word that the transaction itself contradicts:
/// each coin's value and script are checked against the transaction the node returns for its
/// txid, which must hash to that txid; coins of other addresses are left out; confirmations
/// come from the tip and the coinbase flag from the transaction.
#[test]
fn utxos_are_checked_against_their_transactions() {
    use crate::rpc::tests::fake_node;
    use serde_json::{json, Value};
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::params::set_regtest_nu1_height(None);
    let ms = ms_123();
    let addr = ms.address(NET);
    // A P2PKH coin paying 0.5 ZMR to the multisig, with change.
    let key = crate::keys::parse_wif(NET, "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA")
        .unwrap();
    let from = crate::keys::address_of(NET, &key);
    let c = crate::tx::Coin {
        txid: "11".repeat(32),
        vout: 1,
        value: 100_000_000,
        address: from.clone(),
        height: 5,
    };
    let plan = crate::tx::select(&[c], 50_000_000).unwrap();
    let to = parse_destination(NET, &addr).unwrap();
    let paid = crate::tx::build_and_sign(NET, 200, 240, &plan, &to, Some([9; 20]), &|a| {
        (a == from).then_some(key)
    })
    .unwrap();
    let p2sh = hex::encode(ms.script_pubkey());
    let other = encode_p2pkh(NET, &[1; 20]);
    let utxo = |txid: &str, vout: u32, value: u64, script: &str, address: &str| json!({"address": address, "txid": txid, "outputIndex": vout, "script": script, "satoshis": value, "height": 150});
    let listed = |u: Vec<Value>| {
        (
            200,
            json!({"jsonrpc": "2.0", "id": 1, "result": u}).to_string(),
        )
    };
    let raw = |hex_tx: String| {
        (
            200,
            json!({"jsonrpc": "2.0", "id": 2, "result": {"hex": hex_tx}}).to_string(),
        )
    };
    let fetch = |answers: Vec<(u16, String)>| {
        let rpc = Rpc::new(crate::rpc::RpcConfig::custom(&fake_node(answers)).unwrap()).unwrap();
        fetch_utxos(&rpc, NET, &addr, 249, true)
    };
    let tx_hex = hex::encode(&paid.raw);

    let got = fetch(vec![
        listed(vec![
            utxo(&paid.txid, 0, 50_000_000, &p2sh, &addr),
            utxo(&"22".repeat(32), 0, 7, &p2sh, &other),
        ]),
        raw(tx_hex.clone()),
    ])
    .unwrap();
    assert_eq!(
        got,
        [Utxo {
            txid: paid.txid.clone(),
            vout: 0,
            value: 50_000_000,
            height: 150,
            confirmations: 100,
            coinbase: false
        }]
    );
    assert!(got[0].mature());

    let p2pkh = hex::encode(crate::tx::p2pkh_script(&[1; 20]));
    for (what, answers) in [
        (
            "value",
            vec![
                listed(vec![utxo(&paid.txid, 0, 50_000_001, &p2sh, &addr)]),
                raw(tx_hex.clone()),
            ],
        ),
        (
            "script",
            vec![
                listed(vec![utxo(&paid.txid, 0, 50_000_000, &p2pkh, &addr)]),
                raw(tx_hex.clone()),
            ],
        ),
        (
            "output",
            vec![
                listed(vec![utxo(&paid.txid, 1, 49_990_000, &p2sh, &addr)]),
                raw(tx_hex.clone()),
            ],
        ),
        (
            "missing output",
            vec![
                listed(vec![utxo(&paid.txid, 5, 50_000_000, &p2sh, &addr)]),
                raw(tx_hex.clone()),
            ],
        ),
        (
            "txid",
            vec![
                listed(vec![utxo(&"33".repeat(32), 0, 50_000_000, &p2sh, &addr)]),
                raw(tx_hex.clone()),
            ],
        ),
        (
            "transaction",
            vec![
                listed(vec![utxo(&paid.txid, 0, 50_000_000, &p2sh, &addr)]),
                raw("00".into()),
            ],
        ),
    ] {
        assert!(
            matches!(fetch(answers), Err(WalletError::Internal(_))),
            "{what}"
        );
    }
}

/// `create` and `broadcast` check the coins they spend against transactions fetched fresh from
/// the node. They fetch the transactions of those coins only: the founder address gains 1,152
/// coinbase outputs a day, and a fresh fetch of all of them made each create and broadcast
/// slower as the address filled. 500 coins in 500 transactions, a 2-input plan: 2 fetches.
#[test]
fn fresh_fetch_asks_only_for_the_spent_inputs() {
    use crate::rpc::tests::fake_node_with;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    crate::params::set_regtest_nu1_height(None);
    let ms = ms_123();
    let addr = ms.address(NET);
    let p2sh = hex::encode(ms.script_pubkey());
    let key = crate::keys::parse_wif(NET, "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA")
        .unwrap();
    let from = crate::keys::address_of(NET, &key);
    let to = parse_destination(NET, &addr).unwrap();
    let txs: HashMap<String, String> = (0..500u32)
        .map(|i| {
            let c = crate::tx::Coin {
                txid: format!("{:064x}", i + 1),
                vout: 0,
                value: 100_000_000,
                address: from.clone(),
                height: 5,
            };
            let plan = crate::tx::select(&[c], 50_000_000).unwrap();
            let paid = crate::tx::build_and_sign(NET, 200, 240, &plan, &to, Some([9; 20]), &|a| {
                (a == from).then_some(key)
            })
            .unwrap();
            (paid.txid, hex::encode(&paid.raw))
        })
        .collect();
    let listed: Vec<Value> = txs
        .keys()
        .map(|t| json!({"address": addr, "txid": t, "outputIndex": 0, "script": p2sh, "satoshis": 50_000_000, "height": 150}))
        .collect();
    let utxos: Vec<Utxo> = listed
        .iter()
        .map(|u| Utxo {
            txid: u["txid"].as_str().unwrap().to_string(),
            vout: 0,
            value: 50_000_000,
            height: 150,
            confirmations: 100,
            coinbase: false,
        })
        .collect();
    let fetched = Arc::new(AtomicUsize::new(0));
    let url = {
        let fetched = fetched.clone();
        fake_node_with(move |req| {
            let answer = |r: &Value| {
                let result = match r["method"].as_str() {
                    Some("getaddressutxos") => json!(listed),
                    Some("getrawtransaction") => {
                        fetched.fetch_add(1, Ordering::Relaxed);
                        json!({"hex": txs[r["params"][0].as_str().unwrap()]})
                    }
                    m => panic!("unexpected call {m:?}"),
                };
                json!({"jsonrpc": "2.0", "id": r["id"], "result": result})
            };
            let body = match &req {
                Value::Array(batch) => Value::Array(batch.iter().map(answer).collect()),
                r => answer(r),
            };
            (200, body.to_string())
        })
    };
    let rpc = Rpc::new(crate::rpc::RpcConfig::custom(&url).unwrap()).unwrap();
    let change = Dest::parse(NET, &addr).unwrap();
    let p = plan(
        NET,
        250,
        &ms,
        &utxos,
        t_dest(NET, 7),
        Amount::Exact(80_000_000),
        change,
    )
    .unwrap();
    assert_eq!(p.inputs.len(), 2);

    let spent: Vec<(&str, u32)> = p.inputs.iter().map(|u| (u.txid.as_str(), u.vout)).collect();
    let mut fresh = fetch_inputs(&rpc, NET, &addr, 249, &spent).unwrap();
    let mut want = p.inputs.clone();
    fresh.sort_by(|a, b| a.txid.cmp(&b.txid));
    want.sort_by(|a, b| a.txid.cmp(&b.txid));
    assert_eq!(fresh, want);
    assert!(
        fetched.load(Ordering::Relaxed) <= 2,
        "{} transactions fetched",
        fetched.load(Ordering::Relaxed)
    );

    // A coin the node no longer lists is left out, without a fetch.
    fetched.store(0, Ordering::Relaxed);
    let gone = "ff".repeat(32);
    assert!(fetch_inputs(&rpc, NET, &addr, 249, &[(gone.as_str(), 0)])
        .unwrap()
        .is_empty());
    assert_eq!(fetched.load(Ordering::Relaxed), 0);
}

/// A spend above the money supply (21 million ZMR) is refused before it is added to the fee
/// and the dust limit, which overflows (a panic in a debug build, a wrapped sum in a release
/// one). The CLI's `parse_amount` keeps to the supply; `plan` is library API.
#[test]
fn spends_above_the_supply_are_refused() {
    use zcash_protocol::value::MAX_MONEY;
    let _g = crate::params::REGTEST_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let ms = ms_123();
    let from = Dest::parse(NET, &ms.address(NET)).unwrap();
    let utxos = vec![coin(1, 18_750_000, 150, false)];
    for amount in [u64::MAX, MAX_MONEY + 1] {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            plan(
                NET,
                1001,
                &ms,
                &utxos,
                t_dest(NET, 1),
                Amount::Exact(amount),
                from.clone(),
            )
        }));
        assert!(
            matches!(r, Ok(Err(WalletError::InvalidAmount(_)))),
            "{amount}: {:?}",
            r.map(|p| p.map(|p| p.amount))
        );
    }
    assert!(matches!(
        parse_amount("21000000.00000001"),
        Err(WalletError::InvalidAmount(_))
    ));
    assert_eq!(parse_amount("21000000").unwrap(), MAX_MONEY);
}
