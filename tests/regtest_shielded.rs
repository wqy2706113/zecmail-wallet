//! Shielded end-to-end test on a Regtest zecnerod with the Mainnet coinbase rule ON
//! (the node does not allow unshielded coinbase spends; the wallet does not opt in).
//!
//! Run: cargo test --release --test regtest_shielded -- --ignored --nocapture

mod common;
use common::{mine, start_node};

use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{parse_zmr, Network, Wallet, WalletError};

#[test]
#[ignore = "needs a zecnerod binary and the Sapling params"]
fn regtest_mainnet_rule_shield_and_shielded_sends() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node(false);
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";

    let (mut m, seed_m) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut a, _) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut b, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let m_t = m.receive_address().unwrap().address;
    let a_z = a.sapling_address().unwrap().address;
    let b_t = b.receive_address().unwrap().address;
    let b_z = b.sapling_address().unwrap().address;
    assert!(a_z.starts_with("nregtestsapling1"), "{a_z}");

    // Mine and mature.
    mine(&rpc, 1, &m_t);
    mine(&rpc, 100, elsewhere);
    let bm = m.balance().unwrap();
    println!("M mined+mature: {bm:?}");
    let reward = bm.coinbase_shield_only;
    assert!(reward > 0);
    assert_eq!((bm.spendable, bm.immature, bm.shielded_spendable), (0, 0, 0));
    assert!(matches!(m.preview_send(elsewhere, 100_000_000), Err(WalletError::InsufficientFunds { .. })));

    // Mainnet rule is enforced by the node too: opting in makes the wallet try, and the
    // node rejects it; the inputs are unlocked again afterwards.
    m.set_allow_unshielded_coinbase(true).unwrap();
    let p = m.preview_send(elsewhere, 100_000_000).unwrap();
    let e = m.confirm_send(&p).unwrap_err();
    println!("node refused transparent coinbase spend: {e}");
    assert!(matches!(e, WalletError::Rpc { .. }), "{e:?}");
    m.set_allow_unshielded_coinbase(false).unwrap();
    assert_eq!(m.balance().unwrap().coinbase_shield_only, reward);

    // Shield.
    let s = m.preview_shield().unwrap();
    println!("shield preview: {s:?}");
    assert_eq!(s.kind, "shield");
    assert_eq!(s.fee, 15_000, "ZIP-317: 1 transparent input + 2 Sapling outputs (padded) = 3 actions");
    assert_eq!(s.amount + s.fee, reward);
    let st = m.confirm_send(&s).unwrap();
    println!("shield txid {}", st.txid);
    let bm = m.balance().unwrap();
    assert_eq!((bm.coinbase_shield_only, bm.shielded_pending), (0, s.amount));
    mine(&rpc, 1, elsewhere);
    let bm = m.balance().unwrap();
    println!("M after shield: {bm:?}");
    assert_eq!((bm.shielded_spendable, bm.shielded_pending, bm.coinbase_shield_only), (s.amount, 0, 0));

    // z -> z with memo.
    let amt = parse_zmr("1.25").unwrap();
    let p = m.preview_send_shielded(&a_z, amt, Some("hello zecnero")).unwrap();
    println!("z->z preview: {p:?}");
    assert_eq!(p.fee, 10_000);
    assert_eq!(p.change, s.amount - amt - 10_000);
    assert_eq!(p.memo.as_deref(), Some("hello zecnero"));
    let t1 = m.confirm_send(&p).unwrap();
    mine(&rpc, 1, elsewhere);
    let ba = a.balance().unwrap();
    let bm = m.balance().unwrap();
    println!("after z->z: A {ba:?}\n            M {bm:?}");
    assert_eq!(ba.shielded_spendable, amt);
    assert_eq!(bm.shielded_spendable, p.change);
    let ha = a.history(10).unwrap();
    let e = ha.iter().find(|h| h.txid == t1.txid).unwrap();
    assert_eq!(e.memos, vec!["hello zecnero".to_string()]);
    assert_eq!(e.net, amt as i64);
    let hm = m.history(10).unwrap();
    let e = hm.iter().find(|h| h.txid == t1.txid).unwrap();
    assert_eq!(e.net, -((amt + 10_000) as i64));
    assert_eq!(e.fee, Some(10_000));
    assert_eq!(e.counterparties, vec![a_z.clone()], "shielded recipient recovered with the OVK");

    // z -> t.
    let amt2 = parse_zmr("0.5").unwrap();
    let p2 = m.preview_send_shielded(&b_t, amt2, None).unwrap();
    assert_eq!(p2.fee, 15_000, "1 transparent output + 2 Sapling actions (1 spend, change padded to 2)");
    m.confirm_send(&p2).unwrap();
    // A: z -> z to B without memo.
    let amt3 = parse_zmr("0.25").unwrap();
    let p3 = a.preview_send_shielded(&b_z, amt3, None).unwrap();
    a.confirm_send(&p3).unwrap();
    mine(&rpc, 1, elsewhere);
    let bb = b.balance().unwrap();
    let ba = a.balance().unwrap();
    let bm = m.balance().unwrap();
    println!("after z->t and A->B: A {ba:?}\n  B {bb:?}\n  M {bm:?}");
    assert_eq!((bb.spendable, bb.shielded_spendable), (amt2, amt3));
    assert_eq!(ba.shielded_spendable, amt - amt3 - p3.fee);
    assert_eq!(bm.shielded_spendable, p.change - amt2 - p2.fee);

    // t -> z (B's transparent 0.5 to A's shielded address), change shielded to B.
    let p4 = b.preview_send_memo(&a_z, parse_zmr("0.2").unwrap(), Some("t to z")).unwrap();
    println!("t->z preview: {p4:?}");
    b.confirm_send(&p4).unwrap();
    mine(&rpc, 1, elsewhere);
    let bb2 = b.balance().unwrap();
    let ba2 = a.balance().unwrap();
    assert_eq!(bb2.spendable, 0);
    assert_eq!(bb2.shielded_spendable, amt3 + p4.change);
    assert_eq!(ba2.shielded_spendable, ba.shielded_spendable + p4.amount);

    // Restore M from the seed (full scan) and compare.
    let mut r = Wallet::restore_with_birthday(&dir.path().join("r.wallet"), "pr", seed_m.phrase(), Network::Regtest, node.rpc.clone(), 1).unwrap();
    let br = r.balance().unwrap();
    let bm = m.balance().unwrap();
    println!("restored M: {br:?}\n current M: {bm:?}");
    assert_eq!(br.shielded_spendable, bm.shielded_spendable);
    assert_eq!(br.total, bm.total);
    // Rescan gives the same.
    m.rescan(None).unwrap();
    assert_eq!(m.balance().unwrap().shielded_spendable, bm.shielded_spendable);
    println!("final: M {:?}\n A {:?}\n B {:?}", m.balance().unwrap(), a.balance().unwrap(), b.balance().unwrap());
}
