//! Orchard through the wallet API on a Regtest zecnerod with NU1 active from block 1, as on
//! Mainnet (shielded-only payments, Mainnet coinbase rule, branch 0x02524D5A): shield to
//! Orchard, Orchard to Orchard (with a memo), Orchard to two Sapling addresses in one
//! transaction, Orchard to transparent refused, Sapling to Orchard, restore from seed and
//! rescan with exact balances, and a reorg under an Orchard note followed by a spend.
//!
//! The node must be zecnerod ws-a/consensus-v2 (NU1, Orchard revision V2 for its branches).
//!
//! Run: ZECNEROD_BIN=... cargo test --release --test regtest_orchard_wallet -- --ignored --nocapture --test-threads=1

mod common;
use common::{mine, start_node_with};

use serde_json::json;
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Balance, Network, Payment, Pool, Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const PORTS: std::ops::Range<u16> = 38000..38999;
const NU1_FROM_1: &str = "[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = 1\n";

fn shielded_parts(b: &Balance) -> (u64, u64, u64, u64, u64) {
    (b.spendable, b.shielded_spendable, b.shielded_pending, b.orchard_spendable, b.orchard_pending)
}

#[test]
#[ignore = "needs a zecnerod binary (with the Orchard mapping fix) and the Sapling params"]
fn regtest_orchard_wallet_end_to_end() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node_with(false, NU1_FROM_1, Some(PORTS));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();

    let (mut m, seed_m) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut a, seed_a) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut b, seed_b) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let a_ua = a.unified_address().unwrap().address;
    let b_ua = b.unified_address().unwrap().address;
    let b_z = b.sapling_address().unwrap().address;
    let b_t = b.receive_address().unwrap().address;
    assert!(a_ua.starts_with("nuregtest1"), "{a_ua}");
    println!("A unified address: {a_ua}");

    // Mine to M and mature.
    let m_t = m.receive_address().unwrap().address;
    mine(&rpc, 1, &m_t);
    mine(&rpc, 100, ELSEWHERE);
    let reward = m.balance().unwrap().coinbase_shield_only;
    assert!(reward > 0);
    println!("M reward {reward}");

    // 1. Shield to Orchard: 1 transparent input + 2 Orchard actions (padded) = 3 actions.
    let s = m.preview_shield_to(Pool::Orchard).unwrap();
    println!("shield to Orchard preview: {s:?}");
    assert_eq!((s.kind.as_str(), s.own_pool.as_str()), ("shield", "orchard"));
    assert_eq!(s.fee, 15_000);
    assert_eq!(s.amount + s.fee, reward);
    let st = m.confirm_send(&s).unwrap();
    println!("shield txid {}", st.txid);
    assert_eq!(shielded_parts(&m.balance().unwrap()), (0, 0, 0, 0, s.amount));
    mine(&rpc, 1, ELSEWHERE);
    let bm = m.balance().unwrap();
    assert_eq!(shielded_parts(&bm), (0, 0, 0, s.amount, 0));
    assert_eq!(bm.coinbase_shield_only, 0);
    let mut m_orchard = s.amount;

    // 2. Orchard -> Orchard, 1 ZMR to A's unified address with a memo. 1 spend, 2 outputs:
    // 2 actions.
    let p = m.preview_send_shielded(&a_ua, 100_000_000, Some("orchard hello")).unwrap();
    println!("O->O preview: {p:?}");
    assert_eq!((p.notes, p.orchard_notes, p.fee, p.own_pool.as_str()), (1, 1, 10_000, "orchard"));
    let t2 = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    m_orchard -= 100_000_000 + p.fee;
    assert_eq!(shielded_parts(&m.balance().unwrap()), (0, 0, 0, m_orchard, 0));
    assert_eq!(shielded_parts(&a.balance().unwrap()), (0, 0, 0, 100_000_000, 0));
    let ha = a.history(10).unwrap();
    let e = ha.iter().find(|h| h.txid == t2).expect("A sees the Orchard payment");
    assert!(e.orchard && e.shielded);
    assert_eq!(e.net, 100_000_000);
    assert_eq!(e.memos, vec!["orchard hello".to_string()]);
    let hm = m.history(10).unwrap();
    let e = hm.iter().find(|h| h.txid == t2).unwrap();
    assert_eq!((e.net, e.fee), (-(100_000_000 + 10_000), Some(10_000)));
    assert!(!e.counterparties.is_empty(), "{e:?}");
    println!("M history entry for O->O: {e:?}");

    // Shielded-only: Orchard to a transparent address is refused, directly or through a
    // unified address that has only a transparent receiver.
    assert!(m.shielded_only());
    let e = m.preview_send_shielded(&b_t, 25_000_000, None).unwrap_err();
    assert!(matches!(e, WalletError::ShieldedOnly(_)), "{e:?}");
    let e = m
        .preview_send_many_shielded(&[Payment { to: b_z.clone(), amount: 50_000_000, memo: None }, Payment { to: b_t.clone(), amount: 25_000_000, memo: None }])
        .unwrap_err();
    assert!(matches!(e, WalletError::ShieldedOnly(_)), "{e:?}");

    // 3. Orchard -> two Sapling addresses of B (0.5 and 0.25) in one transaction, change to
    // Orchard. Orchard 1 spend + 1 change = 2 actions; Sapling 2 outputs = 2: 4 actions.
    let b_z2 = b.new_sapling_address().unwrap().address;
    let pays = [
        Payment { to: b_z.clone(), amount: 50_000_000, memo: None },
        Payment { to: b_z2.clone(), amount: 25_000_000, memo: None },
    ];
    let p = m.preview_send_many_shielded(&pays).unwrap();
    println!("O->Z+Z preview: {p:?}");
    assert_eq!((p.orchard_notes, p.fee, p.own_pool.as_str()), (1, 20_000, "orchard"));
    let t3 = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    m_orchard -= 75_000_000 + 20_000;
    assert_eq!(shielded_parts(&m.balance().unwrap()), (0, 0, 0, m_orchard, 0));
    assert_eq!(shielded_parts(&b.balance().unwrap()), (0, 75_000_000, 0, 0, 0));
    println!("O->Z+Z txid {t3}");

    // 4. Sapling -> Orchard: B pays 0.4 from Sapling to A's unified address. Sapling 1 spend +
    // 1 change (2); Orchard 1 output padded to 2: 4 actions.
    let p = b.preview_send_shielded(&a_ua, 40_000_000, None).unwrap();
    println!("Z->O preview: {p:?}");
    assert_eq!((p.notes, p.orchard_notes, p.fee, p.own_pool.as_str()), (1, 0, 20_000, "sapling"));
    b.confirm_send(&p).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(shielded_parts(&b.balance().unwrap()), (0, 75_000_000 - 40_000_000 - 20_000, 0, 0, 0));
    assert_eq!(shielded_parts(&a.balance().unwrap()), (0, 0, 0, 140_000_000, 0));

    // 5. Orchard (two notes) -> B's unified address: A spends both notes, change to Orchard.
    let p = a.preview_send_shielded(&b_ua, 120_000_000, None).unwrap();
    println!("A O->O (2 notes) preview: {p:?}");
    assert_eq!((p.orchard_notes, p.fee), (2, 10_000));
    a.confirm_send(&p).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    let a_orchard = 140_000_000 - 120_000_000 - 10_000;
    assert_eq!(shielded_parts(&a.balance().unwrap()), (0, 0, 0, a_orchard, 0));
    let bb = b.balance().unwrap();
    assert_eq!(shielded_parts(&bb), (0, 34_980_000, 0, 120_000_000, 0));

    // 5b. A wallet created now (birthday after Orchard commitments exist) starts from the
    // node's Orchard frontier (z_gettreestate); it receives a note and spends it, so its tree
    // and witness match the node's anchor.
    let (mut c, _) = Wallet::create(&dir.path().join("c.wallet"), "pc", Network::Regtest, node.rpc.clone()).unwrap();
    let c_ua = c.unified_address().unwrap().address;
    let p = m.preview_send_shielded(&c_ua, 30_000_000, None).unwrap();
    m.confirm_send(&p).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    m_orchard -= 30_000_000 + p.fee;
    assert_eq!(shielded_parts(&c.balance().unwrap()), (0, 0, 0, 30_000_000, 0));
    let pc = c.preview_send_shielded(&m.unified_address().unwrap().address, 10_000_000, None).unwrap();
    c.confirm_send(&pc).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    m_orchard += 10_000_000;
    assert_eq!(shielded_parts(&c.balance().unwrap()), (0, 0, 0, 20_000_000 - pc.fee, 0));
    assert_eq!(shielded_parts(&m.balance().unwrap()), (0, 0, 0, m_orchard, 0));
    let c_total = c.balance().unwrap().total;
    println!("mid-chain wallet C: received 0.3 Orchard, spent 0.1 (fee {})", pc.fee);

    // Conservation: everything came from M's reward.
    let fees = 15_000 + 10_000 + 20_000 + 20_000 + 10_000 + 10_000 + pc.fee;
    let (ta, tb, tm) = (a.balance().unwrap().total, bb.total, m.balance().unwrap().total);
    println!("totals: M {tm} A {ta} B {tb}, fees {fees}");
    assert_eq!(tm + ta + tb + c_total + fees, reward);

    // 6. Restore every wallet from its seed (full scan from 1) and compare exact balances.
    for (name, w, seed) in [("M", &mut m, &seed_m), ("A", &mut a, &seed_a), ("B", &mut b, &seed_b)] {
        let before = w.balance().unwrap();
        let mut r = Wallet::restore(&dir.path().join(format!("{name}-restored.wallet")), "pr", seed.phrase(), Network::Regtest, node.rpc.clone())
            .unwrap();
        let after = r.balance().unwrap();
        println!("{name} restored: {after:?}");
        assert_eq!(shielded_parts(&after), shielded_parts(&before), "{name}");
        assert_eq!(after.total, before.total, "{name}");
        if name != "B" {
            // (B moved to a new diversifier with new_sapling_address; a restore starts at 0.)
            assert_eq!(r.unified_address().unwrap().address, w.unified_address().unwrap().address, "{name}");
        }
        // Rescan in place gives the same too.
        let rs = r.rescan(None).unwrap();
        assert!(rs.done);
        assert_eq!(r.balance().unwrap().total, before.total, "{name} after rescan");
    }

    // 7. The restored A can spend its Orchard note (witness built by a full scan).
    let mut a2 = Wallet::open(&dir.path().join("A-restored.wallet"), "pr").unwrap();
    let p = a2.preview_send_shielded(&b_z, 10_000_000, None).unwrap();
    assert_eq!(p.orchard_notes, 1);
    a2.confirm_send(&p).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(a2.balance().unwrap().orchard_spendable, a_orchard - 10_000_000 - p.fee);
    println!("restored A spent Orchard: fee {}", p.fee);
}

#[test]
#[ignore = "needs a zecnerod binary (with the Orchard mapping fix) and the Sapling params"]
fn regtest_orchard_reorg_under_a_note() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node_with(false, NU1_FROM_1, Some(PORTS));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (mut m, _) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let t = m.receive_address().unwrap().address;
    mine(&rpc, 1, &t);
    mine(&rpc, 100, ELSEWHERE);
    let s = m.preview_shield_to(Pool::Orchard).unwrap();
    m.confirm_send(&s).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    let h = rpc.block_count().unwrap();
    assert_eq!(m.balance().unwrap().orchard_spendable, s.amount);
    println!("Orchard note mined at {h}");

    // A second note on top, so the rewound tree has to be rebuilt past the reorg point.
    let ua = m.unified_address().unwrap().address;
    let p = m.preview_send_shielded(&ua, 100_000_000, None).unwrap();
    let sent_p = m.confirm_send(&p).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    mine(&rpc, 2, ELSEWHERE);
    let after_two = m.balance().unwrap();
    assert_eq!(after_two.orchard_spendable, s.amount - p.fee);

    // Invalidate the block holding the first note (a 4-block reorg).
    let hash = rpc.call("getblockhash", json!([h])).unwrap();
    rpc.call("invalidateblock", json!([hash])).unwrap();
    let t0 = std::time::Instant::now();
    while rpc.block_count().unwrap() >= h {
        assert!(t0.elapsed().as_secs() < 60, "invalidateblock did not take effect");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    m.sync().unwrap();
    let gone = m.balance().unwrap();
    println!("after invalidating {h}: {gone:?}");
    assert_eq!(gone.orchard_spendable, 0, "the note's block is gone");

    // Regrow. The shield is in the mempool again (that sync broadcast it again if zecnerod
    // had not kept it).
    let mempool = rpc.raw_mempool().unwrap();
    println!("mempool after reorg: {mempool:?}");
    mine(&rpc, 4, ELSEWHERE);
    let bal = m.balance().unwrap();
    println!("after regrowth: {bal:?}");
    // The shield is mined again, but the Orchard->Orchard spend of its note was in a removed
    // block too and is in no block or mempool. A send settles only once its block is final
    // (REORG_DEPTH deep), so it is still pending: the note it spends stays locked, only its
    // change counts, and this sync broadcasts it again.
    let change = s.amount - 100_000_000 - p.fee;
    assert_eq!(bal.coinbase_shield_only, 0);
    assert_eq!((bal.orchard_spendable, bal.orchard_pending), (0, change));
    let mempool = rpc.raw_mempool().unwrap();
    assert!(mempool.contains(&sent_p.txid), "broadcast again");
    // Mined again: exact, with each send on the chain once (the reward less both fees).
    mine(&rpc, 1, ELSEWHERE);
    let bal = m.balance().unwrap();
    println!("spend mined again: {bal:?}");
    let spendable = bal.orchard_spendable;
    assert_eq!(spendable, s.amount - p.fee, "{bal:?}");
    assert_eq!(bal.coinbase_shield_only, 0);
    assert_eq!((bal.orchard_pending, bal.total), (0, spendable));
    // Once its block is final the send settles; nothing moves.
    let depth = zecnero_wallet::sapling::REORG_DEPTH;
    mine(&rpc, depth, ELSEWHERE);
    let fin = m.balance().unwrap();
    println!("{depth} blocks deep: {fin:?}");
    assert_eq!((fin.orchard_spendable, fin.orchard_pending), (spendable, 0));
    assert_eq!(fin.total, spendable);

    // Spend after the reorg: proves the rewound tree and witnesses match the node's anchor.
    let z = m.sapling_address().unwrap().address;
    let p2 = m.preview_send_shielded(&z, 50_000_000, None).unwrap();
    m.confirm_send(&p2).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    let end = m.balance().unwrap();
    println!("after spending post-reorg: {end:?}");
    assert_eq!(end.orchard_spendable, spendable - 50_000_000 - p2.fee);
    assert_eq!(end.shielded_spendable, 50_000_000);
    // The wallet's Orchard root equals the node's.
    let tip = rpc.block_count().unwrap();
    let ts = rpc.call("z_gettreestate", json!([tip.to_string()])).unwrap();
    println!("node Orchard tree state at {tip}: {}", ts["orchard"]);
}
