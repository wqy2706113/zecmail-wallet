//! Orchard only from NU1 (API v4.0), on a Regtest zecnerod whose NU1 ("NU6.2") is at block
//! 130, as the Testnet will be at its NU1 height.
//!
//! Before NU1 the wallet builds no Orchard bundle: a shield asked for Orchard goes to Sapling,
//! a unified address is paid through its Sapling receiver, and a unified address with only an
//! Orchard receiver is refused. From NU1: shield to Orchard, Sapling -> Orchard and
//! Orchard -> Sapling, each checked by branch id, by the pools in the mined transaction and
//! by exact balances.
//!
//! Run: ZECNEROD_BIN=<zecnerod with NU1> cargo test --release --test regtest_orchard_nu1 -- --ignored --nocapture

mod common;
use common::{mine, start_node_with};

use serde_json::json;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;
use zecnero_wallet::orchard_pool::{encode_orchard_only, OrchardKeys};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Balance, Network, Pool, Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1: u32 = 130;

/// (branch id, has a Sapling bundle, has an Orchard bundle) of a mined transaction.
fn pools_of(rpc: &Rpc, txid: &str) -> (u32, bool, bool) {
    let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
    let tx = Transaction::read(&hex::decode(raw.as_str().unwrap()).unwrap()[..], BranchId::Nu6).unwrap();
    (u32::from(tx.consensus_branch_id()), tx.sapling_bundle().is_some(), tx.orchard_bundle().is_some())
}

fn mine_to(rpc: &Rpc, h: u32) {
    let tip = rpc.block_count().unwrap();
    if h > tip {
        mine(rpc, h - tip, ELSEWHERE);
    }
}

/// (transparent spendable, Sapling spendable, Orchard spendable).
fn parts(b: &Balance) -> (u64, u64, u64) {
    (b.spendable, b.shielded_spendable, b.orchard_spendable)
}

#[test]
#[ignore = "needs a zecnerod binary with NU1, and the Sapling params"]
fn regtest_orchard_only_from_nu1() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let extra = format!("[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = {NU1}\n");
    let node = start_node_with(false, &extra, Some(38000..38999));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (mut m, _) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut a, _) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut b, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let a_ua = a.unified_address().unwrap().address;
    let a_z = a.sapling_address().unwrap().address;
    let b_ua = b.unified_address().unwrap().address;

    // Two coinbase rewards to two of M's addresses: one shielded before NU1, one after.
    let m_t1 = m.receive_address().unwrap().address;
    mine(&rpc, 1, &m_t1);
    let m_t2 = m.new_receive_address().unwrap().address;
    mine(&rpc, 1, &m_t2);
    mine(&rpc, 100, ELSEWHERE);
    m.sync().unwrap();
    let rewards = m.balance().unwrap().coinbase_shield_only;
    assert!(rewards > 0);
    assert!(!m.orchard_active(), "before NU1 (tip {})", rpc.block_count().unwrap());

    // 1. Before NU1, a shield asked for Orchard goes to Sapling (branch 0x01524D5A, no
    // Orchard bundle).
    let s1 = m.preview_shield_from_to(&m_t1, Pool::Orchard).unwrap();
    println!("pre-NU1 shield (asked Orchard): {s1:?}");
    assert_eq!((s1.kind.as_str(), s1.own_pool.as_str()), ("shield", "sapling"));
    assert!(s1.expiry_height < NU1);
    let t1 = m.confirm_send(&s1).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &t1), (0x0152_4D5A, true, false));
    let mut m_z = s1.amount;
    assert_eq!(parts(&m.balance().unwrap()), (0, m_z, 0));

    // 2. Before NU1, a unified address is paid through its Sapling receiver, memo kept; the
    // change stays in Sapling.
    let p2 = m.preview_send_shielded(&a_ua, 50_000_000, Some("before NU1")).unwrap();
    println!("pre-NU1 Sapling -> unified preview: {p2:?}");
    assert_eq!((p2.orchard_notes, p2.own_pool.as_str()), (0, "sapling"));
    let t2 = m.confirm_send(&p2).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &t2), (0x0152_4D5A, true, false));
    m_z -= 50_000_000 + p2.fee;
    assert_eq!(parts(&m.balance().unwrap()), (0, m_z, 0));
    assert_eq!(parts(&a.balance().unwrap()), (0, 50_000_000, 0));
    let h = a.history(10).unwrap();
    let e = h.iter().find(|e| e.txid == t2).expect("A sees the payment");
    assert!(e.shielded && !e.orchard, "{e:?}");
    assert_eq!(e.memos, vec!["before NU1".to_string()]);

    // 3. Before NU1, a unified address with only an Orchard receiver is refused, as a send
    // and as part of a batch.
    let ok = OrchardKeys::from_seed(Network::Regtest, &[7u8; 32]).unwrap();
    let orchard_only = encode_orchard_only(Network::Regtest, &ok.address(0).unwrap());
    let e = m.preview_send_shielded(&orchard_only, 10_000_000, None).unwrap_err();
    assert!(matches!(e, WalletError::Refused(ref s) if s.contains("NU1")), "{e:?}");
    println!("pre-NU1 Orchard-only recipient: {e}");
    let e = m
        .preview_send_many_shielded(&[
            zecnero_wallet::Payment { to: a_z.clone(), amount: 10_000_000, memo: None },
            zecnero_wallet::Payment { to: orchard_only.clone(), amount: 10_000_000, memo: None },
        ])
        .unwrap_err();
    assert!(matches!(e, WalletError::Refused(_)), "{e:?}");

    // Cross NU1: the next block is NU1's.
    mine_to(&rpc, NU1 - 1);
    for w in [&mut m, &mut a, &mut b] {
        w.sync().unwrap();
        assert!(w.orchard_active() && w.shielded_only(), "from NU1");
    }

    // 4. From NU1, the shield goes to Orchard (branch 0x02524D5A, an Orchard bundle only).
    let s4 = m.preview_shield_from_to(&m_t2, Pool::Orchard).unwrap();
    println!("NU1 shield to Orchard: {s4:?}");
    assert_eq!(s4.own_pool, "orchard");
    let t4 = m.confirm_send(&s4).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(rpc.block_count().unwrap(), NU1);
    assert_eq!(pools_of(&rpc, &t4), (0x0252_4D5A, false, true));
    let mut m_o = s4.amount;
    assert_eq!(parts(&m.balance().unwrap()), (0, m_z, m_o));
    assert_eq!(s1.amount + s1.fee + s4.amount + s4.fee, rewards);

    // 5. Sapling -> Orchard: A pays 0.3 of its Sapling note to B's unified address.
    let p5 = a.preview_send_shielded(&b_ua, 30_000_000, Some("Sapling to Orchard")).unwrap();
    println!("Sapling -> Orchard preview: {p5:?}");
    assert_eq!((p5.notes, p5.orchard_notes, p5.own_pool.as_str()), (1, 0, "sapling"));
    let t5 = a.confirm_send(&p5).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &t5), (0x0252_4D5A, true, true));
    let mut a_z_bal = 50_000_000 - 30_000_000 - p5.fee;
    assert_eq!(parts(&a.balance().unwrap()), (0, a_z_bal, 0));
    assert_eq!(parts(&b.balance().unwrap()), (0, 0, 30_000_000));
    let e = b.history(10).unwrap().into_iter().find(|e| e.txid == t5).expect("B sees it");
    assert!(e.orchard, "{e:?}");
    assert_eq!(e.memos, vec!["Sapling to Orchard".to_string()]);

    // 6. Orchard -> Sapling: B pays 0.1 from its Orchard note to A's Sapling address; the
    // change stays in Orchard.
    let p6 = b.preview_send_shielded(&a_z, 10_000_000, Some("Orchard to Sapling")).unwrap();
    println!("Orchard -> Sapling preview: {p6:?}");
    assert_eq!((p6.notes, p6.orchard_notes, p6.own_pool.as_str()), (1, 1, "orchard"));
    let t6 = b.confirm_send(&p6).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &t6), (0x0252_4D5A, true, true));
    a_z_bal += 10_000_000;
    let b_o = 30_000_000 - 10_000_000 - p6.fee;
    assert_eq!(parts(&a.balance().unwrap()), (0, a_z_bal, 0));
    assert_eq!(parts(&b.balance().unwrap()), (0, 0, b_o));

    // 7. M, Orchard -> A's unified address (Orchard now), and Sapling -> A's Sapling address.
    let p7 = m.preview_send_shielded(&a_ua, 20_000_000, None).unwrap();
    assert_eq!((p7.orchard_notes, p7.own_pool.as_str()), (1, "orchard"));
    let t7 = m.confirm_send(&p7).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &t7), (0x0252_4D5A, false, true));
    m_o -= 20_000_000 + p7.fee;
    assert_eq!(parts(&m.balance().unwrap()), (0, m_z, m_o));
    assert_eq!(parts(&a.balance().unwrap()), (0, a_z_bal, 20_000_000));

    // Conservation: everything came from M's two rewards.
    let fees = s1.fee + p2.fee + s4.fee + p5.fee + p6.fee + p7.fee;
    let total = m.balance().unwrap().total + a.balance().unwrap().total + b.balance().unwrap().total;
    println!("totals {total} + fees {fees} = rewards {rewards}");
    assert_eq!(total + fees, rewards);
}
