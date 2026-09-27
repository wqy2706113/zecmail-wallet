//! NU1 on Regtest (docs/plans/nu-upgrade.md): shielded-only payments and branch id
//! 0x02524D5A from the node's configured activation height, crossed with the wallet.
//!
//! Before activation: transactions carry branch 0x01524D5A, a z->t payment is allowed and
//! mined, and any expiry is capped below the activation height. After: branch 0x02524D5A,
//! transparent recipients refused by the wallet, z->z and a t->z sweep accepted and mined.
//! Balances are exact throughout.
//!
//! Run: ZECNEROD_BIN=<zecnerod from ws-a/consensus-v2 10734759f or later>
//!      cargo test --release --test regtest_shielded_only -- --ignored --nocapture

mod common;
use common::{mine, start_node_with};

use serde_json::json;
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::BranchId;
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1: u32 = 160;

fn branch_of(rpc: &Rpc, txid: &str) -> u32 {
    let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
    let tx = Transaction::read(&hex::decode(raw.as_str().unwrap()).unwrap()[..], BranchId::Nu6).unwrap();
    u32::from(tx.consensus_branch_id())
}

fn mine_to(rpc: &Rpc, h: u32) {
    let tip = rpc.block_count().unwrap();
    if h > tip {
        mine(rpc, h - tip, ELSEWHERE);
    }
}

#[test]
#[ignore = "needs a zecnerod binary with NU1, and the Sapling params"]
fn regtest_nu1_crossing_shielded_only_and_branch_id() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let extra = format!("[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = {NU1}\n");
    let node = start_node_with(false, &extra, Some(38000..38999));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (mut m, _) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut b, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let m_t = m.receive_address().unwrap().address;
    let b_t = b.receive_address().unwrap().address;
    let b_z = b.sapling_address().unwrap().address;

    mine(&rpc, 2, &m_t);
    mine(&rpc, 100, ELSEWHERE);
    let reward2 = m.balance().unwrap().coinbase_shield_only;
    assert!(!m.shielded_only(), "before NU1");
    println!("tip {}; NU1 at {NU1}; M mined {reward2}", rpc.block_count().unwrap());

    // Before NU1: shield (branch 0x01524D5A).
    let s = m.preview_shield().unwrap();
    let t1 = m.confirm_send(&s).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(branch_of(&rpc, &t1), 0x0152_4D5A);
    assert_eq!(m.balance().unwrap().shielded_spendable, s.amount);

    // Before NU1: z->t is still allowed; its expiry stays below the activation height.
    let p = m.preview_send_shielded(&b_t, 100_000_000, None).unwrap();
    println!("pre-NU1 z->t preview: expiry {}", p.expiry_height);
    assert!(p.expiry_height < NU1);
    let t2 = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(branch_of(&rpc, &t2), 0x0152_4D5A);
    let mut m_z = s.amount - 100_000_000 - p.fee;
    assert_eq!(m.balance().unwrap().shielded_spendable, m_z);
    assert_eq!(b.balance().unwrap().spendable, 100_000_000);

    // Within 40 blocks of NU1 a z->z transaction also expires before it (branch change).
    mine_to(&rpc, NU1 - 11);
    let p = m.preview_send_shielded(&b_z, 10_000_000, None).unwrap();
    assert_eq!(p.expiry_height, NU1 - 1, "{p:?}");
    let t3 = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(branch_of(&rpc, &t3), 0x0152_4D5A);
    m_z -= 10_000_000 + p.fee;

    // Next block is NU1's.
    mine_to(&rpc, NU1 - 1);
    m.sync().unwrap();
    b.sync().unwrap();
    assert!(m.shielded_only() && b.shielded_only(), "from NU1");
    let e = m.preview_send_shielded(&b_t, 10_000_000, None).unwrap_err();
    assert!(matches!(e, WalletError::ShieldedOnly(_)), "{e:?}");
    let e = b.preview_sweep(&b_t).unwrap_err();
    assert!(matches!(e, WalletError::ShieldedOnly(_)), "{e:?}");

    // After NU1: z->z (branch 0x02524D5A), mined in the activation block.
    let p = m.preview_send_shielded(&b_z, 200_000_000, Some("after NU1")).unwrap();
    let t4 = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(rpc.block_count().unwrap(), NU1);
    assert_eq!(branch_of(&rpc, &t4), 0x0252_4D5A);
    m_z -= 200_000_000 + p.fee;

    // After NU1: B sweeps its pre-NU1 transparent coin into its Sapling address (t->z).
    let sw = b.preview_sweep(&b_z).unwrap();
    let t5 = b.confirm_send(&sw).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(branch_of(&rpc, &t5), 0x0252_4D5A);

    let bm = m.balance().unwrap();
    let bb = b.balance().unwrap();
    println!("end: M {bm:?}\n     B {bb:?}");
    assert_eq!((bm.spendable, bm.coinbase_shield_only, bm.shielded_spendable), (0, 0, m_z));
    assert_eq!((bb.spendable, bb.shielded_spendable), (0, 10_000_000 + 200_000_000 + sw.amount));
    assert_eq!(sw.amount + sw.fee, 100_000_000);
}
