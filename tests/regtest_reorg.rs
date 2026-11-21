//! Reorg handling: a block holding the wallet's shielded note is invalidated on the node;
//! the wallet must rewind its Sapling state and converge again when the chain regrows.
//!
//! Run: cargo test --release --test regtest_reorg -- --ignored --nocapture

mod common;
use common::{mine, start_node};

use serde_json::json;
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, Wallet};

#[test]
#[ignore = "needs a zecnerod binary and the Sapling params"]
fn regtest_reorg_rewinds_sapling_state() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node(false);
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
    let (mut m, _) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let t = m.receive_address().unwrap().address;
    mine(&rpc, 1, &t);
    mine(&rpc, 100, elsewhere);
    let s = m.preview_shield().unwrap();
    m.confirm_send(&s).unwrap();
    mine(&rpc, 1, elsewhere);
    let h = rpc.block_count().unwrap();
    let before = m.balance().unwrap();
    println!("note mined at {h}: {before:?}");
    assert_eq!(before.shielded_spendable, s.amount);

    // Invalidate the block with the shielding tx and 2 more on top (3-block reorg).
    mine(&rpc, 2, elsewhere);
    let hash = rpc.call("getblockhash", json!([h])).unwrap();
    rpc.call("invalidateblock", json!([hash])).unwrap();
    let t0 = std::time::Instant::now();
    while rpc.block_count().unwrap() >= h {
        assert!(t0.elapsed().as_secs() < 60, "invalidateblock did not take effect");
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let r = m.sync().unwrap();
    let after = m.balance().unwrap();
    println!("after invalidating {h} (tip now {}): {after:?}", r.tip_height);
    assert_eq!(after.shielded_spendable, 0, "the note's block is gone");
    // Its block was not final, so the shield stays pending and its coin locked: a round
    // broadcasts it again if the node has not kept it.
    assert_eq!(
        (after.coinbase_shield_only, after.shielded_pending),
        (0, s.amount)
    );

    // Regrow: the shielding tx is back in the mempool (or re-sent) and gets mined again.
    let mempool = rpc.raw_mempool().unwrap();
    println!("mempool after reorg: {mempool:?}");
    mine(&rpc, 4, elsewhere);
    let fin = m.balance().unwrap();
    println!("after regrowth: {fin:?}");
    if mempool.is_empty() {
        // Node dropped it: coinbase is shield-only again, nothing lost.
        assert_eq!(fin.coinbase_shield_only, s.amount + s.fee);
    } else {
        assert_eq!(fin.shielded_spendable, s.amount);
    }
    // Either way the wallet can shield (again) and ends up with exactly the same value.
    if fin.coinbase_shield_only > 0 {
        let s2 = m.preview_shield().unwrap();
        assert_eq!(s2.amount, s.amount);
        m.confirm_send(&s2).unwrap();
        mine(&rpc, 1, elsewhere);
    }
    let end = m.balance().unwrap();
    println!("end: {end:?}");
    assert_eq!((end.shielded_spendable, end.coinbase_shield_only), (s.amount, 0));
}
