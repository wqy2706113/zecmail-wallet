//! Multi-recipient Sapling sends and sign-then-broadcast (API v2.4) on a Regtest zecnerod
//! with the Mainnet coinbase rule ON.
//!
//! Run: cargo test --release --test regtest_batch -- --ignored --nocapture

mod common;
use common::{mine, start_node};

use serde_json::json;
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, Payment, Wallet, WalletError};

#[test]
#[ignore = "needs a zecnerod binary and the Sapling params"]
fn regtest_batch_payout_signed_before_broadcast() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node(false);
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";

    let (mut m, _) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut a, _) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut b, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let m_t = m.receive_address().unwrap().address;
    let a_z = a.sapling_address().unwrap().address;
    let a_t = a.receive_address().unwrap().address;
    let b_t = b.receive_address().unwrap().address;

    mine(&rpc, 2, &m_t);
    mine(&rpc, 100, elsewhere);
    let s = m.preview_shield().unwrap();
    m.confirm_send(&s).unwrap();
    mine(&rpc, 1, elsewhere);
    let shielded = m.balance().unwrap().shielded_spendable;
    assert_eq!(shielded, s.amount);

    // Refused before anything is selected.
    assert!(matches!(m.preview_send_many_shielded(&[]), Err(WalletError::InvalidAmount(_))));
    let twice = [
        Payment { to: a_t.clone(), amount: 100_000_000, memo: None },
        Payment { to: a_t.clone(), amount: 100_000_000, memo: None },
    ];
    assert!(matches!(m.preview_send_many_shielded(&twice), Err(WalletError::InvalidAddress(_))));

    let payments = [
        Payment { to: a_z.clone(), amount: 125_000_000, memo: Some("pool payout".into()) },
        Payment { to: a_t.clone(), amount: 50_000_000, memo: None },
        Payment { to: b_t.clone(), amount: 75_000_000, memo: None },
    ];
    let p = m.preview_send_many_shielded(&payments).unwrap();
    println!("batch preview: {p:?}");
    assert_eq!(p.kind, "shielded");
    assert_eq!(p.amount, 250_000_000);
    assert_eq!(p.recipients.len(), 3);
    assert_eq!(p.to, a_z);
    assert_eq!(p.total_in, p.amount + p.fee + p.change);

    // Signed and locked, not broadcast.
    let signed = m.sign_send(&p).unwrap();
    let mempool = rpc.raw_mempool().unwrap();
    assert!(!mempool.contains(&signed.txid), "sign_send must not broadcast");
    let locked = m.balance().unwrap();
    assert_eq!(locked.shielded_spendable, 0, "the spent note is locked while the signed tx is pending");
    assert_eq!(locked.shielded_pending, p.change);
    assert!(matches!(m.preview_send_many_shielded(&payments[1..]), Err(WalletError::InsufficientFunds { .. })));

    let sent = m.broadcast(&signed).unwrap();
    assert_eq!(sent.txid, signed.txid);
    assert!(rpc.raw_mempool().unwrap().contains(&signed.txid));
    // Broadcasting the same bytes again cannot pay twice: the node knows the txid.
    let again = rpc.call("sendrawtransaction", json!([signed.raw_hex]));
    println!("rebroadcast of a mempool tx: {again:?}");
    mine(&rpc, 1, elsewhere);

    let ba = a.balance().unwrap();
    let bb = b.balance().unwrap();
    assert_eq!((ba.shielded_spendable, ba.spendable), (125_000_000, 50_000_000));
    assert_eq!(bb.spendable, 75_000_000);
    let bm = m.balance().unwrap();
    assert_eq!(bm.shielded_spendable, shielded - p.amount - p.fee);
    let memo = a.history(10).unwrap().into_iter().flat_map(|h| h.memos).collect::<Vec<_>>();
    assert_eq!(memo, vec!["pool payout".to_string()]);
    println!("fee {} for {} recipients and {} notes", p.fee, p.recipients.len(), p.notes);
}
