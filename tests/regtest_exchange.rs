//! Exchange tooling (API v4.2) end to end on a Regtest zecnerod with NU1 from block 1, as on
//! Mainnet: viewing-key export and watch-only import, deposits attributed to diversified
//! Sapling addresses and to unified addresses (through their Orchard and their Sapling
//! receivers), watch-only wallets that see deposits (and, with a full viewing key, spends)
//! and cannot spend, final deposit listing with paging, and idempotent withdrawals that
//! refuse transparent recipients.
//!
//! Run: ZECNEROD_BIN=<zecnerod with NU1> cargo test --release --test regtest_exchange -- --ignored --nocapture

mod common;
use common::{mine, start_node_with};

use std::collections::HashSet;

use zecnero_wallet::exchange::{DepositAddressKind, FINAL_CONFIRMATIONS};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, Payment, ViewScope, Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1_FROM_1: &str =
    "[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = 1\n";

/// NU1 from block 1, as on Mainnet; with `ZWALLET_EXCHANGE_NU2_FROM_1` set (a node with NU2),
/// NU2 from block 1 too, as Mainnet will have it.
fn activation() -> String {
    let mut s = NU1_FROM_1.to_string();
    if std::env::var_os("ZWALLET_EXCHANGE_NU2_FROM_1").is_some() {
        s.push_str("\"NU6.3\" = 1\n");
    }
    s
}

fn sync_all(ws: &mut [&mut Wallet]) {
    for w in ws.iter_mut() {
        w.sync().unwrap();
    }
}

#[test]
#[ignore = "needs a zecnerod binary with NU1, and the Sapling params"]
fn regtest_exchange_watch_only_attribution_and_withdrawals() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node_with(false, &activation(), Some(39000..39499));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (mut m, _) = Wallet::create(
        &d.join("m.wallet"),
        "pm",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut e, _) = Wallet::create(
        &d.join("e.wallet"),
        "pe",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut c, _) = Wallet::create(
        &d.join("c.wallet"),
        "pc",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let e_birthday = e.sync_state().birthday;

    // 1. Export from the hot wallet, import as watch-only: a full and an incoming view.
    let keys = e.export_viewing_keys("pe").unwrap();
    println!("UFVK {}\nUIVK {}", keys.ufvk.as_deref().unwrap(), keys.uivk);
    assert!(
        keys.ufvk.as_deref().unwrap().starts_with("nuviewregtest1")
            && keys.uivk.starts_with("nuivkregtest1")
    );
    let mut wf = Wallet::import_viewing_key(
        &d.join("wf.wallet"),
        "pw",
        Network::Regtest,
        node.rpc.clone(),
        keys.ufvk.as_deref().unwrap(),
        e_birthday,
    )
    .unwrap();
    let mut wi = Wallet::import_viewing_key(
        &d.join("wi.wallet"),
        "pw",
        Network::Regtest,
        node.rpc.clone(),
        &keys.uivk,
        e_birthday,
    )
    .unwrap();
    assert_eq!(
        (wf.view_scope(), wi.view_scope()),
        (ViewScope::Full, ViewScope::Incoming)
    );
    let back = wf.export_viewing_keys("pw").unwrap();
    assert_eq!(
        (back.ufvk, back.uivk.clone()),
        (keys.ufvk.clone(), keys.uivk.clone()),
        "export -> import -> export"
    );
    assert_eq!(wi.export_viewing_keys("pw").unwrap().uivk, keys.uivk);
    assert_eq!(
        wf.sapling_address().unwrap().address,
        e.sapling_address().unwrap().address
    );

    // 2. The deposit service (the incoming view) hands out the addresses.
    let a1 = wi
        .new_deposit_address(DepositAddressKind::Sapling, Some("alice".into()))
        .unwrap();
    let a2 = wi
        .new_deposit_address(DepositAddressKind::Sapling, Some("bob".into()))
        .unwrap();
    let u1 = wi
        .new_deposit_address(DepositAddressKind::Unified, Some("carol".into()))
        .unwrap();
    let u2 = wi
        .new_deposit_address(DepositAddressKind::Unified, Some("dave".into()))
        .unwrap();
    println!("book: {:#?}", wi.deposit_addresses());
    // Dave's sender only knows Sapling: it pays the unified address's Sapling receiver.
    let u2_ua = zecnero_wallet::orchard_pool::decode_unified(Network::Regtest, &u2.address)
        .unwrap()
        .unwrap();
    assert!(u2_ua.p2pkh.is_none() && u2_ua.orchard.is_some());
    let u2_sapling =
        zecnero_wallet::sapling::encode_address(Network::Regtest, &u2_ua.sapling.unwrap());

    // Funder: two coinbase rewards, shielded to Sapling.
    let mt = m.receive_address().unwrap().address;
    mine(&rpc, 2, &mt);
    mine(&rpc, 100, ELSEWHERE);
    m.sync().unwrap();
    let s = m.preview_shield().unwrap();
    m.confirm_send(&s).unwrap();
    mine(&rpc, 1, ELSEWHERE);

    // 3. Deposits: four in one transaction (Sapling, Sapling, unified -> Orchard, unified's
    // Sapling receiver), then a second one to Alice.
    let p1 = m
        .preview_send_many_shielded(&[
            Payment {
                to: a1.address.clone(),
                amount: 100_000_000,
                memo: Some("alice-1".into()),
            },
            Payment {
                to: a2.address.clone(),
                amount: 50_000_000,
                memo: None,
            },
            Payment {
                to: u1.address.clone(),
                amount: 70_000_000,
                memo: Some("carol".into()),
            },
            Payment {
                to: u2_sapling.clone(),
                amount: 30_000_000,
                memo: None,
            },
        ])
        .unwrap();
    let t1 = m.confirm_send(&p1).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    let h1 = rpc.block_count().unwrap();
    let p2 = m
        .preview_send_shielded(&a1.address, 25_000_000, Some("alice-2"))
        .unwrap();
    let t2 = m.confirm_send(&p2).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    sync_all(&mut [&mut e, &mut wf, &mut wi]);

    let dep = wi.deposits();
    println!("deposits seen by the incoming view: {dep:#?}");
    assert_eq!(dep.len(), 5);
    let by = |addr: &str| {
        dep.iter()
            .filter(|x| x.address == addr)
            .map(|x| (x.pool.as_str(), x.value, x.label.clone(), x.memo.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        by(&a1.address),
        vec![
            (
                "sapling",
                100_000_000,
                Some("alice".into()),
                Some("alice-1".into())
            ),
            (
                "sapling",
                25_000_000,
                Some("alice".into()),
                Some("alice-2".into())
            )
        ]
    );
    assert_eq!(
        by(&a2.address),
        vec![("sapling", 50_000_000, Some("bob".into()), None)]
    );
    assert_eq!(
        by(&u1.address),
        vec![(
            "orchard",
            70_000_000,
            Some("carol".into()),
            Some("carol".into())
        )]
    );
    assert_eq!(
        by(&u2.address),
        vec![("sapling", 30_000_000, Some("dave".into()), None)],
        "Sapling receiver of a unified address -> its entry"
    );
    assert!(dep
        .iter()
        .all(|x| x.in_address_book && x.spent.is_none() && x.block_hash.is_some()));
    assert!(dep.iter().filter(|x| x.txid == t1).all(|x| x.height == h1));
    assert!(dep.iter().any(|x| x.txid == t2));
    // Same attribution (by diversifier index) in the full view and the hot wallet, which have
    // no address book: the index matches, the address is the receiver that was paid.
    for w in [&wf, &e] {
        let other = w.deposits();
        assert_eq!(
            other
                .iter()
                .map(|x| (x.id.clone(), x.diversifier_index))
                .collect::<Vec<_>>(),
            dep.iter()
                .map(|x| (x.id.clone(), x.diversifier_index))
                .collect::<Vec<_>>()
        );
        assert!(other.iter().all(|x| x.spent == Some(false)));
    }
    let r = wi.received_by_address(&a1.address, 1).unwrap();
    assert_eq!(
        (r.received, r.deposits.len(), r.label.as_deref()),
        (125_000_000, 2, Some("alice"))
    );
    assert_eq!(
        wi.received_by_address(&u2.address, 1).unwrap().received,
        30_000_000
    );
    assert_eq!(
        wi.received_by_address(&u2_sapling, 1).unwrap().received,
        30_000_000
    );
    assert_eq!(
        wi.received_by_address(&u1.address, 1).unwrap().received,
        70_000_000
    );
    assert_eq!(
        wi.received_by_address(&u1.address, FINAL_CONFIRMATIONS)
            .unwrap()
            .pending,
        70_000_000
    );

    // 4. Watch-only balances equal the hot wallet's; neither view can spend.
    let eb = e.balance().unwrap();
    let fb = wf.balance().unwrap();
    assert_eq!(
        (fb.shielded_spendable, fb.orchard_spendable),
        (eb.shielded_spendable, eb.orchard_spendable)
    );
    assert_eq!(eb.shielded_spendable + eb.orchard_spendable, 275_000_000);
    for w in [&mut wf, &mut wi] {
        let e1 = w
            .preview_send_shielded(&c.sapling_address().unwrap().address, 1_000_000, None)
            .unwrap_err();
        assert!(matches!(e1, WalletError::WatchOnly(_)), "{e1:?}");
        let e2 = w
            .exchange_send(
                "x",
                &[Payment {
                    to: c.sapling_address().unwrap().address,
                    amount: 1_000_000,
                    memo: None,
                }],
            )
            .unwrap_err();
        assert!(matches!(e2, WalletError::WatchOnly(_)), "{e2:?}");
        assert!(matches!(w.preview_shield(), Err(WalletError::WatchOnly(_))));
    }
    println!("watch-only refusal: {}", wf.preview_shield().unwrap_err());

    // 5. Withdrawals from the hot wallet: transparent refused (shielded-only from NU1),
    // idempotent by request id.
    assert!(e.shielded_only());
    let ct = c.receive_address().unwrap().address;
    let err = e
        .exchange_send(
            "wd-t",
            &[Payment {
                to: ct.clone(),
                amount: 10_000_000,
                memo: None,
            }],
        )
        .unwrap_err();
    println!("transparent withdrawal: {err}");
    assert!(matches!(err, WalletError::ShieldedOnly(_)), "{err:?}");
    assert!(
        e.send_record("wd-t").is_none(),
        "nothing recorded for a refused withdrawal"
    );
    assert!(!e.validate_address(&ct).can_withdraw_to);
    let c_ua = c.unified_address().unwrap().address;
    let c_z = c.new_sapling_address().unwrap().address;
    let pays = [
        Payment {
            to: c_ua.clone(),
            amount: 40_000_000,
            memo: Some("withdrawal 1".into()),
        },
        Payment {
            to: c_z.clone(),
            amount: 20_000_000,
            memo: None,
        },
    ];
    let w1 = e.exchange_send("wd-1", &pays).unwrap();
    println!("withdrawal: txid {} fee {}", w1.txid, w1.fee);
    assert_eq!(e.tx_status(&w1.txid).status, "pending");
    let again = e.exchange_send("wd-1", &pays).unwrap();
    assert_eq!(again.txid, w1.txid, "same request id, same transaction");
    let other = e.exchange_send("wd-1", &pays[..1]).unwrap_err();
    assert!(matches!(other, WalletError::Refused(_)), "{other:?}");
    assert_eq!(
        rpc.raw_mempool().unwrap(),
        vec![w1.txid.clone()],
        "exactly one transaction left the wallet"
    );
    mine(&rpc, 1, ELSEWHERE);
    sync_all(&mut [&mut e, &mut wf, &mut wi, &mut c]);
    let st = e.tx_status(&w1.txid);
    assert_eq!(
        (
            st.status.as_str(),
            st.confirmations,
            st.request_id.as_deref()
        ),
        ("mined", 1, Some("wd-1"))
    );
    let cb = c.balance().unwrap();
    assert_eq!(
        (cb.orchard_spendable, cb.shielded_spendable),
        (40_000_000, 20_000_000)
    );
    // The full view follows the spend and the change; the incoming view still reports what
    // was received (it cannot see spends).
    let eb = e.balance().unwrap();
    let fb = wf.balance().unwrap();
    assert_eq!(
        (fb.shielded_spendable, fb.orchard_spendable),
        (eb.shielded_spendable, eb.orchard_spendable)
    );
    assert_eq!(
        eb.shielded_spendable + eb.orchard_spendable,
        275_000_000 - 60_000_000 - w1.fee
    );
    let ib = wi.exchange_balance(1);
    assert!(!ib.spends_visible && ib.total == 275_000_000, "{ib:?}");
    let fh = wf.history(5).unwrap();
    let out = fh
        .iter()
        .find(|h| h.txid == w1.txid)
        .expect("the full view sees the withdrawal");
    assert!(out.counterparties.iter().any(|a| a == &c_z), "{out:?}");
    assert!(
        wi.history(10).unwrap().iter().all(|h| h.txid != w1.txid),
        "the incoming view does not"
    );
    assert!(
        wf.deposits().iter().any(|x| x.spent == Some(true)),
        "the full view sees which deposits were spent"
    );
    // A withdrawal never shows up as a deposit (its change is internal).
    assert_eq!(wi.deposits().len(), 5);
    assert_eq!(e.deposits().len(), 5);

    // 6. Final listing with paging: 2 per page, no duplicates, in chain order.
    mine(&rpc, FINAL_CONFIRMATIONS, ELSEWHERE);
    wi.sync().unwrap();
    let mut cursor: Option<String> = None;
    let mut seen = vec![];
    for _ in 0..10 {
        let page = wi
            .list_deposits(cursor.as_deref(), FINAL_CONFIRMATIONS, 2)
            .unwrap();
        assert!(page.is_final && page.reorg.is_none() && !page.catching_up);
        seen.extend(page.deposits.iter().map(|x| x.id.clone()));
        cursor = page.next_cursor.clone();
        if !page.more {
            break;
        }
    }
    let unique: HashSet<&String> = seen.iter().collect();
    assert_eq!((seen.len(), unique.len()), (5, 5), "{seen:?}");
    assert_eq!(
        seen,
        wi.deposits()
            .iter()
            .map(|x| x.id.clone())
            .collect::<Vec<_>>()
    );
    let empty = wi
        .list_deposits(cursor.as_deref(), FINAL_CONFIRMATIONS, 2)
        .unwrap();
    assert!(empty.deposits.is_empty() && !empty.more);
    println!("final listing ok, cursor {}", cursor.unwrap());
    // Reopening keeps everything (the book, watch-only, the send record).
    drop(wi);
    let wi = Wallet::open(&d.join("wi.wallet"), "pw").unwrap();
    assert!(wi.is_watch_only() && wi.deposit_addresses().len() == 4);
    drop(e);
    let e = Wallet::open(&d.join("e.wallet"), "pe").unwrap();
    assert_eq!(e.send_record("wd-1").map(|r| r.txid.clone()), Some(w1.txid));
}
