//! Orchard only (API v4.3), on a Regtest zecnerod with NU1 from block 1, as on Mainnet.
//!
//! The Regtest switch (`set_orchard_only`, CLI `--regtest-orchard-only`) gives a Regtest
//! wallet Mainnet's rule. The node here has no Orchard-only rule of its own, so what this
//! shows is the wallet refusing, and every transaction it builds carrying no Sapling bundle:
//!
//! - coinbase to the transparent mining address (CLI `receive`, labelled coinbase only), the
//!   one-step `shield` refused while the coinbase is immature, then into Orchard once mature;
//! - the default shield pool is Orchard with and without the switch;
//! - an Orchard send with Orchard change; `exchange_shield`, repeat-safe by request id;
//! - with the switch: a Sapling address, a unified address without an Orchard receiver, a
//!   Sapling shield, a Sapling deposit address and `z-address` refused; unified addresses with
//!   an Orchard receiver only;
//! - exact balances throughout.
//!
//! Run: ZECNEROD_BIN=<zecnerod with NU1> cargo test --release --test regtest_orchard_only -- --ignored --nocapture

mod common;
use common::{mine, start_node_with};

use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::json;
use zcash_address::unified::{self, Encoding};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::consensus::{BranchId, NetworkType};
use zecnero_wallet::exchange::DepositAddressKind;
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, Pool, RpcConfig, Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1_FROM_1: &str =
    "[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = 1\n";

/// (branch id, has a Sapling bundle, has an Orchard bundle) of a mined transaction.
fn pools_of(rpc: &Rpc, txid: &str) -> (u32, bool, bool) {
    let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
    let tx = Transaction::read(
        &hex::decode(raw.as_str().unwrap()).unwrap()[..],
        BranchId::Nu6,
    )
    .unwrap();
    (
        u32::from(tx.consensus_branch_id()),
        tx.sapling_bundle().is_some(),
        tx.orchard_bundle().is_some(),
    )
}

/// (Orchard, Sapling, transparent) receivers of a unified address.
fn receivers(w: &Wallet, ua: &str) -> (bool, bool, bool) {
    let r = zecnero_wallet::orchard_pool::decode_unified(w.network(), ua)
        .unwrap()
        .unwrap();
    (
        r.orchard.is_some(),
        r.sapling.is_some(),
        r.p2pkh.is_some() || r.p2sh.is_some(),
    )
}

fn cli(rpc: &RpcConfig, wallet: &Path, pass: &str, args: &[&str]) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_zecnero-wallet"));
    c.args(["--network", "regtest", "--wallet"]).arg(wallet);
    c.args(["--node", "own", "--rpc-url", &rpc.url, "--cookie"])
        .arg(rpc.cookie_path.as_ref().unwrap());
    c.args(args)
        .env("ZWALLET_PASSPHRASE", pass)
        .env("ZWALLET_TEST_FAST_KDF", "1")
        .stdin(Stdio::null());
    let out = c.output().unwrap();
    println!(
        "$ zecnero-wallet {} -> {}\n{}{}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

#[test]
#[ignore = "needs a zecnerod binary with NU1, and the Sapling params"]
fn regtest_orchard_only_like_mainnet() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node_with(false, NU1_FROM_1, Some(41000..41499));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let orchard_only = |e: &WalletError| matches!(e, WalletError::OrchardOnly(_));

    // M mines and spends under the switch (Mainnet's shape); A receives under it; T has no
    // switch (the Testnet's shape); C is driven through the CLI.
    let (mut m, _) = Wallet::create(
        &d.join("m.wallet"),
        "pm",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut a, _) = Wallet::create(
        &d.join("a.wallet"),
        "pa",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut t, _) = Wallet::create(
        &d.join("t.wallet"),
        "pt",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (c, _) = Wallet::create(
        &d.join("c.wallet"),
        "pc",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let c_path = c.path().to_path_buf();
    let c_mining = c.addresses()[0].address.clone();
    drop(c);
    m.set_orchard_only(true).unwrap();
    a.set_orchard_only(true).unwrap();
    assert!(!m.sapling_allowed() && t.sapling_allowed());

    // Unified addresses: Orchard only under the switch, Orchard and Sapling without it, never
    // a transparent receiver.
    let a_ua = a.unified_address().unwrap().address;
    assert_eq!(receivers(&a, &a_ua), (true, false, false));
    assert_eq!(
        receivers(&t, &t.unified_address().unwrap().address),
        (true, true, false)
    );
    let t_z = t.sapling_address().unwrap().address;
    let t_sapling_only_ua = {
        let sa = zecnero_wallet::orchard_pool::decode_unified(
            Network::Regtest,
            &t.unified_address().unwrap().address,
        )
        .unwrap()
        .unwrap()
        .sapling
        .unwrap();
        unified::Address::try_from_items(vec![unified::Receiver::Sapling(sa.to_bytes())])
            .unwrap()
            .encode(&NetworkType::Regtest)
    };

    // The CLI's mining address: the address alone on stdout, labelled coinbase only.
    let out = cli(&node.rpc, &c_path, "pc", &["receive"]);
    assert!(out.status.success());
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), c_mining);
    assert!(String::from_utf8_lossy(&out.stderr).contains("COINBASE ONLY"));
    let out = cli(&node.rpc, &c_path, "pc", &["mining-address"]);
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), c_mining);

    // Coinbase to M's, T's and C's mining addresses. While immature, the shield says when.
    let m_mining = m.receive_address().unwrap().address;
    let t_mining = t.receive_address().unwrap().address;
    mine(&rpc, 1, &m_mining);
    let mined_at = rpc.block_count().unwrap();
    mine(&rpc, 1, &t_mining);
    mine(&rpc, 1, &c_mining);
    m.sync().unwrap();
    let (immature, from) = m.immature_coinbase().expect("immature coinbase");
    assert_eq!(from, mined_at + zecnero_wallet::COINBASE_MATURITY);
    assert!(matches!(
        m.preview_shield(),
        Err(WalletError::InsufficientFunds { spendable: 0, .. })
    ));
    let out = cli(&node.rpc, &c_path, "pc", &["shield", "--yes"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("immature"),
        "the CLI says the coinbase is immature"
    );
    mine(&rpc, 100, ELSEWHERE);
    m.sync().unwrap();
    assert_eq!(m.immature_coinbase(), None);
    let reward = m.balance().unwrap().coinbase_shield_only;
    assert_eq!(reward, immature);

    // Under the switch a Sapling shield is refused; the one-step shield goes to Orchard.
    assert!(orchard_only(
        &m.preview_shield_to(Pool::Sapling).unwrap_err()
    ));
    let s = m.preview_shield().unwrap();
    assert_eq!(
        (s.kind.as_str(), s.own_pool.as_str()),
        ("shield", "orchard")
    );
    let s_tx = m.confirm_send(&s).unwrap().txid;
    // Without the switch the default shield pool is Orchard too.
    let st = t.preview_shield().unwrap();
    assert_eq!(st.own_pool, "orchard");
    let st_tx = t.confirm_send(&st).unwrap().txid;
    // And through the CLI, with no --pool.
    let out = cli(&node.rpc, &c_path, "pc", &["shield", "--yes"]);
    assert!(out.status.success(), "CLI shield");
    let c_tx = String::from_utf8_lossy(&out.stdout)
        .split("txid ")
        .nth(1)
        .unwrap()
        .trim()
        .to_string();
    mine(&rpc, 1, ELSEWHERE);
    for txid in [&s_tx, &st_tx, &c_tx] {
        assert_eq!(pools_of(&rpc, txid), (0x0252_4D5A, false, true), "{txid}");
    }
    let mut m_o = s.amount;
    let b = m.balance().unwrap();
    assert_eq!(
        (b.spendable, b.shielded_spendable, b.orchard_spendable),
        (0, 0, m_o)
    );

    // An Orchard send under the switch, with Orchard change.
    let p = m
        .preview_send_shielded(&a_ua, 50_000_000, Some("Orchard only"))
        .unwrap();
    // One shielded note spent, and it is the Orchard one.
    assert_eq!(
        (p.notes, p.orchard_notes, p.own_pool.as_str()),
        (1, 1, "orchard")
    );
    let p_tx = m.confirm_send(&p).unwrap().txid;
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &p_tx), (0x0252_4D5A, false, true));
    m_o -= 50_000_000 + p.fee;
    assert_eq!(m.balance().unwrap().orchard_spendable, m_o);
    assert_eq!(a.balance().unwrap().orchard_spendable, 50_000_000);
    let h = a.history(10).unwrap();
    let e = h
        .iter()
        .find(|e| e.txid == p_tx)
        .expect("A sees the payment");
    assert!(
        e.orchard && e.memos == vec!["Orchard only".to_string()],
        "{e:?}"
    );

    // Refusals under the switch.
    for to in [&t_z, &t_sapling_only_ua] {
        assert!(
            orchard_only(&m.preview_send_shielded(to, 10_000_000, None).unwrap_err()),
            "{to}"
        );
        assert!(!m.validate_address(to).can_withdraw_to, "{to}");
    }
    assert!(orchard_only(&m.sapling_address().unwrap_err()));
    assert!(orchard_only(
        &m.new_deposit_address(DepositAddressKind::Sapling, None)
            .unwrap_err()
    ));
    let dep = m
        .new_deposit_address(DepositAddressKind::Unified, Some("d".into()))
        .unwrap();
    assert_eq!(receivers(&m, &dep.address), (true, false, false));
    let out = cli(
        &node.rpc,
        &c_path,
        "pc",
        &["--regtest-orchard-only", "z-address"],
    );
    assert!(
        !out.status.success() && String::from_utf8_lossy(&out.stderr).contains("unified address")
    );
    let out = cli(
        &node.rpc,
        &c_path,
        "pc",
        &["--regtest-orchard-only", "unified-address"],
    );
    let c_ua = String::from_utf8_lossy(&out.stdout).trim().to_string();
    assert_eq!(receivers(&m, &c_ua), (true, false, false));
    let out = cli(
        &node.rpc,
        &c_path,
        "pc",
        &[
            "--regtest-orchard-only",
            "shield",
            "--pool",
            "sapling",
            "--yes",
        ],
    );
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("Orchard only"));

    // exchange_shield: a second reward into Orchard, repeat-safe by request id.
    let m_mining2 = m.new_receive_address().unwrap().address;
    mine(&rpc, 1, &m_mining2);
    mine(&rpc, 100, ELSEWHERE);
    m.sync().unwrap();
    let reward2 = m.balance().unwrap().coinbase_shield_only;
    let r = m.exchange_shield("shield-1", None).unwrap();
    assert!(r.shield && r.payments.is_empty());
    assert_eq!(
        m.exchange_shield("shield-1", None).unwrap().txid,
        r.txid,
        "the same request id, the same transaction"
    );
    let pay = zecnero_wallet::Payment {
        to: a_ua.clone(),
        amount: 1_000_000,
        memo: None,
    };
    assert!(matches!(
        m.exchange_send("shield-1", &[pay]),
        Err(WalletError::Refused(_))
    ));
    mine(&rpc, 1, ELSEWHERE);
    assert_eq!(pools_of(&rpc, &r.txid), (0x0252_4D5A, false, true));
    m_o += reward2 - r.fee;
    assert_eq!(m.balance().unwrap().orchard_spendable, m_o);

    // Conservation: M's two rewards are M's and A's Orchard balances plus the fees.
    let total = m.balance().unwrap().total + a.balance().unwrap().total;
    assert_eq!(total + s.fee + p.fee + r.fee, reward + reward2);
}
