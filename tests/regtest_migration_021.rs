//! Migration of a wallet file written by the released zecnero-wallet 0.2.1 (file format v1)
//! to format v2, across NU1 on Regtest.
//!
//! The real 0.2.1 CLI (ZWALLET_021_BIN) creates a wallet before NU1, receives a coinbase,
//! shields it into Sapling and derives a second receive address. After NU1 this library opens
//! the file: it keeps a `.v1.bak` copy, writes format v2, keeps the seed, addresses and
//! transparent state, rescans and finds the Sapling note again, and then spends it into its own
//! Orchard receiver. 0.2.1 then refuses the v2 file instead of rewriting it without Orchard.
//!
//! Run: ZECNEROD_BIN=<zecnerod ws-a NU1> ZWALLET_021_BIN=<zecnero-wallet 0.2.1, commit 2fad8e8>
//!      cargo test --release --test regtest_migration_021 -- --ignored --nocapture

mod common;
use common::{mine, start_node_with};

use std::process::Command;

use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Wallet, WalletError};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1: u32 = 130;

fn old(node: &common::Node, wallet: &std::path::Path, args: &[&str]) -> String {
    let bin = std::env::var_os("ZWALLET_021_BIN").expect("ZWALLET_021_BIN");
    let o = Command::new(bin)
        .args(["--network", "regtest", "--wallet"])
        .arg(wallet)
        .args(["--rpc-url", &node.rpc.url, "--cookie"])
        .arg(node.rpc.cookie_path.as_ref().unwrap())
        .args(args)
        .env("ZWALLET_PASSPHRASE", "pw-021")
        .env("ZWALLET_TEST_FAST_KDF", "1")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr);
    assert!(o.status.success(), "0.2.1 {args:?}: {out}");
    out
}

fn format_version(p: &std::path::Path) -> u64 {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
    v["version"].as_u64().unwrap()
}

#[test]
#[ignore = "needs zecnerod with NU1, the 0.2.1 CLI and the Sapling params"]
fn regtest_migrates_a_021_wallet_file() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let extra = format!("[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = {NU1}\n");
    let node = start_node_with(false, &extra, Some(38000..38999));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("old.wallet");

    // 0.2.1, before NU1.
    old(&node, &path, &["new"]);
    let t0 = old(&node, &path, &["receive"]).trim().to_string();
    mine(&rpc, 1, &t0);
    mine(&rpc, 100, ELSEWHERE);
    let out = old(&node, &path, &["shield", "--yes"]);
    println!("0.2.1 shield: {}", out.trim());
    mine(&rpc, 1, ELSEWHERE);
    let t1 = old(&node, &path, &["receive", "--new"]).trim().to_string();
    let z = old(&node, &path, &["z-address"]).trim().to_string();
    let bal = old(&node, &path, &["balance"]);
    println!("0.2.1 balance:\n{bal}");
    let line = bal.lines().find(|l| l.starts_with("Shielded (Sapling):")).unwrap();
    let sapling_021 = zecnero_wallet::parse_zmr(line.split_whitespace().nth(2).unwrap()).unwrap();
    assert!(sapling_021 > 0);
    assert_eq!(format_version(&path), 1);

    // Past NU1: the new library opens and migrates the file.
    let tip = rpc.block_count().unwrap();
    mine(&rpc, NU1 + 1 - tip, ELSEWHERE);
    let mut w = Wallet::open(&path, "pw-021").unwrap();
    assert_eq!(format_version(&path), 2, "written as v2 at once");
    let bak = dir.path().join("old.wallet.v1.bak");
    assert_eq!(format_version(&bak), 1);
    let addrs: Vec<String> = w.addresses().into_iter().map(|a| a.address).collect();
    assert_eq!(addrs, vec![t0.clone(), t1.clone()], "addresses kept");
    assert_eq!(w.sapling_address().unwrap().address, z, "same seed, same Sapling address");
    let b = w.balance().unwrap();
    println!("migrated balance: {b:?}");
    assert_eq!((b.shielded_spendable, b.orchard_spendable, b.spendable, b.coinbase_shield_only), (sapling_021, 0, 0, 0));
    assert!(w.shielded_only(), "NU1 active");

    // Spend the migrated Sapling note into this wallet's own Orchard receiver.
    let ua = w.unified_address().unwrap().address;
    let p = w.preview_send_shielded(&ua, 100_000_000, None).unwrap();
    w.confirm_send(&p).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    let b2 = w.balance().unwrap();
    println!("after Sapling -> own Orchard: {b2:?}");
    assert_eq!((b2.shielded_spendable, b2.orchard_spendable), (sapling_021 - 100_000_000 - p.fee, 100_000_000));
    drop(w);

    // Reopening a v2 file does not migrate again; 0.2.1 refuses it.
    let mut w = Wallet::open(&path, "pw-021").unwrap();
    assert_eq!(w.balance().unwrap().total, b2.total);
    drop(w);
    let bin = std::env::var_os("ZWALLET_021_BIN").unwrap();
    let o = Command::new(bin)
        .args(["--network", "regtest", "--wallet"])
        .arg(&path)
        .arg("addresses")
        .env("ZWALLET_PASSPHRASE", "pw-021")
        .output()
        .unwrap();
    let msg = String::from_utf8_lossy(&o.stderr).to_string();
    println!("0.2.1 on the v2 file: {}", msg.trim());
    assert!(!o.status.success() && msg.contains("unsupported wallet file version 2"), "{msg}");
    assert!(matches!(Wallet::open(&dir.path().join("none"), "x"), Err(WalletError::FileNotFound(_)) | Err(WalletError::Io(_))));
}
