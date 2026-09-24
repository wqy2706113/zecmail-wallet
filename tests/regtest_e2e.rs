//! End-to-end test against a real Regtest zecnerod.
//!
//! Run: `ZECNEROD_BIN=../zecnerod/target/release/zecnerod cargo test --release --test regtest_e2e -- --ignored --nocapture`
//! (defaults to ../zecnerod/target/release/zecnerod). The node is local, ephemeral, has no
//! peers, and listens on 127.0.0.1 only.

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{format_zmr, parse_zmr, Network, RpcConfig, Wallet, WalletError};

struct Node {
    child: Child,
    rpc: RpcConfig,
    _dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn start_node() -> Node {
    let bin = std::env::var_os("ZECNEROD_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../zecnerod/target/release/zecnerod"));
    assert!(bin.exists(), "zecnerod not found at {}", bin.display());
    let dir = tempfile::tempdir().unwrap();
    let (p2p, rpcp) = (free_port(), free_port());
    let d = dir.path().display();
    let cfg = format!(
        r#"
[network]
network = "Regtest"
listen_addr = "127.0.0.1:{p2p}"
initial_mainnet_peers = []
initial_testnet_peers = []
cache_dir = false

[network.testnet_parameters]
should_allow_unshielded_coinbase_spends = true

[rpc]
listen_addr = "127.0.0.1:{rpcp}"
enable_cookie_auth = true
cookie_dir = "{d}"

[state]
ephemeral = true
cache_dir = "{d}/state"

[mining]
internal_miner = false

[tracing]
filter = "warn"
"#
    );
    let cfg_path = dir.path().join("zecnerod.toml");
    std::fs::File::create(&cfg_path).unwrap().write_all(cfg.as_bytes()).unwrap();
    let log = std::fs::File::create(dir.path().join("node.log")).unwrap();
    let child = Command::new(bin)
        .arg("-c")
        .arg(&cfg_path)
        .arg("start")
        .env_remove("ZWALLET_TEST_FAST_KDF")
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let rpc = RpcConfig {
        url: format!("http://127.0.0.1:{rpcp}"),
        cookie_path: Some(dir.path().join(".cookie")),
        timeout_secs: 120,
    };
    let node = Node { child, rpc, _dir: dir };
    let t = Instant::now();
    loop {
        if let Ok(r) = Rpc::new(node.rpc.clone()) {
            if r.blockchain_info().is_ok() {
                break;
            }
        }
        if t.elapsed() > Duration::from_secs(90) {
            let log = std::fs::read_to_string(node._dir.path().join("node.log")).unwrap_or_default();
            panic!("node did not start:\n{}", &log[log.len().saturating_sub(4000)..]);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    node
}

fn mine(rpc: &Rpc, n: u32, to: &str) {
    let before = rpc.block_count().unwrap();
    rpc.call("generatetoaddress", json!([n, to])).unwrap();
    let t = Instant::now();
    while rpc.block_count().unwrap() < before + n {
        assert!(t.elapsed() < Duration::from_secs(300));
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "needs a zecnerod binary; see module docs"]
fn regtest_mine_mature_send_confirm_sweep() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node();
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    // A throwaway address for blocks that should pay nobody in these wallets
    // (zecnero-keygen public test vector, secret = 0xc0ffee11).
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";

    let (mut a, seed_a) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    a.set_regtest_coinbase_spendable(true).unwrap();
    let (mut b, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut c, _) = Wallet::create(&dir.path().join("c.wallet"), "pc", Network::Regtest, node.rpc.clone()).unwrap();
    let a0 = a.receive_address().unwrap().address;
    let b0 = b.receive_address().unwrap().address;
    let c0 = c.receive_address().unwrap().address;

    let st = a.node_status();
    println!("node status: {st:?}");
    assert!(st.reachable && st.network_matches);

    // Mine one block to A and one to C, then check immaturity.
    mine(&rpc, 1, &a0);
    mine(&rpc, 1, &c0);
    let ba = a.balance().unwrap();
    println!("A after 1 block: {ba:?}");
    assert!(ba.immature > 0);
    assert_eq!(ba.spendable, 0);
    let reward = ba.immature;
    assert!(matches!(a.preview_send(&b0, 100_000_000), Err(WalletError::InsufficientFunds { .. })));

    // Mature: 100 more blocks elsewhere.
    mine(&rpc, 100, elsewhere);
    let ba = a.balance().unwrap();
    println!("A after maturing: {ba:?}  (reward {} ZMR)", format_zmr(reward));
    assert_eq!(ba.spendable, reward);
    assert_eq!(ba.immature, 0);
    // C did not declare transparent coinbase spends: its mature coinbase is shield-only.
    let bc = c.balance().unwrap();
    println!("C (coinbase not transparently spendable): {bc:?}");
    assert_eq!(bc.coinbase_shield_only, reward);
    assert_eq!(bc.spendable, 0);

    // Refusals.
    assert!(matches!(a.preview_send("ntestsapling1qqqq", 1000), Err(WalletError::InvalidAddress(_)) | Err(WalletError::ShieldedNotSupported(_))));
    assert!(matches!(a.preview_send("N1Bm72r9hZ9WvgLEDJiM3gPKNH4Ku4n3BGR", 100_000), Err(WalletError::WrongNetwork { .. })));

    // Send 1.5 ZMR A -> B.
    let amount = parse_zmr("1.5").unwrap();
    let p = a.preview_send(&b0, amount).unwrap();
    println!("preview: {p:#?}");
    assert_eq!(p.fee, 10_000);
    assert_eq!(p.amount + p.fee + p.change, reward);
    let change_addr = p.change_address.clone().unwrap();
    assert!(a.addresses().iter().all(|x| x.address != change_addr), "change derived only on confirm");
    let sent = a.confirm_send(&p).unwrap();
    println!("sent txid {}", sent.txid);
    assert!(a.addresses().iter().any(|x| x.address == change_addr), "change address persisted");
    let mempool = rpc.raw_mempool().unwrap();
    assert!(mempool.contains(&sent.txid), "tx in mempool");
    let raw = rpc.raw_transaction_verbose(&sent.txid).unwrap();
    assert_eq!(raw["version"], json!(5));
    // A pending: inputs locked, change pending.
    let ba = a.balance().unwrap();
    assert_eq!((ba.spendable, ba.pending_incoming), (0, p.change));
    // The same preview cannot be confirmed twice.
    assert!(matches!(a.confirm_send(&p), Err(WalletError::PreviewStale(_))));

    // Confirm.
    mine(&rpc, 1, elsewhere);
    let ba = a.balance().unwrap();
    let bb = b.balance().unwrap();
    println!("after confirm: A {ba:?}\n               B {bb:?}");
    assert_eq!(ba.spendable, p.change);
    assert_eq!(ba.pending_incoming, 0);
    assert_eq!(bb.spendable, amount);
    let tx: Value = rpc.raw_transaction_verbose(&sent.txid).unwrap();
    assert!(tx["height"].as_i64().unwrap() > 0);

    let ha = a.history(10).unwrap();
    println!("A history: {ha:#?}");
    let e = ha.iter().find(|h| h.txid == sent.txid).unwrap();
    assert_eq!(e.net, -((amount + p.fee) as i64));
    assert_eq!(e.fee, Some(p.fee));
    assert!(ha.iter().any(|h| h.is_coinbase));
    let hb = b.history(10).unwrap();
    assert_eq!(hb[0].net, amount as i64);

    // Sweep B -> A.
    let a1 = a.new_receive_address().unwrap().address;
    let s = b.preview_sweep(&a1).unwrap();
    assert_eq!((s.amount, s.fee, s.change, s.change_address.clone()), (amount - 10_000, 10_000, 0, None));
    let swept = b.confirm_send(&s).unwrap();
    mine(&rpc, 1, elsewhere);
    let bb = b.balance().unwrap();
    let ba = a.balance().unwrap();
    println!("after sweep ({}): A {ba:?}\n             B {bb:?}", swept.txid);
    assert_eq!(bb.total, 0);
    assert_eq!(ba.spendable, p.change + amount - 10_000);

    // Restore A from its seed: the gap-limit scan finds receive #1 and change #0.
    let mut r = Wallet::restore(&dir.path().join("r.wallet"), "pr", seed_a.phrase(), Network::Regtest, node.rpc.clone()).unwrap();
    r.set_regtest_coinbase_spendable(true).unwrap();
    let br = r.balance().unwrap();
    println!("restored A: {br:?}");
    assert_eq!(br.spendable, ba.spendable);

    // Imported WIF key: fund it and spend from it.
    let imported = a.import_wif("cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA", Some("vector".into())).unwrap();
    let p2 = a.preview_send(&imported.address, 50_000_000).unwrap();
    a.confirm_send(&p2).unwrap();
    mine(&rpc, 1, elsewhere);
    let before = a.balance().unwrap().spendable;
    assert_eq!(before, ba.spendable - p2.fee); // self-send: only the fee leaves
    // Spend nearly everything: needs every coin, including the imported key's.
    let p3 = a.preview_send(&b0, before - 15_000 - 20_000).unwrap();
    assert_eq!(p3.inputs, 3);
    assert_eq!(p3.fee, 15_000);
    a.confirm_send(&p3).unwrap();
    mine(&rpc, 1, elsewhere);
    println!("final A {:?} B {:?}", a.balance().unwrap(), b.balance().unwrap());
}
