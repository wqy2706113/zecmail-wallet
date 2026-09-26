//! Node modes against zecnero-gateway (the public node's software) in front of a Regtest
//! zecnerod with the Mainnet coinbase rule on. One wallet mines, shields and sends through
//! the gateway as its public node, then reads the same balances as a custom URL and from
//! its own node directly. An unreachable public node and a rate-limited one give clear
//! errors in bounded time.
//!
//! Run:
//! `ZECNERO_GATEWAY_BIN=../zecnero-gateway/target/release/zecnero-gateway cargo test --release --test regtest_node_modes -- --ignored --nocapture`

mod common;
use common::{free_port, mine, start_node, Node};

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{parse_zmr, Network, NodeMode, RpcConfig, Wallet, WalletError};

struct Gateway {
    child: Child,
    url: String,
    log: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_gateway(node: &Node, rate_burst: f64, rate_per_sec: f64, max_batch: u32) -> Gateway {
    let bin = std::env::var_os("ZECNERO_GATEWAY_BIN")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../zecnero-gateway/target/release/zecnero-gateway"));
    assert!(bin.exists(), "zecnero-gateway not found at {}", bin.display());
    let dir = tempfile::tempdir().unwrap();
    let port = free_port();
    let cfg = format!(
        "listen = \"127.0.0.1:{port}\"\nnode_url = \"{}\"\ncookie_path = \"{}\"\nexpected_genesis = \"{}\"\nrate_burst = {rate_burst:.1}\nrate_per_sec = {rate_per_sec:.1}\nmax_batch = {max_batch}\n",
        node.rpc.url,
        node.rpc.cookie_path.as_ref().unwrap().display(),
        zecnero_wallet::params::REGTEST_GENESIS_HASH,
    );
    let path = dir.path().join("gateway.toml");
    std::fs::File::create(&path).unwrap().write_all(cfg.as_bytes()).unwrap();
    let log = dir.path().join("gateway.log");
    let f = std::fs::File::create(&log).unwrap();
    let child = Command::new(bin)
        .arg("--config")
        .arg(&path)
        .stdout(Stdio::from(f.try_clone().unwrap()))
        .stderr(Stdio::from(f))
        .spawn()
        .unwrap();
    let gw = Gateway { child, url: format!("http://127.0.0.1:{port}"), log, _dir: dir };
    let t = Instant::now();
    while ureq::get(&format!("{}/health", gw.url)).call().is_err() {
        assert!(t.elapsed() < Duration::from_secs(60), "gateway did not start: {}", std::fs::read_to_string(&gw.log).unwrap_or_default());
        std::thread::sleep(Duration::from_millis(200));
    }
    gw
}

/// The gateway caches tip-dependent answers for 2 s.
fn after_cache() {
    std::thread::sleep(Duration::from_millis(2500));
}

fn public(url: &str) -> RpcConfig {
    // RpcConfig::public() with the local gateway's URL instead of node.zecnero.org.
    RpcConfig { url: url.into(), cookie_path: None, timeout_secs: 30, mode: NodeMode::Public }
}

#[test]
#[ignore = "needs zecnerod, zecnero-gateway and the Sapling params"]
fn public_custom_and_own_node_agree() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node(false);
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let gw = start_gateway(&node, 1000.0, 1000.0, 50);
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";

    // Created in public mode: its birthday comes from the gateway.
    let (mut m, seed) = Wallet::create(&dir.path().join("m.wallet"), "pm", Network::Regtest, public(&gw.url)).unwrap();
    let (mut a, _) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let m_t = m.receive_address().unwrap().address;
    let a_z = a.sapling_address().unwrap().address;
    mine(&rpc, 1, &m_t);
    mine(&rpc, 100, elsewhere);

    let st = m.node_status();
    println!("public node status: {st:?}");
    assert_eq!(st.mode, NodeMode::Public);
    assert!(st.reachable && st.network_matches && st.synced, "{st:?}");
    assert!(st.health.is_some(), "/health read from the gateway");
    assert_eq!(st.peers, st.health.as_ref().unwrap().peers);

    after_cache();
    let t0 = Instant::now();
    let bm = m.balance().unwrap();
    println!("M through the gateway ({:?}): {bm:?}", t0.elapsed());
    let reward = bm.coinbase_shield_only;
    assert!(reward > 0);
    assert!(m.sync_state().caught_up);

    // Shield and send through the gateway.
    let s = m.preview_shield().unwrap();
    let st = m.confirm_send(&s).unwrap();
    println!("shield via gateway: {}", st.txid);
    mine(&rpc, 1, elsewhere);
    // Right after the block the gateway may still report the old tip: the shield stays
    // pending (never lost from the total) until the wallet has scanned its block.
    let b = m.balance().unwrap();
    assert!(b.shielded_spendable == s.amount || b.shielded_pending == s.amount, "{b:?}");
    after_cache();
    assert_eq!(m.balance().unwrap().shielded_spendable, s.amount);
    let amt = parse_zmr("1.25").unwrap();
    let p = m.preview_send_shielded(&a_z, amt, Some("via the public node")).unwrap();
    let sent = m.confirm_send(&p).unwrap();
    mine(&rpc, 1, elsewhere);
    after_cache();
    let ba = a.balance().unwrap();
    assert_eq!(ba.shielded_spendable, amt);
    let ha = a.history(10).unwrap();
    assert_eq!(ha.iter().find(|h| h.txid == sent.txid).unwrap().memos, vec!["via the public node".to_string()]);
    let bm = m.balance().unwrap();
    let hm = m.history(10).unwrap();
    let e = hm.iter().find(|h| h.txid == sent.txid).unwrap();
    assert_eq!((e.net, e.fee, e.counterparties.clone()), (-((amt + p.fee) as i64), Some(p.fee), vec![a_z.clone()]));
    println!("M public: {bm:?}");

    // The same wallet as a custom URL and from its own node: identical.
    m.set_rpc_config(RpcConfig::custom(&gw.url).unwrap()).unwrap();
    let bc = m.balance().unwrap();
    assert_eq!(bc, bm);
    assert_eq!(m.node_status().mode, NodeMode::Custom);
    m.set_rpc_config(node.rpc.clone()).unwrap();
    let bo = m.balance().unwrap();
    assert_eq!(bo, bm);
    assert_eq!(m.local_history(10), m.history(10).unwrap());
    println!("custom and own node agree: {bo:?}");

    // A full restore through the public node (every block from 1 over the gateway).
    let t0 = Instant::now();
    let mut r = Wallet::restore_with_birthday(&dir.path().join("r.wallet"), "pr", seed.phrase(), Network::Regtest, public(&gw.url), 1).unwrap();
    let br = r.balance().unwrap();
    println!("restore via gateway from block 1 ({:?}): {br:?}", t0.elapsed());
    assert_eq!(br.total, bm.total);
    assert_eq!(br.shielded_spendable, bm.shielded_spendable);

    // Nothing the wallet sent was refused by the gateway's allowlist or parameter checks.
    let log = std::fs::read_to_string(&gw.log).unwrap();
    let bad: Vec<&str> = log.lines().filter(|l| l.contains("POST") && !l.contains(" 200 ")).collect();
    println!("gateway requests: {}, not 200: {}", log.lines().filter(|l| l.contains("POST")).count(), bad.len());
    assert!(bad.is_empty(), "gateway refused: {bad:#?}");
    for method in ["getaddresstxids", "getblock", "getrawtransaction", "sendrawtransaction", "z_gettreestate"] {
        assert!(log.contains(method), "{method} went through the gateway");
    }
    assert!(!log.contains("getpeerinfo") && !log.contains("getblockcount"));
}

#[test]
#[ignore = "needs zecnerod and zecnero-gateway"]
fn public_node_unreachable_and_rate_limited() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let dir = tempfile::tempdir().unwrap();

    // Nothing listens: retried with backoff (1+2+4+8 s), then a plain error.
    let closed = format!("http://127.0.0.1:{}", free_port());
    let (mut w, _) = Wallet::create(&dir.path().join("u.wallet"), "pu", Network::Regtest, public(&closed)).unwrap();
    let t0 = Instant::now();
    let e = w.sync().unwrap_err();
    println!("unreachable after {:?}: {e}", t0.elapsed());
    assert!(matches!(e, WalletError::NodeUnreachable(_)), "{e:?}");
    assert!(e.to_string().contains("gave up after 5 tries"), "{e}");
    assert!(t0.elapsed() >= Duration::from_secs(15) && t0.elapsed() < Duration::from_secs(40));
    let st = w.node_status();
    assert!(!st.reachable && st.error.is_some());
    assert!(matches!(w.preview_send("nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND", 100_000), Err(WalletError::NodeUnreachable(_))));

    // A node that answers every request with 429: backoff honouring Retry-After, then a
    // plain "busy" error.
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_url = format!("http://{}", busy.local_addr().unwrap());
    std::thread::spawn(move || {
        for s in busy.incoming().flatten() {
            let mut s = s;
            let mut buf = [0u8; 65536];
            let _ = std::io::Read::read(&mut s, &mut buf);
            let body = r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32005,"message":"rate limited"}}"#;
            let _ = write!(s, "HTTP/1.1 429 Too Many Requests\r\nretry-after: 1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        }
    });
    w.set_rpc_config(public(&busy_url)).unwrap();
    let t0 = Instant::now();
    let e = w.sync().unwrap_err();
    println!("rate-limited after {:?}: {e}", t0.elapsed());
    assert!(matches!(e, WalletError::NodeBusy(_)), "{e:?}");
    assert!(e.to_string().contains("rate-limiting") && e.to_string().contains("gave up after 5 tries"), "{e}");
    assert!(t0.elapsed() >= Duration::from_secs(4) && t0.elapsed() < Duration::from_secs(20));
    assert!(w.node_status().rate_limited);

    // A real gateway with a tight limit (10 calls burst, 5 per second, batches of at most 10,
    // smaller than the wallet's): the wallet falls back to single calls, waits out the 429s
    // and gets there.
    let node = start_node(false);
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let gw = start_gateway(&node, 10.0, 5.0, 10);
    let (mut t, _) = Wallet::create(&dir.path().join("t.wallet"), "pt", Network::Regtest, public(&gw.url)).unwrap();
    let addr = t.receive_address().unwrap().address;
    mine(&rpc, 30, &addr);
    after_cache();
    let t0 = Instant::now();
    let b = t.balance().unwrap();
    println!("tight gateway: synced 30 blocks in {:?}: {b:?}", t0.elapsed());
    assert_eq!(b.immature, 30 * 625_000_000);
    let log = std::fs::read_to_string(&gw.log).unwrap();
    let refused = log.lines().filter(|l| l.contains(" 429 ")).count();
    let batch_refused = log.lines().filter(|l| l.contains(" 400 ")).count();
    println!("tight gateway: {refused} answers 429, {batch_refused} batches refused (400)");
    assert!(refused > 0, "the limit was actually hit");

    // Pointed at a node far behind it (a fresh one at block 0), the wallet keeps what it
    // has and says the node is not synced; it neither rewinds nor shows a lower balance.
    let fresh = start_node(false);
    t.set_rpc_config(fresh.rpc.clone()).unwrap();
    let e = t.sync().unwrap_err();
    println!("behind node: {e}");
    assert!(matches!(e, WalletError::NotSynced(_)), "{e:?}");
    assert_eq!(t.local_balance(), b);
    assert_eq!(t.sync_state().scanned_height, Some(30));
    assert!(matches!(t.check_send_gate(), Err(WalletError::NotSynced(_))));
    // Back on a node that has the chain (directly: the choked gateway above may still
    // answer "busy" for a while, which is tested already).
    t.set_rpc_config(node.rpc.clone()).unwrap();
    assert_eq!(t.balance().unwrap(), b);
}
