//! Shared Regtest node harness for the end-to-end tests.
#![allow(dead_code)]

use std::io::Write;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::json;
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::RpcConfig;

pub struct Node {
    pub child: Child,
    pub rpc: RpcConfig,
    pub _dir: tempfile::TempDir,
}

impl Drop for Node {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn start_node(allow_unshielded_coinbase: bool) -> Node {
    start_node_with(allow_unshielded_coinbase, "", None)
}

/// A free port in `range`, for tests that keep to a port range.
pub fn free_port_in(range: std::ops::Range<u16>) -> u16 {
    let start = range.start + (std::process::id() % 97) as u16 * 7 % (range.end - range.start);
    (start..range.end).chain(range.clone()).find(|p| TcpListener::bind(("127.0.0.1", *p)).is_ok()).expect("a free port")
}

/// Like [`start_node`], with extra lines for `[network.testnet_parameters]` (e.g. Regtest's
/// `founder_address`) and optionally the P2P and RPC ports from `ports`.
pub fn start_node_with(allow_unshielded_coinbase: bool, extra_params: &str, ports: Option<std::ops::Range<u16>>) -> Node {
    let bin = std::env::var_os("ZECNEROD_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../zecnerod/target/release/zecnerod"));
    assert!(bin.exists(), "zecnerod not found at {}", bin.display());
    let dir = tempfile::tempdir().unwrap();
    let (p2p, rpcp) = match &ports {
        Some(r) => {
            let a = free_port_in(r.clone());
            let _hold = TcpListener::bind(("127.0.0.1", a)).unwrap();
            (a, free_port_in(r.clone()))
        }
        None => (free_port(), free_port()),
    };
    let d = dir.path().display();
    // zecnerod's Regtest default allows unshielded coinbase spends, so the Mainnet rule
    // has to be switched on explicitly.
    let extra = format!(
        "[network.testnet_parameters]\nshould_allow_unshielded_coinbase_spends = {allow_unshielded_coinbase}\n{extra_params}"
    );
    let cfg = format!(
        r#"
[network]
network = "Regtest"
listen_addr = "127.0.0.1:{p2p}"
initial_mainnet_peers = []
initial_testnet_peers = []
cache_dir = false

{extra}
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
        mode: zecnero_wallet::NodeMode::OwnNode,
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

pub fn mine(rpc: &Rpc, n: u32, to: &str) {
    let before = rpc.block_count().unwrap();
    rpc.call("generatetoaddress", json!([n, to])).unwrap();
    let t = Instant::now();
    while rpc.block_count().unwrap() < before + n {
        assert!(t.elapsed() < Duration::from_secs(300));
        std::thread::sleep(Duration::from_millis(200));
    }
}

