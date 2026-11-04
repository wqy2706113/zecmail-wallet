//! The exchange JSON-RPC server (`zecnero-wallet serve`, API v4.2) against a Regtest zecnerod
//! with NU1 from block 1, driven like an exchange back end:
//!
//! - the CLI exports the hot wallet's incoming viewing key (`viewing-key --incoming`) and
//!   imports it as a watch-only deposit wallet (`import-viewing-key`);
//! - two pollers read `list_deposits` from the watch-only server: a final one (minconf 21,
//!   pages of 2) and a fast one (minconf 1) that follows `reorg` notices;
//! - a reorg (invalidateblock) under a deposit the fast poller has already seen, which the
//!   node drops and the paying wallet's next sync broadcasts again, and a `rescan` in the
//!   middle;
//! - at the end both pollers hold exactly the wallet's deposits, each once; the final poller
//!   never saw a reorg notice or a duplicate;
//! - withdrawals through the hot wallet's server: transparent refused, idempotent `send`,
//!   `tx_status` from pending to mined.
//!
//! Run: ZECNEROD_BIN=<zecnerod with NU1> cargo test --release --test regtest_exchange_rpc -- --ignored --nocapture

mod common;
use common::{free_port, mine, start_node_with};

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, RpcConfig, Wallet};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1_FROM_1: &str =
    "[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = 1\n";

/// NU1 from block 1, as on Mainnet.
fn activation() -> String {
    NU1_FROM_1.to_string()
}

fn cli(
    rpc: &RpcConfig,
    wallet: &Path,
    pass: &str,
    args: &[&str],
    env: &[(&str, &str)],
) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_zecnero-wallet"));
    c.args(["--network", "regtest", "--wallet"]).arg(wallet);
    c.args(["--node", "own", "--rpc-url", &rpc.url, "--cookie"])
        .arg(rpc.cookie_path.as_ref().unwrap());
    c.args(args)
        .env("ZWALLET_PASSPHRASE", pass)
        .env("ZWALLET_TEST_FAST_KDF", "1")
        .stdin(Stdio::null());
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    println!(
        "$ zecnero-wallet {} -> {}\n{}",
        args.join(" "),
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

struct Server {
    child: Child,
    url: String,
    token: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn serve(rpc: &RpcConfig, wallet: &Path, pass: &str) -> Server {
    let port = free_port();
    let token_file = wallet.with_extension("token");
    let mut c = Command::new(env!("CARGO_BIN_EXE_zecnero-wallet"));
    c.args(["--network", "regtest", "--wallet"]).arg(wallet);
    c.args(["--node", "own", "--rpc-url", &rpc.url, "--cookie"])
        .arg(rpc.cookie_path.as_ref().unwrap());
    c.args([
        "serve",
        "--listen",
        &format!("127.0.0.1:{port}"),
        "--sync-interval",
        "1",
        "--token-file",
    ])
    .arg(&token_file);
    c.env("ZWALLET_PASSPHRASE", pass)
        .env("ZWALLET_TEST_FAST_KDF", "1")
        .stdin(Stdio::null());
    let log = std::fs::File::create(wallet.with_extension("serve.log")).unwrap();
    let child = c
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    // Owned at once, so the server is killed and reaped on every path (Drop).
    let mut s = Server {
        child,
        url: format!("http://127.0.0.1:{port}/"),
        token: String::new(),
    };
    let t = Instant::now();
    while s.token.is_empty() {
        if let Ok(tok) = std::fs::read_to_string(&token_file) {
            s.token = tok.trim().to_string();
        }
        assert!(t.elapsed() < Duration::from_secs(60), "no token file");
        std::thread::sleep(Duration::from_millis(100));
    }
    while call_raw(&s, "getinfo", json!({})).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(60),
            "server did not start"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    s
}

fn call_raw(s: &Server, method: &str, params: Value) -> Result<Value, String> {
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let r = ureq::post(&s.url)
        .set("Authorization", &format!("Bearer {}", s.token))
        .timeout(Duration::from_secs(300))
        .send_json(body);
    let v: Value = match r {
        Ok(r) => r.into_json().map_err(|e| e.to_string())?,
        Err(ureq::Error::Status(code, r)) => {
            return Err(format!(
                "HTTP {code}: {}",
                r.into_string().unwrap_or_default()
            ))
        }
        Err(e) => return Err(e.to_string()),
    };
    match v.get("error") {
        Some(e) if !e.is_null() => Err(e.to_string()),
        _ => Ok(v["result"].clone()),
    }
}

fn call(s: &Server, method: &str, params: Value) -> Value {
    call_raw(s, method, params).unwrap_or_else(|e| panic!("{method}: {e}"))
}

/// Waits until the server's wallet has scanned the node's tip.
fn caught_up(s: &Server, rpc: &Rpc) {
    let t = Instant::now();
    loop {
        let tip = rpc.block_count().unwrap();
        let i = call(s, "getinfo", json!({}));
        if i["scanned_height"] == json!(tip) && i["node_tip"] == json!(tip) {
            return;
        }
        assert!(t.elapsed() < Duration::from_secs(300), "server stuck: {i}");
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// An exchange's deposit poller: credits by id, stores the cursor, follows reorg notices.
struct Poller {
    name: &'static str,
    minconf: u32,
    limit: u32,
    cursor: Option<String>,
    credited: BTreeMap<String, Value>,
    /// After a reorg notice: credited deposits above the rewind height, with their old
    /// heights, that must be listed again or count as reversed.
    recheck: BTreeMap<String, u32>,
    reorgs: u32,
    reversed: Vec<String>,
}

impl Poller {
    fn new(name: &'static str, minconf: u32, limit: u32) -> Poller {
        Poller {
            name,
            minconf,
            limit,
            cursor: None,
            credited: BTreeMap::new(),
            recheck: BTreeMap::new(),
            reorgs: 0,
            reversed: vec![],
        }
    }

    /// Polls until nothing more is eligible. Returns false if the server said "not synced"
    /// or "catching up" (try later).
    fn poll(&mut self, s: &Server) -> bool {
        let horizon;
        loop {
            let mut p = json!({"minconf": self.minconf, "limit": self.limit});
            if let Some(c) = &self.cursor {
                p["cursor"] = json!(c);
            }
            let page = match call_raw(s, "list_deposits", p) {
                Ok(v) => v,
                Err(e) if e.contains("NotSynced") => return false,
                Err(e) => panic!("{}: {e}", self.name),
            };
            if let Some(r) = page.get("reorg").filter(|r| !r.is_null()) {
                self.reorgs += 1;
                let rewind = r["rewind_cursor"].as_str().unwrap().to_string();
                let h: u32 = rewind.split(':').nth(1).unwrap().parse().unwrap();
                for (k, d) in &self.credited {
                    let dh = d["height"].as_u64().unwrap() as u32;
                    if dh > h {
                        self.recheck.insert(k.clone(), dh);
                    }
                }
                println!(
                    "{}: reorg below the cursor, rewinding to {h}; recheck {:?}",
                    self.name, self.recheck
                );
                self.cursor = Some(rewind);
                continue;
            }
            if page["catching_up"] == json!(true) {
                return false;
            }
            for d in page["deposits"].as_array().unwrap() {
                let id = d["id"].as_str().unwrap().to_string();
                if self.credited.contains_key(&id) {
                    // Listed again after a rewind: no second credit (the height may differ).
                    assert!(
                        self.recheck.remove(&id).is_some(),
                        "{}: duplicate {id} without a reorg",
                        self.name
                    );
                } else {
                    println!(
                        "{}: credit {id} {} zat to {} ({})",
                        self.name, d["value"], d["address"], d["label"]
                    );
                }
                self.credited.insert(id, d.clone());
            }
            self.cursor = page["next_cursor"].as_str().map(str::to_string);
            if page["more"] != json!(true) {
                horizon = page["horizon_height"].as_u64().unwrap() as u32;
                break;
            }
        }
        // Not listed again although the listing has passed their old height: reversed.
        for (id, h) in self.recheck.clone() {
            if h <= horizon {
                println!("{}: {id} reversed by the reorg", self.name);
                self.recheck.remove(&id);
                self.credited.remove(&id);
                self.reversed.push(id);
            }
        }
        true
    }

    fn poll_until(&mut self, s: &Server, rpc: &Rpc) {
        let t = Instant::now();
        loop {
            caught_up(s, rpc);
            if self.poll(s) {
                return;
            }
            assert!(
                t.elapsed() < Duration::from_secs(300),
                "{}: never ready",
                self.name
            );
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

#[test]
#[ignore = "needs a zecnerod binary with NU1, and the Sapling params"]
fn regtest_exchange_rpc_poll_rescan_reorg_and_withdrawals() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node_with(false, &activation(), Some(39500..39999));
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
    let (e, _) = Wallet::create(
        &d.join("e.wallet"),
        "pe",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let birthday = e.sync_state().birthday;
    drop(e);

    // The CLI: export the incoming viewing key, import it as a watch-only wallet.
    let out = cli(
        &node.rpc,
        &d.join("e.wallet"),
        "pe",
        &["viewing-key", "--incoming"],
        &[],
    );
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("WARNING") && stderr.contains("INCOMING"),
        "{stderr}"
    );
    let uivk = String::from_utf8(out.stdout).unwrap().trim().to_string();
    assert!(uivk.starts_with("nuivkregtest1"), "{uivk}");
    let out = cli(
        &node.rpc,
        &d.join("w.wallet"),
        "pw",
        &["import-viewing-key", "--birthday", &birthday.to_string()],
        &[("ZWALLET_VIEWING_KEY", &uivk)],
    );
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("WATCH-ONLY"));
    // The watch-only CLI refuses to spend.
    let out = cli(
        &node.rpc,
        &d.join("w.wallet"),
        "pw",
        &[
            "send",
            "--from-shielded",
            "--yes",
            "nregtestsapling1qqqq",
            "1",
        ],
        &[],
    );
    assert!(!out.status.success());
    let out = cli(
        &node.rpc,
        &d.join("w.wallet"),
        "pw",
        &["shield", "--yes"],
        &[],
    );
    assert!(!out.status.success() && String::from_utf8_lossy(&out.stderr).contains("watch-only"));

    let ws = serve(&node.rpc, &d.join("w.wallet"), "pw");
    let info = call(&ws, "getinfo", json!({}));
    println!("deposit server: {info}");
    assert_eq!(
        (info["watch_only"].clone(), info["view"].clone()),
        (json!(true), json!("incoming"))
    );
    // No token: 401.
    let r = ureq::post(&ws.url).send_json(json!({"jsonrpc": "2.0", "id": 1, "method": "getinfo"}));
    assert!(matches!(r, Err(ureq::Error::Status(401, _))));

    let mut addr = vec![];
    for (kind, label) in [("sapling", "c-1"), ("unified", "c-2"), ("sapling", "c-3")] {
        let a = call(
            &ws,
            "new_deposit_address",
            json!({"kind": kind, "label": label}),
        );
        addr.push(a["address"].as_str().unwrap().to_string());
    }
    println!("deposit addresses: {addr:?}");

    // Funds for the payer.
    let mt = m.receive_address().unwrap().address;
    mine(&rpc, 2, &mt);
    mine(&rpc, 100, ELSEWHERE);
    m.sync().unwrap();
    let s = m.preview_shield().unwrap();
    m.confirm_send(&s).unwrap();
    mine(&rpc, 1, ELSEWHERE);

    let mut fin = Poller::new("final", 21, 2);
    let mut fast = Poller::new("fast", 1, 2);
    let pay = |m: &mut Wallet, to: &str, amount: u64, memo: Option<&str>| -> String {
        m.sync().unwrap();
        let p = m.preview_send_shielded(to, amount, memo).unwrap();
        m.confirm_send(&p).unwrap().txid
    };

    // D1 to c-1; the fast poller credits it at 1 confirmation.
    let t1 = pay(&mut m, &addr[0], 11_000_000, Some("first"));
    let t1_sent = Instant::now();
    mine(&rpc, 1, ELSEWHERE);
    let h1 = rpc.block_count().unwrap();
    fast.poll_until(&ws, &rpc);
    fin.poll_until(&ws, &rpc);
    assert_eq!(fast.credited.len(), 1);
    assert!(fin.credited.is_empty(), "not final yet");

    // Reorg: invalidate D1's block once zecnerod keeps D1 nowhere else, as when a reorg comes
    // blocks later. Its mempool has seen D1 mined (asking for the mempool makes it look at the
    // tip), and so has its sendrawtransaction queue, which once per block interval (75 s) sends
    // again what is neither in the mempool nor mined (two intervals after D1 was sent). After
    // the reorg the node verifies again only what its mempool held, so D1 stays out of it until
    // the paying wallet's next sync broadcasts it again; the replacement chain then mines it.
    let t0 = Instant::now();
    while rpc.raw_mempool().unwrap().contains(&t1) {
        assert!(t0.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(160).saturating_sub(t1_sent.elapsed()));
    let t0 = Instant::now();
    let hash = rpc.call("getblockhash", json!([h1])).unwrap();
    rpc.call("invalidateblock", json!([hash])).unwrap();
    while rpc.block_count().unwrap() >= h1 {
        assert!(t0.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(200));
    }
    let mempool = rpc.raw_mempool().unwrap();
    println!("after invalidating {h1}: mempool {mempool:?}");
    assert!(!mempool.contains(&t1), "the node put D1 back by itself");
    m.sync().unwrap();
    let t0 = Instant::now();
    while !rpc.raw_mempool().unwrap().contains(&t1) {
        assert!(
            t0.elapsed() < Duration::from_secs(60),
            "the wallet did not broadcast D1 again"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    mine(&rpc, 2, ELSEWHERE);
    fast.poll_until(&ws, &rpc);
    assert!(fast.reorgs >= 1, "the fast poller saw the reorg");
    assert!(fast.credited.values().any(|v| v["txid"] == json!(t1)));

    // D2 to the unified address (Orchard), D3 to c-3, in separate blocks; D4 to c-1 again.
    m.sync().unwrap();
    let t2 = pay(&mut m, &addr[1], 22_000_000, Some("second"));
    mine(&rpc, 1, ELSEWHERE);
    let t3 = pay(&mut m, &addr[2], 33_000_000, None);
    mine(&rpc, 1, ELSEWHERE);
    fast.poll_until(&ws, &rpc);
    fin.poll_until(&ws, &rpc);

    // A rescan in the middle: no duplicates, nothing skipped.
    let r = call(&ws, "rescan", json!({}));
    println!("rescan: {r}");
    let t4 = pay(&mut m, &addr[0], 44_000_000, Some("fourth"));
    mine(&rpc, 1, ELSEWHERE);
    for _ in 0..3 {
        fin.poll(&ws);
        fast.poll(&ws);
    }
    // Finality for everything.
    mine(&rpc, 25, ELSEWHERE);
    fin.poll_until(&ws, &rpc);
    fast.poll_until(&ws, &rpc);

    let mut expected: Vec<&String> = vec![&t1, &t2, &t3, &t4];
    expected.sort();
    for p in [&fin, &fast] {
        let mut got: Vec<&str> = p
            .credited
            .values()
            .map(|v| v["txid"].as_str().unwrap())
            .collect();
        got.sort();
        assert_eq!(
            got,
            expected.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
            "{}",
            p.name
        );
    }
    assert_eq!(
        (fin.reorgs, fin.reversed.len()),
        (0, 0),
        "the final poller never sees a reorg"
    );
    assert!(fast.recheck.is_empty() && fast.reversed.is_empty());
    let total: u64 = fin
        .credited
        .values()
        .map(|v| v["value"].as_u64().unwrap())
        .sum();
    let r = call(&ws, "received_by_address", json!({"address": addr[0]}));
    println!("c-1: {r}");
    assert_eq!(r["label"], json!("c-1"));
    assert_eq!(r["received"].as_u64().unwrap(), 44_000_000 + 11_000_000);
    let bal = call(&ws, "balance", json!({}));
    assert_eq!(
        (
            bal["total"].as_u64().unwrap(),
            bal["spends_visible"].clone()
        ),
        (total, json!(false))
    );
    let byaddr: Vec<(String, String)> = fin
        .credited
        .values()
        .map(|v| {
            (
                v["txid"].as_str().unwrap().to_string(),
                v["label"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        byaddr.contains(&(t2.clone(), "c-2".into()))
            && byaddr.contains(&(t3.clone(), "c-3".into()))
            && byaddr.contains(&(t4.clone(), "c-1".into()))
    );
    assert!(fin
        .credited
        .values()
        .any(|v| v["txid"] == json!(t2) && v["pool"] == json!("orchard")));
    drop(ws);

    // Withdrawals through the hot wallet's server.
    let hs = serve(&node.rpc, &d.join("e.wallet"), "pe");
    caught_up(&hs, &rpc);
    let (c, _) = Wallet::create(
        &d.join("c.wallet"),
        "pc",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let c_z = c.sapling_address().unwrap().address;
    let v = call(&hs, "validate_address", json!({"address": ELSEWHERE}));
    assert_eq!(
        (v["kind"].clone(), v["can_withdraw_to"].clone()),
        (json!("transparent"), json!(false))
    );
    let err = call_raw(
        &hs,
        "send",
        json!({"request_id": "w-t", "payments": [{"address": ELSEWHERE, "amount": 1_000_000}]}),
    )
    .unwrap_err();
    println!("transparent withdrawal over RPC: {err}");
    assert!(err.contains("ShieldedOnly"), "{err}");
    let req = json!({"request_id": "w-1", "payments": [{"address": c_z, "amount": 5_000_000, "memo": "payout"}]});
    let s1 = call(&hs, "send", req.clone());
    let s2 = call(&hs, "send", req);
    println!("send: {s1}");
    assert_eq!(s1["txid"], s2["txid"]);
    assert!(s1.get("raw_hex").is_none());
    assert_eq!(s1["status"]["status"], json!("pending"));
    let txid = s1["txid"].as_str().unwrap().to_string();
    assert_eq!(rpc.raw_mempool().unwrap(), vec![txid.clone()]);
    mine(&rpc, 1, ELSEWHERE);
    caught_up(&hs, &rpc);
    let st = call(&hs, "tx_status", json!({"txid": txid}));
    assert_eq!(
        (
            st["status"].clone(),
            st["confirmations"].clone(),
            st["request_id"].clone()
        ),
        (json!("mined"), json!(1), json!("w-1"))
    );
    let b = call(&hs, "balance", json!({"minconf": 1}));
    println!("hot balance: {b}");
    assert!(b["spendable_now"].as_u64().is_some() && b["spends_visible"] == json!(true));
    let _ = std::io::stdout().flush();
}
