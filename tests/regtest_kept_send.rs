//! A send whose broadcast fails but is kept (a busy or unreachable node) goes out again with the
//! next sync, so the CLI says so and never says to try again: a second send would spend other
//! notes, and both could be mined.
//!
//! On a Regtest zecnerod: coinbase shielded into Orchard; `send --from-shielded` through a proxy
//! that answers sendrawtransaction with HTTP 429 and forwards everything else; the CLI's error;
//! then `balance` straight to the node broadcasts the kept send, and it is mined once.
//!
//! Run: ZECNEROD_BIN=<zecnerod with NU1> cargo test --release --test regtest_kept_send -- --ignored --nocapture

mod common;
use common::{free_port_in, mine, start_node_with};

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Stdio};

use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{Network, RpcConfig, Wallet};

const ELSEWHERE: &str = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
const NU1_FROM_1: &str =
    "[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = 1\n";

fn cli(
    url: &str,
    rpc: &RpcConfig,
    wallet: &Path,
    pass: &str,
    args: &[&str],
) -> std::process::Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_zecnero-wallet"));
    c.args(["--network", "regtest", "--wallet"]).arg(wallet);
    c.args(["--node", "own", "--rpc-url", url, "--cookie"])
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

/// Forwards each request to `node` (one per connection), except sendrawtransaction, which gets
/// the 429 a rate-limiting public node gives. Returns the proxy's URL.
fn refusing_proxy(node: &str) -> String {
    let listener = TcpListener::bind(("127.0.0.1", free_port_in(28290..28300))).unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let node = node.to_string();
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let mut r = BufReader::new(s.try_clone().unwrap());
            let (mut len, mut auth) = (0, String::new());
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                let (k, v) = line.split_once(':').unwrap_or((&line, ""));
                match k.to_ascii_lowercase().as_str() {
                    "content-length" => len = v.trim().parse().unwrap(),
                    "authorization" => auth = v.trim().to_string(),
                    _ => {}
                }
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).unwrap();
            let body = String::from_utf8(body).unwrap();
            let (code, reply) = if body.contains("\"sendrawtransaction\"") {
                (429, r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32005,"message":"rate limited"}}"#.to_string())
            } else {
                match ureq::post(&node)
                    .set("authorization", &auth)
                    .set("content-type", "application/json")
                    .send_string(&body)
                {
                    Ok(a) => (a.status(), a.into_string().unwrap()),
                    Err(ureq::Error::Status(c, a)) => (c, a.into_string().unwrap()),
                    Err(e) => panic!("{e}"),
                }
            };
            let _ = write!(
                &s,
                "HTTP/1.1 {code} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                reply.len()
            );
        }
    });
    url
}

#[test]
#[ignore = "needs a zecnerod binary with NU1"]
fn a_kept_send_says_not_to_send_again() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let node = start_node_with(false, NU1_FROM_1, Some(28250..28290));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (mut c, _) = Wallet::create(
        &dir.path().join("c.wallet"),
        "pc",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut r, _) = Wallet::create(
        &dir.path().join("r.wallet"),
        "pr",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let to = r.unified_address().unwrap().address;

    // Orchard funds for C: a coinbase, mature, shielded.
    mine(&rpc, 1, &c.receive_address().unwrap().address);
    mine(&rpc, 100, ELSEWHERE);
    let s = c.preview_shield().unwrap();
    c.confirm_send(&s).unwrap();
    mine(&rpc, 1, ELSEWHERE);
    c.sync().unwrap();
    let c_path = c.path().to_path_buf();
    drop(c);

    // The node never sees the send, but the wallet keeps it. The error says so, without the
    // busy node's "try again".
    let proxy = refusing_proxy(&node.rpc.url);
    let out = cli(
        &proxy,
        &node.rpc,
        &c_path,
        "pc",
        &["send", &to, "1", "--from-shielded", "--yes"],
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(
        err.contains("saved as pending")
            && err.contains("next sync")
            && err.contains("Don't send it again"),
        "{err}"
    );
    assert!(!err.to_lowercase().contains("try again"), "{err}");
    assert!(rpc.raw_mempool().unwrap().is_empty());

    // The next sync, straight to the node, broadcasts it; mined, it pays once.
    assert!(cli(&node.rpc.url, &node.rpc, &c_path, "pc", &["balance"])
        .status
        .success());
    assert_eq!(rpc.raw_mempool().unwrap().len(), 1);
    mine(&rpc, 1, ELSEWHERE);
    r.sync().unwrap();
    assert_eq!(r.balance().unwrap().orchard_spendable, 100_000_000);
}
