//! zecnero-multisig end to end on a Regtest zecnerod whose founder address is a 2-of-3 P2SH
//! made from three keys generated here. The founder stream pays it in every coinbase; once
//! mature, the CLI creates, signs (each key holder in a separate process, the key typed into
//! a terminal) and broadcasts two spends through zecnero-gateway (the public node's
//! software, allowing only the wallet's nine RPC methods): one to a transparent address and
//! one to a Sapling address. Recipients' balances are checked with the wallet library.
//!
//! Run:
//! `ZECNEROD_BIN=~/zecnero/releases/testnet-v0.1.1/zecnerod ZECNERO_GATEWAY_BIN=../zecnero-gateway/target/release/zecnero-gateway cargo test --release --test regtest_multisig -- --ignored --nocapture`
//! zecnero-keygen is taken from beside zecnerod unless ZECNERO_KEYGEN_BIN is set.

mod common;
use common::{free_port_in, mine, start_node_with, Node};

use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use zecnero_wallet::multisig::{self, Pst};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{parse_zmr, Network, Wallet};

const BIN: &str = env!("CARGO_BIN_EXE_zecnero-multisig");

struct Gateway {
    child: Child,
    url: String,
    _dir: tempfile::TempDir,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start_gateway(node: &Node) -> Gateway {
    let bin = std::env::var_os("ZECNERO_GATEWAY_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../zecnero-gateway/target/release/zecnero-gateway"));
    assert!(bin.exists(), "zecnero-gateway not found at {}", bin.display());
    let dir = tempfile::tempdir().unwrap();
    let port = free_port_in(38000..39000);
    let cfg = format!(
        "listen = \"127.0.0.1:{port}\"\nnode_url = \"{}\"\ncookie_path = \"{}\"\nexpected_genesis = \"{}\"\nrate_burst = 2000.0\nrate_per_sec = 1000.0\nmax_batch = 50\n",
        node.rpc.url,
        node.rpc.cookie_path.as_ref().unwrap().display(),
        zecnero_wallet::params::REGTEST_GENESIS_HASH,
    );
    let path = dir.path().join("gateway.toml");
    std::fs::write(&path, cfg).unwrap();
    let log = std::fs::File::create(dir.path().join("gateway.log")).unwrap();
    let child = Command::new(bin)
        .arg("--config")
        .arg(&path)
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    let gw = Gateway { child, url: format!("http://127.0.0.1:{port}"), _dir: dir };
    let t = Instant::now();
    while ureq::get(&format!("{}/health", gw.url)).call().is_err() {
        assert!(t.elapsed() < Duration::from_secs(60), "gateway did not start");
        std::thread::sleep(Duration::from_millis(200));
    }
    gw
}

/// Runs the CLI with no terminal.
fn run(args: &[&str]) -> (bool, String) {
    let o = Command::new(BIN).args(args).stdin(Stdio::null()).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    println!("$ zecnero-multisig {}\n{text}", args.join(" "));
    (o.status.success(), text)
}

/// Runs the CLI on a new pseudo-terminal (its controlling terminal), answering each prompt
/// in `answers` in turn when it appears. Returns success and everything it printed.
fn run_tty(args: &[&str], answers: &[(&str, &str)]) -> (bool, String) {
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty writes two file descriptors; null name/termios/winsize are allowed.
    let rc = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) };
    assert_eq!(rc, 0, "openpty");
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in 0..3 {
                libc::dup2(slave, fd);
            }
            if slave > 2 {
                libc::close(slave);
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // SAFETY: we own these descriptors.
    unsafe { libc::close(slave) };
    let mut m = unsafe { std::fs::File::from_raw_fd(master) };
    let mut out = String::new();
    let mut next = 0;
    let mut searched = 0;
    let mut buf = [0u8; 4096];
    loop {
        match m.read(&mut buf) {
            Ok(0) | Err(_) => break, // EIO once the child has exited
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
        }
        while next < answers.len() {
            if let Some(at) = out[searched..].find(answers[next].0) {
                searched += at + answers[next].0.len();
                m.write_all(format!("{}\n", answers[next].1).as_bytes()).unwrap();
                next += 1;
            } else {
                break;
            }
        }
    }
    let ok = child.wait().unwrap().success();
    println!("$ zecnero-multisig {} (terminal)\n{}", args.join(" "), out.replace('\r', ""));
    (ok, out.replace('\r', ""))
}

const KEY_PROMPT: &str = "Private key (WIF, input hidden): ";
const CONFIRM: &str = "Type 'yes' to confirm: ";

fn sign(file: &Path, wif: &str, out: Option<&Path>) -> (bool, String) {
    let f = file.to_str().unwrap();
    let mut args = vec!["sign", f, "--key-prompt"];
    if let Some(o) = out {
        args.extend(["--out", o.to_str().unwrap()]);
    }
    run_tty(&args, &[(KEY_PROMPT, wif), (CONFIRM, "yes")])
}

struct Key {
    wif: String,
    pubkey: String,
}

fn keygen() -> Key {
    let bin = std::env::var_os("ZECNERO_KEYGEN_BIN").map(PathBuf::from).unwrap_or_else(|| {
        let d = std::env::var_os("ZECNEROD_BIN").map(PathBuf::from).unwrap();
        d.parent().unwrap().join("zecnero-keygen")
    });
    let o = Command::new(&bin).args(["--network", "regtest", "--json"]).output().unwrap();
    assert!(o.status.success(), "zecnero-keygen at {}", bin.display());
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    let wif = v["wif"].as_str().unwrap().to_string();
    // The public key, as a key holder gets it: typed into `pubkey --key-prompt`.
    let (ok, text) = run_tty(&["--network", "regtest", "pubkey", "--key-prompt"], &[(KEY_PROMPT, &wif)]);
    assert!(ok);
    assert!(!text.contains(&wif), "the key must not be echoed");
    let pubkey = text.lines().map(str::trim).find(|l| l.len() == 66 && l.chars().all(|c| c.is_ascii_hexdigit())).unwrap().to_string();
    Key { wif, pubkey }
}

fn tip(rpc: &Rpc) -> u32 {
    rpc.block_count().unwrap()
}

/// The gateway caches tip-dependent answers for 2 s.
fn after_cache() {
    std::thread::sleep(Duration::from_millis(2500));
}

#[test]
#[ignore = "needs zecnerod, zecnero-keygen, zecnero-gateway and the Sapling params"]
fn multisig_founder_spend_transparent_and_sapling() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let keys: Vec<Key> = (0..4).map(|_| keygen()).collect();
    let pubs = format!("{},{},{}", keys[0].pubkey, keys[1].pubkey, keys[2].pubkey);
    let (ok, text) = run(&["--network", "regtest", "redeem-script", "--m", "2", "--pubkeys", &pubs]);
    assert!(ok);
    let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(name)).unwrap().split_whitespace().next().unwrap().to_string();
    let redeem = field("redeem script:");
    let founder = field("address:");
    assert!(founder.starts_with("n2"), "{founder}");

    let node = start_node_with(true, &format!("founder_address = \"{founder}\"\n"), Some(38000..39000));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let gw = start_gateway(&node);
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
    let (mut wb, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut wa, _) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let b_t = wb.receive_address().unwrap().address;
    let a_z = wa.sapling_address().unwrap().address;
    let node_args = ["--network", "regtest", "--node", "custom", "--node-url", gw.url.as_str()];
    let with_node = |extra: &[&str]| -> Vec<String> { node_args.iter().chain(extra).map(|s| s.to_string()).collect() };
    let run_node = |extra: &[&str]| {
        let a = with_node(extra);
        run(&a.iter().map(String::as_str).collect::<Vec<_>>())
    };

    // Every block pays the founder stream to our P2SH, inside the coinbase.
    mine(&rpc, 105, elsewhere);
    after_cache();
    let utxos = multisig::fetch_utxos(&rpc, Network::Regtest, &founder, tip(&rpc), true).unwrap();
    assert_eq!(utxos.len(), 105);
    assert!(utxos.iter().all(|u| u.coinbase));
    let stream = utxos[0].value;
    println!("founder stream per block: {} zats", stream);
    assert_eq!(utxos.iter().filter(|u| u.mature()).count(), 6, "heights 1-6 have 100+ confirmations at tip 105");

    let (ok, text) = run_node(&["balance", &founder]);
    assert!(ok);
    assert!(text.contains(&format!("Spendable: {} ZMR (6 outputs)", zecnero_wallet::format_zmr(6 * stream))), "{text}");
    assert!(text.contains(&format!("Immature:  {} ZMR (99 coinbase outputs", zecnero_wallet::format_zmr(99 * stream))));

    // ---------------------------------------------------------------- transparent
    let amount = parse_zmr("0.3").unwrap();
    let t_file = dir.path().join("spend.psbt");
    let tf = t_file.to_str().unwrap();
    // A wrong redeem script is refused before anything else.
    let wrong = format!("{},{},{}", keys[0].pubkey, keys[1].pubkey, keys[3].pubkey);
    let (ok, text) = run_node(&["create", "--from", &founder, "--pubkeys", &wrong, "--m", "2", "--to", &b_t, "--amount", "0.3", "--out", tf]);
    assert!(!ok && text.contains("no order of these 3 keys"), "{text}");
    // Keys in another order are put in the address's order.
    let shuffled = format!("{},{},{}", keys[2].pubkey, keys[0].pubkey, keys[1].pubkey);
    let (ok, text) = run_node(&["create", "--from", &founder, "--pubkeys", &shuffled, "--m", "2", "--to", &b_t, "--amount", "0.3", "--out", tf]);
    assert!(ok, "{text}");
    assert!(text.contains("2-of-3, redeem script matches the address"));
    std::fs::remove_file(&t_file).unwrap();
    let (ok, text) = run_node(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &b_t, "--amount", "0.3", "--out", tf]);
    assert!(ok, "{text}");
    for want in ["From:", "To:", "Amount:    0.30000000 ZMR", "Fee:", "Change:", "back to the multisig", "Inputs:    2 (2 coinbase)", "Txid:"] {
        assert!(text.contains(want), "review screen lacks {want}");
    }
    let pst = Pst::load(&t_file).unwrap();
    assert_eq!((pst.fee, pst.inputs.len()), (20_000, 2));
    let change = 2 * stream - amount - pst.fee;
    assert_eq!(pst.outputs[1].value, change);

    // Broadcast with no signature, then with one: refused.
    let (ok, text) = run_node(&["broadcast", tf]);
    assert!(!ok && text.contains("not enough signatures"), "{text}");
    let (ok, text) = sign(&t_file, &keys[0].wif, None);
    assert!(ok && text.contains("Signed."), "{text}");
    assert!(!text.contains(&keys[0].wif));
    let (ok, text) = run_node(&["broadcast", tf]);
    assert!(!ok && text.contains("not enough signatures: 0 of 2 inputs have the 2 required"), "{text}");
    // A fourth key, and key 1 again: refused, file unchanged.
    let before = std::fs::read(&t_file).unwrap();
    let (ok, text) = sign(&t_file, &keys[3].wif, None);
    assert!(!ok && text.contains("is not one of the multisig's 3 keys"), "{text}");
    let (ok, text) = sign(&t_file, &keys[0].wif, None);
    assert!(!ok && text.contains("has already signed"), "{text}");
    // Answering anything but "yes" does not sign.
    let (ok, text) = run_tty(&["sign", tf, "--key-prompt"], &[(KEY_PROMPT, &keys[1].wif), (CONFIRM, "no")]);
    assert!(!ok && text.contains("not signed"), "{text}");
    assert_eq!(std::fs::read(&t_file).unwrap(), before);
    // Without a terminal the key is never read.
    let (ok, text) = run(&["sign", tf, "--key-prompt"]);
    assert!(!ok && text.contains("no terminal"), "{text}");
    // Second key holder, separate process.
    let (ok, text) = sign(&t_file, &keys[1].wif, None);
    assert!(ok && text.contains("Enough signatures"), "{text}");
    let (ok, text) = run(&["inspect", tf]);
    assert!(ok && text.contains("Signatures: 2 of 2 inputs have the 2 required"), "{text}");
    let (ok, text) = run_node(&["broadcast", tf]);
    assert!(ok, "{text}");
    assert!(text.contains(&format!("txid {}", pst.txid)));
    mine(&rpc, 1, elsewhere);
    let v = rpc.raw_transaction_verbose(&pst.txid).unwrap();
    assert!(v["height"].as_u64().unwrap() > 0, "mined");
    let bb = wb.balance().unwrap();
    println!("B after the transparent spend: {bb:?}");
    assert_eq!(bb.spendable, amount);
    assert_eq!(bb.total, amount);
    let after = multisig::fetch_utxos(&rpc, Network::Regtest, &founder, tip(&rpc), true).unwrap();
    assert!(after.iter().any(|u| u.txid == pst.txid && u.value == change && !u.coinbase), "change back to the multisig");
    assert!(!after.iter().any(|u| pst.inputs.iter().any(|i| i.txid == u.txid && i.vout == u.vout)), "inputs spent");
    // Broadcasting it again is refused: its inputs are spent.
    after_cache();
    let (ok, text) = run_node(&["broadcast", tf]);
    assert!(!ok && text.contains("already spent"), "{text}");

    // ---------------------------------------------------------------- Sapling
    let z_amount = parse_zmr("0.25").unwrap();
    let z_file = dir.path().join("shield.psbt");
    let zf = z_file.to_str().unwrap();
    after_cache();
    let (ok, text) = run_node(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &a_z, "--amount", "0.25", "--out", zf]);
    assert!(ok, "{text}");
    assert!(text.contains("(sapling)"));
    let zp = Pst::load(&z_file).unwrap();
    // 2 inputs (4 actions) + change P2SH output, Sapling output padded to 2: 4 + 2 = 6 actions.
    assert_eq!((zp.inputs.len(), zp.fee), (2, 30_000));
    assert!(zp.sapling_ovk.is_some());
    // Key 1 and key 3 sign separate copies, which are combined.
    let a_copy = dir.path().join("a.psbt");
    let b_copy = dir.path().join("b.psbt");
    let c_copy = dir.path().join("c.psbt");
    let (ok, text) = sign(&z_file, &keys[2].wif, Some(&a_copy));
    assert!(ok, "{text}");
    let (ok, text) = sign(&z_file, &keys[0].wif, Some(&b_copy));
    assert!(ok, "{text}");
    assert_eq!(Pst::load(&z_file).unwrap(), zp, "--out leaves the original untouched");
    let (ok, text) = run_node(&["broadcast", a_copy.to_str().unwrap()]);
    assert!(!ok && text.contains("not enough signatures"), "{text}");
    let (ok, text) = run(&["combine", a_copy.to_str().unwrap(), b_copy.to_str().unwrap(), "--out", c_copy.to_str().unwrap()]);
    assert!(ok && text.contains("Signatures: 2 of 2 inputs"), "{text}");
    let (ok, text) = run_node(&["broadcast", c_copy.to_str().unwrap()]);
    assert!(ok, "{text}");
    mine(&rpc, 1, elsewhere);
    let v = rpc.raw_transaction_verbose(&zp.txid).unwrap();
    assert!(v["height"].as_u64().unwrap() > 0, "mined");
    let ba = wa.balance().unwrap();
    println!("A after the Sapling spend: {ba:?}");
    assert_eq!(ba.shielded_spendable, z_amount);
    assert_eq!(ba.total, z_amount);
    let hist = wa.history(5).unwrap();
    assert!(hist.iter().any(|h| h.txid == zp.txid && h.net == z_amount as i64));
    let (ok, text) = run_node(&["balance", &founder]);
    assert!(ok);
    println!("final founder balance:\n{}", text.lines().rev().take(3).collect::<Vec<_>>().join("\n"));
}
