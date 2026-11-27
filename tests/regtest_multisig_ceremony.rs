//! The founder key ceremony and spend, end to end, with throwaway keys on a local Regtest
//! zecnerod (nothing reaches a public network):
//!
//! 1. `keygen --dice` three times (the rolls of the shared test vectors), each in its own
//!    process with no network (`unshare -rn`: a new network namespace with no interfaces up);
//! 2. `verify-seed` of each seed: MATCH; a wrong key: MISMATCH; a bad checksum: refused;
//! 3. `redeem-script --out` the recovery kit, and Regtest's founder address set to the P2SH;
//! 4. two spends across NU1 (Regtest NU1 at block 160): before it, a transparent payment with
//!    change back to the P2SH, branch 0x01524D5A, expiry capped below NU1; after it, transparent
//!    destinations and change refused, a Sapling payment with Sapling change, branch
//!    0x02524D5A. Each: `create` online, `sign --seed-prompt` by two seeds, each in a separate
//!    network-less process (and `combine` offline), `broadcast` online, mined, branch id read
//!    back from the chain, balances exact.
//!
//! Run (a zecnerod with NU1, ws-a/consensus-v2 10734759f or later):
//! `ZECNEROD_BIN=<zecnerod> cargo test --release --test regtest_multisig_ceremony -- --ignored --nocapture`
//! Needs `unshare` (util-linux) and unprivileged user namespaces.

mod common;
use common::{mine, start_node_with};

use std::io::{Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use zcash_primitives::transaction::{Transaction, TxVersion};
use zcash_protocol::consensus::BranchId;
use zecnero_wallet::multisig::{self, Pst};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{parse_zmr, Network, Wallet};

const BIN: &str = env!("CARGO_BIN_EXE_zecnero-multisig");
const VECTORS: &str = include_str!("vectors/ceremony-vectors.json");
const CONFIRM: &str = "Type 'yes' to confirm: ";

/// The command, optionally inside a new user and network namespace with no network.
fn command(offline: bool, args: &[&str]) -> Command {
    if offline {
        let mut c = Command::new("unshare");
        c.args(["--user", "--map-root-user", "--net", "--", BIN]).args(args);
        c
    } else {
        let mut c = Command::new(BIN);
        c.args(args);
        c
    }
}

/// Runs the CLI with no terminal.
fn run(offline: bool, args: &[&str]) -> (bool, String) {
    let o = command(offline, args).stdin(Stdio::null()).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    println!("$ zecnero-multisig {}{}\n{text}", args.join(" "), if offline { " (no network)" } else { "" });
    (o.status.success(), text)
}

/// Runs the CLI like `run` (with the network) under GNU time, when installed, and prints its
/// wall time and peak resident memory: the acceptance numbers of `create` (the Orchard proof)
/// and of a review.
fn run_measured(args: &[&str]) -> (bool, String) {
    let time = std::path::Path::new("/usr/bin/time");
    if !time.exists() {
        return run(false, args);
    }
    let o = Command::new(time)
        .args(["-f", "MEASURE %e s, peak RSS %M KiB", BIN])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    println!("$ zecnero-multisig {}\n{text}", args.join(" "));
    (o.status.success(), text)
}

/// Runs the CLI on a new pseudo-terminal, answering each prompt in `answers` in turn.
fn run_tty(offline: bool, args: &[&str], answers: &[(&str, &str)]) -> (bool, String) {
    run_tty_with(offline, args, None, None, answers)
}

/// `run_tty`, plus: `typed_ahead` is typed on the terminal before the program starts, and
/// with `stdout` the program's standard output goes to that file instead of the terminal
/// (standard input and error stay on the terminal).
fn run_tty_with(
    offline: bool,
    args: &[&str],
    typed_ahead: Option<&str>,
    stdout: Option<&std::fs::File>,
    answers: &[(&str, &str)],
) -> (bool, String) {
    use std::os::fd::AsRawFd;
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty writes two file descriptors; null name/termios/winsize are allowed.
    let rc = unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()) };
    assert_eq!(rc, 0, "openpty");
    // SAFETY: we own this descriptor.
    let mut m = unsafe { std::fs::File::from_raw_fd(master) };
    if let Some(t) = typed_ahead {
        // Queued as terminal input before the program exists.
        m.write_all(t.as_bytes()).unwrap();
    }
    let out_fd = stdout.map(|f| f.as_raw_fd());
    let mut cmd = command(offline, args);
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 || libc::ioctl(slave, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in 0..3 {
                libc::dup2(slave, fd);
            }
            if let Some(o) = out_fd {
                libc::dup2(o, 1);
            }
            if slave > 2 {
                libc::close(slave);
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // SAFETY: we own this descriptor.
    unsafe { libc::close(slave) };
    // A prompt that is never answered (a check that should have refused, and did not) stops
    // the program after 5 minutes instead of hanging the test.
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pid = child.id() as libc::pid_t;
    let watch = done.clone();
    std::thread::spawn(move || {
        for _ in 0..600 {
            if watch.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        // SAFETY: kill(2) on our own child, which is not reaped before `done` is set.
        unsafe { libc::kill(pid, libc::SIGKILL) };
    });
    let (mut out, mut next, mut searched, mut buf) = (String::new(), 0, 0, [0u8; 4096]);
    loop {
        match m.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
        }
        while next < answers.len() {
            if let Some(at) = out[searched..].find(answers[next].0) {
                searched += at + answers[next].0.len();
                // rpassword prints the prompt before it turns echo off; a person types later.
                std::thread::sleep(std::time::Duration::from_millis(100));
                m.write_all(format!("{}\n", answers[next].1).as_bytes()).unwrap();
                next += 1;
            } else {
                break;
            }
        }
    }
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let ok = child.wait().unwrap().success();
    let out = out.replace('\r', "");
    println!("$ zecnero-multisig {} (terminal{})\n{out}", args.join(" "), if offline { ", no network" } else { "" });
    (ok, out)
}

fn field(text: &str, name: &str) -> String {
    text.lines().rev().find_map(|l| l.trim().strip_prefix(name)).unwrap_or_else(|| panic!("no {name}")).split_whitespace().next().unwrap().to_string()
}

/// Prompts and answers for typing a seed: word i as its first four letters when `short`.
fn seed_answers(words: &[String], short: bool) -> Vec<(String, String)> {
    words
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let typed = if short && w.len() > 4 { w[..4].to_uppercase() } else { w.clone() };
            (format!("Word {} of 24: ", i + 1), typed)
        })
        .collect()
}

fn refs(v: &[(String, String)]) -> Vec<(&str, &str)> {
    v.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect()
}

#[test]
#[ignore = "needs zecnerod and unshare"]
fn founder_ceremony_and_spend_offline_signers() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let cases: Vec<&Value> = v["cases"].as_array().unwrap().iter().take(3).collect();
    let dir = tempfile::tempdir().unwrap();

    // The sandbox really has no network: an online command fails in it.
    let (ok, text) = run(true, &["--network", "regtest", "--node", "custom", "--node-url", "http://127.0.0.1:9", "balance", "n2RY7SPTGa9K9YRQvZokbh3jUpAX9W8LNWc"]);
    assert!(!ok, "{text}");
    assert!(text.contains("Network is unreachable"), "{text}");
    // Its only interface is a loopback that is down.
    let o = Command::new("unshare").args(["--user", "--map-root-user", "--net", "--", "cat", "/proc/net/dev"]).output().unwrap();
    let ifaces: Vec<String> = String::from_utf8_lossy(&o.stdout).lines().skip(2).map(|l| l.split(':').next().unwrap().trim().to_string()).collect();
    assert_eq!(ifaces, ["lo"]);

    // ------------------------------------------------------------------ keygen --dice x3
    // Without a terminal the rolls are never read; argv has no place for them.
    let (ok, text) = run(true, &["--network", "regtest", "keygen", "--dice"]);
    assert!(!ok && text.contains("no terminal"), "{text}");
    // Too many rolls on one line: refused.
    let (ok, text) = run_tty(true, &["--network", "regtest", "keygen", "--dice"], &[("Rolls 0/99", &"1".repeat(100))]);
    assert!(!ok && text.contains("more than 99"), "{text}");

    let mut pubkeys = vec![];
    for (i, c) in cases.iter().enumerate() {
        let rolls: String = c["rolls"].as_str().unwrap().chars().filter(|ch| ch.is_ascii_digit()).collect();
        let (a, b) = rolls.split_at(40);
        let (b, d) = b.split_at(30);
        let rec = dir.path().join(format!("key{}.txt", i + 1));
        let mut args = vec!["--network", "regtest", "keygen", "--dice", "--out", rec.to_str().unwrap()];
        if i == 2 {
            args.push("--echo");
        }
        let (ok, text) = run_tty(
            true,
            &args,
            &[
                ("Rolls 0/99", "12x4"), // discarded, not counted
                ("Rolls 0/99", a),
                ("Rolls 40/99", b),
                ("Rolls 70/99", d),
                ("Press Enter", ""),
            ],
        );
        assert!(ok, "{text}");
        assert!(text.contains("not a die face 1-6; that line was discarded"));
        assert!(text.contains("Rolls 99/99: done."));
        let words: Vec<&str> = c["mnemonic"].as_str().unwrap().split(' ').collect();
        for (n, w) in words.iter().enumerate() {
            assert!(text.contains(&format!("{:>2}. {w}\n", n + 1)), "word {} not shown", n + 1);
        }
        if i < 2 {
            assert!(!text.contains(a), "hidden rolls must not be echoed");
        }
        let pk = field(&text, "Public key:");
        assert_eq!(pk, c["regtest"]["pubkey"].as_str().unwrap(), "the test vector");
        assert_eq!(field(&text, "Address:"), c["regtest"]["address"].as_str().unwrap());
        assert_eq!(field(&text, "Derivation path:"), "m/44'/1'/0'/0/0");
        let saved = std::fs::read_to_string(&rec).unwrap();
        assert!(saved.contains(&pk), "{saved}");
        assert!(!words.windows(2).any(|w| saved.contains(&w.join(" "))));
        pubkeys.push(pk);
    }

    // ------------------------------------------------------------------ verify-seed
    for (i, c) in cases.iter().enumerate() {
        let words: Vec<String> = c["mnemonic"].as_str().unwrap().split(' ').map(String::from).collect();
        let ans = seed_answers(&words, i == 1);
        let (ok, text) = run_tty(true, &["--network", "regtest", "verify-seed", "--expect-pubkey", &pubkeys[i]], &refs(&ans));
        assert!(ok && text.contains(&format!("MATCH: this seed is the key {}", pubkeys[i])), "{text}");
        assert!(!text.contains(&words[5]), "hidden words must not be echoed");
    }
    let w0: Vec<String> = cases[0]["mnemonic"].as_str().unwrap().split(' ').map(String::from).collect();
    let (ok, text) = run_tty(true, &["--network", "regtest", "verify-seed", "--expect-pubkey", &pubkeys[1]], &refs(&seed_answers(&w0, false)));
    assert!(!ok && text.contains("MISMATCH"), "{text}");
    // Two words swapped: a wrong word first (retyped), then a checksum failure.
    let mut swapped = w0.clone();
    swapped.swap(3, 4);
    let mut ans = seed_answers(&swapped, false);
    ans.insert(0, ("Word 1 of 24: ".into(), "notaword".into()));
    let (ok, text) = run_tty(true, &["--network", "regtest", "verify-seed"], &refs(&ans));
    assert!(text.contains("Not a BIP-39 word"), "{text}");
    if swapped != w0 {
        assert!(!ok && text.contains("checksum does not match"), "{text}");
    }

    // ------------------------------------------------------------------ redeem script, kit
    let pubs = pubkeys.join(",");
    let kit = dir.path().join("kit.txt");
    let (ok, text) = run(true, &["--network", "regtest", "redeem-script", "--m", "2", "--pubkeys", &pubs, "--out", kit.to_str().unwrap()]);
    assert!(ok, "{text}");
    let redeem = field(&text, "redeem script:");
    let founder = field(&text, "address:");
    assert_eq!(redeem, v["multisig_2_of_3"]["regtest"]["redeem_script"].as_str().unwrap());
    assert_eq!(founder, v["multisig_2_of_3"]["regtest"]["address"].as_str().unwrap());
    let k = std::fs::read_to_string(&kit).unwrap();
    for want in [founder.as_str(), redeem.as_str(), "2-of-3", "m/44'/1'/0'/0/0", "Network:          Regtest", "--network regtest verify-seed", "Tool SHA-256:"] {
        assert!(k.contains(want), "kit lacks {want}");
    }
    for (i, pk) in pubkeys.iter().enumerate() {
        assert!(k.contains(&format!("key {}: {pk}", i + 1)));
    }
    for c in &cases {
        let w: Vec<&str> = c["mnemonic"].as_str().unwrap().split(' ').collect();
        assert!(!w.windows(2).any(|p| k.contains(&p.join(" "))), "no seed words in the kit");
    }
    // pubkey --key-prompt offline, with a WIF of seed 3's key.
    let seed3 = zecnero_wallet::SeedPhrase::parse(cases[2]["mnemonic"].as_str().unwrap()).unwrap();
    let sk3 = zecnero_wallet::keys::derive_secret(Network::Regtest, &seed3.to_seed()[..], zecnero_wallet::keys::Chain::External, 0).unwrap();
    let mut w = vec![0xEF];
    w.extend_from_slice(&sk3.secret_bytes());
    w.push(1);
    let wif = bs58::encode(w).with_check().into_string();
    let (ok, text) = run_tty(true, &["--network", "regtest", "pubkey", "--key-prompt"], &[("Private key (WIF, input hidden): ", &wif)]);
    assert!(ok && text.contains(&pubkeys[2]) && !text.contains(&wif), "{text}");

    // ------------------------------------------------------------------ node, NU1 at 160
    const NU1: u32 = 160;
    let extra = format!("founder_address = \"{founder}\"\n[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = {NU1}\n");
    let node = start_node_with(true, &extra, Some(39000..40000));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
    let (mut wb, _) = Wallet::create(&dir.path().join("b.wallet"), "pb", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut wa, _) = Wallet::create(&dir.path().join("a.wallet"), "pa", Network::Regtest, node.rpc.clone()).unwrap();
    let (mut wc, _) = Wallet::create(&dir.path().join("c.wallet"), "pc", Network::Regtest, node.rpc.clone()).unwrap();
    let b_t = wb.receive_address().unwrap().address;
    let a_z = wa.sapling_address().unwrap().address;
    let c_z = wc.sapling_address().unwrap().address;
    mine(&rpc, 101, elsewhere);
    let tip = rpc.block_count().unwrap();
    let utxos = multisig::fetch_utxos(&rpc, Network::Regtest, &founder, tip, true).unwrap();
    assert_eq!(utxos.iter().filter(|u| u.mature()).count(), 2, "the founder stream of blocks 1-2 is mature");
    let stream = utxos[0].value;

    let url = node.rpc.url.clone();
    let cookie = node.rpc.cookie_path.as_ref().unwrap().to_str().unwrap().to_string();
    let online = |extra: &[&str]| {
        let mut a: Vec<&str> = vec!["--network", "regtest", "--rpc-url", &url, "--cookie", &cookie];
        a.extend_from_slice(extra);
        run(false, &a)
    };
    let branch_of = |txid: &str| {
        let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
        let tx = Transaction::read(&hex::decode(raw.as_str().unwrap()).unwrap()[..], BranchId::Nu6).unwrap();
        (u32::from(tx.consensus_branch_id()), u32::from(tx.expiry_height()))
    };
    let words_of = |i: usize| -> Vec<String> { cases[i]["mnemonic"].as_str().unwrap().split(' ').map(String::from).collect() };
    let sign_with = |i: usize, file: &str, short: bool, extra: &[&str]| {
        let mut ans = seed_answers(&words_of(i), short);
        ans.push((CONFIRM.into(), "yes".into()));
        let mut args = vec!["--network", "regtest", "sign", file, "--seed-prompt"];
        args.extend_from_slice(extra);
        let (ok, text) = run_tty(true, &args, &refs(&ans));
        assert!(ok, "{text}");
        assert!(text.contains(&format!("This key is key {} of 3", i + 1)));
        assert!(!text.contains(&words_of(i)[7]), "the seed must not be echoed");
        text
    };

    // ------------------------------------------------------------------ spend 1, before NU1
    let amount = parse_zmr("0.3").unwrap();
    let file = dir.path().join("before.psbt");
    let f = file.to_str().unwrap();
    let (ok, text) = online(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &b_t, "--amount", "0.3", "--out", f]);
    assert!(ok, "{text}");
    let pst = Pst::load(&file).unwrap();
    assert_eq!((pst.branch_id.as_str(), pst.expiry_height, pst.shielded_only), ("01524d5a", NU1 - 1, false), "expiry capped below NU1");
    let change1 = 2 * stream - amount - pst.fee;
    for (i, short) in [(0usize, false), (1, true)] {
        let text = sign_with(i, f, short, &[]);
        for want in [
            format!("To:        {b_t} (transparent)"),
            "Amount:    0.30000000 ZMR".to_string(),
            format!("-> {founder} (transparent) (back to the multisig)"),
            format!("Checked: the change goes back to the same multisig address {founder}"),
            format!("Expiry:    block {}", NU1 - 1),
        ] {
            assert!(text.contains(&want), "sign review lacks {want}");
        }
    }
    let (ok, text) = run(true, &["inspect", f]);
    assert!(ok && text.contains("Signatures: 2 of 2 inputs have the 2 required"), "{text}");
    let (ok, _) = run(true, &["--rpc-url", &url, "--cookie", &cookie, "broadcast", f]);
    assert!(!ok, "broadcast needs the network");
    let (ok, text) = online(&["broadcast", f]);
    assert!(ok && text.contains(&format!("txid {}", pst.txid)), "{text}");
    mine(&rpc, 1, elsewhere);
    assert!(rpc.raw_transaction_verbose(&pst.txid).unwrap()["height"].as_u64().unwrap() < NU1 as u64);
    assert_eq!(branch_of(&pst.txid), (0x0152_4D5A, NU1 - 1), "on chain: Genesis branch");
    let bb = wb.balance().unwrap();
    assert_eq!((bb.spendable, bb.total), (amount, amount), "exact recipient balance");
    let after = multisig::fetch_utxos(&rpc, Network::Regtest, &founder, rpc.block_count().unwrap(), true).unwrap();
    assert!(after.iter().any(|u| u.txid == pst.txid && u.value == change1 && !u.coinbase), "change back to the P2SH");

    // ------------------------------------------------------------------ spend 2, after NU1
    mine(&rpc, NU1 + 1 - rpc.block_count().unwrap(), elsewhere);
    assert!(rpc.block_count().unwrap() >= NU1);
    let scratch = dir.path().join("refused.psbt");
    let sc = scratch.to_str().unwrap();
    // The node's schedule alone (no --shielded-only): transparent destination and change refused.
    let (ok, text) = online(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &b_t, "--amount", "0.3", "--out", sc]);
    assert!(!ok && text.contains("shielded-only"), "{text}");
    let (ok, text) = online(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &a_z, "--amount", "0.3", "--out", sc]);
    assert!(!ok && text.contains("shielded-only"), "default change to the P2SH: {text}");
    let (ok, text) = online(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &a_z, "--amount", "0.3", "--change", &b_t, "--out", sc]);
    assert!(!ok && text.contains("shielded-only"), "{text}");
    assert!(!scratch.exists());

    let file = dir.path().join("after.psbt");
    let f = file.to_str().unwrap();
    let (ok, text) = online(&["create", "--from", &founder, "--redeem-script", &redeem, "--to", &a_z, "--amount", "0.3", "--change", &c_z, "--out", f]);
    assert!(ok, "{text}");
    assert!(text.contains("Rule:      shielded-only"), "{text}");
    let pst2 = Pst::load(&file).unwrap();
    assert_eq!((pst2.branch_id.as_str(), pst2.shielded_only, pst2.regtest_nu1_height), ("02524d5a", true, Some(NU1)));
    // The coins: the largest mature founder outputs not spent above; the fee is in the file.
    let spent_in: u64 = pst2.inputs.iter().map(|i| i.value).sum();
    let change2 = spent_in - amount - pst2.fee;
    let copy = dir.path().join("copy.psbt");
    std::fs::copy(&file, &copy).unwrap();

    // Change not back to the multisig: signers refuse unless they name it.
    let ans = seed_answers(&w0, false);
    let (ok, text) = run_tty(true, &["sign", f, "--seed-prompt"], &refs(&ans));
    assert!(!ok && text.contains("not back to the multisig"), "{text}");
    let (ok, text) = run_tty(true, &["sign", f, "--seed-prompt", "--expect-change", &a_z], &refs(&ans));
    assert!(!ok && text.contains("not back to the multisig"), "a different expected change address: {text}");

    let text = sign_with(1, f, false, &["--expect-change", &c_z]);
    for want in [
        format!("To:        {a_z} (sapling)"),
        format!("-> {c_z} (sapling)"),
        "Rule:      shielded-only: no transparent outputs (checked)".to_string(),
        format!("Checked: the change goes to {c_z}, the address given with --expect-change."),
    ] {
        assert!(text.contains(&want), "sign review lacks {want}");
    }
    // Seed 3 signs the untouched copy; combine offline.
    sign_with(2, copy.to_str().unwrap(), true, &["--expect-change", &c_z]);
    let both = dir.path().join("both.psbt");
    let (ok, text) = run(true, &["combine", f, copy.to_str().unwrap(), "--out", both.to_str().unwrap()]);
    assert!(ok && text.contains("Signatures: 2 of"), "{text}");
    let (ok, text) = online(&["broadcast", both.to_str().unwrap()]);
    assert!(ok && text.contains(&format!("txid {}", pst2.txid)), "{text}");
    mine(&rpc, 1, elsewhere);
    let tx = rpc.raw_transaction_verbose(&pst2.txid).unwrap();
    assert!(tx["height"].as_u64().unwrap() >= NU1 as u64, "mined after NU1");
    assert!(tx["vout"].as_array().is_none_or(|v| v.is_empty()), "no transparent outputs: {}", tx["vout"]);
    assert_eq!(branch_of(&pst2.txid).0, 0x0252_4D5A, "on chain: NU1 branch");
    let ba = wa.balance().unwrap();
    let bc = wc.balance().unwrap();
    println!("recipient after the NU1 spend: {ba:?}\nchange wallet: {bc:?}");
    assert_eq!((ba.shielded_spendable, ba.total), (amount, amount), "exact recipient balance");
    assert_eq!(bc.total, change2, "exact shielded change");
    let _ = &mut wb;
}

/// `keygen --random` (Testnet rehearsals): 24 words from the OS random number generator,
/// shown on the terminal only; the words give back the same key; the record says
/// `entropy: os-rng`; refused without a terminal. No node needed.
#[test]
fn keygen_random_testnet_rehearsal() {
    let dir = tempfile::tempdir().unwrap();
    let rec = dir.path().join("key.txt");
    let (ok, text) = run_tty(false, &["--network", "testnet", "keygen", "--random", "--out", rec.to_str().unwrap()], &[("Press Enter", "")]);
    assert!(ok, "{text}");
    assert!(text.contains("Entropy source: os-rng: 32 bytes (256 bits) from the Linux kernel's random number generator"), "{text}");
    assert!(!text.contains("Type MAINNET"), "no Mainnet confirmation on the Testnet: {text}");
    let words = words_of_screen(&text);
    let pk = field(&text, "Public key:");
    assert_eq!(field(&text, "Derivation path:"), "m/44'/1'/0'/0/0");
    assert!(field(&text, "Address:").starts_with("nm"));
    let saved = std::fs::read_to_string(&rec).unwrap();
    assert!(saved.contains(&pk) && !words.iter().any(|w| saved.split_whitespace().any(|s| s == w)), "{saved}");
    assert!(saved.ends_with("entropy: os-rng\n") && saved.starts_with("network: Testnet\n"), "{saved}");
    // The same words give the same key.
    let (ok, text) = run_tty(false, &["--network", "testnet", "verify-seed", "--expect-pubkey", &pk], &refs(&seed_answers(&words, true)));
    assert!(ok && text.contains(&format!("MATCH: this seed is the key {pk}")), "{text}");
    // Two runs never give the same words.
    let (ok, text2) = run_tty(false, &["--network", "testnet", "keygen", "--random"], &[("Press Enter", "")]);
    assert!(ok && field(&text2, "Public key:") != pk, "{text2}");
    // No terminal (output redirected): refused before anything is made. (Mainnet --random:
    // keygen_random_mainnet_needs_typed_confirmation.)
    let (ok, text) = run(false, &["--network", "testnet", "keygen", "--random"]);
    assert!(!ok && text.contains("no terminal") && !text.contains("Public key"), "{text}");
    let (ok, text) = run(false, &["--network", "testnet", "keygen", "--random", "--dice"]);
    assert!(!ok && text.contains("cannot be used with"), "{text}");
}

/// A Mainnet founder spend to an Orchard address (made with the library from made-up coins:
/// no node), signed with the CLI by two of the shared test-vector seeds. On Mainnet `sign`
/// refuses without `--expect-to`, and with an `--expect-to` that is not the payment's Orchard
/// receiver, before asking for a seed.
#[test]
fn mainnet_orchard_spend_needs_expect_to() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let cases: Vec<&Value> = v["cases"].as_array().unwrap().iter().take(3).collect();
    let net = Network::Mainnet;
    let pks: Vec<String> = cases
        .iter()
        .map(|c| c["mainnet"]["pubkey"].as_str().unwrap().to_string())
        .collect();
    let ms = multisig::Multisig::from_pubkeys(2, &multisig::parse_pubkeys(&pks.join(",")).unwrap())
        .unwrap();
    let ua = |s: u8| {
        let k = zecnero_wallet::orchard_pool::OrchardKeys::from_seed(net, &[s; 64]).unwrap();
        zecnero_wallet::orchard_pool::encode_unified(net, &k.address(0).unwrap(), None, None)
            .unwrap()
    };
    let (to, change) = (ua(1), ua(2));
    let coins: Vec<multisig::Utxo> = (0..2)
        .map(|i| multisig::Utxo {
            txid: format!("{:064x}", 0xfeed + i),
            vout: 0,
            value: 18_750_000,
            height: 1 + i,
            confirmations: 200,
            coinbase: true,
        })
        .collect();
    let to_d = multisig::Dest::parse(net, &to).unwrap();
    let change_d = multisig::Dest::parse(net, &change).unwrap();
    let plan = multisig::plan_with(
        net,
        1001,
        &ms,
        &coins,
        to_d,
        multisig::Amount::Exact(25_000_000),
        change_d,
        false,
        None,
    )
    .unwrap();
    let pst =
        multisig::create(net, 1000, multisig::DEFAULT_EXPIRY_BLOCKS, &ms, &plan, None).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("mainnet.psbt");
    pst.save(&file, false).unwrap();
    let f = file.to_str().unwrap();

    let (ok, text) = run_tty(
        false,
        &["sign", f, "--seed-prompt", "--expect-change", &change],
        &[],
    );
    assert!(
        !ok && text.contains("on Mainnet, sign needs --expect-to")
            && !text.contains("Word 1 of 24"),
        "{text}"
    );
    let (ok, text) = run_tty(
        false,
        &[
            "sign",
            f,
            "--seed-prompt",
            "--expect-to",
            &change,
            "--expect-change",
            &change,
        ],
        &[],
    );
    assert!(
        !ok && text.contains(&format!("the payment does not go to {change}"))
            && !text.contains("Word 1 of 24"),
        "{text}"
    );
    assert!(
        text.contains(&multisig::grouped(&to, 13)),
        "the screen shows the destination in groups: {text}"
    );
    for (i, short) in [(0usize, false), (2, true)] {
        let words: Vec<String> = cases[i]["mnemonic"]
            .as_str()
            .unwrap()
            .split(' ')
            .map(String::from)
            .collect();
        let mut ans = seed_answers(&words, short);
        ans.push((CONFIRM.into(), "yes".into()));
        let (ok, text) = run_tty(
            false,
            &[
                "sign",
                f,
                "--seed-prompt",
                "--expect-to",
                &to,
                "--expect-change",
                &change,
            ],
            &refs(&ans),
        );
        assert!(ok, "{text}");
        assert!(
            text.contains(&format!("This key is key {} of 3", i + 1)),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "Checked: the payment goes to {to}, the address given with --expect-to."
            )),
            "{text}"
        );
    }
    let (ok, text) = run(false, &["inspect", f]);
    assert!(
        ok && text.contains("Signatures: 2 of 2 inputs have the 2 required"),
        "{text}"
    );
    let done = multisig::finalize(&Pst::load(&file).unwrap()).unwrap();
    assert_eq!(done.txid, pst.txid);
}

fn words_of_screen(text: &str) -> Vec<String> {
    (1..=24)
        .map(|n| text.lines().find_map(|l| l.trim_start().strip_prefix(&format!("{n}. "))).unwrap_or_else(|| panic!("word {n}")).trim().to_string())
        .collect()
}

/// `keygen --random` on Mainnet: only on a terminal, only after the entropy source is shown
/// and MAINNET is typed at the terminal after the question (type-ahead is discarded); the
/// record says `entropy: os-rng`, `--dice` records `entropy: dice`. No node needed.
#[test]
fn keygen_random_mainnet_needs_typed_confirmation() {
    const ASK: &str = "Type MAINNET (capitals) and Enter to make the key; anything else stops: ";
    let dir = tempfile::tempdir().unwrap();
    let rec = dir.path().join("key.txt");
    let recs = rec.to_str().unwrap();
    let args = ["--network", "mainnet", "keygen", "--random", "--out", recs];

    // No terminal at all: refused before anything is shown or made.
    let (ok, text) = run(false, &args);
    assert!(!ok && text.contains("no terminal") && !text.contains("Entropy source") && !text.contains("Public key"), "{text}");
    assert!(!rec.exists());

    // Typed at a terminal but standard output redirected to a file (`keygen > file`), even
    // with MAINNET typed: refused before the question, nothing in the file.
    for a in [&args[..], &["--network", "testnet", "keygen", "--random"][..], &["--network", "mainnet", "keygen", "--dice"][..]] {
        let captured = dir.path().join("stdout.txt");
        let f = std::fs::File::create(&captured).unwrap();
        let (ok, text) = run_tty_with(false, a, Some("MAINNET\n"), Some(&f), &[]);
        let out = std::fs::read_to_string(&captured).unwrap();
        assert!(!ok && text.contains("no terminal"), "{text}");
        assert!(out.is_empty(), "nothing on the redirected standard output: {out}");
        assert!(!text.contains("Public key") && !text.contains(" 1. "), "{text}");
        std::fs::remove_file(&captured).unwrap();
    }
    assert!(!rec.exists());

    // Anything but MAINNET at the question: refused, no words, no key, no record.
    for answer in ["", "yes", "mainnet", "Mainnet", "MAINNET please"] {
        let (ok, text) = run_tty(false, &args, &[(ASK, answer)]);
        assert!(!ok, "{answer:?}: {text}");
        assert!(text.contains("Entropy source: os-rng") && text.contains("not confirmed (MAINNET was not typed): no key was made"), "{text}");
        assert!(!text.contains("Your 24 words") && !text.contains("Public key") && !text.contains(" 1. "), "{text}");
        assert!(!rec.exists());
    }
    // MAINNET typed before the program started (a pasted block) does not count: it is
    // discarded, and the answer typed at the question decides.
    let (ok, text) = run_tty_with(false, &args, Some("MAINNET\nMAINNET\n"), None, &[(ASK, "no")]);
    assert!(!ok && text.contains("no key was made") && !text.contains("Public key"), "{text}");
    assert!(!rec.exists());

    // MAINNET typed at the question: a Mainnet key from getrandom.
    let (ok, text) = run_tty(false, &args, &[(ASK, "MAINNET"), ("Press Enter", "")]);
    assert!(ok, "{text}");
    let shown = text.find("Entropy source: os-rng").unwrap();
    assert!(shown < text.find(ASK).unwrap(), "the entropy source is shown before the question");
    assert!(text.contains("getrandom") && text.contains("(on steel)"), "{text}");
    let words = words_of_screen(&text);
    let pk = field(&text, "Public key:");
    assert_eq!(field(&text, "Derivation path:"), "m/44'/8733'/0'/0/0");
    assert!(field(&text, "Address:").starts_with("N1"));
    assert_eq!(field(&text, "Entropy:"), "os-rng");
    let saved = std::fs::read_to_string(&rec).unwrap();
    assert_eq!(saved, format!("network: Mainnet\npath: m/44'/8733'/0'/0/0\npubkey: {pk}\naddress: {}\nentropy: os-rng\n", field(&text, "Address:")));
    assert!(!words.iter().any(|w| saved.split_whitespace().any(|s| s == w)), "{saved}");
    // The words give back the key.
    let (ok, text) = run_tty(false, &["--network", "mainnet", "verify-seed", "--expect-pubkey", &pk], &refs(&seed_answers(&words, false)));
    assert!(ok && text.contains(&format!("MATCH: this seed is the key {pk}")), "{text}");

    // --dice on Mainnet is unchanged (no question) and records `entropy: dice`.
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let c = &v["cases"][0];
    let rolls: String = c["rolls"].as_str().unwrap().chars().filter(|ch| ch.is_ascii_digit()).collect();
    let rec2 = dir.path().join("dice.txt");
    let (ok, text) = run_tty(false, &["--network", "mainnet", "keygen", "--dice", "--out", rec2.to_str().unwrap()], &[("Rolls 0/99", &rolls), ("Press Enter", "")]);
    assert!(ok && !text.contains("Type MAINNET"), "{text}");
    assert_eq!(field(&text, "Public key:"), c["mainnet"]["pubkey"].as_str().unwrap(), "the test vector");
    assert_eq!(field(&text, "Entropy:"), "dice");
    let saved = std::fs::read_to_string(&rec2).unwrap();
    assert!(saved.contains(c["mainnet"]["pubkey"].as_str().unwrap()) && saved.ends_with("entropy: dice\n"), "{saved}");
}

/// Founder spends on both sides of NU2 (Regtest "NU6.2" = 2, "NU6.3" = 140), with the shared
/// test-vector keys: `create` online, `sign --seed-prompt` by two seeds in network-less
/// processes, `broadcast`, mined, branch id and version read back from the chain, balances
/// exact. Before NU2 a Sapling spend (the path of the ceremony kit and 0.4.0) and an Orchard
/// spend with Orchard change are signed for NU1's 0x02524D5A with their expiry capped below
/// NU2, and the files record the node's NU2 height for offline signers; a spend signed
/// before NU2 and broadcast after it is refused by the node. From NU2 the network is Orchard
/// only: `create` refuses a Sapling destination and writes no file, and the Sapling notes it
/// paid before NU2 are frozen; an Orchard spend with Orchard change is signed for NU2's
/// 0x03524D5A. Each signer's screen shows the Orchard address and the receiver decrypted from
/// the transaction, and `sign` refuses a wrong `--expect-to` before asking for a seed. With
/// `ZECNERO_MULTISIG_PRE_NU2_BIN` (an older release: the ceremony kit, 0.4.0): it refuses to
/// create once the next block is NU2's, and refuses the Orchard spend's version 2 file.
///
/// Run: `ZECNEROD_BIN=<zecnerod nu2/randomx-v2> cargo test --release --test regtest_multisig_ceremony founder_spends_across_nu2 -- --ignored --nocapture`
#[test]
#[ignore = "needs a zecnerod with NU2 (nu2/randomx-v2), the Sapling params and unshare"]
fn founder_spends_across_nu2() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    const NU1: u32 = 2;
    const NU2: u32 = 140;
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let cases: Vec<&Value> = v["cases"].as_array().unwrap().iter().take(3).collect();
    let redeem = v["multisig_2_of_3"]["regtest"]["redeem_script"]
        .as_str()
        .unwrap()
        .to_string();
    let founder = v["multisig_2_of_3"]["regtest"]["address"]
        .as_str()
        .unwrap()
        .to_string();
    let dir = tempfile::tempdir().unwrap();

    // The Regtest kit names both configurable upgrades.
    let pubs: Vec<&str> = cases
        .iter()
        .map(|c| c["regtest"]["pubkey"].as_str().unwrap())
        .collect();
    let kit = dir.path().join("kit.txt");
    let (ok, text) = run(
        true,
        &[
            "--network",
            "regtest",
            "redeem-script",
            "--m",
            "2",
            "--pubkeys",
            &pubs.join(","),
            "--out",
            kit.to_str().unwrap(),
        ],
    );
    assert!(ok && field(&text, "address:") == founder, "{text}");
    assert!(std::fs::read_to_string(&kit)
        .unwrap()
        .contains("NU1, NU2: from the node's configured heights"));

    let extra = format!(
        "founder_address = \"{founder}\"\n[network.testnet_parameters.activation_heights]\nNU6 = 1\n\"NU6.2\" = {NU1}\n\"NU6.3\" = {NU2}\n"
    );
    let node = start_node_with(true, &extra, Some(42000..43000));
    let rpc = Rpc::new(node.rpc.clone()).unwrap();
    let elsewhere = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
    let (mut wa, _) = Wallet::create(
        &dir.path().join("a.wallet"),
        "pa",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut wc, _) = Wallet::create(
        &dir.path().join("c.wallet"),
        "pc",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut wd, _) = Wallet::create(
        &dir.path().join("d.wallet"),
        "pd",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let (mut we, _) = Wallet::create(
        &dir.path().join("e.wallet"),
        "pe",
        Network::Regtest,
        node.rpc.clone(),
    )
    .unwrap();
    let a_z = wa.sapling_address().unwrap().address;
    let c_z = wc.sapling_address().unwrap().address;
    mine(&rpc, 101, elsewhere);
    // Orchard destination D and change E, as unified addresses (D's with a Sapling receiver
    // too, made before NU2; the multisig pays its Orchard receiver).
    wd.sync().unwrap();
    we.sync().unwrap();
    let d_u = wd.unified_address().unwrap().address;
    let e_u = we.unified_address().unwrap().address;
    let d_o = zecnero_wallet::orchard_pool::encode_orchard_only(
        Network::Regtest,
        &zecnero_wallet::shield::orchard_receiver(Network::Regtest, &d_u).unwrap(),
    );
    let e_o = zecnero_wallet::orchard_pool::encode_orchard_only(
        Network::Regtest,
        &zecnero_wallet::shield::orchard_receiver(Network::Regtest, &e_u).unwrap(),
    );
    assert!(d_u != d_o, "D's unified address has a Sapling receiver too");

    let url = node.rpc.url.clone();
    let cookie = node
        .rpc
        .cookie_path
        .as_ref()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let online = |extra: &[&str]| {
        let mut a: Vec<&str> = vec![
            "--network",
            "regtest",
            "--rpc-url",
            &url,
            "--cookie",
            &cookie,
        ];
        a.extend_from_slice(extra);
        run(false, &a)
    };
    let pre_nu2 = std::env::var_os("ZECNERO_MULTISIG_PRE_NU2_BIN");
    let run_pre_nu2 = |args: &[&str]| -> Option<(bool, String)> {
        let o = Command::new(pre_nu2.as_ref()?)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        println!("$ pre-NU2 zecnero-multisig {}\n{text}", args.join(" "));
        Some((o.status.success(), text))
    };
    let chain_tx = |txid: &str| {
        let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
        let tx = Transaction::read(
            &hex::decode(raw.as_str().unwrap()).unwrap()[..],
            BranchId::Nu6,
        )
        .unwrap();
        (
            u32::from(tx.consensus_branch_id()),
            u32::from(tx.expiry_height()),
            tx.version(),
        )
    };
    let words_of = |i: usize| -> Vec<String> {
        cases[i]["mnemonic"]
            .as_str()
            .unwrap()
            .split(' ')
            .map(String::from)
            .collect()
    };
    let sign_with = |i: usize, file: &str, short: bool| {
        let mut ans = seed_answers(&words_of(i), short);
        ans.push((CONFIRM.into(), "yes".into()));
        let (ok, text) = run_tty(
            true,
            &[
                "--network",
                "regtest",
                "sign",
                file,
                "--seed-prompt",
                "--expect-change",
                &c_z,
            ],
            &refs(&ans),
        );
        assert!(ok, "{text}");
        assert!(text.contains(&format!("This key is key {} of 3", i + 1)));
        text
    };
    let create = |name: &str, amount: &str| {
        let file = dir.path().join(name);
        let f = file.to_str().unwrap().to_string();
        let (ok, text) = online(&[
            "create",
            "--from",
            &founder,
            "--redeem-script",
            &redeem,
            "--to",
            &a_z,
            "--amount",
            amount,
            "--change",
            &c_z,
            "--out",
            &f,
        ]);
        assert!(ok, "{text}");
        (f, Pst::load(&file).unwrap())
    };
    let create_orchard = |name: &str, amount: &str| {
        let file = dir.path().join(name);
        let f = file.to_str().unwrap().to_string();
        let (ok, text) = run_measured(&[
            "--network",
            "regtest",
            "--rpc-url",
            &url,
            "--cookie",
            &cookie,
            "create",
            "--from",
            &founder,
            "--redeem-script",
            &redeem,
            "--to",
            &d_u,
            "--amount",
            amount,
            "--change",
            &e_u,
            "--out",
            &f,
        ]);
        assert!(ok, "{text}");
        assert!(text.contains("Making the Orchard proof"), "{text}");
        let (ok, text) = run_measured(&["inspect", &f]);
        assert!(ok, "{text}");
        let pst = Pst::load(&file).unwrap();
        assert_eq!(
            (
                pst.version,
                pst.outputs[0].pool.as_str(),
                pst.sapling_ovk.is_none()
            ),
            (multisig::PST_VERSION_ORCHARD, "orchard", true)
        );
        (f, pst)
    };
    // What a signer of the Orchard spend sees: D as given and D's Orchard receiver, decrypted
    // from the transaction, each in groups of 8 characters; the same for the change to E.
    let sign_orchard = |i: usize, file: &str, short: bool| {
        let mut ans = seed_answers(&words_of(i), short);
        ans.push((CONFIRM.into(), "yes".into()));
        let (ok, text) = run_tty(
            true,
            &[
                "--network",
                "regtest",
                "sign",
                file,
                "--seed-prompt",
                "--expect-to",
                &d_u,
                "--expect-change",
                &e_u,
            ],
            &refs(&ans),
        );
        assert!(ok, "{text}");
        for want in [
            format!(
                "To:        (orchard) in groups of 8:\n             {}\n  Orchard receiver, decrypted from the transaction:\n             {}\n  Amount:    0.30000000 ZMR\n",
                multisig::grouped(&d_u, 13),
                multisig::grouped(&d_o, 13)
            ),
            format!(
                "ZMR -> (orchard) in groups of 8:\n             {}\n  Orchard receiver, decrypted from the transaction:\n             {}\n",
                multisig::grouped(&e_u, 13),
                multisig::grouped(&e_o, 13)
            ),
            format!("Checked: the payment goes to {d_u}, the address given with --expect-to."),
            format!("Checked: the change goes to {e_u}, the address given with --expect-change."),
            format!("This key is key {} of 3", i + 1),
        ] {
            assert!(text.contains(&want), "sign review lacks {want}:\n{text}");
        }
        // The groups, read back without the layout, are the addresses, on lines that fit an
        // 80-column terminal.
        for a in [&d_u, &d_o] {
            let shown = multisig::grouped(a, 13);
            let g: Vec<&str> = shown.split([' ', '\n']).filter(|x| !x.is_empty()).collect();
            assert!(
                g[..g.len() - 1].iter().all(|x| x.len() == 8) && g.concat() == *a,
                "{shown}"
            );
            assert!(
                shown.lines().all(|l| 13 + l.trim_start().len() <= 80),
                "{shown}"
            );
        }
        text
    };
    let amount = parse_zmr("0.3").unwrap();

    // ------------------------------------------------------------------ spend 1, before NU2
    let (f1, pst1) = create("before.psbt", "0.3");
    assert_eq!(
        (
            pst1.branch_id.as_str(),
            pst1.expiry_height,
            pst1.shielded_only,
            pst1.regtest_nu1_height,
            pst1.regtest_nu2_height
        ),
        ("02524d5a", NU2 - 1, true, Some(NU1), Some(NU2)),
        "NU1's branch, expiry capped below NU2"
    );
    let change1 = pst1.inputs.iter().map(|i| i.value).sum::<u64>() - amount - pst1.fee;
    sign_with(0, &f1, false);
    let text = sign_with(1, &f1, true);
    assert!(
        text.contains(&format!("Expiry:    block {}", NU2 - 1)),
        "{text}"
    );
    let (ok, text) = online(&["broadcast", &f1]);
    assert!(ok, "{text}");
    mine(&rpc, 1, elsewhere);
    assert_eq!(
        chain_tx(&pst1.txid),
        (0x0252_4D5A, NU2 - 1, TxVersion::V5),
        "on chain: NU1 branch, v5"
    );
    assert_eq!(
        (
            wa.balance().unwrap().shielded_spendable,
            wc.balance().unwrap().total
        ),
        (amount, change1)
    );

    // ------------------------------------------------------------------ Orchard, before NU2
    let orchard_on_chain = |txid: &str| {
        let raw = rpc.call("getrawtransaction", json!([txid, 0])).unwrap();
        let tx = Transaction::read(
            &hex::decode(raw.as_str().unwrap()).unwrap()[..],
            BranchId::Nu6,
        )
        .unwrap();
        assert!(tx.sapling_bundle().is_none(), "no Sapling bundle");
        assert!(
            tx.transparent_bundle().unwrap().vout.is_empty(),
            "no transparent outputs"
        );
        assert_eq!(
            tx.orchard_bundle().map(|b| b.actions().len()),
            Some(2),
            "an Orchard bundle"
        );
    };
    // Two more founder outputs mature (blocks 4 and 5).
    mine(&rpc, 2, elsewhere);
    let (fo1, psto1) = create_orchard("orchard-before.psbt", "0.3");
    assert_eq!(
        (
            psto1.branch_id.as_str(),
            psto1.expiry_height,
            psto1.regtest_nu2_height
        ),
        ("02524d5a", NU2 - 1, Some(NU2)),
        "NU1's branch, expiry capped below NU2"
    );
    let change_o1 = psto1.inputs.iter().map(|i| i.value).sum::<u64>() - amount - psto1.fee;
    sign_orchard(0, &fo1, false);
    sign_orchard(2, &fo1, true);
    let (ok, text) = online(&["broadcast", &fo1]);
    assert!(
        ok && text.contains(&format!("txid {}", psto1.txid)),
        "{text}"
    );
    mine(&rpc, 1, elsewhere);
    assert_eq!(
        chain_tx(&psto1.txid),
        (0x0252_4D5A, NU2 - 1, TxVersion::V5),
        "on chain: NU1 branch, v5"
    );
    orchard_on_chain(&psto1.txid);
    assert_eq!(
        (
            wd.balance().unwrap().orchard_spendable,
            we.balance().unwrap().total
        ),
        (amount, change_o1),
        "exact Orchard payment and change"
    );

    // A spend signed before NU2, broadcast after its expiry (NU2 - 1): the node refuses it.
    let (fs, psts) = create("stale.psbt", "0.1");
    assert_eq!(
        (psts.branch_id.as_str(), psts.expiry_height),
        ("02524d5a", NU2 - 1)
    );
    sign_with(0, &fs, true);
    sign_with(2, &fs, true);

    // ------------------------------------------------------------------ next block is NU2's
    mine(&rpc, NU2 - 1 - rpc.block_count().unwrap(), elsewhere);
    let (ok, text) = online(&["broadcast", &fs]);
    assert!(
        !ok && text.contains(&format!("expires at block {}", NU2 - 1)),
        "a spend signed for NU1 cannot be mined from NU2: {text}"
    );
    if let Some((ok, text)) = run_pre_nu2(&[
        "--network",
        "regtest",
        "--rpc-url",
        &url,
        "--cookie",
        &cookie,
        "create",
        "--from",
        &founder,
        "--redeem-script",
        &redeem,
        "--to",
        &a_z,
        "--amount",
        "0.3",
        "--change",
        &c_z,
        "--out",
        dir.path().join("old.psbt").to_str().unwrap(),
    ]) {
        // 0.2.2 refuses, with a misleading message ("node is on chain ''") that hides the
        // branch-id refusal; this build reports the refusal itself.
        assert!(!ok && text.contains("error:"), "pre-NU2 tool: {text}");
    }

    // ------------------------------------------------------------------ from NU2: Orchard only
    let file = dir.path().join("after.psbt");
    let (ok, text) = online(&[
        "create",
        "--from",
        &founder,
        "--redeem-script",
        &redeem,
        "--to",
        &a_z,
        "--amount",
        "0.3",
        "--change",
        &c_z,
        "--out",
        file.to_str().unwrap(),
    ]);
    assert!(
        !ok && text.contains("Orchard only") && !file.exists(),
        "a Sapling spend from NU2: {text}"
    );
    let ba = wa.balance().unwrap();
    let bc = wc.balance().unwrap();
    println!("recipient after NU2: {ba:?}\nchange wallet: {bc:?}");
    assert_eq!(
        (ba.shielded_spendable, ba.sapling_frozen, ba.total),
        (0, amount, 0),
        "the Sapling payment is frozen"
    );
    assert_eq!(
        (bc.sapling_frozen, bc.total),
        (change1, 0),
        "and so is the Sapling change"
    );

    // ------------------------------------------------------------------ from NU2: to Orchard
    let (fo2, psto2) = create_orchard("orchard-after.psbt", "0.3");
    assert_eq!(
        (psto2.branch_id.as_str(), psto2.expiry_height),
        ("03524d5a", NU2 + multisig::DEFAULT_EXPIRY_BLOCKS),
        "NU2's branch"
    );
    let change_o2 = psto2.inputs.iter().map(|i| i.value).sum::<u64>() - amount - psto2.fee;
    // A wrong --expect-to (here the change address) is refused before a seed is asked for.
    let (ok, text) = run_tty(
        true,
        &[
            "--network",
            "regtest",
            "sign",
            &fo2,
            "--seed-prompt",
            "--expect-to",
            &e_u,
            "--expect-change",
            &e_u,
        ],
        &[],
    );
    assert!(
        !ok && text.contains(&format!("the payment does not go to {e_u}"))
            && !text.contains("Word 1 of 24"),
        "{text}"
    );
    // An older release refuses the version 2 file before checking anything.
    if let Some((ok, text)) = run_pre_nu2(&["inspect", &fo2]) {
        assert!(
            !ok && text.contains("unsupported format zecnero-multisig-pst version 2"),
            "pre-NU2 tool: {text}"
        );
    }
    let copy = format!("{fo2}.copy");
    std::fs::copy(&fo2, &copy).unwrap();
    sign_orchard(1, &fo2, false);
    sign_orchard(2, &copy, true);
    let both = dir.path().join("orchard-both.psbt");
    let (ok, text) = run(
        true,
        &["combine", &fo2, &copy, "--out", both.to_str().unwrap()],
    );
    assert!(ok && text.contains("Signatures: 2 of"), "{text}");
    let (ok, text) = online(&["broadcast", both.to_str().unwrap()]);
    assert!(
        ok && text.contains(&format!("txid {}", psto2.txid)),
        "{text}"
    );
    mine(&rpc, 1, elsewhere);
    let mined = rpc.raw_transaction_verbose(&psto2.txid).unwrap();
    assert!(
        mined["height"].as_u64().unwrap() >= NU2 as u64,
        "mined from NU2"
    );
    assert_eq!(
        chain_tx(&psto2.txid),
        (
            0x0352_4D5A,
            NU2 + multisig::DEFAULT_EXPIRY_BLOCKS,
            TxVersion::V5
        ),
        "on chain: NU2 branch, v5"
    );
    orchard_on_chain(&psto2.txid);
    let bd = wd.balance().unwrap();
    let be = we.balance().unwrap();
    println!("Orchard recipient after NU2: {bd:?}\nOrchard change wallet: {be:?}");
    assert_eq!(
        (bd.orchard_spendable, bd.total),
        (2 * amount, 2 * amount),
        "exact Orchard recipient balance"
    );
    assert_eq!(be.total, change_o1 + change_o2, "exact Orchard change");
}

/// keygen, verify-seed and redeem-script make keys and addresses for one network, so they
/// have no default network: without --network each is refused before it asks for anything
/// or shows a key or an address, and nothing is written. With it, the Mainnet 2-of-3 of the
/// shared vectors comes out as before. No node needed.
#[test]
fn ceremony_commands_need_the_network() {
    let v: Value = serde_json::from_str(VECTORS).unwrap();
    let pubs: Vec<&str> = v["cases"].as_array().unwrap()[..3]
        .iter()
        .map(|c| c["mainnet"]["pubkey"].as_str().unwrap())
        .collect();
    let pubs = pubs.join(",");
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out.txt");
    let outs = out.to_str().unwrap();
    for args in [
        vec!["keygen", "--dice", "--out", outs],
        vec!["keygen", "--random", "--out", outs],
        vec!["verify-seed", "--expect-pubkey", &pubs[..66]],
        vec![
            "redeem-script",
            "--m",
            "2",
            "--pubkeys",
            &pubs,
            "--out",
            outs,
        ],
    ] {
        let (ok, text) = run(false, &args);
        assert!(!ok, "{args:?}: {text}");
        assert!(
            text.contains(&format!(
                "{} needs --network mainnet, testnet or regtest",
                args[0]
            )),
            "{args:?}: {text}"
        );
        for shown in [
            "address:",
            "Address:",
            "Public key",
            "Key ceremony",
            "Word 1",
            "Rolls 0",
        ] {
            assert!(!text.contains(shown), "{args:?} showed {shown}: {text}");
        }
        assert!(!out.exists(), "{args:?} wrote {outs}");
    }
    let (ok, text) = run(
        false,
        &[
            "--network",
            "mainnet",
            "redeem-script",
            "--m",
            "2",
            "--pubkeys",
            &pubs,
        ],
    );
    let want = v["multisig_2_of_3"]["mainnet"]["address"].as_str().unwrap();
    assert!(
        ok && text.contains(&format!("address:       {want} (Mainnet, 2-of-3)")),
        "{text}"
    );
}
