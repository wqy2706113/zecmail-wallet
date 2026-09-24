//! The wallet file lock holds across processes: while the library has a wallet open (as the
//! GUI would), the CLI cannot open it, and it can once the library drops it.

use std::process::Command;
use zecnero_wallet::{Network, RpcConfig, Wallet};

#[test]
fn cli_is_locked_out_while_library_has_wallet_open() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("l.wallet");
    let mut rpc = RpcConfig::default_for(Network::Regtest);
    rpc.url = "http://127.0.0.1:1".into();
    rpc.cookie_path = None;
    let (w, _seed) = Wallet::create(&p, "pw", Network::Regtest, rpc).unwrap();

    let cli = || {
        Command::new(env!("CARGO_BIN_EXE_zecnero-wallet"))
            .args(["--network", "regtest", "--wallet"])
            .arg(&p)
            .arg("addresses")
            .env("ZWALLET_PASSPHRASE", "pw")
            .output()
            .unwrap()
    };
    let out = cli();
    let err = String::from_utf8_lossy(&out.stderr);
    println!("while open: status {:?}, stderr {err}", out.status.code());
    assert!(!out.status.success());
    assert!(err.contains("wallet is open in another program"), "{err}");

    drop(w);
    let out = cli();
    println!("after close: status {:?}, stdout {}", out.status.code(), String::from_utf8_lossy(&out.stdout));
    assert!(out.status.success());
}
