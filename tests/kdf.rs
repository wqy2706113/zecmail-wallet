//! The Argon2id cost a new wallet file records. Debug builds (the integration tests) may lower it
//! with `ZWALLET_TEST_FAST_KDF`; release builds ignore the variable. Run the release side with
//! `cargo test --release --test kdf`.

use zecnero_wallet::storage::write_encrypted;
use zecnero_wallet::Network;

#[test]
fn fast_kdf_variable_is_ignored_in_release_builds() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("k.wallet");
    write_encrypted(&p, Network::Regtest, "pw", b"data").unwrap();
    let file: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    let kdf = &file["kdf"];
    let cost = (
        kdf["m_cost_kib"].as_u64(),
        kdf["t_cost"].as_u64(),
        kdf["p_cost"].as_u64(),
    );
    if cfg!(debug_assertions) {
        assert_eq!(cost, (Some(8 * 1024), Some(1), Some(1)), "{kdf}");
    } else {
        assert_eq!(cost, (Some(64 * 1024), Some(3), Some(1)), "{kdf}");
    }
}
