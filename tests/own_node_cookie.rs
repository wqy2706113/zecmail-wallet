//! `--node own` reads zecnerod's cookie where zecnerod writes it: `.cookie` in zecnerod's
//! cache directory, `<cache dir>/zecnerod`, or `<cache dir>/zebra` for an install made before
//! zecnerod had its own directory (zebra-chain `common::cache_dir_in`). Its own test binary,
//! because it sets `XDG_CACHE_HOME` for the whole process.

#[cfg(target_os = "linux")]
#[test]
fn own_node_cookie_is_in_zecnerods_cache_dir() {
    use zecnero_wallet::{Network, RpcConfig};

    let base = tempfile::tempdir().unwrap();
    std::env::set_var("XDG_CACHE_HOME", base.path());
    let cookie = |n| RpcConfig::default_for(n).cookie_path.unwrap();
    // A new install.
    for n in [Network::Mainnet, Network::Testnet, Network::Regtest] {
        assert_eq!(
            cookie(n),
            base.path().join("zecnerod").join(".cookie"),
            "{n}"
        );
    }
    // An install that already has the old directory keeps using it.
    std::fs::create_dir(base.path().join("zebra")).unwrap();
    assert_eq!(
        cookie(Network::Mainnet),
        base.path().join("zebra").join(".cookie")
    );
    // Once zecnerod's own directory exists, that one.
    std::fs::create_dir(base.path().join("zecnerod")).unwrap();
    assert_eq!(
        cookie(Network::Mainnet),
        base.path().join("zecnerod").join(".cookie")
    );
}
