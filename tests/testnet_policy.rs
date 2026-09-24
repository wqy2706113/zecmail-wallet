//! Checks the Testnet coinbase policy against a live, non-mining Testnet zecnerod.
//! Run: ZWALLET_TESTNET_RPC=http://127.0.0.1:PORT ZWALLET_TESTNET_COOKIE=/path/.cookie \
//!      cargo test --release --test testnet_policy -- --ignored --nocapture

use zecnero_wallet::{params::TESTNET_UNSHIELDED_COINBASE_GENESIS, rpc::Rpc, Network, RpcConfig, Wallet};

#[test]
#[ignore = "needs a Testnet zecnerod; see module docs"]
fn testnet_node_genesis_enables_transparent_coinbase_spends() {
    std::env::set_var("ZWALLET_TEST_FAST_KDF", "1");
    let rpc = RpcConfig {
        url: std::env::var("ZWALLET_TESTNET_RPC").unwrap(),
        cookie_path: std::env::var_os("ZWALLET_TESTNET_COOKIE").map(Into::into),
        timeout_secs: 30,
    };
    let genesis = Rpc::new(rpc.clone()).unwrap().call("getblockhash", serde_json::json!([0])).unwrap();
    println!("node getblockhash 0 = {genesis}");
    assert_eq!(genesis.as_str(), Some(TESTNET_UNSHIELDED_COINBASE_GENESIS));

    let dir = tempfile::tempdir().unwrap();
    let (mut w, _seed) = Wallet::create(&dir.path().join("t.wallet"), "pw", Network::Testnet, rpc).unwrap();
    assert!(!w.transparent_coinbase_spendable(), "before sync: shield-only");
    let st = w.node_status();
    println!("node status: {st:?}");
    assert!(st.network_matches);
    let b = w.balance().unwrap();
    println!("balance: {b:?}");
    println!("transparent_coinbase_spendable = {}", w.transparent_coinbase_spendable());
    assert!(w.transparent_coinbase_spendable());
}
