//! Syncing in three steps, so that a caller keeping the wallet behind a lock never holds
//! that lock during network I/O (API v3):
//!
//! 1. [`crate::Wallet::begin_sync`]: local and quick. Copies what the round needs.
//! 2. [`SyncJob::run`]: all the network I/O, with no access to the wallet.
//! 3. [`crate::Wallet::finish_sync`]: local and quick. Applies the results and saves.
//!
//! One round asks the node for its tip, the transparent state of the wallet's addresses
//! (by address: the node learns them) and then downloads blocks for the Sapling scan
//! (every block: the node learns nothing about which notes are the wallet's). A round
//! stops after its time budget; `done` says whether the wallet has caught up.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use ::sapling::zip32::DiversifiableFullViewingKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Result, WalletError};
use crate::keys::Chain;
use crate::params::Network;
use crate::rpc::{Health, NodeMode, NodeUtxo, Rpc, RpcConfig};
use crate::sapling::{self, SaplingState, ScanProgress, ScanReport, TxInfo, REORG_DEPTH};

/// What the node reported in the last successful round.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct NodeView {
    pub tip: u32,
    pub best_block_hash: Option<String>,
    /// zecnerod's time-based estimate. Information only; never used to decide anything.
    pub verification_progress: Option<f64>,
    /// Connected peers: `getpeerinfo` on your own node, `/health` on the public node.
    pub peers: Option<u32>,
    /// The public node's `/health`, when it serves one.
    pub health: Option<Health>,
    /// Unix seconds.
    pub at: u64,
}

/// How far the wallet has got, for status displays and the send gate (API v3).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WalletSyncState {
    /// First block the Sapling scan covers.
    pub birthday: u32,
    /// Last block scanned for Sapling notes (None before the first scan).
    pub scanned_height: Option<u32>,
    /// Node tip at the last transparent refresh (0: never).
    pub transparent_height: u32,
    /// Node tip at the last successful sync round.
    pub node_tip: Option<u32>,
    /// Scanned height and transparent height both equal the node's tip.
    pub caught_up: bool,
}

/// How old a node view may be for sending.
pub const NODE_VIEW_MAX_AGE_SECS: u64 = 600;

/// The send gate: the wallet must have scanned exactly to the node's tip, its transparent
/// state must be from that tip, and the node must have peers where that is known. It
/// never looks at zecnerod's time-based `verificationprogress`.
pub fn send_gate(network: Network, mode: NodeMode, s: &WalletSyncState, node: Option<&NodeView>, now: u64) -> Result<()> {
    let Some(node) = node else {
        return Err(WalletError::NotSynced("the wallet has not reached the node yet".into()));
    };
    if now.saturating_sub(node.at) > NODE_VIEW_MAX_AGE_SECS {
        return Err(WalletError::NotSynced("no recent answer from the node".into()));
    }
    let tip = node.tip;
    match s.scanned_height {
        Some(h) if h == tip => {}
        Some(h) => return Err(WalletError::NotSynced(format!("the wallet has scanned to block {h} of {tip}"))),
        None => return Err(WalletError::NotSynced(format!("the wallet has not scanned any blocks yet (node at {tip})"))),
    }
    if s.transparent_height != tip {
        return Err(WalletError::NotSynced(format!(
            "the transparent balance is from block {}, the node is at {tip}",
            s.transparent_height
        )));
    }
    let health = node.health.as_ref();
    match mode {
        NodeMode::OwnNode => {
            if network != Network::Regtest && node.peers == Some(0) {
                return Err(WalletError::NotSynced("your node has no peers, so its tip may be old".into()));
            }
        }
        // A Regtest node never has peers, so it never reports itself synced.
        NodeMode::Public | NodeMode::Custom if network == Network::Regtest => {}
        NodeMode::Public | NodeMode::Custom => {
            let who = if mode == NodeMode::Public { "the public node" } else { "the node" };
            if health.and_then(|h| h.synced) == Some(false) {
                return Err(WalletError::NotSynced(format!("{who} is still catching up with the network")));
            }
            let peers = health.and_then(|h| h.peers).or(node.peers);
            if peers == Some(0) {
                return Err(WalletError::NotSynced(format!("{who} has no peers, so its tip may be old")));
            }
        }
    }
    Ok(())
}

/// A node's answers to the status calls.
pub(crate) struct Probe {
    pub view: NodeView,
    pub chain: String,
}

/// Asks the node for its tip and checks it serves `network`. The genesis check costs a
/// call, so the wallet does it once per node.
pub(crate) fn probe(rpc: &Rpc, network: Network, check_genesis: bool) -> Result<Probe> {
    let info = rpc.blockchain_info()?;
    let chain = info.get("chain").and_then(Value::as_str).unwrap_or("").to_string();
    if chain != network.node_chain_name() {
        return Err(WalletError::NodeNetworkMismatch { wallet: network, node: chain });
    }
    if check_genesis {
        let genesis = rpc.block_hash(0)?;
        let is_regtest = genesis == crate::params::REGTEST_GENESIS_HASH;
        if is_regtest != (network == Network::Regtest) {
            return Err(WalletError::NodeNetworkMismatch {
                wallet: network,
                node: if is_regtest { "Regtest".into() } else { format!("test (genesis {genesis})") },
            });
        }
    }
    let tip = info
        .get("blocks")
        .and_then(Value::as_u64)
        .map(|b| b as u32)
        .ok_or_else(|| WalletError::Internal("getblockchaininfo without blocks".into()))?;
    // NU1's and NU2's activation heights as the node has them ("upgrades" keyed by branch id).
    // Regtest takes them from the node (they are node configuration); on Mainnet and the
    // Testnet each must equal the wallet's own, or the two would sign under different rules.
    let node_height = |branch: &str| {
        info.get("upgrades")
            .and_then(Value::as_object)
            .and_then(|u| u.iter().find(|(k, _)| k.eq_ignore_ascii_case(branch)))
            .and_then(|(_, v)| v.get("activationheight").and_then(Value::as_u64))
            .map(|h| h as u32)
    };
    let node_nu1 = node_height("02524d5a");
    let node_nu2 = node_height("03524d5a");
    if network == Network::Regtest {
        crate::params::set_regtest_nu1_height(node_nu1);
        crate::params::set_regtest_nu2_height(node_nu2);
    } else {
        for (name, node, ours) in [("NU1", node_nu1, network.nu1_height()), ("NU2", node_nu2, network.nu2_height())] {
            if let Some(h) = node.filter(|h| Some(*h) != ours) {
                let ours = ours.map(|o| format!("at block {o}")).unwrap_or_else(|| "never".into());
                return Err(WalletError::Internal(format!(
                    "the node activates {name} at block {h}, this wallet {ours}; update the wallet or the node"
                )));
            }
        }
    }
    // The node must be signing-compatible with us: its next block's branch id is the one this
    // wallet uses for that height.
    if let Some(next) = info.pointer("/consensus/nextblock").and_then(Value::as_str) {
        let want = u32::from(crate::params::branch_id_for(network, tip + 1));
        if u32::from_str_radix(next, 16).ok() != Some(want) {
            return Err(WalletError::Internal(format!(
                "node reports next-block branch id {next}, expected {want:08x} for block {}; update the wallet or the node",
                tip + 1
            )));
        }
    }
    let peer_count = || {
        rpc.call("getpeerinfo", json!([])).ok().and_then(|v| {
            v.as_array().map(|a| {
                a.iter()
                    .filter(|p| p.get("connection_state").and_then(Value::as_str).is_none_or(|c| c == "connected"))
                    .count() as u32
            })
        })
    };
    let (peers, health) = match rpc.config().mode {
        NodeMode::OwnNode => (peer_count(), None),
        // The public node does not allow getpeerinfo (it lists peer IPs): /health only.
        NodeMode::Public => match rpc.health() {
            Ok(h) => (h.as_ref().and_then(|h| h.peers), h),
            Err(e @ WalletError::NodeBusy(_)) => return Err(e),
            Err(_) => (None, None),
        },
        NodeMode::Custom => match rpc.health() {
            Ok(Some(h)) => (h.peers, Some(h)),
            _ => (peer_count(), None),
        },
    };
    Ok(Probe {
        view: NodeView {
            tip,
            best_block_hash: info.get("bestblockhash").and_then(Value::as_str).map(str::to_string),
            verification_progress: info.get("verificationprogress").and_then(Value::as_f64),
            peers,
            health,
            at: crate::wallet::now(),
        },
        chain,
    })
}

/// Everything one sync round needs, copied out of the wallet (no secrets beyond the
/// Sapling and Orchard full viewing keys).
pub struct SyncJob {
    pub(crate) network: Network,
    pub(crate) rpc: RpcConfig,
    pub(crate) check_genesis: bool,
    /// Every transparent address of the wallet.
    pub(crate) known: Vec<String>,
    /// The next unused addresses of each chain (gap limit).
    pub(crate) lookahead: Vec<(Chain, u32, String)>,
    /// Transparent transactions already on file, with their heights.
    pub(crate) stored: HashMap<String, Option<u32>>,
    /// Pending sends: txid, the signed transaction (hex, empty if an older wallet signed it)
    /// and the expiry height.
    pub(crate) pending: Vec<(String, String, u32)>,
    pub(crate) sapling: SaplingState,
    pub(crate) sapling_gen: u64,
    /// Full viewing keys of a seeded wallet, or what a watch-only wallet imported (v4.2).
    pub(crate) keys: crate::viewkey::ViewingKeys,
    pub(crate) progress: Arc<ScanProgress>,
}

pub(crate) struct TransparentFetch {
    pub tip: u32,
    /// Look-ahead addresses that turned out to be used.
    pub used: Vec<(Chain, u32)>,
    /// Every transaction of the known addresses, and of their unspent outputs.
    pub txids: Vec<String>,
    pub utxos: Vec<NodeUtxo>,
    pub fetched: Vec<TxInfo>,
}

/// The network results of a round, applied by [`crate::Wallet::finish_sync`].
pub struct SyncOutcome {
    pub(crate) probe: Result<Probe>,
    pub(crate) transparent: Option<Result<TransparentFetch>>,
    pub(crate) mempool: Option<HashSet<String>>,
    pub(crate) sapling: SaplingState,
    pub(crate) sapling_gen: u64,
    pub(crate) scan: Option<Result<ScanReport>>,
    pub(crate) rpc: RpcConfig,
}

impl SyncJob {
    /// Runs the round's network I/O. The Sapling scan stops after about `budget`.
    pub fn run(self, budget: Option<Duration>) -> SyncOutcome {
        let mut out = SyncOutcome {
            probe: Err(WalletError::Internal("not run".into())),
            transparent: None,
            mempool: None,
            sapling: self.sapling.clone(),
            sapling_gen: self.sapling_gen,
            scan: None,
            rpc: self.rpc.clone(),
        };
        let rpc = match Rpc::new(self.rpc.clone()) {
            Ok(r) => r,
            Err(e) => {
                out.probe = Err(e);
                return out;
            }
        };
        out.probe = probe(&rpc, self.network, self.check_genesis);
        let Ok(p) = &out.probe else { return out };
        let tip = p.view.tip;
        out.transparent = Some(self.fetch_transparent(&rpc, tip));
        if !self.pending.is_empty() {
            out.mempool = rpc.raw_mempool().ok().map(|v| v.into_iter().collect());
        }
        let mut st = self.sapling;
        out.scan = Some(sapling::scan_view(
            &mut st,
            self.network,
            &self.keys,
            &rpc,
            tip,
            &self.progress,
            budget,
        ));
        // A pending send that the node has neither mined nor kept in its mempool goes out
        // again: zecnerod puts no transaction of a block that a reorg removed back into its
        // mempool once the mempool has seen that block. Only with the scan at the tip, which
        // says what is mined. The answer changes nothing here; a send that cannot be mined is
        // still settled at its expiry.
        let at_tip = st.scanned_height() == Some(tip);
        if let Some(mempool) = out.mempool.as_ref().filter(|_| at_tip) {
            let fetched: &[TxInfo] = match &out.transparent {
                Some(Ok(f)) => &f.fetched,
                _ => &[],
            };
            for (txid, raw_hex, expiry) in &self.pending {
                let mined = st
                    .txs
                    .get(txid)
                    .or_else(|| fetched.iter().find(|t| &t.txid == txid))
                    .is_some_and(|t| t.height.is_some());
                if !raw_hex.is_empty() && tip < *expiry && !mempool.contains(txid) && !mined {
                    let _ = rpc.send_raw_transaction(raw_hex, txid);
                }
            }
        }
        out.sapling = st;
        out
    }

    fn fetch_transparent(&self, rpc: &Rpc, tip: u32) -> Result<TransparentFetch> {
        // A watch-only wallet has no transparent addresses: nothing to ask the node.
        if self.known.is_empty() && self.lookahead.is_empty() {
            return Ok(TransparentFetch {
                tip,
                used: vec![],
                txids: vec![],
                utxos: vec![],
                fetched: vec![],
            });
        }
        let end = tip.max(1);
        // Gap limit: which look-ahead addresses have any transaction. One call for all of
        // them; per address only when that finds something.
        let all: Vec<String> = self.lookahead.iter().map(|(_, _, a)| a.clone()).collect();
        let mut used = vec![];
        if !rpc.address_txids(&all, 1, end)?.is_empty() {
            let calls: Vec<(&str, Value)> = self
                .lookahead
                .iter()
                .map(|(_, _, a)| ("getaddresstxids", json!([{"addresses": [a], "start": 1, "end": end}])))
                .collect();
            for ((chain, i, _), r) in self.lookahead.iter().zip(rpc.batch(&calls)?) {
                if r?.as_array().is_some_and(|a| !a.is_empty()) {
                    used.push((*chain, *i));
                }
            }
        }
        let mut txids = rpc.address_txids(&self.known, 1, end)?;
        let utxos = rpc.address_utxos(&self.known)?;
        // A coin's own transaction is needed too (coinbase or not), listed or not.
        for u in &utxos {
            if !txids.contains(&u.txid) {
                txids.push(u.txid.clone());
            }
        }
        // Details only for transactions that are new or still within reorg reach.
        let settled = |h: Option<u32>| h.is_some_and(|h| h + REORG_DEPTH < tip);
        let mut want: Vec<&String> = txids.iter().filter(|t| !self.stored.get(*t).is_some_and(|h| settled(*h))).collect();
        want.sort();
        want.dedup();
        let calls: Vec<(&str, Value)> = want.iter().map(|t| ("getrawtransaction", json!([t, 1]))).collect();
        let mut fetched = vec![];
        for (t, r) in want.iter().zip(rpc.batch(&calls)?) {
            fetched.push(
                tx_info_from_verbose_view(self.network, &r?, &self.keys)
                    .map_err(|e| WalletError::Internal(format!("transaction {t}: {e}")))?,
            );
        }
        Ok(TransparentFetch { tip, used, txids, utxos, fetched })
    }
}

/// A `getrawtransaction <txid> 1` answer as a history record (parsed from its `hex`).
pub fn tx_info_from_verbose(
    network: Network,
    v: &Value,
    dfvk: &DiversifiableFullViewingKey,
    ofvk: &orchard::keys::FullViewingKey,
) -> Result<TxInfo> {
    tx_info_from_verbose_view(
        network,
        v,
        &crate::viewkey::ViewingKeys::full(dfvk.clone(), ofvk.clone()),
    )
}

/// As [`tx_info_from_verbose`], with whatever viewing keys the wallet has (API v4.2).
pub fn tx_info_from_verbose_view(
    network: Network,
    v: &Value,
    keys: &crate::viewkey::ViewingKeys,
) -> Result<TxInfo> {
    let raw = v
        .get("hex")
        .and_then(Value::as_str)
        .and_then(|h| hex::decode(h).ok())
        .ok_or_else(|| WalletError::Internal("getrawtransaction without hex".into()))?;
    let tx = zcash_primitives::transaction::Transaction::read(&raw[..], zcash_protocol::consensus::BranchId::Nu6)
        .map_err(|e| WalletError::Internal(format!("tx parse: {e}")))?;
    let height = v.get("height").and_then(Value::as_i64).filter(|h| *h > 0).map(|h| h as u32);
    let time = v.get("blocktime").or_else(|| v.get("time")).and_then(Value::as_i64);
    Ok(sapling::tx_info_view(network, &tx, height, time, keys))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(tip: u32, peers: Option<u32>, health: Option<Health>) -> NodeView {
        NodeView { tip, best_block_hash: None, verification_progress: Some(0.97), peers, health, at: 1000 }
    }

    fn state(scanned: Option<u32>, t: u32) -> WalletSyncState {
        WalletSyncState { birthday: 1, scanned_height: scanned, transparent_height: t, node_tip: None, caught_up: false }
    }

    fn not_synced(r: Result<()>) -> bool {
        matches!(r, Err(WalletError::NotSynced(_)))
    }

    #[test]
    fn gate_own_node() {
        let m = NodeMode::OwnNode;
        let net = Network::Testnet;
        // At the tip with peers: open, whatever verificationprogress says (0.97 here).
        assert!(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, Some(3), None)), 1000).is_ok());
        // Still scanning, or transparent state from an older tip.
        assert!(not_synced(send_gate(net, m, &state(Some(2050), 2134), Some(&view(2134, Some(3), None)), 1000)));
        assert!(not_synced(send_gate(net, m, &state(None, 2134), Some(&view(2134, Some(3), None)), 1000)));
        assert!(not_synced(send_gate(net, m, &state(Some(2134), 2133), Some(&view(2134, Some(3), None)), 1000)));
        // No peers on Testnet: closed. Unknown peer count: not held against the node.
        assert!(not_synced(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, Some(0), None)), 1000)));
        assert!(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, None, None)), 1000).is_ok());
        // Regtest has no peers by design.
        assert!(send_gate(Network::Regtest, m, &state(Some(5), 5), Some(&view(5, Some(0), None)), 1000).is_ok());
        // Never reached the node, or a stale answer.
        assert!(not_synced(send_gate(net, m, &state(Some(5), 5), None, 1000)));
        assert!(not_synced(send_gate(net, m, &state(Some(5), 5), Some(&view(5, Some(3), None)), 1000 + 601)));
    }

    #[test]
    fn gate_public_node() {
        let m = NodeMode::Public;
        let net = Network::Testnet;
        let h = |peers, synced| Some(Health { height: Some(2134), peers: Some(peers), synced: Some(synced), network_height: None });
        assert!(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, Some(8), h(8, true))), 1000).is_ok());
        assert!(not_synced(send_gate(net, m, &state(Some(2133), 2134), Some(&view(2134, Some(8), h(8, true))), 1000)));
        // The public node says it is behind, or has no peers.
        assert!(not_synced(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, Some(8), h(8, false))), 1000)));
        assert!(not_synced(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, Some(0), h(0, true))), 1000)));
        // No /health answer: the scan-equals-tip rule still holds.
        assert!(send_gate(net, m, &state(Some(2134), 2134), Some(&view(2134, None, None)), 1000).is_ok());
        assert!(not_synced(send_gate(net, m, &state(Some(10), 2134), Some(&view(2134, None, None)), 1000)));
        // A Regtest gateway has no peers and says so; that is not held against it.
        let r = Some(Health { height: Some(5), peers: Some(0), synced: Some(false), network_height: None });
        assert!(send_gate(Network::Regtest, m, &state(Some(5), 5), Some(&view(5, Some(0), r)), 1000).is_ok());
    }

    #[test]
    fn gate_custom_node() {
        let m = NodeMode::Custom;
        let net = Network::Testnet;
        // A plain zecnerod behind TLS: peers from getpeerinfo, no /health.
        assert!(send_gate(net, m, &state(Some(90), 90), Some(&view(90, Some(2), None)), 1000).is_ok());
        assert!(not_synced(send_gate(net, m, &state(Some(90), 90), Some(&view(90, Some(0), None)), 1000)));
        assert!(not_synced(send_gate(net, m, &state(Some(89), 90), Some(&view(90, Some(2), None)), 1000)));
        // A gateway with /health.
        let h = Some(Health { height: Some(90), peers: Some(4), synced: Some(false), network_height: Some(120) });
        assert!(not_synced(send_gate(net, m, &state(Some(90), 90), Some(&view(90, Some(4), h)), 1000)));
    }

    /// `probe` refuses a node on another network, or one that signs under other rules, before
    /// the wallet uses anything it says: the chain name, the genesis block (Regtest or not),
    /// NU1 or NU2 at other heights than the wallet's on the Testnet, a next-block branch id
    /// other than the wallet's. Regtest takes its NU1 and NU2 heights from the node. Only
    /// connected peers count.
    #[test]
    fn probe_refuses_a_node_under_other_rules() {
        use crate::params::{
            branch_id_for, REGTEST_GENESIS_HASH, TESTNET_NU1_HEIGHT, TESTNET_NU2_HEIGHT,
            ZECNERO_NU2_BRANCH_ID,
        };
        use crate::rpc::tests::fake_node;
        let _g = crate::params::REGTEST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let tip = TESTNET_NU1_HEIGHT + 100;
        let next = format!(
            "{:08x}",
            u32::from(branch_id_for(Network::Testnet, tip + 1))
        );
        let answer = |result: Value| {
            (
                200,
                json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string(),
            )
        };
        let info = |chain: &str, nu1: u32, nu2: u32, next: &str| {
            answer(json!({
                "chain": chain,
                "blocks": tip,
                "bestblockhash": "ab".repeat(32),
                "upgrades": {
                    "02524d5a": {"activationheight": nu1},
                    "03524D5A": {"activationheight": nu2},
                },
                "consensus": {"nextblock": next},
            }))
        };
        let genesis = |h: &str| answer(json!(h));
        let testnet_genesis = "00".repeat(32);
        let peers = answer(json!([
            {"connection_state": "connected"},
            {"connection_state": "connecting"},
            {}
        ]));
        let probe_with = |net: Network, answers: Vec<(u16, String)>| {
            let cfg = RpcConfig {
                url: fake_node(answers),
                cookie_path: None,
                timeout_secs: 15,
                mode: NodeMode::OwnNode,
            };
            probe(&Rpc::new(cfg).unwrap(), net, true)
        };
        let testnet = |chain: &str, nu1: u32, nu2: u32, next: &str, g: &str| {
            probe_with(
                Network::Testnet,
                vec![info(chain, nu1, nu2, next), genesis(g), peers.clone()],
            )
        };
        let (nu1, nu2) = (TESTNET_NU1_HEIGHT, TESTNET_NU2_HEIGHT);

        let p = testnet("test", nu1, nu2, &next, &testnet_genesis).unwrap();
        assert_eq!(
            (p.view.tip, p.view.peers, p.chain.as_str()),
            (tip, Some(2), "test")
        );

        let mismatch = |r: Result<Probe>| matches!(r, Err(WalletError::NodeNetworkMismatch { .. }));
        assert!(mismatch(testnet("main", nu1, nu2, &next, &testnet_genesis)));
        assert!(mismatch(testnet(
            "test",
            nu1,
            nu2,
            &next,
            REGTEST_GENESIS_HASH
        )));
        assert!(mismatch(probe_with(
            Network::Regtest,
            vec![info("test", nu1, nu2, &next), genesis(&testnet_genesis)]
        )));

        let other_rules = |r: Result<Probe>| matches!(r, Err(WalletError::Internal(m)) if m.contains("update the wallet or the node"));
        assert!(other_rules(testnet(
            "test",
            nu1 + 1,
            nu2,
            &next,
            &testnet_genesis
        )));
        assert!(other_rules(testnet(
            "test",
            nu1,
            nu2 - 1,
            &next,
            &testnet_genesis
        )));
        assert!(other_rules(testnet(
            "test",
            nu1,
            nu2,
            "01524d5a",
            &testnet_genesis
        )));

        let regtest_next = format!("{ZECNERO_NU2_BRANCH_ID:08x}");
        let p = probe_with(
            Network::Regtest,
            vec![
                info("test", 7, 9, &regtest_next),
                genesis(REGTEST_GENESIS_HASH),
                answer(json!([])),
            ],
        )
        .unwrap();
        assert_eq!(p.view.peers, Some(0));
        assert_eq!(
            (Network::Regtest.nu1_height(), Network::Regtest.nu2_height()),
            (Some(7), Some(9))
        );
        crate::params::set_regtest_nu1_height(None);
        crate::params::set_regtest_nu2_height(None);
    }
}
