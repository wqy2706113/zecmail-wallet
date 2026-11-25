//! Blocking JSON-RPC client for zecnerod.
//!
//! Three ways to reach a node ([`NodeMode`]): the public Zecnero node over HTTPS (no
//! credentials, peer count from `GET /health`), zecnerod on this computer (loopback URL,
//! cookie auth), or a custom URL (HTTPS, or HTTP on loopback). Keys, scanning and signing
//! never leave the wallet in any mode; see API.md "Node modes" for what a node learns.
//!
//! Plain-HTTP (loopback) requests open a fresh connection each time. Measured from Windows
//! against zecnerod in WSL: a reused keep-alive connection took 46-50 ms per request,
//! because the request goes out as two writes (headers, then body) and the WSL localhost
//! relay holds the second one until the first is acknowledged; a fresh connection took
//! about 1 ms. HTTPS connections are reused (the TLS handshake is the expensive part).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::error::{Result, WalletError};
use crate::params::Network;

/// The public Zecnero node (a JSON-RPC gateway with a method allowlist in front of a
/// seed node's zecnerod). Testnet only for now.
pub const PUBLIC_NODE_URL: &str = "https://node.zecnero.org";

/// Largest JSON-RPC batch the wallet sends.
pub const MAX_BATCH: usize = 50;
/// Most addresses in one `getaddresstxids` / `getaddressutxos` call.
pub const MAX_ADDRESSES_PER_CALL: usize = 200;

/// Pause before each retry of a transient failure (unreachable, HTTP 429/502/503/504).
const BACKOFF_SECS: [u64; 4] = [1, 2, 4, 8];
/// Longest `Retry-After` the wallet honours.
const MAX_RETRY_AFTER_SECS: u64 = 60;

/// How the wallet reaches a node (API v3).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub enum NodeMode {
    /// The public Zecnero node ([`PUBLIC_NODE_URL`]). No credentials are sent.
    Public,
    /// zecnerod on this computer: loopback URL and cookie auth. Wallet files written
    /// before node modes existed open in this mode.
    #[default]
    OwnNode,
    /// Another node chosen by the user: `https://`, or `http://` on loopback only. No
    /// credentials are sent.
    Custom,
}

impl std::fmt::Display for NodeMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            NodeMode::Public => "public",
            NodeMode::OwnNode => "own",
            NodeMode::Custom => "custom",
        })
    }
}

impl std::str::FromStr for NodeMode {
    type Err = WalletError;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "public" => Ok(NodeMode::Public),
            "own" | "own-node" | "local" => Ok(NodeMode::OwnNode),
            "custom" => Ok(NodeMode::Custom),
            other => Err(WalletError::InvalidNodeUrl(format!("unknown node mode {other}; use public, own or custom"))),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RpcConfig {
    pub url: String,
    /// zecnerod's `.cookie` file. Only read in [`NodeMode::OwnNode`].
    pub cookie_path: Option<PathBuf>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub mode: NodeMode,
}

fn default_timeout() -> u64 {
    15
}

/// zecnerod's default cache directory under `base`, where it writes its RPC cookie (zebra-chain
/// `common::cache_dir_in`): `zecnerod`, or `zebra` when only that directory of an older install
/// exists and it holds no Mainnet data.
fn node_cache_dir_in(base: &std::path::Path) -> PathBuf {
    let current = base.join("zecnerod");
    let legacy = base.join("zebra");
    if !current.exists() && legacy.is_dir() && !holds_mainnet_data(&legacy) {
        legacy
    } else {
        current
    }
}

/// Whether `dir` holds a Mainnet state database or peer cache (zebra-chain
/// `common::holds_mainnet_data`). Zecnero nodes used a `zebra` directory only before Mainnet
/// existed, so one that does belongs to a Zcash Zebra node.
fn holds_mainnet_data(dir: &std::path::Path) -> bool {
    let mainnet_state = std::fs::read_dir(dir.join("state")).is_ok_and(|versions| {
        versions
            .flatten()
            .any(|v| v.path().join("mainnet").exists())
    });
    mainnet_state || dir.join("network").join("mainnet.peers").exists()
}

impl RpcConfig {
    /// zecnerod on this computer at the network's default RPC port, with zecnerod's
    /// default cookie file (`.cookie` in `node_cache_dir_in` of `dirs::cache_dir()`).
    pub fn default_for(network: Network) -> RpcConfig {
        RpcConfig {
            url: format!("http://127.0.0.1:{}", network.default_rpc_port()),
            cookie_path: dirs::cache_dir().map(|d| node_cache_dir_in(&d).join(".cookie")),
            timeout_secs: default_timeout(),
            mode: NodeMode::OwnNode,
        }
    }

    /// Same as [`RpcConfig::default_for`].
    pub fn own_node(network: Network) -> RpcConfig {
        Self::default_for(network)
    }

    /// The public node for `network`. Only Testnet has one.
    pub fn public(network: Network) -> Result<RpcConfig> {
        match network {
            Network::Testnet => Ok(RpcConfig {
                url: PUBLIC_NODE_URL.into(),
                cookie_path: None,
                timeout_secs: 30,
                mode: NodeMode::Public,
            }),
            other => Err(WalletError::NoPublicNode(other)),
        }
    }

    /// A node at `url`: `https://`, or `http://` on 127.0.0.1 / localhost / [::1].
    pub fn custom(url: &str) -> Result<RpcConfig> {
        let c = RpcConfig {
            url: url.trim().trim_end_matches('/').to_string(),
            cookie_path: None,
            timeout_secs: 30,
            mode: NodeMode::Custom,
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        let u = url::Url::parse(&self.url).map_err(|_| self.bad_url())?;
        if !u.username().is_empty() || u.password().is_some() || u.query().is_some() {
            return Err(self.bad_url());
        }
        let loopback = match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => return Err(self.bad_url()),
        };
        match (self.mode, u.scheme()) {
            // Own node: loopback only, as before node modes existed.
            (NodeMode::OwnNode, "http" | "https") if loopback => Ok(()),
            (NodeMode::OwnNode, _) => Err(WalletError::NonLoopbackRpc(self.url.clone())),
            // Anything that leaves this computer must be encrypted.
            (_, "https") => Ok(()),
            (_, "http") if loopback => Ok(()),
            _ => Err(self.bad_url()),
        }
    }

    fn bad_url(&self) -> WalletError {
        match self.mode {
            NodeMode::OwnNode => WalletError::NonLoopbackRpc(self.url.clone()),
            _ => WalletError::InvalidNodeUrl(self.url.clone()),
        }
    }

    fn is_remote(&self) -> bool {
        !self.url.starts_with("http://")
    }

    /// A short description for status lines, never containing credentials.
    pub fn describe(&self) -> String {
        match self.mode {
            NodeMode::Public => format!("public node {}", self.url),
            NodeMode::OwnNode => format!("your node at {}", self.url),
            NodeMode::Custom => format!("node at {}", self.url),
        }
    }
}

/// `GET /health` of the public node (and of custom nodes that serve it).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Health {
    /// The node's tip.
    pub height: Option<u32>,
    /// Connected peers.
    pub peers: Option<u32>,
    /// The node's own view of whether it has caught up with its peers.
    pub synced: Option<bool>,
    /// The best tip its peers announce (`peer_best_height`), when the gateway knows it.
    pub network_height: Option<u32>,
}

impl Health {
    fn from_json(v: &Value) -> Health {
        let num = |keys: &[&str]| keys.iter().find_map(|k| v.get(*k).and_then(Value::as_u64)).map(|x| x as u32);
        Health {
            height: num(&["height", "blocks", "node_height"]),
            peers: num(&["peers", "peer_count", "connections"]),
            synced: v.get("synced").and_then(Value::as_bool),
            network_height: num(&["peer_best_height", "network_height"]),
        }
    }
}

pub struct Rpc {
    cfg: RpcConfig,
    agent: ureq::Agent,
    auth: Mutex<Option<Zeroizing<String>>>,
    batch_ok: AtomicBool,
    next_id: AtomicU64,
    retries: bool,
}

/// One call's outcome inside a batch.
pub type CallResult = Result<Value>;

impl Rpc {
    pub fn new(cfg: RpcConfig) -> Result<Rpc> {
        cfg.validate()?;
        let mut b = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
            .user_agent(concat!("zecnero-wallet/", env!("CARGO_PKG_VERSION")));
        if !cfg.is_remote() {
            b = b.max_idle_connections(0);
        }
        // An unreachable own node is not transient: fail at once. A remote node may be
        // briefly unreachable or rate-limiting; retry with backoff.
        let retries = cfg.mode != NodeMode::OwnNode;
        Ok(Rpc { agent: b.build(), cfg, auth: Mutex::new(None), batch_ok: AtomicBool::new(true), next_id: AtomicU64::new(1), retries })
    }

    pub fn config(&self) -> &RpcConfig {
        &self.cfg
    }

    /// Turns retries off (or on). Tests use it to see the first failure.
    pub fn set_retries(&mut self, on: bool) {
        self.retries = on;
    }

    fn auth_header(&self, reload: bool) -> Result<Option<Zeroizing<String>>> {
        if self.cfg.mode != NodeMode::OwnNode {
            return Ok(None);
        }
        let Some(p) = &self.cfg.cookie_path else { return Ok(None) };
        let mut cached = self.auth.lock().unwrap_or_else(|e| e.into_inner());
        if reload || cached.is_none() {
            let c = Zeroizing::new(
                std::fs::read_to_string(p)
                    .map_err(|e| WalletError::CookieUnreadable(format!("{}: {e}", p.display())))?,
            );
            let c = c.trim();
            if !c.contains(':') {
                return Err(WalletError::CookieUnreadable(format!("{}: unexpected format", p.display())));
            }
            *cached = Some(Zeroizing::new(format!("Basic {}", B64.encode(c.as_bytes()))));
        }
        Ok(cached.clone())
    }

    /// POSTs `body` and returns the parsed JSON, retrying transient failures when
    /// `idempotent`. zecnerod rotates its cookie on restart, so a 401 re-reads it once.
    fn post(&self, body: &Value, idempotent: bool) -> Result<Value> {
        let mut reloaded = false;
        let mut attempt = 0usize;
        loop {
            let auth = self.auth_header(reloaded)?;
            let mut req = self.agent.post(&self.cfg.url).set("content-type", "application/json");
            if let Some(a) = &auth {
                req = req.set("authorization", a);
            }
            let err = match req.send_json(body) {
                Ok(r) => {
                    return r.into_json::<Value>().map_err(|e| WalletError::NodeUnreachable(format!("bad JSON from the node: {e}")));
                }
                Err(e) => e,
            };
            let (retry_after, final_err) = match err {
                ureq::Error::Status(401, _) if self.cfg.mode == NodeMode::OwnNode && !reloaded => {
                    reloaded = true;
                    continue;
                }
                ureq::Error::Status(401, _) => {
                    return Err(WalletError::CookieUnreadable("node rejected the cookie (401)".into()));
                }
                ureq::Error::Status(429, r) => {
                    let after = r.header("retry-after").and_then(|s| s.trim().parse::<u64>().ok());
                    (after, WalletError::NodeBusy(format!("{} is rate-limiting requests (HTTP 429)", self.cfg.describe())))
                }
                ureq::Error::Status(413, r) => {
                    // Refused before it reached the node: nginx's body limit or a gateway's.
                    let text = r.into_string().unwrap_or_default();
                    return Err(WalletError::TooLarge(format!("{}: HTTP 413: {}", self.cfg.describe(), clip(&text))));
                }
                ureq::Error::Status(code @ (502..=504), r) => {
                    let after = r.header("retry-after").and_then(|s| s.trim().parse::<u64>().ok());
                    let text = r.into_string().unwrap_or_default();
                    // zecnero-gateway answers 503 "busy..." before it forwards anything (its caps
                    // on requests in flight, or a full queue for the node), so any call may be
                    // retried. Otherwise a gateway may have forwarded the request before failing:
                    // only idempotent calls are retried.
                    let busy = code == 503
                        && serde_json::from_str::<Value>(&text)
                            .ok()
                            .and_then(|v| v["error"]["message"].as_str().map(|m| m.starts_with("busy")))
                            .unwrap_or(false);
                    if busy {
                        (after, WalletError::NodeBusy(format!("{}: HTTP 503 {}", self.cfg.describe(), clip(&text))))
                    } else {
                        (None, WalletError::NodeUnreachable(format!("{}: HTTP {code} {}", self.cfg.describe(), clip(&text))))
                    }
                }
                ureq::Error::Status(code, r) => {
                    // JSON-RPC errors may come back with a non-200 status.
                    let text = r.into_string().unwrap_or_default();
                    if let Ok(v) = serde_json::from_str::<Value>(&text) {
                        return Ok(v);
                    }
                    return Err(WalletError::NodeUnreachable(format!("{}: HTTP {code}: {}", self.cfg.describe(), clip(&text))));
                }
                ureq::Error::Transport(t) => {
                    let nothing_sent = t.kind() == ureq::ErrorKind::ConnectionFailed || t.kind() == ureq::ErrorKind::Dns;
                    // A malformed answer's status line or header can be part of the message.
                    let e = WalletError::NodeUnreachable(format!("{}: {}", self.cfg.describe(), crate::display_text(&t.to_string())));
                    if !idempotent && !nothing_sent {
                        return Err(e);
                    }
                    (None, e)
                }
            };
            let retryable = self.retries && (idempotent || matches!(final_err, WalletError::NodeBusy(_)));
            if !retryable || attempt >= BACKOFF_SECS.len() {
                return Err(match final_err {
                    WalletError::NodeBusy(m) if attempt > 0 => WalletError::NodeBusy(format!("{m}; gave up after {} tries", attempt + 1)),
                    WalletError::NodeUnreachable(m) if attempt > 0 => {
                        WalletError::NodeUnreachable(format!("{m}; gave up after {} tries", attempt + 1))
                    }
                    e => e,
                });
            }
            let wait = retry_after.unwrap_or(BACKOFF_SECS[attempt]).min(MAX_RETRY_AFTER_SECS);
            std::thread::sleep(Duration::from_secs(wait));
            attempt += 1;
        }
    }

    fn request(&self, method: &str, params: Value) -> Value {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let v = self.post(&self.request(method, params), true)?;
        result_of(&v)
    }

    /// `sendrawtransaction` and anything else that must not be repeated blindly: only
    /// retried when nothing can have reached the node (connection refused, HTTP 429).
    pub fn call_once(&self, method: &str, params: Value) -> Result<Value> {
        let v = self.post(&self.request(method, params), false)?;
        result_of(&v)
    }

    /// Sends the calls as one JSON-RPC batch and returns their results in order. Falls back
    /// to single calls (for the rest of this `Rpc`'s life) if the node refuses batches.
    pub fn batch(&self, calls: &[(&str, Value)]) -> Result<Vec<CallResult>> {
        let mut out = Vec::with_capacity(calls.len());
        for chunk in calls.chunks(MAX_BATCH) {
            if chunk.len() > 1 && self.batch_ok.load(Ordering::Relaxed) {
                let reqs: Vec<Value> = chunk.iter().map(|(m, p)| self.request(m, p.clone())).collect();
                let ids: Vec<u64> = reqs.iter().map(|r| r["id"].as_u64().unwrap_or(0)).collect();
                match self.post(&Value::Array(reqs), true) {
                    Ok(Value::Array(items)) if items.len() == chunk.len() => {
                        let mut by_id: std::collections::HashMap<u64, Value> =
                            items.into_iter().filter_map(|v| Some((v.get("id")?.as_u64()?, v))).collect();
                        for id in ids {
                            out.push(match by_id.remove(&id) {
                                Some(v) => result_of(&v),
                                None => Err(WalletError::Internal("batch answer without a matching id".into())),
                            });
                        }
                        continue;
                    }
                    Ok(_) => self.batch_ok.store(false, Ordering::Relaxed),
                    Err(e @ (WalletError::NodeBusy(_) | WalletError::NodeUnreachable(_) | WalletError::CookieUnreadable(_))) => {
                        return Err(e)
                    }
                    Err(_) => self.batch_ok.store(false, Ordering::Relaxed),
                }
            }
            for (m, p) in chunk {
                out.push(self.call(m, p.clone()));
            }
        }
        Ok(out)
    }

    /// `GET <url>/health`. `Ok(None)` when the node does not serve it.
    pub fn health(&self) -> Result<Option<Health>> {
        let url = format!("{}/health", self.cfg.url.trim_end_matches('/'));
        match self.agent.get(&url).call() {
            Ok(r) => {
                let v: Value = r.into_json().map_err(|e| WalletError::NodeUnreachable(format!("bad /health answer: {e}")))?;
                Ok(Some(Health::from_json(&v)))
            }
            // zecnerod answers every GET with an error status: it has no /health.
            Err(ureq::Error::Status(429, _)) => {
                Err(WalletError::NodeBusy(format!("{} is rate-limiting requests (HTTP 429)", self.cfg.describe())))
            }
            Err(ureq::Error::Status(code, _)) if (500..600).contains(&code) && self.cfg.mode == NodeMode::Public => {
                Err(WalletError::NodeUnreachable(format!("{}: /health HTTP {code}", self.cfg.describe())))
            }
            Err(ureq::Error::Status(_, _)) => Ok(None),
            Err(ureq::Error::Transport(t)) => Err(WalletError::NodeUnreachable(format!(
                "{}: {}",
                self.cfg.describe(),
                crate::display_text(&t.to_string())
            ))),
        }
    }

    pub fn blockchain_info(&self) -> Result<Value> {
        self.call("getblockchaininfo", json!([]))
    }

    /// The node's tip, from `getblockchaininfo` (the public node does not allow
    /// `getblockcount`).
    pub fn block_count(&self) -> Result<u32> {
        let v = self.blockchain_info()?;
        v.get("blocks")
            .and_then(Value::as_u64)
            .map(|x| x as u32)
            .ok_or_else(|| WalletError::Internal("getblockchaininfo without blocks".into()))
    }

    pub fn block_hash(&self, height: u32) -> Result<String> {
        self.call("getblockhash", json!([height]))?
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| WalletError::Internal("bad getblockhash".into()))
    }

    pub fn address_utxos(&self, addrs: &[String]) -> Result<Vec<NodeUtxo>> {
        let mut out = vec![];
        for chunk in addrs.chunks(MAX_ADDRESSES_PER_CALL) {
            let v = self.call("getaddressutxos", json!([{"addresses": chunk}]))?;
            let mut part: Vec<NodeUtxo> =
                serde_json::from_value(v).map_err(|e| WalletError::Internal(format!("getaddressutxos: {e}")))?;
            out.append(&mut part);
        }
        Ok(out)
    }

    pub fn address_txids(&self, addrs: &[String], start: u32, end: u32) -> Result<Vec<String>> {
        let mut out: Vec<String> = vec![];
        let mut seen = std::collections::HashSet::new();
        for chunk in addrs.chunks(MAX_ADDRESSES_PER_CALL) {
            let v = self.call("getaddresstxids", json!([{"addresses": chunk, "start": start, "end": end}]))?;
            let part: Vec<String> =
                serde_json::from_value(v).map_err(|e| WalletError::Internal(format!("getaddresstxids: {e}")))?;
            out.extend(part.into_iter().filter(|t| seen.insert(t.clone())));
        }
        Ok(out)
    }

    pub fn raw_transaction_verbose(&self, txid: &str) -> Result<Value> {
        self.call("getrawtransaction", json!([txid, 1]))
    }

    pub fn raw_mempool(&self) -> Result<Vec<String>> {
        let v = self.call("getrawmempool", json!([]))?;
        serde_json::from_value(v).map_err(|e| WalletError::Internal(format!("getrawmempool: {e}")))
    }

    /// Broadcasts a raw transaction. "Already in the mempool" counts as success.
    pub fn send_raw_transaction(&self, hex: &str, txid: &str) -> Result<String> {
        match self.call_once("sendrawtransaction", json!([hex])) {
            Ok(v) => v.as_str().map(str::to_string).ok_or_else(|| WalletError::Internal("bad sendrawtransaction".into())),
            Err(WalletError::Rpc { message, .. }) if message.contains("already exists in mempool") => Ok(txid.to_string()),
            Err(e) => Err(e),
        }
    }
}

fn result_of(v: &Value) -> Result<Value> {
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        return Err(rpc_err(e));
    }
    let mut r = v.get("result").cloned().unwrap_or(Value::Null);
    strip_controls(&mut r);
    Ok(r)
}

/// Removes control characters from every string in a node's answer ([`crate::display_text`]).
/// Nothing the wallet reads from a node has them, and its strings reach messages and status.
fn strip_controls(v: &mut Value) {
    match v {
        Value::String(s) if s.chars().any(char::is_control) => *s = crate::display_text(s),
        Value::Array(a) => a.iter_mut().for_each(strip_controls),
        Value::Object(o) => o.values_mut().for_each(strip_controls),
        _ => {}
    }
}

/// A node's error page, short and without control characters, for a message.
fn clip(s: &str) -> String {
    let s = crate::display_text(s);
    let s = s.trim();
    if s.chars().count() > 200 {
        format!("{}…", s.chars().take(200).collect::<String>())
    } else {
        s.to_string()
    }
}

fn rpc_err(e: &Value) -> WalletError {
    WalletError::Rpc {
        code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
        message: crate::display_text(
            e.get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
        ),
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct NodeUtxo {
    pub address: String,
    pub txid: String,
    #[serde(rename = "outputIndex")]
    pub output_index: u32,
    pub script: String,
    pub satoshis: u64,
    pub height: u32,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[test]
    fn own_node_is_loopback_only() {
        let mut c = RpcConfig::default_for(Network::Testnet);
        assert_eq!(c.mode, NodeMode::OwnNode);
        assert!(c.validate().is_ok());
        c.url = "http://localhost:1".into();
        assert!(c.validate().is_ok());
        c.url = "http://[::1]:1".into();
        assert!(c.validate().is_ok());
        for bad in ["http://10.0.0.1:18732", "http://example.com", "https://example.com", "http://127.0.0.1.evil.com", "file:///etc"] {
            c.url = bad.into();
            assert!(matches!(c.validate(), Err(WalletError::NonLoopbackRpc(_))), "{bad}");
        }
    }

    #[test]
    fn public_and_custom_need_tls_off_loopback() {
        let p = RpcConfig::public(Network::Testnet).unwrap();
        assert_eq!((p.url.as_str(), p.mode, p.cookie_path.clone()), (PUBLIC_NODE_URL, NodeMode::Public, None));
        assert!(p.validate().is_ok());
        assert!(matches!(RpcConfig::public(Network::Regtest), Err(WalletError::NoPublicNode(_))));
        assert!(matches!(RpcConfig::public(Network::Mainnet), Err(WalletError::NoPublicNode(_))));
        for ok in ["https://node.example.org", "https://node.example.org:8443/", "http://127.0.0.1:38800", "http://localhost:1"] {
            assert!(RpcConfig::custom(ok).is_ok(), "{ok}");
        }
        for bad in ["http://node.example.org", "http://10.0.0.1:18732", "ftp://x", "https://user:pw@node.example.org", "https://n.org/?k=1"] {
            assert!(matches!(RpcConfig::custom(bad), Err(WalletError::InvalidNodeUrl(_))), "{bad}");
        }
    }

    #[test]
    fn old_files_open_as_own_node() {
        let c: RpcConfig =
            serde_json::from_str(r#"{"url":"http://127.0.0.1:18732","cookie_path":"/c","timeout_secs":15}"#).unwrap();
        assert_eq!(c.mode, NodeMode::OwnNode);
    }

    #[test]
    fn no_auth_header_outside_own_node() {
        let dir = tempfile::tempdir().unwrap();
        let ck = dir.path().join(".cookie");
        std::fs::write(&ck, "__cookie__:secret").unwrap();
        let mut c = RpcConfig::custom("http://127.0.0.1:1").unwrap();
        c.cookie_path = Some(ck.clone());
        assert!(Rpc::new(c).unwrap().auth_header(false).unwrap().is_none());
        let mut p = RpcConfig::public(Network::Testnet).unwrap();
        p.cookie_path = Some(ck.clone());
        assert!(Rpc::new(p).unwrap().auth_header(false).unwrap().is_none());
        let mut o = RpcConfig::default_for(Network::Regtest);
        o.cookie_path = Some(ck);
        assert!(Rpc::new(o).unwrap().auth_header(false).unwrap().is_some());
    }

    /// A `zebra` cache directory that holds Mainnet data belongs to a Zcash Zebra node, which
    /// zecnerod leaves alone (zebra-chain `common::cache_dir_in`): `--node own` must not send
    /// that node's cookie. A Zecnero Testnet node from before the rename keeps its directory.
    #[test]
    fn a_zcash_zebra_directory_is_not_zecnerods() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("zebra/state/v28/mainnet")).unwrap();
        assert_eq!(node_cache_dir_in(base.path()), base.path().join("zecnerod"));

        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("zebra/network")).unwrap();
        std::fs::write(base.path().join("zebra/network/mainnet.peers"), b"").unwrap();
        assert_eq!(node_cache_dir_in(base.path()), base.path().join("zecnerod"));

        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(base.path().join("zebra/state/v28/testnet")).unwrap();
        assert_eq!(node_cache_dir_in(base.path()), base.path().join("zebra"));

        // A file named `zebra` is not an install.
        let base = tempfile::tempdir().unwrap();
        std::fs::write(base.path().join("zebra"), b"").unwrap();
        assert_eq!(node_cache_dir_in(base.path()), base.path().join("zecnerod"));
    }

    /// A node on 127.0.0.1 that answers one request per connection with the next of `answers`
    /// (HTTP status, body).
    pub(crate) fn fake_node(answers: Vec<(u16, String)>) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for (status, body) in answers {
                let Ok((s, _)) = l.accept() else { return };
                let mut r = BufReader::new(s);
                let (mut line, mut len) = (String::new(), 0);
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let _ = r.read_exact(&mut vec![0; len]);
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = r.get_mut().write_all((head + &body).as_bytes());
            }
        });
        url
    }

    /// A node on 127.0.0.1 that answers every request, one per connection, with
    /// `answer(request body)` (HTTP status, body), for answers that depend on the request: the
    /// ids of a batch, or which transaction was asked for.
    pub(crate) fn fake_node_with(
        mut answer: impl FnMut(Value) -> (u16, String) + Send + 'static,
    ) -> String {
        use std::io::{BufRead, BufReader, Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(s) = s else { return };
                let mut r = BufReader::new(s);
                let (mut line, mut len) = (String::new(), 0);
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                    line.clear();
                }
                let mut body = vec![0; len];
                let _ = r.read_exact(&mut body);
                let (status, body) = answer(serde_json::from_slice(&body).unwrap_or(Value::Null));
                let head = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = r.get_mut().write_all((head + &body).as_bytes());
            }
        });
        url
    }

    /// HTTP 413, from nginx (an HTML page) or zecnero-gateway (JSON), is `TooLarge`: the
    /// transaction never reached the node. The gateway's "busy" 503, answered before it forwards
    /// anything, is retried even for sendrawtransaction.
    #[test]
    fn too_large_and_busy_answers() {
        let busy = "busy: too many requests in flight, try again shortly";
        let url = fake_node(vec![
            (
                413,
                "<html><head><title>413 Request Entity Too Large</title></head></html>".to_string(),
            ),
            (
                413,
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600, "message": "request body over 65536 bytes"}})
                    .to_string(),
            ),
            (
                503,
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32003, "message": busy}}).to_string(),
            ),
            (200, json!({"jsonrpc": "2.0", "id": 4, "result": "ab".repeat(32)}).to_string()),
        ]);
        let mut rpc = Rpc::new(RpcConfig::custom(&url).unwrap()).unwrap();
        rpc.set_retries(false);
        for _ in 0..2 {
            let e = rpc
                .call_once("sendrawtransaction", json!(["00"]))
                .unwrap_err();
            assert!(matches!(e, WalletError::TooLarge(_)), "{e:?}");
        }
        rpc.set_retries(true);
        let v = rpc.call_once("sendrawtransaction", json!(["00"])).unwrap();
        assert_eq!(v, json!("ab".repeat(32)));
    }

    /// Text a node chooses (a JSON-RPC error message, an HTTP error page, the chain name) reaches
    /// error messages without control characters.
    #[test]
    fn node_text_has_no_control_characters() {
        let evil = "bad\u{1b}[2J\u{1b}]0;x\u{7}\r\nerror: forged\u{9b}31m";
        let url = fake_node(vec![
            (
                200,
                json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -26, "message": evil}})
                    .to_string(),
            ),
            (500, evil.to_string()),
            (
                200,
                json!({"jsonrpc": "2.0", "id": 3, "result": {"chain": evil, "blocks": 5}})
                    .to_string(),
            ),
        ]);
        let mut rpc = Rpc::new(RpcConfig::custom(&url).unwrap()).unwrap();
        rpc.set_retries(false);
        let clean = |e: &WalletError| {
            let s = e.to_string();
            s.contains("forged") && !s.chars().any(char::is_control)
        };
        let e = rpc
            .call_once("sendrawtransaction", json!(["00"]))
            .unwrap_err();
        assert!(matches!(e, WalletError::Rpc { .. }) && clean(&e), "{e:?}");
        let e = rpc.call("getblockchaininfo", json!([])).unwrap_err();
        assert!(
            matches!(e, WalletError::NodeUnreachable(_)) && clean(&e),
            "{e:?}"
        );
        let e = crate::sync::probe(&rpc, Network::Testnet, false)
            .err()
            .unwrap();
        assert!(
            matches!(e, WalletError::NodeNetworkMismatch { .. }) && clean(&e),
            "{e:?}"
        );
    }

    #[test]
    fn health_fields() {
        let h = Health::from_json(&json!({"height": 2134, "peers": 8, "synced": true}));
        assert_eq!(h, Health { height: Some(2134), peers: Some(8), synced: Some(true), network_height: None });
        // zecnero-gateway 0.1.0.
        let h = Health::from_json(
            &json!({"status":"ok","height":2412,"peers":7,"peer_best_height":2413,"synced":true,"chain":"test","gateway_version":"0.1.0"}),
        );
        assert_eq!(h, Health { height: Some(2412), peers: Some(7), synced: Some(true), network_height: Some(2413) });
        assert_eq!(Health::from_json(&json!({"height": 1, "peers": 0, "synced": null})).synced, None);
        let h = Health::from_json(&json!({"blocks": 5, "peer_count": 0}));
        assert_eq!((h.height, h.peers, h.synced), (Some(5), Some(0), None));
    }
}
