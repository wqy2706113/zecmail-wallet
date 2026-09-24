//! Minimal blocking JSON-RPC client for a local zecnerod, with cookie auth.

use std::path::PathBuf;
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::error::{Result, WalletError};
use crate::params::Network;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RpcConfig {
    pub url: String,
    pub cookie_path: Option<PathBuf>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    15
}

impl RpcConfig {
    pub fn default_for(network: Network) -> RpcConfig {
        RpcConfig {
            url: format!("http://127.0.0.1:{}", network.default_rpc_port()),
            // zecnerod's default cookie_dir is dirs::cache_dir()/zebra.
            cookie_path: dirs::cache_dir().map(|d| d.join("zebra").join(".cookie")),
            timeout_secs: default_timeout(),
        }
    }

    /// Only loopback nodes are allowed: the wallet never talks to a remote server.
    pub fn validate(&self) -> Result<()> {
        let u = url::Url::parse(&self.url).map_err(|_| WalletError::NonLoopbackRpc(self.url.clone()))?;
        if u.scheme() != "http" && u.scheme() != "https" {
            return Err(WalletError::NonLoopbackRpc(self.url.clone()));
        }
        let ok = match u.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
            None => false,
        };
        if !ok {
            return Err(WalletError::NonLoopbackRpc(self.url.clone()));
        }
        Ok(())
    }
}

pub struct Rpc {
    cfg: RpcConfig,
    agent: ureq::Agent,
}

impl Rpc {
    pub fn new(cfg: RpcConfig) -> Result<Rpc> {
        cfg.validate()?;
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
            .build();
        Ok(Rpc { cfg, agent })
    }

    fn auth_header(&self) -> Result<Option<Zeroizing<String>>> {
        let Some(p) = &self.cfg.cookie_path else { return Ok(None) };
        let c = Zeroizing::new(
            std::fs::read_to_string(p)
                .map_err(|e| WalletError::CookieUnreadable(format!("{}: {e}", p.display())))?,
        );
        let c = c.trim();
        if !c.contains(':') {
            return Err(WalletError::CookieUnreadable(format!("{}: unexpected format", p.display())));
        }
        Ok(Some(Zeroizing::new(format!("Basic {}", B64.encode(c.as_bytes())))))
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let mut req = self.agent.post(&self.cfg.url).set("content-type", "application/json");
        let auth = self.auth_header()?;
        if let Some(a) = &auth {
            req = req.set("authorization", a);
        }
        let resp = match req.send_json(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(code, r)) => {
                // JSON-RPC errors may come back with a non-200 status.
                let text = r.into_string().unwrap_or_default();
                if let Ok(v) = serde_json::from_str::<Value>(&text) {
                    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
                        return Err(rpc_err(e));
                    }
                }
                if code == 401 {
                    return Err(WalletError::CookieUnreadable("node rejected the cookie (401)".into()));
                }
                return Err(WalletError::NodeUnreachable(format!("HTTP {code}: {text}")));
            }
            Err(e) => return Err(WalletError::NodeUnreachable(e.to_string())),
        };
        let v: Value = resp
            .into_json()
            .map_err(|e| WalletError::NodeUnreachable(format!("bad JSON from node: {e}")))?;
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            return Err(rpc_err(e));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }

    pub fn blockchain_info(&self) -> Result<Value> {
        self.call("getblockchaininfo", json!([]))
    }

    pub fn block_count(&self) -> Result<u32> {
        let v = self.call("getblockcount", json!([]))?;
        v.as_u64().map(|x| x as u32).ok_or_else(|| WalletError::Internal("bad getblockcount".into()))
    }

    pub fn address_utxos(&self, addrs: &[String]) -> Result<Vec<NodeUtxo>> {
        if addrs.is_empty() {
            return Ok(vec![]);
        }
        let v = self.call("getaddressutxos", json!([{"addresses": addrs}]))?;
        serde_json::from_value(v).map_err(|e| WalletError::Internal(format!("getaddressutxos: {e}")))
    }

    pub fn address_txids(&self, addrs: &[String], start: u32, end: u32) -> Result<Vec<String>> {
        if addrs.is_empty() {
            return Ok(vec![]);
        }
        let v = self.call("getaddresstxids", json!([{"addresses": addrs, "start": start, "end": end}]))?;
        serde_json::from_value(v).map_err(|e| WalletError::Internal(format!("getaddresstxids: {e}")))
    }

    pub fn raw_transaction_verbose(&self, txid: &str) -> Result<Value> {
        self.call("getrawtransaction", json!([txid, 1]))
    }

    pub fn raw_mempool(&self) -> Result<Vec<String>> {
        let v = self.call("getrawmempool", json!([]))?;
        serde_json::from_value(v).map_err(|e| WalletError::Internal(format!("getrawmempool: {e}")))
    }

    pub fn send_raw_transaction(&self, hex: &str) -> Result<String> {
        let v = self.call("sendrawtransaction", json!([hex]))?;
        v.as_str().map(str::to_string).ok_or_else(|| WalletError::Internal("bad sendrawtransaction".into()))
    }
}

fn rpc_err(e: &Value) -> WalletError {
    WalletError::Rpc {
        code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
        message: e.get("message").and_then(Value::as_str).unwrap_or("unknown").to_string(),
    }
}

#[derive(Clone, Debug, Deserialize)]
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
mod tests {
    use super::*;
    #[test]
    fn loopback_only() {
        let mut c = RpcConfig::default_for(Network::Testnet);
        assert!(c.validate().is_ok());
        c.url = "http://localhost:1".into();
        assert!(c.validate().is_ok());
        c.url = "http://[::1]:1".into();
        assert!(c.validate().is_ok());
        for bad in ["http://10.0.0.1:18732", "http://example.com", "http://127.0.0.1.evil.com", "file:///etc"] {
            c.url = bad.into();
            assert!(c.validate().is_err(), "{bad}");
        }
    }
}
