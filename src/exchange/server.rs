//! A local JSON-RPC 2.0 server over HTTP for the exchange tooling (API v4.2), as
//! `zecnero-wallet serve` runs it.
//!
//! - Listens on 127.0.0.1 by default; any other address must be allowed explicitly (put TLS
//!   and access control in front of it then).
//! - Every request carries `Authorization: Bearer <token>`; the token is compared in
//!   constant time. Without it: HTTP 401.
//! - One wallet, held by the server for its lifetime (the wallet file stays locked). A
//!   background thread syncs it with the node every `sync_interval`, never holding the
//!   wallet during network I/O; the methods answer from the last sync round.
//! - `POST /` with one JSON-RPC request object per HTTP request, `Connection: close`.
//!   Bodies above 1 MiB are refused. Errors from the wallet are JSON-RPC error -32000 with
//!   `data` = the `WalletError` (`{"kind": ..., "message": ...}`).
//!
//! Methods (params by name):
//! `getinfo` / `sync_status`, `new_deposit_address {kind?, label?}`,
//! `list_deposit_addresses {offset?, limit?}`, `list_deposits {cursor?, minconf?, limit?}`,
//! `pending_deposits {minconf?}`, `received_by_address {address, minconf?}`,
//! `balance {minconf?}`, `send {request_id, payments: [{address, amount, memo?}]}`,
//! `shield {request_id, max_inputs?}` (API v4.3),
//! `tx_status {txid}` / `confirmations {txid}`, `validate_address {address}`, `rescan {}`,
//! `final_confirmations`. Amounts are zatoshis (integers). Viewing keys are deliberately not
//! exported over the server: use the CLI's `viewing-key`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::{DepositAddressKind, FINAL_CONFIRMATIONS};
use crate::error::{Result, WalletError};
use crate::wallet::{Payment, Wallet};

/// Largest request body.
pub const MAX_BODY: usize = 1 << 20;
/// Connections served at once.
const MAX_CONNECTIONS: usize = 16;

/// How `serve` runs.
#[derive(Clone, Debug)]
pub struct ServeOptions {
    pub listen: SocketAddr,
    /// The bearer token clients must send.
    pub token: String,
    /// Pause between sync rounds once caught up.
    pub sync_interval: Duration,
    /// `minconf` when a request gives none.
    pub default_minconf: u32,
    /// Allow a non-loopback `listen` address.
    pub allow_non_loopback: bool,
}

/// What the background sync last did.
#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct SyncInfo {
    pub rounds: u64,
    /// Unix seconds of the last round that succeeded.
    pub last_ok: Option<u64>,
    pub last_error: Option<String>,
    pub caught_up: bool,
}

struct Shared {
    wallet: Mutex<Wallet>,
    sync: Mutex<SyncInfo>,
    token: String,
    default_minconf: u32,
    stop: Arc<AtomicBool>,
    open: AtomicUsize,
}

/// A fresh random token: 32 bytes, hex.
pub fn new_token() -> String {
    use rand::RngCore;
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

/// Reads the token file, creating it (mode 0600) with a fresh token when it does not exist.
pub fn load_or_create_token(path: &std::path::Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(s) if !s.trim().is_empty() => Ok(s.trim().to_string()),
        Ok(_) => Err(WalletError::Internal(format!(
            "{} is empty",
            path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let t = new_token();
            crate::storage::atomic_write(path, format!("{t}\n").as_bytes())?;
            Ok(t)
        }
        Err(e) => Err(e.into()),
    }
}

/// Binds `opts.listen` and serves until `stop` is set. Blocks.
pub fn serve(wallet: Wallet, opts: ServeOptions, stop: Arc<AtomicBool>) -> Result<()> {
    let listener = bind(&opts)?;
    serve_on(listener, wallet, opts, stop)
}

/// Binds the listening socket (refusing a non-loopback address unless allowed).
pub fn bind(opts: &ServeOptions) -> Result<TcpListener> {
    if !opts.listen.ip().is_loopback() && !opts.allow_non_loopback {
        return Err(WalletError::NonLoopbackRpc(format!(
            "{}: the exchange server listens on 127.0.0.1 unless --allow-non-loopback is given",
            opts.listen
        )));
    }
    if opts.token.len() < 16 {
        return Err(WalletError::Internal(
            "the auth token must be at least 16 characters".into(),
        ));
    }
    TcpListener::bind(opts.listen).map_err(WalletError::from)
}

/// As `serve`, on an already bound listener.
pub fn serve_on(
    listener: TcpListener,
    mut wallet: Wallet,
    opts: ServeOptions,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    wallet.set_auto_sync(false);
    let shared = Arc::new(Shared {
        wallet: Mutex::new(wallet),
        sync: Mutex::new(SyncInfo::default()),
        token: opts.token.clone(),
        default_minconf: opts.default_minconf.max(1),
        stop: stop.clone(),
        open: AtomicUsize::new(0),
    });
    let syncer = {
        let shared = shared.clone();
        let interval = opts.sync_interval;
        std::thread::spawn(move || sync_loop(&shared, interval))
    };
    listener.set_nonblocking(true)?;
    while !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _)) => {
                if shared.open.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    let mut s = stream;
                    let _ = respond(&mut s, 503, &json!({"error": "busy"}));
                    continue;
                }
                shared.open.fetch_add(1, Ordering::SeqCst);
                let shared = shared.clone();
                std::thread::spawn(move || {
                    let _ = handle(stream, &shared);
                    shared.open.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e.into()),
        }
    }
    let _ = syncer.join();
    Ok(())
}

fn sync_loop(shared: &Shared, interval: Duration) {
    while !shared.stop.load(Ordering::SeqCst) {
        let job = { lock(&shared.wallet).begin_sync() };
        let result = job.and_then(|job| {
            let out = job.run(Some(Duration::from_secs(10)));
            lock(&shared.wallet).finish_sync(out)
        });
        let done = {
            let mut s = lock(&shared.sync);
            s.rounds += 1;
            match &result {
                Ok(r) => {
                    s.last_ok = Some(crate::wallet::now());
                    s.last_error = None;
                    s.caught_up = r.done;
                }
                Err(e) => {
                    s.last_error = Some(e.to_string());
                    s.caught_up = false;
                }
            }
            s.caught_up
        };
        // Keep scanning while behind; otherwise wait (an error waits too, then retries).
        if !done || result.is_err() {
            if result.is_err() {
                sleep_unless_stopped(&shared.stop, interval.min(Duration::from_secs(5)));
            }
            continue;
        }
        sleep_unless_stopped(&shared.stop, interval);
    }
}

fn sleep_unless_stopped(stop: &AtomicBool, d: Duration) {
    let end = Instant::now() + d;
    while Instant::now() < end && !stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn respond(s: &mut TcpStream, code: u16, body: &Value) -> std::io::Result<()> {
    let reason = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let b = serde_json::to_vec(body).unwrap_or_default();
    let auth = if code == 401 {
        "WWW-Authenticate: Bearer\r\n"
    } else {
        ""
    };
    write!(s, "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth}Connection: close\r\n\r\n", b.len())?;
    s.write_all(&b)?;
    s.flush()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn handle(stream: TcpStream, shared: &Shared) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let mut out = stream.try_clone()?;
    let mut r = BufReader::new(stream.take(MAX_BODY as u64 + 16 * 1024));
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let mut len: Option<usize> = None;
    let mut auth = String::new();
    loop {
        let mut h = String::new();
        if r.read_line(&mut h)? == 0 {
            break;
        }
        let h = h.trim_end();
        if h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => len = v.trim().parse().ok(),
                "authorization" => auth = v.trim().to_string(),
                _ => {}
            }
        }
    }
    let token_ok = auth
        .strip_prefix("Bearer ")
        .is_some_and(|t| ct_eq(t.trim().as_bytes(), shared.token.as_bytes()));
    if !token_ok {
        return respond(
            &mut out,
            401,
            &json!({"error": "missing or wrong bearer token"}),
        );
    }
    if method != "POST" {
        return respond(&mut out, 405, &json!({"error": "POST a JSON-RPC request"}));
    }
    if path != "/" {
        return respond(&mut out, 404, &json!({"error": "POST to /"}));
    }
    let Some(len) = len else {
        return respond(&mut out, 400, &json!({"error": "Content-Length required"}));
    };
    if len > MAX_BODY {
        return respond(&mut out, 413, &json!({"error": "body too large"}));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    let reply = match serde_json::from_slice::<Value>(&body) {
        Err(e) => rpc_error(Value::Null, -32700, &format!("parse error: {e}"), None),
        Ok(req) => dispatch(shared, req),
    };
    respond(&mut out, 200, &reply)
}

fn rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut e = json!({"code": code, "message": message});
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": e})
}

/// Answers one JSON-RPC request object.
fn dispatch(shared: &Shared, req: Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return rpc_error(id, -32600, "invalid request: no method", None);
    };
    let params = match req.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(p @ Value::Object(_)) => p.clone(),
        Some(_) => {
            return rpc_error(
                id,
                -32602,
                "params must be an object (named parameters)",
                None,
            )
        }
    };
    match call(shared, method, &params) {
        Ok(v) => json!({"jsonrpc": "2.0", "id": id, "result": v}),
        Err(CallError::NotFound) => {
            rpc_error(id, -32601, &format!("method not found: {method}"), None)
        }
        Err(CallError::Params(m)) => rpc_error(id, -32602, &format!("invalid params: {m}"), None),
        Err(CallError::Wallet(e)) => {
            let data = serde_json::to_value(&e).ok();
            rpc_error(id, -32000, &e.to_string(), data)
        }
    }
}

enum CallError {
    NotFound,
    Params(String),
    Wallet(WalletError),
}

impl From<WalletError> for CallError {
    fn from(e: WalletError) -> Self {
        CallError::Wallet(e)
    }
}

fn opt_u32(p: &Value, k: &str) -> std::result::Result<Option<u32>, CallError> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|x| u32::try_from(x).ok())
            .map(Some)
            .ok_or_else(|| CallError::Params(format!("{k} must be a non-negative integer"))),
    }
}

fn opt_str<'a>(p: &'a Value, k: &str) -> std::result::Result<Option<&'a str>, CallError> {
    match p.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        Some(_) => Err(CallError::Params(format!("{k} must be a string"))),
    }
}

fn req_str<'a>(p: &'a Value, k: &str) -> std::result::Result<&'a str, CallError> {
    opt_str(p, k)?.ok_or_else(|| CallError::Params(format!("{k} is required")))
}

fn to_value<T: serde::Serialize>(v: &T) -> std::result::Result<Value, CallError> {
    serde_json::to_value(v).map_err(|e| CallError::Wallet(WalletError::Internal(e.to_string())))
}

fn call(shared: &Shared, method: &str, p: &Value) -> std::result::Result<Value, CallError> {
    let minconf = || -> std::result::Result<u32, CallError> {
        Ok(opt_u32(p, "minconf")?.unwrap_or(shared.default_minconf))
    };
    match method {
        "getinfo" | "sync_status" => {
            let w = lock(&shared.wallet);
            let mut v = to_value(&w.sync_status())?;
            v["sync"] = to_value(&*lock(&shared.sync))?;
            v["default_minconf"] = json!(shared.default_minconf);
            v["version"] = json!(env!("CARGO_PKG_VERSION"));
            Ok(v)
        }
        "new_deposit_address" => {
            let mut w = lock(&shared.wallet);
            let kind = match opt_str(p, "kind")? {
                Some(k) => k.parse::<DepositAddressKind>()?,
                None if w.view.orchard.is_some() => DepositAddressKind::Unified,
                None => DepositAddressKind::Sapling,
            };
            let label = opt_str(p, "label")?.map(str::to_string);
            to_value(&w.new_deposit_address(kind, label)?)
        }
        "list_deposit_addresses" => {
            let w = lock(&shared.wallet);
            let offset = opt_u32(p, "offset")?.unwrap_or(0) as usize;
            let limit = opt_u32(p, "limit")?.unwrap_or(1000).clamp(1, 10_000) as usize;
            let all = w.deposit_addresses();
            let page: Vec<_> = all.iter().skip(offset).take(limit).collect();
            Ok(json!({"total": all.len(), "offset": offset, "addresses": to_value(&page)?}))
        }
        "list_deposits" => {
            let w = lock(&shared.wallet);
            let limit = opt_u32(p, "limit")?.unwrap_or(100) as usize;
            to_value(&w.list_deposits(opt_str(p, "cursor")?, minconf()?, limit)?)
        }
        "pending_deposits" => {
            let w = lock(&shared.wallet);
            let m = minconf()?;
            Ok(json!({"minconf": m, "deposits": to_value(&w.pending_deposits(m))?}))
        }
        "received_by_address" => {
            let w = lock(&shared.wallet);
            let address = match (opt_str(p, "address")?, opt_u32(p, "index")?) {
                (Some(a), _) => a.to_string(),
                (None, Some(i)) => format!("#{i}"),
                (None, None) => {
                    return Err(CallError::Params("address or index is required".into()))
                }
            };
            to_value(&w.received_by_address(&address, minconf()?)?)
        }
        "balance" => {
            let w = lock(&shared.wallet);
            to_value(&w.exchange_balance(minconf()?))
        }
        "send" => {
            let rid = req_str(p, "request_id")?;
            let list = p
                .get("payments")
                .and_then(Value::as_array)
                .ok_or_else(|| CallError::Params("payments must be an array".into()))?;
            let mut payments = vec![];
            for (i, x) in list.iter().enumerate() {
                let to = x
                    .get("address")
                    .and_then(Value::as_str)
                    .ok_or_else(|| CallError::Params(format!("payments[{i}].address")))?;
                let amount = x.get("amount").and_then(Value::as_u64).ok_or_else(|| {
                    CallError::Params(format!("payments[{i}].amount (zatoshis, integer)"))
                })?;
                let memo = match x.get("memo") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(m)) => Some(m.clone()),
                    Some(_) => {
                        return Err(CallError::Params(format!(
                            "payments[{i}].memo must be a string"
                        )))
                    }
                };
                payments.push(Payment {
                    to: to.to_string(),
                    amount,
                    memo,
                });
            }
            let mut w = lock(&shared.wallet);
            let r = w.exchange_send(rid, &payments)?;
            let mut v = to_value(&r)?;
            if let Some(o) = v.as_object_mut() {
                o.remove("raw_hex");
            }
            v["status"] = to_value(&w.tx_status(&r.txid))?;
            Ok(v)
        }
        "shield" => {
            let rid = req_str(p, "request_id")?;
            let max_inputs = opt_u32(p, "max_inputs")?.map(|n| n as usize);
            let mut w = lock(&shared.wallet);
            let r = w.exchange_shield(rid, max_inputs)?;
            let mut v = to_value(&r)?;
            if let Some(o) = v.as_object_mut() {
                o.remove("raw_hex");
            }
            v["status"] = to_value(&w.tx_status(&r.txid))?;
            Ok(v)
        }
        "tx_status" | "confirmations" => {
            let w = lock(&shared.wallet);
            to_value(&w.tx_status(req_str(p, "txid")?))
        }
        "validate_address" => {
            let w = lock(&shared.wallet);
            to_value(&w.validate_address(req_str(p, "address")?))
        }
        "rescan" => {
            let mut w = lock(&shared.wallet);
            let b = w.reset_scan(None)?;
            Ok(
                json!({"birthday": b, "note": "the background sync scans again from the birthday; list_deposits answers catching_up until it has passed your cursor"}),
            )
        }
        "final_confirmations" => Ok(json!(FINAL_CONFIRMATIONS)),
        _ => Err(CallError::NotFound),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Network, RpcConfig};

    fn start(
        dir: &std::path::Path,
        token: &str,
    ) -> (
        SocketAddr,
        Arc<AtomicBool>,
        std::thread::JoinHandle<Result<()>>,
    ) {
        let mut rpc = RpcConfig::default_for(Network::Regtest);
        rpc.url = "http://127.0.0.1:1".into();
        let (w, _) = Wallet::create(&dir.join("x.wallet"), "pw", Network::Regtest, rpc).unwrap();
        let opts = ServeOptions {
            listen: "127.0.0.1:0".parse().unwrap(),
            token: token.into(),
            sync_interval: Duration::from_secs(3600),
            default_minconf: 21,
            allow_non_loopback: false,
        };
        let l = bind(&opts).unwrap();
        let addr = l.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let h = std::thread::spawn(move || serve_on(l, w, opts, s2));
        (addr, stop, h)
    }

    fn post(addr: SocketAddr, auth: Option<&str>, body: &str) -> (u16, Value) {
        let mut s = TcpStream::connect(addr).unwrap();
        let a = auth
            .map(|t| format!("Authorization: Bearer {t}\r\n"))
            .unwrap_or_default();
        write!(s, "POST / HTTP/1.1\r\nHost: x\r\n{a}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        let code = resp[9..12].parse().unwrap();
        let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
        (code, serde_json::from_str(body).unwrap_or(Value::Null))
    }

    #[test]
    fn auth_methods_and_errors() {
        let dir = tempfile::tempdir().unwrap();
        let token = new_token();
        let (addr, stop, h) = start(dir.path(), &token);
        // No token, wrong token: 401, nothing dispatched.
        assert_eq!(
            post(addr, None, r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#).0,
            401
        );
        assert_eq!(
            post(
                addr,
                Some("x".repeat(64).as_str()),
                r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#
            )
            .0,
            401
        );
        let (c, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":1,"method":"getinfo"}"#,
        );
        assert_eq!(c, 200, "{v}");
        assert_eq!(v["result"]["watch_only"], json!(false));
        assert_eq!(v["result"]["final_confirmations"], json!(21));
        // A deposit address with a label, then the book.
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":2,"method":"new_deposit_address","params":{"kind":"sapling","label":"cust-1"}}"#,
        );
        let a = v["result"]["address"].as_str().unwrap().to_string();
        assert!(a.starts_with("nregtestsapling1"), "{v}");
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":3,"method":"new_deposit_address","params":{"label":"cust-2"}}"#,
        );
        assert!(
            v["result"]["address"]
                .as_str()
                .unwrap()
                .starts_with("nuregtest1"),
            "{v}"
        );
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":4,"method":"list_deposit_addresses"}"#,
        );
        assert_eq!(v["result"]["total"], json!(2));
        assert_eq!(v["result"]["addresses"][0]["label"], json!("cust-1"));
        let (_, v) = post(
            addr,
            Some(&token),
            &format!(
                r#"{{"jsonrpc":"2.0","id":5,"method":"received_by_address","params":{{"address":"{a}"}}}}"#
            ),
        );
        assert_eq!(
            (
                v["result"]["label"].clone(),
                v["result"]["received"].clone()
            ),
            (json!("cust-1"), json!(0)),
            "{v}"
        );
        // Withdrawal address checks.
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":6,"method":"validate_address","params":{"address":"nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND"}}"#,
        );
        assert_eq!(
            (
                v["result"]["kind"].clone(),
                v["result"]["can_withdraw_to"].clone()
            ),
            (json!("transparent"), json!(false)),
            "{v}"
        );
        // JSON-RPC errors.
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":7,"method":"nope"}"#,
        );
        assert_eq!(v["error"]["code"], json!(-32601));
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":8,"method":"tx_status","params":{}}"#,
        );
        assert_eq!(v["error"]["code"], json!(-32602));
        let (_, v) = post(addr, Some(&token), "{not json");
        assert_eq!(v["error"]["code"], json!(-32700));
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":9,"method":"list_deposits","params":{"cursor":"garbage"}}"#,
        );
        assert_eq!(v["error"]["code"], json!(-32000), "{v}");
        // The node is down: a wallet error, not a crash.
        let (_, v) = post(
            addr,
            Some(&token),
            r#"{"jsonrpc":"2.0","id":10,"method":"list_deposits"}"#,
        );
        assert_eq!(v["error"]["code"], json!(-32000), "{v}");
        stop.store(true, Ordering::SeqCst);
        h.join().unwrap().unwrap();
    }

    #[test]
    fn refuses_public_listen_without_opt_in() {
        let opts = ServeOptions {
            listen: "0.0.0.0:0".parse().unwrap(),
            token: new_token(),
            sync_interval: Duration::from_secs(1),
            default_minconf: 21,
            allow_non_loopback: false,
        };
        assert!(matches!(bind(&opts), Err(WalletError::NonLoopbackRpc(_))));
        let short = ServeOptions {
            listen: "127.0.0.1:0".parse().unwrap(),
            token: "short".into(),
            ..opts
        };
        assert!(bind(&short).is_err());
    }

    #[test]
    fn token_file_is_created_once() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.token");
        let a = load_or_create_token(&p).unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(load_or_create_token(&p).unwrap(), a);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
