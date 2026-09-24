//! The wallet: encrypted state, address management, sync, balance, history, sending.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rand::RngCore;
use secp256k1::SecretKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, WalletError};
use crate::keys::{self, Chain, SeedPhrase};
use crate::params::{check_linked_constants, Network, COINBASE_MATURITY, EXPIRY_DELTA};
use crate::rpc::{NodeUtxo, Rpc, RpcConfig};
use crate::storage;
use crate::tx::{self, Coin, Plan};

pub type Zatoshis = u64;

/// Addresses scanned past the last used one when restoring/syncing.
pub const GAP_LIMIT: u32 = 20;
/// Previews older than this are refused by `confirm_send`.
pub const PREVIEW_TTL_SECS: u64 = 600;

#[derive(Serialize, Deserialize)]
struct ImportedKey {
    secret_hex: String,
    address: String,
    label: Option<String>,
}

impl Drop for ImportedKey {
    fn drop(&mut self) {
        self.secret_hex.zeroize();
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
struct PendingTx {
    txid: String,
    inputs: Vec<String>,
    to: String,
    amount: u64,
    fee: u64,
    change: u64,
    change_address: Option<String>,
    expiry_height: u32,
    created: u64,
}

#[derive(Serialize, Deserialize)]
struct WalletData {
    seed_phrase: String,
    network: Network,
    rpc: RpcConfig,
    next_external: u32,
    next_internal: u32,
    #[serde(default)]
    imported: Vec<ImportedKey>,
    #[serde(default)]
    labels: BTreeMap<String, String>,
    #[serde(default)]
    pending: Vec<PendingTx>,
    #[serde(default)]
    coinbase_cache: BTreeMap<String, bool>,
    /// Regtest only: the node runs with `should_allow_unshielded_coinbase_spends`.
    #[serde(default)]
    regtest_coinbase_spendable: bool,
}

impl Drop for WalletData {
    fn drop(&mut self) {
        self.seed_phrase.zeroize();
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    Receive,
    Change,
    Imported,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AddressInfo {
    pub address: String,
    pub kind: AddressKind,
    pub index: Option<u32>,
    pub path: Option<String>,
    pub label: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Balance {
    pub tip_height: u32,
    pub spendable: Zatoshis,
    pub immature: Zatoshis,
    pub coinbase_shield_only: Zatoshis,
    pub pending_incoming: Zatoshis,
    pub total: Zatoshis,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HistoryEntry {
    pub txid: String,
    pub height: Option<u32>,
    pub confirmations: u32,
    pub time: Option<i64>,
    pub net: i64,
    pub fee: Option<Zatoshis>,
    pub is_coinbase: bool,
    pub counterparties: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SendPreview {
    pub id: String,
    pub to: String,
    pub amount: Zatoshis,
    pub fee: Zatoshis,
    pub change: Zatoshis,
    pub change_address: Option<String>,
    pub inputs: u32,
    pub total_in: Zatoshis,
    pub dust_added_to_fee: Zatoshis,
    pub is_sweep: bool,
    pub expiry_height: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SentTransaction {
    pub txid: String,
    pub preview: SendPreview,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct NodeStatus {
    pub reachable: bool,
    pub chain: Option<String>,
    pub network_matches: bool,
    pub blocks: Option<u32>,
    pub best_block_hash: Option<String>,
    pub verification_progress: Option<f64>,
    pub synced: bool,
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SyncReport {
    pub tip_height: u32,
    pub new_addresses: u32,
    pub utxos: u32,
}

struct KeyEntry {
    sk: SecretKey,
    kind: AddressKind,
    index: Option<u32>,
}

impl Drop for KeyEntry {
    fn drop(&mut self) {
        self.sk.non_secure_erase();
    }
}

struct PreviewState {
    preview: SendPreview,
    plan: Plan,
    dest: keys::Destination,
    change_index: Option<u32>,
    created: u64,
    target_height: u32,
}

/// Classified UTXO snapshot from the last sync.
#[derive(Clone, Debug)]
struct Utxo {
    node: NodeUtxo,
    coinbase: bool,
}

pub struct Wallet {
    path: PathBuf,
    passphrase: Zeroizing<String>,
    data: WalletData,
    keys: HashMap<String, KeyEntry>,
    order: Vec<String>,
    utxos: Vec<Utxo>,
    tip: u32,
    /// Genesis hash reported by the node at the last sync.
    node_genesis: Option<String>,
    /// Exclusive lock on `<wallet>.lock`, held while this Wallet exists.
    _lock: std::fs::File,
    previews: HashMap<String, PreviewState>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn default_wallet_path(network: Network) -> PathBuf {
    let base = dirs::data_dir().unwrap_or_else(|| PathBuf::from("."));
    base.join("zecnero-wallet").join(match network {
        Network::Testnet => "testnet.wallet",
        Network::Regtest => "regtest.wallet",
    })
}

impl Wallet {
    // ------------------------------------------------------------------ lifecycle

    pub fn create(path: &Path, passphrase: &str, network: Network, rpc: RpcConfig) -> Result<(Wallet, SeedPhrase)> {
        let seed = SeedPhrase::generate();
        let w = Self::init(path, passphrase, network, rpc, &seed)?;
        Ok((w, seed))
    }

    pub fn restore(path: &Path, passphrase: &str, words: &str, network: Network, rpc: RpcConfig) -> Result<Wallet> {
        let seed = SeedPhrase::parse(words)?;
        let mut w = Self::init(path, passphrase, network, rpc, &seed)?;
        // Best effort: the wallet exists even if the node is down; sync() can run later.
        let _ = w.sync();
        Ok(w)
    }

    pub fn validate_seed_phrase(words: &str) -> Result<()> {
        SeedPhrase::parse(words).map(|_| ())
    }

    fn init(path: &Path, passphrase: &str, network: Network, rpc: RpcConfig, seed: &SeedPhrase) -> Result<Wallet> {
        check_linked_constants()?;
        rpc.validate()?;
        if passphrase.is_empty() {
            return Err(WalletError::Internal("passphrase must not be empty".into()));
        }
        if path.exists() {
            return Err(WalletError::FileExists(path.to_path_buf()));
        }
        let lock = storage::lock_wallet(path)?;
        if path.exists() {
            return Err(WalletError::FileExists(path.to_path_buf()));
        }
        let data = WalletData {
            seed_phrase: seed.phrase().to_string(),
            network,
            rpc,
            next_external: 1,
            next_internal: 0,
            imported: vec![],
            labels: BTreeMap::new(),
            pending: vec![],
            coinbase_cache: BTreeMap::new(),
            regtest_coinbase_spendable: false,
        };
        let w = Wallet::from_data(path, passphrase, data, lock)?;
        w.save()?;
        Ok(w)
    }

    pub fn open(path: &Path, passphrase: &str) -> Result<Wallet> {
        check_linked_constants()?;
        let lock = storage::lock_wallet(path)?;
        let (net, pt) = storage::read_encrypted(path, passphrase)?;
        let data: WalletData =
            serde_json::from_slice(&pt).map_err(|e| WalletError::CorruptWalletFile(e.to_string()))?;
        if data.network != net {
            return Err(WalletError::CorruptWalletFile("network mismatch".into()));
        }
        Wallet::from_data(path, passphrase, data, lock)
    }

    fn from_data(path: &Path, passphrase: &str, data: WalletData, lock: std::fs::File) -> Result<Wallet> {
        let mut w = Wallet {
            path: path.to_path_buf(),
            passphrase: Zeroizing::new(passphrase.to_string()),
            data,
            keys: HashMap::new(),
            order: vec![],
            utxos: vec![],
            tip: 0,
            node_genesis: None,
            _lock: lock,
            previews: HashMap::new(),
        };
        w.rebuild_keys()?;
        Ok(w)
    }

    fn seed(&self) -> Result<Zeroizing<[u8; 64]>> {
        Ok(SeedPhrase::parse(&self.data.seed_phrase)?.to_seed())
    }

    fn rebuild_keys(&mut self) -> Result<()> {
        self.keys.clear();
        self.order.clear();
        let seed = self.seed()?;
        let net = self.data.network;
        for (chain, n, kind) in [
            (Chain::External, self.data.next_external, AddressKind::Receive),
            (Chain::Internal, self.data.next_internal, AddressKind::Change),
        ] {
            for i in 0..n {
                let sk = keys::derive_secret(net, &seed[..], chain, i)?;
                self.insert_key(sk, kind, Some(i));
            }
        }
        let imported: Vec<(String, String)> =
            self.data.imported.iter().map(|k| (k.secret_hex.clone(), k.address.clone())).collect();
        for (hexs, addr) in imported {
            let mut b = Zeroizing::new(hex::decode(&hexs).map_err(|_| WalletError::CorruptWalletFile("imported key".into()))?);
            let sk = SecretKey::from_slice(&b).map_err(|_| WalletError::CorruptWalletFile("imported key".into()))?;
            b.zeroize();
            let mut hexs = hexs;
            hexs.zeroize();
            if keys::address_of(net, &sk) != addr {
                return Err(WalletError::CorruptWalletFile("imported key/address mismatch".into()));
            }
            self.insert_key(sk, AddressKind::Imported, None);
        }
        Ok(())
    }

    fn insert_key(&mut self, sk: SecretKey, kind: AddressKind, index: Option<u32>) -> String {
        let addr = keys::address_of(self.data.network, &sk);
        if !self.keys.contains_key(&addr) {
            self.order.push(addr.clone());
            self.keys.insert(addr.clone(), KeyEntry { sk, kind, index });
        }
        addr
    }

    fn save(&self) -> Result<()> {
        let pt = Zeroizing::new(serde_json::to_vec(&self.data).map_err(|e| WalletError::Internal(e.to_string()))?);
        storage::write_encrypted(&self.path, self.data.network, &self.passphrase, &pt)
    }

    pub fn verify_seed(&self, words: &str) -> bool {
        match SeedPhrase::parse(words) {
            Ok(s) => {
                use subtle_eq::ct_eq;
                ct_eq(s.phrase().as_bytes(), self.data.seed_phrase.as_bytes())
            }
            Err(_) => false,
        }
    }

    pub fn reveal_seed(&self, passphrase: &str) -> Result<SeedPhrase> {
        if !subtle_eq::ct_eq(passphrase.as_bytes(), self.passphrase.as_bytes()) {
            return Err(WalletError::WrongPassphrase);
        }
        SeedPhrase::parse(&self.data.seed_phrase)
    }

    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<()> {
        if !subtle_eq::ct_eq(old.as_bytes(), self.passphrase.as_bytes()) {
            return Err(WalletError::WrongPassphrase);
        }
        if new.is_empty() {
            return Err(WalletError::Internal("passphrase must not be empty".into()));
        }
        self.passphrase = Zeroizing::new(new.to_string());
        self.save()
    }

    pub fn network(&self) -> Network {
        self.data.network
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    // ------------------------------------------------------------------ settings

    pub fn rpc_config(&self) -> &RpcConfig {
        &self.data.rpc
    }

    pub fn set_rpc_config(&mut self, rpc: RpcConfig) -> Result<()> {
        rpc.validate()?;
        self.data.rpc = rpc;
        self.save()
    }

    /// Regtest only: declare that the node allows spending coinbase into transparent
    /// outputs (`should_allow_unshielded_coinbase_spends`). (API v1.1 addition.)
    pub fn set_regtest_coinbase_spendable(&mut self, on: bool) -> Result<()> {
        if on && self.data.network != Network::Regtest {
            return Err(WalletError::Internal("only valid on Regtest".into()));
        }
        self.data.regtest_coinbase_spendable = on;
        self.save()
    }

    fn rpc(&self) -> Result<Rpc> {
        Rpc::new(self.data.rpc.clone())
    }

    pub fn node_status(&self) -> NodeStatus {
        node_status(&self.data.rpc, self.data.network)
    }

    // ------------------------------------------------------------------ addresses

    pub fn addresses(&self) -> Vec<AddressInfo> {
        self.order.iter().map(|a| self.info(a)).collect()
    }

    fn info(&self, a: &str) -> AddressInfo {
        let k = &self.keys[a];
        let net = self.data.network;
        let label = self
            .data
            .labels
            .get(a)
            .cloned()
            .or_else(|| self.data.imported.iter().find(|i| i.address == a).and_then(|i| i.label.clone()));
        AddressInfo {
            address: a.to_string(),
            kind: k.kind,
            index: k.index,
            path: k.index.map(|i| {
                keys::derivation_path(net, if k.kind == AddressKind::Change { Chain::Internal } else { Chain::External }, i)
            }),
            label,
        }
    }

    fn all_addresses(&self) -> Vec<String> {
        self.order.clone()
    }

    fn derive_next(&mut self, chain: Chain) -> Result<(u32, String)> {
        let seed = self.seed()?;
        let (i, kind) = match chain {
            Chain::External => (self.data.next_external, AddressKind::Receive),
            Chain::Internal => (self.data.next_internal, AddressKind::Change),
        };
        let sk = keys::derive_secret(self.data.network, &seed[..], chain, i)?;
        let addr = self.insert_key(sk, kind, Some(i));
        match chain {
            Chain::External => self.data.next_external += 1,
            Chain::Internal => self.data.next_internal += 1,
        }
        Ok((i, addr))
    }

    pub fn new_receive_address(&mut self) -> Result<AddressInfo> {
        let (_, a) = self.derive_next(Chain::External)?;
        self.save()?;
        Ok(self.info(&a))
    }

    /// First receive address without history (node lookup); falls back to the newest one
    /// if the node is unreachable.
    pub fn receive_address(&mut self) -> Result<AddressInfo> {
        let receive: Vec<String> = self
            .order
            .iter()
            .filter(|a| self.keys[*a].kind == AddressKind::Receive)
            .cloned()
            .collect();
        if let Ok(rpc) = self.rpc() {
            if let Ok(tip) = rpc.block_count() {
                for a in &receive {
                    match rpc.address_txids(std::slice::from_ref(a), 1, tip.max(1)) {
                        Ok(t) if t.is_empty() => return Ok(self.info(a)),
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
                return self.new_receive_address();
            }
        }
        Ok(self.info(receive.last().expect("at least one receive address")))
    }

    pub fn import_wif(&mut self, wif: &str, label: Option<String>) -> Result<AddressInfo> {
        let sk = keys::parse_wif(self.data.network, wif)?;
        let addr = keys::address_of(self.data.network, &sk);
        if self.keys.contains_key(&addr) {
            return Ok(self.info(&addr));
        }
        self.data.imported.push(ImportedKey {
            secret_hex: hex::encode(sk.secret_bytes()),
            address: addr.clone(),
            label,
        });
        self.insert_key(sk, AddressKind::Imported, None);
        self.save()?;
        Ok(self.info(&addr))
    }

    // ------------------------------------------------------------------ sync

    fn check_node(&mut self, rpc: &Rpc) -> Result<u32> {
        let info = rpc.blockchain_info()?;
        let chain = info.get("chain").and_then(Value::as_str).unwrap_or("").to_string();
        if chain != self.data.network.node_chain_name() {
            return Err(WalletError::NodeNetworkMismatch { wallet: self.data.network, node: chain });
        }
        let genesis = rpc.call("getblockhash", serde_json::json!([0]))?;
        let is_regtest = genesis.as_str() == Some(crate::params::REGTEST_GENESIS_HASH);
        if is_regtest != (self.data.network == Network::Regtest) {
            return Err(WalletError::NodeNetworkMismatch {
                wallet: self.data.network,
                node: if is_regtest { "Regtest".into() } else { format!("test (genesis {})", genesis) },
            });
        }
        self.node_genesis = genesis.as_str().map(str::to_string);
        // The node must be signing-compatible with us: next block's branch id is Zecnero's.
        if let Some(next) = info.pointer("/consensus/nextblock").and_then(Value::as_str) {
            if u32::from_str_radix(next, 16).ok() != Some(crate::params::ZECNERO_BRANCH_ID) {
                return Err(WalletError::Internal(format!("node reports next-block branch id {next}, expected 01524d5a")));
            }
        }
        info.get("blocks")
            .and_then(Value::as_u64)
            .map(|b| b as u32)
            .ok_or_else(|| WalletError::Internal("getblockchaininfo without blocks".into()))
    }

    pub fn sync(&mut self) -> Result<SyncReport> {
        let rpc = self.rpc()?;
        let tip = self.check_node(&rpc)?;
        let mut new_addresses = 0;

        // Gap-limit discovery on both chains.
        for chain in [Chain::External, Chain::Internal] {
            loop {
                let seed = self.seed()?;
                let start = match chain {
                    Chain::External => self.data.next_external,
                    Chain::Internal => self.data.next_internal,
                };
                let mut used_max: Option<u32> = None;
                for i in start..start + GAP_LIMIT {
                    let sk = keys::derive_secret(self.data.network, &seed[..], chain, i)?;
                    let a = keys::address_of(self.data.network, &sk);
                    if !rpc.address_txids(&[a], 1, tip.max(1))?.is_empty() {
                        used_max = Some(i);
                    }
                }
                let Some(m) = used_max else { break };
                while match chain {
                    Chain::External => self.data.next_external,
                    Chain::Internal => self.data.next_internal,
                } <= m
                {
                    self.derive_next(chain)?;
                    new_addresses += 1;
                }
            }
        }

        let utxos = rpc.address_utxos(&self.all_addresses())?;
        let mut classified = Vec::with_capacity(utxos.len());
        for u in utxos {
            if !self.keys.contains_key(&u.address) {
                continue;
            }
            // Only standard P2PKH outputs to our own key are ever used.
            let h = keys::hash160(&keys::pubkey_of(&self.keys[&u.address].sk));
            if u.script != hex::encode(tx::p2pkh_script(&h)) {
                continue;
            }
            let cb = match self.data.coinbase_cache.get(&u.txid) {
                Some(c) => *c,
                None => {
                    let t = rpc.raw_transaction_verbose(&u.txid)?;
                    let cb = t
                        .get("vin")
                        .and_then(Value::as_array)
                        .and_then(|v| v.first())
                        .map(|i| i.get("coinbase").is_some())
                        .unwrap_or(false);
                    self.data.coinbase_cache.insert(u.txid.clone(), cb);
                    cb
                }
            };
            classified.push(Utxo { node: u, coinbase: cb });
        }

        // Settle pending sends: drop those mined, or expired and not in the mempool.
        let mempool: HashSet<String> = rpc.raw_mempool().unwrap_or_default().into_iter().collect();
        let mut keep = vec![];
        for p in std::mem::take(&mut self.data.pending) {
            let mined = rpc
                .raw_transaction_verbose(&p.txid)
                .ok()
                .and_then(|t| t.get("height").and_then(Value::as_i64))
                .is_some_and(|h| h > 0);
            let expired = tip >= p.expiry_height && !mempool.contains(&p.txid);
            if !mined && !expired {
                keep.push(p);
            }
        }
        self.data.pending = keep;

        self.tip = tip;
        self.utxos = classified;
        self.save()?;
        Ok(SyncReport { tip_height: tip, new_addresses, utxos: self.utxos.len() as u32 })
    }

    fn locked(&self) -> HashSet<String> {
        self.data.pending.iter().flat_map(|p| p.inputs.iter().cloned()).collect()
    }

    /// Whether the node's consensus lets transparent coinbase be spent to transparent outputs.
    /// zecnerod exposes no RPC for this, so: Regtest follows the user's declaration of the
    /// node config; Testnet is allowed only on the Testnet whose genesis zecnerod ships with
    /// the rule enabled (`params::TESTNET_UNSHIELDED_COINBASE_GENESIS`); anything else
    /// (unknown genesis, not yet synced) is treated as shield-only.
    /// Public view of the coinbase policy after the last `sync()` (API v1.3): true when mature
    /// coinbase counts as `spendable`, false when it is `coinbase_shield_only`.
    pub fn transparent_coinbase_spendable(&self) -> bool {
        self.coinbase_spendable()
    }

    fn coinbase_spendable(&self) -> bool {
        match self.data.network {
            Network::Regtest => self.data.regtest_coinbase_spendable,
            Network::Testnet => {
                self.node_genesis.as_deref() == Some(crate::params::TESTNET_UNSHIELDED_COINBASE_GENESIS)
            }
        }
    }

    fn spendable_coins(&self) -> Vec<Coin> {
        let locked = self.locked();
        let target = self.tip + 1;
        self.utxos
            .iter()
            .filter(|u| !locked.contains(&format!("{}:{}", u.node.txid, u.node.output_index)))
            .filter(|u| {
                !u.coinbase || (self.coinbase_spendable() && target.saturating_sub(u.node.height) >= COINBASE_MATURITY)
            })
            .map(|u| Coin {
                txid: u.node.txid.clone(),
                vout: u.node.output_index,
                value: u.node.satoshis,
                address: u.node.address.clone(),
                height: u.node.height,
            })
            .collect()
    }

    pub fn balance(&mut self) -> Result<Balance> {
        self.sync()?;
        let locked = self.locked();
        let target = self.tip + 1;
        let mut b = Balance { tip_height: self.tip, ..Default::default() };
        for u in &self.utxos {
            if locked.contains(&format!("{}:{}", u.node.txid, u.node.output_index)) {
                continue;
            }
            let v = u.node.satoshis;
            if !u.coinbase {
                b.spendable += v;
            } else if target.saturating_sub(u.node.height) < COINBASE_MATURITY {
                b.immature += v;
            } else if self.coinbase_spendable() {
                b.spendable += v;
            } else {
                b.coinbase_shield_only += v;
            }
        }
        b.pending_incoming = self.data.pending.iter().map(|p| p.change).sum();
        b.total = b.spendable + b.immature + b.coinbase_shield_only + b.pending_incoming;
        Ok(b)
    }

    pub fn history(&mut self, limit: usize) -> Result<Vec<HistoryEntry>> {
        self.sync()?;
        let rpc = self.rpc()?;
        let ours: HashSet<String> = self.order.iter().cloned().collect();
        let mut txids = rpc.address_txids(&self.all_addresses(), 1, self.tip.max(1))?;
        for p in &self.data.pending {
            if !txids.contains(&p.txid) {
                txids.push(p.txid.clone());
            }
        }
        let mut cache: HashMap<String, Value> = HashMap::new();
        let fetch = |id: &str, cache: &mut HashMap<String, Value>| -> Result<Value> {
            if let Some(v) = cache.get(id) {
                return Ok(v.clone());
            }
            let v = rpc.raw_transaction_verbose(id)?;
            cache.insert(id.to_string(), v.clone());
            Ok(v)
        };
        let mut out = vec![];
        for id in txids.iter().rev().take(limit) {
            let t = match fetch(id, &mut cache) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let mut received = 0i64;
            let mut out_total = 0i64;
            let mut counterparties = vec![];
            for o in t.get("vout").and_then(Value::as_array).cloned().unwrap_or_default() {
                let v = o.get("valueZat").and_then(Value::as_i64).unwrap_or(0);
                out_total += v;
                let addrs: Vec<String> = o
                    .pointer("/scriptPubKey/addresses")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                    .unwrap_or_default();
                if addrs.iter().any(|a| ours.contains(a)) {
                    received += v;
                } else {
                    counterparties.extend(addrs);
                }
            }
            let mut spent = 0i64;
            let mut in_total = 0i64;
            let mut all_ours = true;
            let mut is_coinbase = false;
            for i in t.get("vin").and_then(Value::as_array).cloned().unwrap_or_default() {
                if i.get("coinbase").is_some() {
                    is_coinbase = true;
                    all_ours = false;
                    continue;
                }
                let (Some(ptx), Some(n)) = (i.get("txid").and_then(Value::as_str), i.get("vout").and_then(Value::as_u64)) else {
                    all_ours = false;
                    continue;
                };
                let prev = fetch(ptx, &mut cache)?;
                let po = prev.get("vout").and_then(Value::as_array).and_then(|v| v.get(n as usize)).cloned();
                let Some(po) = po else { all_ours = false; continue };
                let v = po.get("valueZat").and_then(Value::as_i64).unwrap_or(0);
                in_total += v;
                let mine = po
                    .pointer("/scriptPubKey/addresses")
                    .and_then(Value::as_array)
                    .is_some_and(|a| a.iter().any(|x| x.as_str().is_some_and(|s| ours.contains(s))));
                if mine {
                    spent += v;
                } else {
                    all_ours = false;
                }
            }
            let height = t.get("height").and_then(Value::as_i64).filter(|h| *h >= 0).map(|h| h as u32);
            let fee = if all_ours && in_total >= out_total { Some((in_total - out_total) as u64) } else { None };
            if spent == 0 {
                counterparties.clear();
            }
            out.push(HistoryEntry {
                txid: id.clone(),
                height,
                confirmations: t.get("confirmations").and_then(Value::as_i64).unwrap_or(0).max(0) as u32,
                time: t.get("time").or_else(|| t.get("blocktime")).and_then(Value::as_i64),
                net: received - spent,
                fee,
                is_coinbase,
                counterparties,
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ sending

    pub fn preview_send(&mut self, to: &str, amount: Zatoshis) -> Result<SendPreview> {
        let dest = keys::parse_destination(self.data.network, to)?;
        self.sync()?;
        let coins = self.spendable_coins();
        let plan = tx::select(&coins, amount)?;
        self.make_preview(to, dest, plan, false)
    }

    pub fn preview_sweep(&mut self, to: &str) -> Result<SendPreview> {
        let dest = keys::parse_destination(self.data.network, to)?;
        self.sync()?;
        let coins = self.spendable_coins();
        let plan = tx::select_sweep(&coins)?;
        self.make_preview(to, dest, plan, true)
    }

    fn make_preview(&mut self, to: &str, dest: keys::Destination, plan: Plan, is_sweep: bool) -> Result<SendPreview> {
        tx::check_plan(&plan)?;
        // Change address: the next unused internal index. It is derived and persisted in
        // confirm_send before broadcasting.
        let (change_address, change_index) = if plan.change > 0 {
            let i = self.data.next_internal;
            let seed = self.seed()?;
            let sk = keys::derive_secret(self.data.network, &seed[..], Chain::Internal, i)?;
            (Some(keys::address_of(self.data.network, &sk)), Some(i))
        } else {
            (None, None)
        };
        let mut idb = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut idb);
        let target_height = self.tip + 1;
        let preview = SendPreview {
            id: hex::encode(idb),
            to: to.trim().to_string(),
            amount: plan.amount,
            fee: plan.fee,
            change: plan.change,
            change_address,
            inputs: plan.inputs.len() as u32,
            total_in: plan.inputs.iter().map(|c| c.value).sum(),
            dust_added_to_fee: plan.dust_added_to_fee,
            is_sweep,
            expiry_height: target_height + EXPIRY_DELTA,
        };
        self.previews.insert(
            preview.id.clone(),
            PreviewState { preview: preview.clone(), plan, dest, change_index, created: now(), target_height },
        );
        Ok(preview)
    }

    pub fn confirm_send(&mut self, preview: &SendPreview) -> Result<SentTransaction> {
        let st = self
            .previews
            .remove(&preview.id)
            .ok_or_else(|| WalletError::PreviewStale("unknown preview id".into()))?;
        if st.preview != *preview {
            return Err(WalletError::PreviewStale("preview was modified".into()));
        }
        if now().saturating_sub(st.created) > PREVIEW_TTL_SECS {
            return Err(WalletError::PreviewStale("preview older than 10 minutes".into()));
        }
        // Inputs must still be unspent and unlocked.
        self.sync()?;
        let available: HashSet<String> = self.spendable_coins().iter().map(Coin::outpoint_key).collect();
        if !st.plan.inputs.iter().all(|c| available.contains(&c.outpoint_key())) {
            return Err(WalletError::PreviewStale("an input was spent or is no longer spendable".into()));
        }
        // Persist the change address before anything leaves the wallet.
        let change_hash = if let Some(ci) = st.change_index {
            if self.data.next_internal != ci {
                return Err(WalletError::PreviewStale("change index moved".into()));
            }
            let (_, addr) = self.derive_next(Chain::Internal)?;
            if Some(&addr) != st.preview.change_address.as_ref() {
                return Err(WalletError::Internal("change address mismatch".into()));
            }
            self.save()?;
            Some(keys::hash160(&keys::pubkey_of(&self.keys[&addr].sk)))
        } else {
            None
        };
        let target = self.tip + 1;
        let expiry = st.preview.expiry_height.max(target + 1);
        let keys = &self.keys;
        let signed = tx::build_and_sign(
            self.data.network,
            target.max(st.target_height),
            expiry,
            &st.plan,
            &st.dest,
            change_hash,
            &|a: &str| keys.get(a).map(|k| k.sk),
        )?;
        // Record as pending first so a crash after broadcast never double-spends.
        self.data.pending.push(PendingTx {
            txid: signed.txid.clone(),
            inputs: st.plan.inputs.iter().map(Coin::outpoint_key).collect(),
            to: st.preview.to.clone(),
            amount: st.plan.amount,
            fee: st.plan.fee,
            change: st.plan.change,
            change_address: st.preview.change_address.clone(),
            expiry_height: expiry,
            created: now(),
        });
        self.save()?;
        let rpc = self.rpc()?;
        match rpc.send_raw_transaction(&hex::encode(&signed.raw)) {
            Ok(txid) => {
                if txid != signed.txid {
                    return Err(WalletError::Internal(format!("node returned txid {txid}, expected {}", signed.txid)));
                }
            }
            Err(e) => {
                // Definitely rejected by the node: unlock the inputs.
                if matches!(e, WalletError::Rpc { .. }) {
                    self.data.pending.retain(|p| p.txid != signed.txid);
                    self.save()?;
                }
                return Err(e);
            }
        }
        Ok(SentTransaction { txid: signed.txid, preview: st.preview })
    }
}

pub fn node_status(rpc_cfg: &RpcConfig, network: Network) -> NodeStatus {
    let mut s = NodeStatus::default();
    let rpc = match Rpc::new(rpc_cfg.clone()) {
        Ok(r) => r,
        Err(e) => {
            s.error = Some(e.to_string());
            return s;
        }
    };
    match rpc.blockchain_info() {
        Ok(info) => {
            s.reachable = true;
            s.chain = info.get("chain").and_then(Value::as_str).map(str::to_string);
            let is_regtest = rpc
                .call("getblockhash", serde_json::json!([0]))
                .ok()
                .is_some_and(|g| g.as_str() == Some(crate::params::REGTEST_GENESIS_HASH));
            s.network_matches = s.chain.as_deref() == Some(network.node_chain_name())
                && is_regtest == (network == Network::Regtest);
            s.blocks = info.get("blocks").and_then(Value::as_u64).map(|b| b as u32);
            s.best_block_hash = info.get("bestblockhash").and_then(Value::as_str).map(str::to_string);
            s.verification_progress = info.get("verificationprogress").and_then(Value::as_f64);
            s.synced = s.verification_progress.is_some_and(|p| p >= 0.9999);
        }
        Err(e) => s.error = Some(e.to_string()),
    }
    s
}

mod subtle_eq {
    pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_open_import_addresses() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.wallet");
        let rpc = RpcConfig::default_for(Network::Regtest);
        let (mut w, seed) = Wallet::create(&p, "pw", Network::Regtest, rpc.clone()).unwrap();
        assert_eq!(seed.words().len(), 24);
        assert!(w.verify_seed(seed.phrase()));
        assert!(!w.verify_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"));
        let a0 = w.addresses()[0].address.clone();
        let a1 = w.new_receive_address().unwrap();
        assert_eq!(a1.path.as_deref(), Some("m/44'/1'/0'/0/1"));
        let imp = w.import_wif("cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA", Some("t".into())).unwrap();
        assert_eq!(imp.address, "nmH2sBPxwa1KyUGqPf37WMsk9ZQrWM7uZ67");
        // Locked while open, in this process and (see tests/lock.rs) in another one.
        assert!(matches!(Wallet::open(&p, "pw"), Err(WalletError::WalletInUse(_))));
        drop(w);
        assert!(matches!(Wallet::open(&p, "bad"), Err(WalletError::WrongPassphrase)));
        let w = Wallet::open(&p, "pw").unwrap();
        let addrs: Vec<String> = w.addresses().into_iter().map(|a| a.address).collect();
        assert_eq!(addrs, vec![a0.clone(), a1.address, imp.address]);
        assert!(matches!(Wallet::create(&p, "pw", Network::Regtest, rpc.clone()), Err(WalletError::FileExists(_))));
        // Restoring the same seed elsewhere yields the same first address (node down: sync fails silently).
        let mut rpc2 = rpc;
        rpc2.url = "http://127.0.0.1:1".into();
        let w2 = Wallet::restore(&dir.path().join("r.wallet"), "x", seed.phrase(), Network::Regtest, rpc2).unwrap();
        assert_eq!(w2.addresses()[0].address, a0);
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(!raw.contains(seed.words()[0].as_str()) || seed.words()[0].len() < 4);
    }

    #[test]
    fn coinbase_policy_follows_node_genesis() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w, _) = Wallet::create(&dir.path().join("t.wallet"), "pw", Network::Testnet, RpcConfig::default_for(Network::Testnet)).unwrap();
        assert!(!w.coinbase_spendable(), "not synced: shield-only");
        w.node_genesis = Some("00".repeat(32));
        assert!(!w.coinbase_spendable(), "unknown Testnet genesis: shield-only");
        w.node_genesis = Some(crate::params::TESTNET_UNSHIELDED_COINBASE_GENESIS.into());
        assert!(w.coinbase_spendable());
        assert!(w.set_regtest_coinbase_spendable(true).is_err());
        let (mut r, _) = Wallet::create(&dir.path().join("r.wallet"), "pw", Network::Regtest, RpcConfig::default_for(Network::Regtest)).unwrap();
        r.node_genesis = Some(crate::params::TESTNET_UNSHIELDED_COINBASE_GENESIS.into());
        assert!(!r.coinbase_spendable(), "Regtest follows the declared node setting only");
        r.set_regtest_coinbase_spendable(true).unwrap();
        assert!(r.coinbase_spendable());
    }

    #[test]
    fn shielded_refused() {
        use zcash_protocol::consensus::NetworkType;
        use zcash_address::ToAddress;
        let z = zcash_address::ZcashAddress::from_sapling(NetworkType::Test, [7u8; 43]).encode();
        assert!(z.starts_with("ntestsapling1"), "{z}");
        assert!(matches!(keys::parse_destination(Network::Testnet, &z), Err(WalletError::ShieldedNotSupported(_))));
    }
}
