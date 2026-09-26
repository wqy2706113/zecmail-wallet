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
    /// Sapling notes this transaction spends (nullifiers), locked until it settles.
    #[serde(default)]
    nullifiers: Vec<String>,
    /// Sapling change value (to our internal address), shown as pending.
    #[serde(default)]
    shielded_change: u64,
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
    /// Sapling scan state (absent in v1 files: created on open with birthday 1).
    #[serde(default)]
    sapling: Option<crate::sapling::SaplingState>,
    // v1.x files also carry `regtest_coinbase_spendable`; serde ignores it. The
    // unshielded-coinbase exception is now per session (`set_allow_unshielded_coinbase`).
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
    /// A Sapling shielded address (API v2.1).
    Sapling,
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
    /// Sapling notes with at least one confirmation, not locked by a pending send (v2.1).
    pub shielded_spendable: Zatoshis,
    /// Sapling change of our own unconfirmed sends (v2.1).
    pub shielded_pending: Zatoshis,
    /// Everything: transparent parts plus shielded parts.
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
    /// The transaction moved Sapling funds of this wallet (v2.1).
    #[serde(default)]
    pub shielded: bool,
    /// Text memos received in this transaction (v2.1).
    #[serde(default)]
    pub memos: Vec<String>,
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
    /// "transparent", "shield" (mined/transparent coins into the Sapling pool) or
    /// "shielded" (spends Sapling notes). v2.1.
    #[serde(default)]
    pub kind: String,
    /// Memo text for a Sapling recipient. v2.1.
    #[serde(default)]
    pub memo: Option<String>,
    /// Number of Sapling notes spent (inputs counts transparent inputs). v2.1.
    #[serde(default)]
    pub notes: u32,
    /// Every payment of a multi-recipient send, in output order; empty for a
    /// single-recipient preview. `to` is then the first recipient and `amount` the total.
    /// v2.4.
    #[serde(default)]
    pub recipients: Vec<Payment>,
}

/// One payment of a multi-recipient send (API v2.4).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Payment {
    pub to: String,
    pub amount: Zatoshis,
    /// Memo text, for a Sapling recipient only.
    #[serde(default)]
    pub memo: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SentTransaction {
    pub txid: String,
    pub preview: SendPreview,
}

/// A signed transaction that has not been broadcast (API v2.4). Its inputs are locked in
/// the wallet file, exactly as for a sent one, until it confirms or passes `expiry_height`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SignedTransaction {
    pub txid: String,
    pub raw_hex: String,
    pub expiry_height: u32,
    pub preview: SendPreview,
}

/// Most recipients in one multi-recipient send. At ZIP-317 rates this stays far below the
/// fee cap.
pub const MAX_RECIPIENTS: usize = 50;

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct NodeStatus {
    pub reachable: bool,
    pub chain: Option<String>,
    pub network_matches: bool,
    pub blocks: Option<u32>,
    pub best_block_hash: Option<String>,
    /// zecnerod's time-based estimate (tip / height expected at 75 s blocks).
    /// Information only: it stays below 1.0 whenever blocks come slower than
    /// the target (e.g. while ASERT recovers from a hashrate drop), so it must
    /// never gate anything.
    pub verification_progress: Option<f64>,
    /// Connected peers (`getpeerinfo`). zecnerod reports no peer heights.
    #[serde(default)]
    pub peers: Option<u32>,
    /// See [`is_synced`].
    pub synced: bool,
    pub error: Option<String>,
}

/// Whether the node can be used for sending: reachable, on the wallet's
/// network, reporting a tip, and (except on Regtest, which has no peers)
/// connected to at least one peer. Deliberately not based on
/// `verificationprogress`. zecnerod's `getpeerinfo` has no peer heights,
/// so "not behind its peers" cannot be checked beyond having peers; the
/// wallet itself always scans to the node's tip before a preview.
pub fn is_synced(reachable: bool, network_matches: bool, tip: Option<u32>, network: Network, peers: Option<u32>) -> bool {
    reachable && network_matches && tip.is_some() && (network == Network::Regtest || peers.unwrap_or(0) > 0)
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

enum PlanKind {
    Transparent { plan: Plan, dest: keys::Destination, change_index: Option<u32> },
    Shielded(crate::shield::ShieldedPlan),
}

struct PreviewState {
    preview: SendPreview,
    kind: PlanKind,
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
    sapling_keys: crate::sapling::SaplingKeys,
    progress: std::sync::Arc<crate::sapling::ScanProgress>,
    order: Vec<String>,
    utxos: Vec<Utxo>,
    tip: u32,
    /// Session-only opt-in to the Testnet/Regtest unshielded-coinbase exception.
    allow_unshielded_coinbase: bool,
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
        Network::Mainnet => "mainnet.wallet",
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
        let mut w = Self::init_with(path, passphrase, network, rpc, &seed, Some(1))?;
        // Best effort: the wallet exists even if the node is down; sync() can run later.
        let _ = w.sync();
        Ok(w)
    }

    pub fn validate_seed_phrase(words: &str) -> Result<()> {
        SeedPhrase::parse(words).map(|_| ())
    }

    /// Restore with a Sapling birthday height: shielded scanning starts there (v2.1).
    /// Use the height of the wallet's first transaction or earlier; 1 scans everything.
    pub fn restore_with_birthday(
        path: &Path,
        passphrase: &str,
        words: &str,
        network: Network,
        rpc: RpcConfig,
        birthday: u32,
    ) -> Result<Wallet> {
        let seed = SeedPhrase::parse(words)?;
        let mut w = Self::init_with(path, passphrase, network, rpc, &seed, Some(birthday.max(1)))?;
        let _ = w.sync();
        Ok(w)
    }

    fn init(path: &Path, passphrase: &str, network: Network, rpc: RpcConfig, seed: &SeedPhrase) -> Result<Wallet> {
        Self::init_with(path, passphrase, network, rpc, seed, None)
    }

    fn init_with(
        path: &Path,
        passphrase: &str,
        network: Network,
        rpc: RpcConfig,
        seed: &SeedPhrase,
        birthday: Option<u32>,
    ) -> Result<Wallet> {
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
            sapling: None,
        };
        // New wallet: nothing can have been paid to it before the current tip, so scanning
        // starts there. Restore: the given birthday, or 1 (full scan).
        let birthday = match birthday {
            Some(b) => b,
            None => Rpc::new(data.rpc.clone()).ok().and_then(|r| r.block_count().ok()).map(|t| t + 1).unwrap_or(1),
        };
        let mut data = data;
        data.sapling = Some(crate::sapling::SaplingState::new(birthday));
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

    fn from_data(path: &Path, passphrase: &str, mut data: WalletData, lock: std::fs::File) -> Result<Wallet> {
        if data.sapling.is_none() {
            data.sapling = Some(crate::sapling::SaplingState::new(1));
        }
        let sapling_keys =
            crate::sapling::SaplingKeys::from_seed(data.network, &SeedPhrase::parse(&data.seed_phrase)?.to_seed()[..]);
        let mut w = Wallet {
            path: path.to_path_buf(),
            passphrase: Zeroizing::new(passphrase.to_string()),
            data,
            keys: HashMap::new(),
            sapling_keys,
            progress: Default::default(),
            order: vec![],
            utxos: vec![],
            tip: 0,
            allow_unshielded_coinbase: false,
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

    /// Opt in to spending mature transparent coinbase into transparent outputs, for this
    /// session only (never saved). Mainnet consensus forbids this (Zcash §7.1.2), so it is
    /// off by default on every network and mined coins must be shielded first. Zecnero's
    /// Testnet (zecnerod 19a186671) and a Regtest node configured with
    /// `should_allow_unshielded_coinbase_spends = true` accept it. There is no Mainnet
    /// wallet yet; when there is, this must return an error there. (API v2.)
    pub fn set_allow_unshielded_coinbase(&mut self, on: bool) -> Result<()> {
        if on && self.data.network == Network::Mainnet {
            return Err(WalletError::Internal(
                "Mainnet consensus requires mined coins to be shielded first; the unshielded-coinbase exception is Testnet/Regtest only".into(),
            ));
        }
        self.allow_unshielded_coinbase = on;
        Ok(())
    }

    /// Deprecated v1 name for `set_allow_unshielded_coinbase`. It is now session-only
    /// and allowed on Testnet as well as Regtest.
    pub fn set_regtest_coinbase_spendable(&mut self, on: bool) -> Result<()> {
        self.set_allow_unshielded_coinbase(on)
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
        let mut st = self.data.sapling.take().unwrap_or_else(|| crate::sapling::SaplingState::new(1));
        let res = crate::sapling::scan(&mut st, &self.sapling_keys, &rpc, tip, &self.progress);
        self.data.sapling = Some(st);
        self.save()?;
        res?;
        Ok(SyncReport { tip_height: tip, new_addresses, utxos: self.utxos.len() as u32 })
    }

    fn locked_nullifiers(&self) -> HashSet<String> {
        self.data.pending.iter().flat_map(|p| p.nullifiers.iter().cloned()).collect()
    }

    fn spendable_notes(&self) -> Vec<crate::sapling::NoteRec> {
        let locked = self.locked_nullifiers();
        let Some(st) = &self.data.sapling else { return vec![] };
        let Some(h) = st.scanned_height() else { return vec![] };
        st.notes()
            .iter()
            .filter(|n| n.spent_in.is_none() && !locked.contains(&n.nullifier) && n.height <= h)
            .cloned()
            .collect()
    }

    /// The wallet's Sapling receive address (diversifier index 0 or the latest one handed
    /// out by `new_sapling_address`). v2.1.
    pub fn sapling_address(&self) -> Result<AddressInfo> {
        let st = self.data.sapling.as_ref().ok_or_else(|| WalletError::Internal("no sapling state".into()))?;
        let (j, a) = match st.current_diversifier {
            Some(j) => self.sapling_keys.address_from(j)?,
            None => self.sapling_keys.address_from(0)?,
        };
        Ok(self.sapling_info(j, &a))
    }

    /// A fresh diversified Sapling address (all are scanned by the same key). v2.1.
    pub fn new_sapling_address(&mut self) -> Result<AddressInfo> {
        let st = self.data.sapling.as_mut().ok_or_else(|| WalletError::Internal("no sapling state".into()))?;
        // Strictly after the current address (the default one counts as current).
        let current = match st.current_diversifier {
            Some(j) => j,
            None => self.sapling_keys.address_from(0)?.0,
        };
        let (j, a) = self.sapling_keys.address_from(current.max(st.next_diversifier.saturating_sub(1)) + 1)?;
        st.next_diversifier = j + 1;
        st.current_diversifier = Some(j);
        self.save()?;
        Ok(self.sapling_info(j, &a))
    }

    fn sapling_info(&self, j: u128, a: &sapling::PaymentAddress) -> AddressInfo {
        AddressInfo {
            address: crate::sapling::encode_address(self.data.network, a),
            kind: AddressKind::Sapling,
            index: u32::try_from(j).ok(),
            path: Some(format!("m_Sapling/32'/{}'/0' d{}", {
                self.data.network.coin_type()
            }, j)),
            label: None,
        }
    }

    /// Forget shielded scan state and rescan from `birthday` (default: the current
    /// birthday). Transparent state always comes fresh from the node. v2.1.
    /// A handle for polling scan progress from another thread (`scanned` / `target`
    /// heights) while `sync`, `rescan` or `balance` runs. Take it before locking the wallet
    /// for the long call. v2.2.
    pub fn scan_progress(&self) -> std::sync::Arc<crate::sapling::ScanProgress> {
        self.progress.clone()
    }

    pub fn rescan(&mut self, birthday: Option<u32>) -> Result<SyncReport> {
        let st = self.data.sapling.as_mut().ok_or_else(|| WalletError::Internal("no sapling state".into()))?;
        let b = birthday.unwrap_or(st.birthday).max(1);
        let next = st.next_diversifier;
        let cur = st.current_diversifier;
        *st = crate::sapling::SaplingState::new(b);
        st.next_diversifier = next;
        st.current_diversifier = cur;
        self.save()?;
        self.sync()
    }

    fn locked(&self) -> HashSet<String> {
        self.data.pending.iter().flat_map(|p| p.inputs.iter().cloned()).collect()
    }

    /// True when mature coinbase counts as `spendable` (the session opt-in is on), false
    /// when it is `coinbase_shield_only` (the default, Mainnet rule).
    pub fn transparent_coinbase_spendable(&self) -> bool {
        self.coinbase_spendable()
    }

    fn coinbase_spendable(&self) -> bool {
        self.allow_unshielded_coinbase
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
        b.shielded_spendable = self.spendable_notes().iter().map(|n| n.value).sum();
        b.shielded_pending = self.data.pending.iter().map(|p| p.shielded_change).sum();
        b.total = b.spendable + b.immature + b.coinbase_shield_only + b.pending_incoming + b.shielded_spendable + b.shielded_pending;
        Ok(b)
    }

    pub fn history(&mut self, limit: usize) -> Result<Vec<HistoryEntry>> {
        self.sync()?;
        let rpc = self.rpc()?;
        let ours: HashSet<String> = self.order.iter().cloned().collect();
        let mut ids: Vec<String> = rpc.address_txids(&self.all_addresses(), 1, self.tip.max(1))?;
        let notes: Vec<crate::sapling::NoteRec> =
            self.data.sapling.as_ref().map(|s| s.notes().to_vec()).unwrap_or_default();
        for n in &notes {
            ids.push(n.txid.clone());
            if let Some(s) = &n.spent_in {
                ids.push(s.clone());
            }
        }
        for p in &self.data.pending {
            ids.push(p.txid.clone());
        }
        let mut seen = HashSet::new();
        ids.retain(|i| seen.insert(i.clone()));

        let mut cache: HashMap<String, Value> = HashMap::new();
        let fetch = |id: &str, cache: &mut HashMap<String, Value>| -> Result<Value> {
            if let Some(v) = cache.get(id) {
                return Ok(v.clone());
            }
            let v = rpc.raw_transaction_verbose(id)?;
            cache.insert(id.to_string(), v.clone());
            Ok(v)
        };
        // Order newest first (unmined first), then take `limit`.
        let mut dated: Vec<(i64, String)> = vec![];
        for id in &ids {
            let h = fetch(id, &mut cache)
                .ok()
                .and_then(|t| t.get("height").and_then(Value::as_i64))
                .filter(|h| *h > 0)
                .unwrap_or(i64::MAX);
            dated.push((h, id.clone()));
        }
        dated.sort_by(|a, b| b.cmp(a));

        let mut out = vec![];
        for (_, id) in dated.into_iter().take(limit) {
            let t = match fetch(&id, &mut cache) {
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
            // Sapling part, from the scanned notes.
            let z_in: i64 = notes.iter().filter(|n| n.txid == id).map(|n| n.value as i64).sum();
            let z_spent: i64 = notes.iter().filter(|n| n.spent_in.as_deref() == Some(id.as_str())).map(|n| n.value as i64).sum();
            let memos: Vec<String> = notes
                .iter()
                .filter(|n| n.txid == id && !n.internal)
                .filter_map(|n| crate::sapling::memo_text(&n.memo))
                .filter(|m| !m.is_empty())
                .collect();
            let n_spends = t.get("vShieldedSpend").and_then(Value::as_array).map(|a| a.len()).unwrap_or(0);
            let our_spends = notes.iter().filter(|n| n.spent_in.as_deref() == Some(id.as_str())).count();
            if n_spends != our_spends {
                all_ours = false;
            }
            let value_balance = t.get("valueBalanceZat").and_then(Value::as_i64).unwrap_or(0);
            let height = t.get("height").and_then(Value::as_i64).filter(|h| *h > 0).map(|h| h as u32);
            let fee = if all_ours && (in_total > 0 || n_spends > 0) {
                let f = in_total - out_total + value_balance;
                (f >= 0).then_some(f as u64)
            } else {
                None
            };
            if spent == 0 && z_spent == 0 {
                counterparties.clear();
            }
            // Shielded recipients of our own sends: recover them with our external OVK.
            if z_spent > 0 || spent > 0 {
                if let Some(raw) = t.get("hex").and_then(Value::as_str).and_then(|h| hex::decode(h).ok()) {
                    if let Ok(tx) = zcash_primitives::transaction::Transaction::read(&raw[..], zcash_protocol::consensus::BranchId::Nu6) {
                        let ovk = self.sapling_keys.ovk(zip32::Scope::External);
                        for (addr, v, _) in crate::sapling::recover_outputs(&tx, &ovk).into_iter().flatten() {
                            if v == 0 || self.sapling_keys.dfvk.decrypt_diversifier(&addr).is_some() {
                                continue;
                            }
                            let enc = crate::sapling::encode_address(self.data.network, &addr);
                            if !counterparties.contains(&enc) {
                                counterparties.push(enc);
                            }
                        }
                    }
                }
            }
            if let Some(p) = self.data.pending.iter().find(|p| p.txid == id) {
                if spent + z_spent > 0 && !p.to.is_empty() && !counterparties.contains(&p.to) && !ours.contains(&p.to) {
                    counterparties.push(p.to.clone());
                }
            }
            out.push(HistoryEntry {
                txid: id.clone(),
                height,
                confirmations: t.get("confirmations").and_then(Value::as_i64).unwrap_or(0).max(0) as u32,
                time: t.get("time").or_else(|| t.get("blocktime")).and_then(Value::as_i64),
                net: received - spent + z_in - z_spent,
                fee,
                is_coinbase,
                counterparties,
                shielded: z_in > 0 || z_spent > 0,
                memos,
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ sending

    /// Send from transparent funds. `to` may be a transparent or a Sapling address; a
    /// Sapling recipient makes this a t->z transaction whose change is shielded.
    pub fn preview_send(&mut self, to: &str, amount: Zatoshis) -> Result<SendPreview> {
        self.preview_send_memo(to, amount, None)
    }

    /// As `preview_send`, with a memo for a Sapling recipient (v2.1). A memo with a
    /// transparent recipient is refused.
    pub fn preview_send_memo(&mut self, to: &str, amount: Zatoshis, memo: Option<&str>) -> Result<SendPreview> {
        let recipient = self.parse_recipient(to, memo)?;
        self.sync()?;
        let coins = self.spendable_coins();
        match recipient {
            crate::shield::Recipient::Transparent(_) => {
                let dest = keys::parse_destination(self.data.network, to)?;
                let plan = tx::select(&coins, amount)?;
                self.make_preview(to, dest, plan, false)
            }
            r @ crate::shield::Recipient::Sapling { .. } => {
                let plan = self.select_shielded(&coins, &[], Some(r), amount)?;
                self.make_shielded_preview(to, plan, "transparent", false)
            }
        }
    }

    /// Sweep only the coins of one wallet address (e.g. a just-imported key) to `to`.
    /// Mature coinbase is included only with the unshielded-coinbase opt-in; otherwise use
    /// `preview_shield_from`. v2.2.
    pub fn preview_sweep_from(&mut self, from: &str, to: &str) -> Result<SendPreview> {
        if !self.keys.contains_key(from.trim()) {
            return Err(WalletError::InvalidAddress(format!("{from} is not an address of this wallet")));
        }
        let dest = keys::parse_destination(self.data.network, to)?;
        self.sync()?;
        let coins: Vec<Coin> = self.spendable_coins().into_iter().filter(|c| c.address == from.trim()).collect();
        let plan = tx::select_sweep(&coins)?;
        self.make_preview(to, dest, plan, true)
    }

    /// As `preview_shield`, limited to the coins of one wallet address. v2.2.
    pub fn preview_shield_from(&mut self, from: &str) -> Result<SendPreview> {
        if !self.keys.contains_key(from.trim()) {
            return Err(WalletError::InvalidAddress(format!("{from} is not an address of this wallet")));
        }
        self.shield_impl(Some(from.trim().to_string()))
    }

    pub fn preview_sweep(&mut self, to: &str) -> Result<SendPreview> {
        let dest = keys::parse_destination(self.data.network, to)?;
        self.sync()?;
        let coins = self.spendable_coins();
        let plan = tx::select_sweep(&coins)?;
        self.make_preview(to, dest, plan, true)
    }

    /// Spend Sapling notes to a transparent or Sapling address, with an optional memo for
    /// a Sapling recipient. Change goes to the wallet's Sapling change address. v2.1.
    pub fn preview_send_shielded(&mut self, to: &str, amount: Zatoshis, memo: Option<&str>) -> Result<SendPreview> {
        let recipient = self.parse_recipient(to, memo)?;
        self.sync()?;
        let notes = self.spendable_notes();
        let plan = self.select_shielded(&[], &notes, Some(recipient), amount)?;
        self.make_shielded_preview(to, plan, "shielded", false)
    }

    /// Spend Sapling notes to several transparent or Sapling addresses in one transaction,
    /// for example a pool's batch payout. Recipients must be distinct. Change goes to the
    /// wallet's Sapling change address. v2.4.
    pub fn preview_send_many_shielded(&mut self, payments: &[Payment]) -> Result<SendPreview> {
        if payments.is_empty() {
            return Err(WalletError::InvalidAmount("no payments".into()));
        }
        if payments.len() > MAX_RECIPIENTS {
            return Err(WalletError::InvalidAmount(format!("more than {MAX_RECIPIENTS} recipients")));
        }
        let mut seen = HashSet::new();
        let mut planned = Vec::with_capacity(payments.len());
        for p in payments {
            if !seen.insert(p.to.trim().to_string()) {
                return Err(WalletError::InvalidAddress(format!("{} appears twice", p.to.trim())));
            }
            let recipient = self.parse_recipient(&p.to, p.memo.as_deref())?;
            planned.push(crate::shield::PlannedPayment { recipient, amount: p.amount });
        }
        self.sync()?;
        let notes = self.spendable_notes();
        let plan = self.select_shielded_payments(&[], &notes, planned)?;
        let mut preview = self.make_shielded_preview(&payments[0].to, plan, "shielded", false)?;
        let recipients: Vec<Payment> = payments
            .iter()
            .map(|p| Payment { to: p.to.trim().to_string(), amount: p.amount, memo: p.memo.clone().filter(|m| !m.is_empty()) })
            .collect();
        if let Some(st) = self.previews.get_mut(&preview.id) {
            st.preview.recipients = recipients.clone();
        }
        preview.recipients = recipients;
        Ok(preview)
    }

    /// Shield mature coinbase (and any other spendable transparent coins) into the
    /// wallet's own Sapling address. This is how mined coins become spendable under the
    /// Mainnet rule. v2.1.
    pub fn preview_shield(&mut self) -> Result<SendPreview> {
        self.shield_impl(None)
    }

    fn shield_impl(&mut self, from: Option<String>) -> Result<SendPreview> {
        self.sync()?;
        let locked = self.locked();
        let target = self.tip + 1;
        let mut coins: Vec<Coin> = self
            .utxos
            .iter()
            .filter(|u| !locked.contains(&format!("{}:{}", u.node.txid, u.node.output_index)))
            .filter(|u| !u.coinbase || target.saturating_sub(u.node.height) >= COINBASE_MATURITY)
            .filter(|u| from.as_ref().is_none_or(|f| &u.node.address == f))
            .map(|u| Coin {
                txid: u.node.txid.clone(),
                vout: u.node.output_index,
                value: u.node.satoshis,
                address: u.node.address.clone(),
                height: u.node.height,
            })
            .collect();
        coins.sort_by(|a, b| b.value.cmp(&a.value).then(a.outpoint_key().cmp(&b.outpoint_key())));
        coins.truncate(tx::MAX_INPUTS);
        if coins.is_empty() {
            return Err(WalletError::InsufficientFunds { needed: 1, spendable: 0 });
        }
        let total: u64 = coins.iter().map(|c| c.value).sum();
        let fee = crate::shield::zip317_fee_for(self.data.network, target, &self.sapling_keys, &coins, 0, 0, 1)?;
        if total < fee + tx::DUST {
            return Err(WalletError::InsufficientFunds { needed: fee + tx::DUST, spendable: total });
        }
        if fee > tx::FEE_CAP {
            return Err(WalletError::FeeCapExceeded { fee, cap: tx::FEE_CAP });
        }
        let plan =
            crate::shield::ShieldedPlan { t_inputs: coins, notes: vec![], recipient: None, amount: total - fee, more: vec![], change: 0, fee };
        let own = crate::sapling::encode_address(self.data.network, &self.sapling_keys.change_address());
        self.make_shielded_preview(&own, plan, "shield", true)
    }

    fn parse_recipient(&self, to: &str, memo: Option<&str>) -> Result<crate::shield::Recipient> {
        let to = to.trim();
        if crate::sapling::decode_address(self.data.network, to).is_some() {
            let memo_bytes = match memo.filter(|m| !m.is_empty()) {
                Some(m) => {
                    let memo: zcash_protocol::memo::Memo = m
                        .parse()
                        .map_err(|_| WalletError::InvalidAmount("memo is longer than 512 bytes".into()))?;
                    zcash_protocol::memo::MemoBytes::from(memo)
                }
                None => zcash_protocol::memo::MemoBytes::empty(),
            };
            return Ok(crate::shield::Recipient::Sapling { address: to.to_string(), memo_hex: hex::encode(memo_bytes.as_array()) });
        }
        // Not Sapling: must be a transparent address of this network (the parser refuses
        // unified/Orchard and other networks with a clear error).
        keys::parse_destination(self.data.network, to)?;
        if memo.is_some_and(|m| !m.is_empty()) {
            return Err(WalletError::InvalidAddress("a memo needs a shielded (Sapling) recipient".into()));
        }
        Ok(crate::shield::Recipient::Transparent(to.to_string()))
    }

    /// Largest-first selection over Sapling notes, then transparent coins, with the
    /// ZIP-317 fee computed by zcash_primitives for the resulting shape.
    fn select_shielded(
        &self,
        coins: &[Coin],
        notes: &[crate::sapling::NoteRec],
        recipient: Option<crate::shield::Recipient>,
        amount: u64,
    ) -> Result<crate::shield::ShieldedPlan> {
        let recipient = recipient.ok_or_else(|| WalletError::Internal("a send needs a recipient".into()))?;
        self.select_shielded_payments(coins, notes, vec![crate::shield::PlannedPayment { recipient, amount }])
    }

    /// As `select_shielded`, for one or more payments.
    fn select_shielded_payments(
        &self,
        coins: &[Coin],
        notes: &[crate::sapling::NoteRec],
        payments: Vec<crate::shield::PlannedPayment>,
    ) -> Result<crate::shield::ShieldedPlan> {
        for p in &payments {
            if p.amount < tx::DUST {
                return Err(WalletError::AmountBelowDust { amount: p.amount, dust: tx::DUST });
            }
        }
        let amount: u64 = payments.iter().map(|p| p.amount).sum();
        let target = self.tip + 1;
        let t_out = payments.iter().filter(|p| matches!(p.recipient, crate::shield::Recipient::Transparent(_))).count();
        let z_pay = payments.len() - t_out;
        let mut cs = coins.to_vec();
        cs.sort_by(|a, b| b.value.cmp(&a.value).then(a.outpoint_key().cmp(&b.outpoint_key())));
        cs.truncate(tx::MAX_INPUTS);
        let mut ns = notes.to_vec();
        ns.sort_by(|a, b| b.value.cmp(&a.value).then(a.nullifier.cmp(&b.nullifier)));
        ns.truncate(tx::MAX_INPUTS);
        let available: u64 = cs.iter().map(|c| c.value).sum::<u64>() + ns.iter().map(|n| n.value).sum::<u64>();
        let mut t_in: Vec<Coin> = vec![];
        let mut z_in: Vec<crate::sapling::NoteRec> = vec![];
        let mut total = 0u64;
        let mut ci = cs.into_iter();
        let mut ni = ns.into_iter();
        let net = self.data.network;
        let k = &self.sapling_keys;
        loop {
            let fee_nochange = crate::shield::zip317_fee_for(net, target, k, &t_in, z_in.len(), t_out, z_pay)?;
            let fee_change = crate::shield::zip317_fee_for(net, target, k, &t_in, z_in.len(), t_out, z_pay + 1)?;
            if !t_in.is_empty() || !z_in.is_empty() {
                if total == amount + fee_nochange {
                    return self.finish_shielded(t_in, z_in, payments, 0, fee_nochange);
                }
                if total >= amount + fee_change + tx::DUST {
                    let change = total - amount - fee_change;
                    return self.finish_shielded(t_in, z_in, payments, change, fee_change);
                }
                if total > amount + fee_nochange && total - amount - fee_nochange < tx::DUST {
                    // Remainder below dust goes to the fee rather than a dust change note.
                    let fee = total - amount;
                    return self.finish_shielded(t_in, z_in, payments, 0, fee);
                }
            }
            if let Some(n) = ni.next() {
                total += n.value;
                z_in.push(n);
            } else if let Some(c) = ci.next() {
                total += c.value;
                t_in.push(c);
            } else {
                return Err(WalletError::InsufficientFunds { needed: amount + fee_change, spendable: available });
            }
        }
    }

    fn finish_shielded(
        &self,
        t_in: Vec<Coin>,
        z_in: Vec<crate::sapling::NoteRec>,
        payments: Vec<crate::shield::PlannedPayment>,
        change: u64,
        fee: u64,
    ) -> Result<crate::shield::ShieldedPlan> {
        if fee > tx::FEE_CAP {
            return Err(WalletError::FeeCapExceeded { fee, cap: tx::FEE_CAP });
        }
        let mut payments = payments.into_iter();
        let first = payments.next().ok_or_else(|| WalletError::Internal("a send needs a recipient".into()))?;
        Ok(crate::shield::ShieldedPlan {
            t_inputs: t_in,
            notes: z_in.iter().map(|n| crate::shield::NoteRecKey { nullifier: n.nullifier.clone(), value: n.value }).collect(),
            recipient: Some(first.recipient),
            amount: first.amount,
            more: payments.collect(),
            change,
            fee,
        })
    }

    fn make_shielded_preview(&mut self, to: &str, plan: crate::shield::ShieldedPlan, kind: &str, is_sweep: bool) -> Result<SendPreview> {
        let mut idb = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut idb);
        let target_height = self.tip + 1;
        let memo = match &plan.recipient {
            Some(crate::shield::Recipient::Sapling { memo_hex, .. }) => crate::sapling::memo_text(memo_hex),
            _ => None,
        };
        let change_address = (plan.change > 0)
            .then(|| crate::sapling::encode_address(self.data.network, &self.sapling_keys.change_address()));
        let preview = SendPreview {
            id: hex::encode(idb),
            to: to.trim().to_string(),
            amount: plan.paid(),
            fee: plan.fee,
            change: plan.change,
            change_address,
            inputs: plan.t_inputs.len() as u32,
            total_in: plan.t_inputs.iter().map(|c| c.value).sum::<u64>() + plan.notes.iter().map(|n| n.value).sum::<u64>(),
            dust_added_to_fee: 0,
            is_sweep,
            expiry_height: target_height + EXPIRY_DELTA,
            kind: kind.to_string(),
            memo,
            notes: plan.notes.len() as u32,
            recipients: vec![],
        };
        self.previews.insert(
            preview.id.clone(),
            PreviewState { preview: preview.clone(), kind: PlanKind::Shielded(plan), created: now(), target_height },
        );
        Ok(preview)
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
            kind: "transparent".into(),
            memo: None,
            notes: 0,
            recipients: vec![],
        };
        self.previews.insert(
            preview.id.clone(),
            PreviewState {
                preview: preview.clone(),
                kind: PlanKind::Transparent { plan, dest, change_index },
                created: now(),
                target_height,
            },
        );
        Ok(preview)
    }

    /// Signs and broadcasts exactly the previewed transaction: `sign_send`, then
    /// `broadcast`.
    pub fn confirm_send(&mut self, preview: &SendPreview) -> Result<SentTransaction> {
        let signed = self.sign_send(preview)?;
        self.broadcast(&signed)
    }

    /// Signs exactly the previewed transaction and records it as pending in the wallet file,
    /// which locks its inputs, but does not broadcast it (API v2.4). A caller that must
    /// record the txid before anything leaves the machine (a pool's payout ledger) stores
    /// the result, then calls `broadcast`. A signed transaction that is never broadcast
    /// unlocks its inputs once the tip passes its expiry height.
    pub fn sign_send(&mut self, preview: &SendPreview) -> Result<SignedTransaction> {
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
        self.sync()?;
        let (raw, txid, pending) = match st.kind {
            PlanKind::Transparent { plan, dest, change_index } => {
                let available: HashSet<String> = self.spendable_coins().iter().map(Coin::outpoint_key).collect();
                if !plan.inputs.iter().all(|c| available.contains(&c.outpoint_key())) {
                    return Err(WalletError::PreviewStale("an input was spent or is no longer spendable".into()));
                }
                // Persist the change address before anything leaves the wallet.
                let change_hash = if let Some(ci) = change_index {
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
                    &plan,
                    &dest,
                    change_hash,
                    &|a: &str| keys.get(a).map(|k| k.sk),
                )?;
                let p = PendingTx {
                    txid: signed.txid.clone(),
                    inputs: plan.inputs.iter().map(Coin::outpoint_key).collect(),
                    to: st.preview.to.clone(),
                    amount: plan.amount,
                    fee: plan.fee,
                    change: plan.change,
                    change_address: st.preview.change_address.clone(),
                    expiry_height: expiry,
                    created: now(),
                    nullifiers: vec![],
                    shielded_change: 0,
                };
                (signed.raw, signed.txid, p)
            }
            PlanKind::Shielded(plan) => {
                // Inputs must still be there: transparent coins unspent and unlocked,
                // notes unspent and unlocked.
                let locked = self.locked();
                let utxo_keys: HashSet<String> =
                    self.utxos.iter().map(|u| format!("{}:{}", u.node.txid, u.node.output_index)).collect();
                if !plan.t_inputs.iter().all(|c| utxo_keys.contains(&c.outpoint_key()) && !locked.contains(&c.outpoint_key())) {
                    return Err(WalletError::PreviewStale("an input was spent or is no longer spendable".into()));
                }
                let notes = self.spendable_notes();
                if !plan.notes.iter().all(|k| notes.iter().any(|n| n.nullifier == k.nullifier)) {
                    return Err(WalletError::PreviewStale("a shielded note was spent or is no longer spendable".into()));
                }
                let target = self.tip + 1;
                let anchor = self.data.sapling.as_ref().expect("set").anchor()?;
                let prover = crate::sapling::load_prover()?;
                let keys = &self.keys;
                let built = crate::shield::build(
                    self.data.network,
                    target,
                    &plan,
                    &notes,
                    anchor,
                    &self.sapling_keys,
                    &|a: &str| keys.get(a).map(|k| k.sk),
                    &prover,
                )?;
                let p = PendingTx {
                    txid: built.txid.clone(),
                    inputs: plan.t_inputs.iter().map(Coin::outpoint_key).collect(),
                    to: st.preview.to.clone(),
                    amount: plan.amount,
                    fee: plan.fee,
                    change: 0,
                    change_address: None,
                    expiry_height: built.expiry_height,
                    created: now(),
                    nullifiers: plan.notes.iter().map(|n| n.nullifier.clone()).collect(),
                    // A shield's whole amount lands in our own Sapling address.
                    shielded_change: plan.change + if plan.recipient.is_none() { plan.amount } else { 0 },
                };
                (built.raw, built.txid, p)
            }
        };
        // Record as pending first so a crash after broadcast never double-spends.
        let expiry_height = pending.expiry_height;
        self.data.pending.push(pending);
        self.save()?;
        Ok(SignedTransaction { txid, raw_hex: hex::encode(&raw), expiry_height, preview: st.preview })
    }

    /// Broadcasts a transaction from `sign_send` (API v2.4). If the node rejects it, its
    /// inputs are unlocked again, as `confirm_send` always did.
    pub fn broadcast(&mut self, signed: &SignedTransaction) -> Result<SentTransaction> {
        let txid = signed.txid.clone();
        let rpc = self.rpc()?;
        match rpc.send_raw_transaction(&signed.raw_hex) {
            Ok(t) => {
                if t != txid {
                    return Err(WalletError::Internal(format!("node returned txid {t}, expected {txid}")));
                }
            }
            Err(e) => {
                // Definitely rejected by the node: unlock the inputs.
                if matches!(e, WalletError::Rpc { .. }) {
                    self.data.pending.retain(|p| p.txid != txid);
                    self.save()?;
                }
                return Err(e);
            }
        }
        Ok(SentTransaction { txid, preview: signed.preview.clone() })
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
            s.peers = rpc
                .call("getpeerinfo", serde_json::json!([]))
                .ok()
                .and_then(|v| v.as_array().map(|a| {
                    a.iter()
                        .filter(|p| p.get("connection_state").and_then(Value::as_str).is_none_or(|c| c == "connected"))
                        .count() as u32
                }));
            s.synced = is_synced(s.reachable, s.network_matches, s.blocks, network, s.peers);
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
    #[test]
    fn synced_ignores_the_time_estimate() {
        use super::is_synced;
        use crate::Network::*;
        // The user's case: Testnet at its tip with peers, estimate 0.985. Synced.
        assert!(is_synced(true, true, Some(1051), Testnet, Some(3)));
        // No peers on Testnet: not usable.
        assert!(!is_synced(true, true, Some(1051), Testnet, Some(0)));
        assert!(!is_synced(true, true, Some(1051), Testnet, None));
        // Regtest has no peers by design.
        assert!(is_synced(true, true, Some(5), Regtest, Some(0)));
        assert!(!is_synced(false, true, Some(5), Regtest, None));
        assert!(!is_synced(true, false, Some(5), Testnet, Some(3)));
        assert!(!is_synced(true, true, None, Testnet, Some(3)));
    }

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
    fn coinbase_is_shield_only_by_default_on_every_network() {
        let dir = tempfile::tempdir().unwrap();
        for net in [Network::Testnet, Network::Regtest] {
            let p = dir.path().join(format!("{net}.wallet"));
            let (mut w, _) = Wallet::create(&p, "pw", net, RpcConfig::default_for(net)).unwrap();
            assert!(!w.transparent_coinbase_spendable(), "{net}: default is the Mainnet rule");
            w.set_allow_unshielded_coinbase(true).unwrap();
            assert!(w.transparent_coinbase_spendable());
            drop(w);
            // Never persisted: reopening starts from the Mainnet rule again.
            let w = Wallet::open(&p, "pw").unwrap();
            assert!(!w.transparent_coinbase_spendable(), "{net}: opt-in must not persist");
        }
    }

    #[test]
    fn sapling_address_is_the_latest_generated_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("z.wallet");
        let mut rpc = RpcConfig::default_for(Network::Testnet);
        rpc.url = "http://127.0.0.1:1".into();
        let (mut w, _) = Wallet::create(&p, "pw", Network::Testnet, rpc).unwrap();
        let d = w.sapling_address().unwrap().address;
        assert_eq!(w.sapling_address().unwrap().address, d, "stable before any new one");
        let mut seen = vec![d.clone()];
        for _ in 0..3 {
            let n = w.new_sapling_address().unwrap();
            assert!(!seen.contains(&n.address), "new address must be new");
            assert_eq!(w.sapling_address().unwrap().address, n.address, "current = latest");
            seen.push(n.address);
        }
        let last = seen.last().unwrap().clone();
        drop(w);
        let w = Wallet::open(&p, "pw").unwrap();
        assert_eq!(w.sapling_address().unwrap().address, last, "persisted across reopen");
    }

    #[test]
    fn mainnet_wallet_uses_8733_and_refuses_unshielded_coinbase() {
        let dir = tempfile::tempdir().unwrap();
        let mut rpc = RpcConfig::default_for(Network::Mainnet);
        assert_eq!(rpc.url, "http://127.0.0.1:8732");
        rpc.url = "http://127.0.0.1:1".into();
        let (mut w, _) = Wallet::create(&dir.path().join("m.wallet"), "pw", Network::Mainnet, rpc).unwrap();
        let a = &w.addresses()[0];
        assert!(a.address.starts_with("N1"), "{}", a.address);
        assert_eq!(a.path.as_deref(), Some("m/44'/8733'/0'/0/0"));
        assert!(w.sapling_address().unwrap().address.starts_with("ns1"));
        assert!(w.set_allow_unshielded_coinbase(true).is_err());
        assert!(!w.transparent_coinbase_spendable());
        assert_eq!("mainnet".parse::<Network>().unwrap(), Network::Mainnet);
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
