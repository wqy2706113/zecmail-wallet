//! Exchange tooling (API v4.2): a deposit address book, per-address receive history, deposit
//! listing with reorg-safe cursors, balances by confirmations, idempotent withdrawals and
//! transaction status. Works on a seeded (hot) wallet and on a watch-only wallet alike, except
//! that a watch-only wallet never sends. `server` puts these behind a local JSON-RPC server.
//!
//! **Attribution.** Every Sapling diversified address and every unified address of the
//! account is identified by its diversifier index `j`. A deposit is attributed by decrypting
//! the receiving address's diversifier with the viewing key, so a payment to the Sapling
//! receiver of a unified address and one to its Orchard receiver both land on the same `j`,
//! and so on the same address-book entry. Change (internal scope) is never a deposit.
//!
//! **Cursors.** Deposits are ordered by `(height, txid, pool, output index)`, which depends
//! only on the chain, never on when or how often the wallet scanned. A cursor names a
//! position in that order and the hash of the block at its height:
//! `v1:<height>:<block hash>` (everything up to and including that height) or
//! `v1:<height>:<block hash>:<txid>:<pool>:<index>` (up to that deposit, for paging inside a
//! height). `list_deposits(cursor, minconf, limit)` returns the deposits after the cursor with
//! at least `minconf` confirmations and a new cursor. With `minconf >=
//! FINAL_CONFIRMATIONS` (21: zecnerod never disconnects more than 20 blocks, spec "Maximum
//! Reorganization Depth") a listed deposit can never be reversed and no deposit can ever
//! appear before a cursor, so a poller that stores the cursor with what it credited never
//! misses and never double-counts a deposit, across restarts, rescans and reorgs. With a
//! smaller `minconf`, a reorg below the cursor is reported (`reorg`) with a rewind cursor 20
//! blocks lower; the poller lists again from there and treats what it credited above that
//! height and does not see again as reversed (deposit `id`s are stable).

pub mod server;

use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::{Result, WalletError};
use crate::rpc::Rpc;
use crate::sapling::REORG_DEPTH;
use crate::viewkey::ViewScope;
use crate::wallet::{Payment, Wallet};

/// A request id as given, trimmed, or `InvalidAmount` when it is not 1 to 128 characters of
/// `A-Z a-z 0-9 - _ . :`.
fn checked_request_id(request_id: &str) -> Result<&str> {
    let rid = request_id.trim();
    if rid.is_empty()
        || rid.len() > 128
        || !rid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c))
    {
        return Err(WalletError::InvalidAmount(
            "request_id: 1 to 128 characters of A-Z a-z 0-9 - _ . :".into(),
        ));
    }
    Ok(rid)
}

/// Confirmations after which a deposit cannot be reversed by any reorg the node accepts:
/// the node's maximum reorganization depth (20) plus one.
pub const FINAL_CONFIRMATIONS: u32 = REORG_DEPTH + 1;
/// Most deposits per `list_deposits` page.
pub const MAX_PAGE: usize = 1000;

/// The kind of deposit address handed out.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DepositAddressKind {
    /// A Sapling diversified address (`ntestsapling1…`). Testnet and Regtest only: Mainnet is
    /// Orchard only (API v4.3).
    Sapling,
    /// A unified address with no transparent receiver: an Orchard receiver, plus a Sapling one
    /// where the network has Sapling (`nu1…` on Mainnet carries the Orchard receiver only).
    Unified,
}

impl std::str::FromStr for DepositAddressKind {
    type Err = WalletError;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "sapling" => Ok(DepositAddressKind::Sapling),
            "unified" | "orchard" => Ok(DepositAddressKind::Unified),
            o => Err(WalletError::InvalidAddress(format!(
                "unknown address kind {o}: use sapling or unified"
            ))),
        }
    }
}

/// One deposit address the wallet handed out.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BookEntry {
    /// ZIP-32 diversifier index: the deposit's attribution key.
    pub index: u64,
    pub kind: DepositAddressKind,
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Unix seconds.
    pub created: u64,
    /// The chain tip the wallet knew when it was created.
    pub created_height: u32,
}

/// A withdrawal sent through `exchange_send`, or a shield through `exchange_shield`, by
/// request id.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SendRecord {
    pub request_id: String,
    pub txid: String,
    /// Empty for a shield.
    pub payments: Vec<Payment>,
    /// A shield of transparent coins into the wallet's own Orchard address (API v4.3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shield: bool,
    pub fee: u64,
    pub expiry_height: u32,
    pub created: u64,
    /// The signed transaction, so a retry can broadcast exactly it again.
    pub raw_hex: String,
    /// Set when the node definitely rejected the transaction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected: Option<String>,
}

/// The exchange part of the wallet file (absent in files that never used it).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ExchangeData {
    #[serde(default)]
    pub addresses: Vec<BookEntry>,
    #[serde(default)]
    pub sends: BTreeMap<String, SendRecord>,
}

impl ExchangeData {
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty() && self.sends.is_empty()
    }
}

/// A payment received on one of the account's external addresses.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    /// `<txid>:<pool>:<output index>`: stable across rescans and reorgs.
    pub id: String,
    pub txid: String,
    /// "sapling" or "orchard".
    pub pool: String,
    /// Sapling output index or Orchard action index.
    pub output_index: u32,
    pub height: u32,
    /// Hash of the block the deposit is in (None for notes found by a wallet before v4.2;
    /// a rescan fills it).
    pub block_hash: Option<String>,
    /// Relative to the wallet's scanned height: `scanned - height + 1`.
    pub confirmations: u32,
    /// Zatoshis.
    pub value: u64,
    /// The address the deposit is attributed to: the address-book entry at this diversifier
    /// index, else the receiving Sapling address, or the unified address at the index for
    /// Orchard.
    pub address: String,
    pub diversifier_index: u64,
    pub label: Option<String>,
    pub in_address_book: bool,
    /// Text memo (None when empty or not text).
    pub memo: Option<String>,
    /// A non-text, non-empty memo, hex with trailing zero bytes removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_hex: Option<String>,
    /// Whether the note has been spent since (full viewing keys); None with an incoming
    /// viewing key, which cannot see spends.
    pub spent: Option<bool>,
}

fn pool_rank(p: &str) -> u8 {
    if p == "sapling" {
        0
    } else {
        1
    }
}

type Key = (u32, String, u8, u32);

fn key_of(d: &Deposit) -> Key {
    (d.height, d.txid.clone(), pool_rank(&d.pool), d.output_index)
}

/// A parsed cursor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    pub height: u32,
    pub block_hash: String,
    /// Position inside `height`: (txid, pool, index). None: the whole height.
    pub after: Option<(String, String, u32)>,
}

impl Cursor {
    pub fn parse(s: &str) -> Result<Cursor> {
        let bad = || WalletError::InvalidAmount(format!("invalid cursor {s:?}"));
        let p: Vec<&str> = s.trim().split(':').collect();
        if p.first() != Some(&"v1") || !(p.len() == 3 || p.len() == 6) {
            return Err(bad());
        }
        let height = p[1].parse().map_err(|_| bad())?;
        let hash = p[2].to_string();
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let after = if p.len() == 6 {
            if p[3].len() != 64
                || !p[3].chars().all(|c| c.is_ascii_hexdigit())
                || !(p[4] == "sapling" || p[4] == "orchard")
            {
                return Err(bad());
            }
            Some((
                p[3].to_string(),
                p[4].to_string(),
                p[5].parse().map_err(|_| bad())?,
            ))
        } else {
            None
        };
        Ok(Cursor {
            height,
            block_hash: hash,
            after,
        })
    }

    pub fn encode(&self) -> String {
        match &self.after {
            None => format!("v1:{}:{}", self.height, self.block_hash),
            Some((t, p, i)) => format!("v1:{}:{}:{t}:{p}:{i}", self.height, self.block_hash),
        }
    }

    /// Whether deposit key `k` is after this cursor.
    fn before(&self, k: &Key) -> bool {
        match &self.after {
            None => k.0 > self.height,
            Some((t, p, i)) => {
                let c = (self.height, t.clone(), pool_rank(p), *i);
                *k > c
            }
        }
    }
}

/// A reorg below the cursor (only possible with `minconf` below `FINAL_CONFIRMATIONS`).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ReorgNotice {
    /// The height of the cursor whose block is no longer on the chain.
    pub cursor_height: u32,
    /// List again from here; deposits credited above `rewind_cursor`'s height that do not
    /// come back were reversed.
    pub rewind_cursor: String,
}

/// One page of `list_deposits`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DepositPage {
    pub deposits: Vec<Deposit>,
    /// Pass this as `cursor` next time (unchanged when there was nothing new).
    pub next_cursor: Option<String>,
    /// More deposits are already eligible: ask again at once.
    pub more: bool,
    /// Deposits up to this height have `minconf` confirmations (0: none yet).
    pub horizon_height: u32,
    pub scanned_height: u32,
    pub minconf: u32,
    /// `minconf >= FINAL_CONFIRMATIONS`: nothing listed can be reversed.
    #[serde(rename = "final")]
    pub is_final: bool,
    /// The wallet has not scanned up to the cursor yet (a rescan, or a node behind it): no
    /// deposits until it has.
    pub catching_up: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reorg: Option<ReorgNotice>,
}

/// Deposits of one address.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AddressReceived {
    pub address: String,
    pub diversifier_index: u64,
    pub label: Option<String>,
    pub in_address_book: bool,
    pub minconf: u32,
    /// Sum of deposits with at least `minconf` confirmations.
    pub received: u64,
    /// Sum of deposits with fewer.
    pub pending: u64,
    pub deposits: Vec<Deposit>,
}

/// Balance by confirmations.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ExchangeBalance {
    pub watch_only: bool,
    pub view: ViewScope,
    /// False for an incoming viewing key: the amounts are everything received since the
    /// birthday, as spends are invisible to it.
    pub spends_visible: bool,
    pub scanned_height: Option<u32>,
    pub minconf: u32,
    /// Unspent notes with at least `minconf` confirmations, by pool.
    pub sapling: u64,
    pub orchard: u64,
    /// Unspent notes with fewer confirmations, both pools.
    pub unconfirmed: u64,
    pub total: u64,
    /// Hot wallet only: what a withdrawal can spend now (confirmed notes not locked by a
    /// pending send; Orchard from NU1). None for a watch-only wallet.
    pub spendable_now: Option<u64>,
    /// Hot wallet only: change and own amounts of unconfirmed sends.
    pub pending_change: Option<u64>,
}

/// Where a transaction is.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TxStatus {
    pub txid: String,
    /// "mined", "pending" (signed or broadcast, not in a scanned block yet), "expired"
    /// (a send of ours still unmined when its expiry height had `FINAL_CONFIRMATIONS`
    /// confirmations: it can never be mined, so it is safe to pay again),
    /// "rejected" (the node refused our send) or "unknown" (no deposit or send of this wallet).
    pub status: String,
    pub height: Option<u32>,
    pub confirmations: u32,
    #[serde(rename = "final")]
    pub is_final: bool,
    pub expiry_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// What a withdrawal address check found.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AddressCheck {
    pub address: String,
    /// "sapling", "unified", "transparent" or "invalid".
    pub kind: String,
    pub valid: bool,
    /// Whether `send` would pay it now.
    pub can_withdraw_to: bool,
    /// The pool a withdrawal would pay ("sapling" / "orchard"), when it can.
    pub pays_pool: Option<String>,
    /// Whether this is one of this wallet's own addresses (and its index).
    pub own_index: Option<u64>,
    pub reason: Option<String>,
}

/// The wallet's sync position for pollers.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SyncStatus {
    pub network: crate::Network,
    pub watch_only: bool,
    pub view: ViewScope,
    pub birthday: u32,
    pub scanned_height: Option<u32>,
    pub node_tip: Option<u32>,
    pub caught_up: bool,
    pub final_confirmations: u32,
    pub address_book: usize,
}

fn memo_fields(memo_hex: &str) -> (Option<String>, Option<String>) {
    if let Some(t) = crate::sapling::memo_text(memo_hex) {
        return ((!t.is_empty()).then_some(t), None);
    }
    let Ok(mut b) = hex::decode(memo_hex) else {
        return (None, None);
    };
    // 0xF6 followed by zeros: the empty memo.
    if b.first() == Some(&0xF6) && b[1..].iter().all(|x| *x == 0) {
        return (None, None);
    }
    while b.last() == Some(&0) {
        b.pop();
    }
    if b.is_empty() {
        return (None, None);
    }
    (None, Some(hex::encode(b)))
}

impl Wallet {
    fn book_by_index(&self) -> HashMap<u64, &BookEntry> {
        self.data
            .exchange
            .addresses
            .iter()
            .map(|e| (e.index, e))
            .collect()
    }

    /// Hands out a fresh deposit address (API v4.2): the next diversifier index, as
    /// `new_sapling_address` does, recorded in the address book with `label`. Works on a
    /// watch-only wallet too (deposit addresses need no spending key). Only one wallet may
    /// hand out addresses for an account: a hot wallet and its watch-only copy each count from
    /// their own position and would give the same address twice.
    pub fn new_deposit_address(
        &mut self,
        kind: DepositAddressKind,
        label: Option<String>,
    ) -> Result<BookEntry> {
        if kind == DepositAddressKind::Unified && self.view.orchard.is_none() {
            return Err(WalletError::WatchOnly("this watch-only wallet has no Orchard key, so no unified address; use a Sapling address".into()));
        }
        if kind == DepositAddressKind::Sapling && !self.sapling_allowed() {
            return Err(WalletError::OrchardOnly(format!(
                "Zecnero {} is Orchard only: deposit addresses are unified addresses with an Orchard receiver (kind unified)",
                self.data.network
            )));
        }
        if let Some(l) = &label {
            if l.len() > 256 {
                return Err(WalletError::InvalidAmount(
                    "label longer than 256 bytes".into(),
                ));
            }
        }
        let j = self.next_address_index()?;
        if u32::try_from(j).is_err() {
            return Err(WalletError::Internal("diversifier index above 2^32".into()));
        }
        let address = match kind {
            DepositAddressKind::Sapling => self.sapling_address()?.address,
            DepositAddressKind::Unified => self.shielded_unified_address(j)?.address,
        };
        let entry = BookEntry {
            index: j as u64,
            kind,
            address,
            label: label.filter(|l| !l.is_empty()),
            created: crate::wallet::now(),
            created_height: self.chain_tip(),
        };
        self.data.exchange.addresses.push(entry.clone());
        self.save()?;
        Ok(entry)
    }

    /// The address book, oldest first.
    pub fn deposit_addresses(&self) -> &[BookEntry] {
        &self.data.exchange.addresses
    }

    /// Every deposit the wallet has scanned, in cursor order, with confirmations relative to
    /// the scanned height.
    pub fn deposits(&self) -> Vec<Deposit> {
        let Some(st) = &self.data.sapling else {
            return vec![];
        };
        let Some(scanned) = st.scanned_height() else {
            return vec![];
        };
        let net = self.data.network;
        let book = self.book_by_index();
        let full = self.view.scope() == ViewScope::Full;
        let mut out = vec![];
        let mut push = |pool: &str,
                        txid: &str,
                        idx: u32,
                        height: u32,
                        value: u64,
                        j: u128,
                        memo: &str,
                        spent: bool,
                        fallback: String| {
            let j64 = u64::try_from(j).unwrap_or(u64::MAX);
            let entry = book.get(&j64);
            let (memo, memo_hex) = memo_fields(memo);
            out.push(Deposit {
                id: format!("{txid}:{pool}:{idx}"),
                txid: txid.to_string(),
                pool: pool.to_string(),
                output_index: idx,
                height,
                block_hash: st.note_blocks.get(&height).cloned(),
                confirmations: scanned.saturating_sub(height) + 1,
                value,
                address: entry.map(|e| e.address.clone()).unwrap_or(fallback),
                diversifier_index: j64,
                label: entry.and_then(|e| e.label.clone()),
                in_address_book: entry.is_some(),
                memo,
                memo_hex,
                spent: full.then_some(spent),
            });
        };
        for n in st.notes() {
            if n.internal {
                continue;
            }
            let Some(addr) = hex::decode(&n.recipient)
                .ok()
                .and_then(|b| <[u8; 43]>::try_from(b).ok())
                .and_then(|b| sapling::PaymentAddress::from_bytes(&b))
            else {
                continue;
            };
            let Some((j, zip32::Scope::External)) = self.view.sapling_index_of(&addr) else {
                continue;
            };
            let fallback = crate::sapling::encode_address(net, &addr);
            push(
                "sapling",
                &n.txid,
                n.output_index,
                n.height,
                n.value,
                j,
                &n.memo,
                n.spent_in.is_some(),
                fallback,
            );
        }
        for n in st.orchard_notes() {
            if n.internal {
                continue;
            }
            let Some(addr) = hex::decode(&n.recipient)
                .ok()
                .and_then(|b| <[u8; 43]>::try_from(b).ok())
                .and_then(|b| {
                    Option::<orchard::Address>::from(orchard::Address::from_raw_address_bytes(&b))
                })
            else {
                continue;
            };
            let Some((j, orchard::keys::Scope::External)) = self.view.orchard_index_of(&addr)
            else {
                continue;
            };
            let fallback = match self.shielded_unified_address(j) {
                Ok(a) if a.index.map(u128::from) == Some(j) => a.address,
                _ => crate::orchard_pool::encode_orchard_only(net, &addr),
            };
            push(
                "orchard",
                &n.txid,
                n.action_index,
                n.height,
                n.value,
                j,
                &n.memo,
                n.spent_in.is_some(),
                fallback,
            );
        }
        out.sort_by_key(key_of);
        out
    }

    /// The node's hashes at `heights` (None where it has no block), and its tip. Fails with
    /// `NotSynced` unless the node's block at the wallet's scanned height is the one the
    /// wallet scanned: then the wallet's view up to its scanned height is the node's chain.
    fn node_hashes(
        &self,
        rpc: &Rpc,
        heights: &[u32],
    ) -> Result<(u32, HashMap<u32, Option<String>>)> {
        let st = self
            .data
            .sapling
            .as_ref()
            .ok_or_else(|| WalletError::NotSynced("no scan yet".into()))?;
        let tip = st.tip.as_ref().ok_or_else(|| {
            WalletError::NotSynced("the wallet has not scanned any blocks yet".into())
        })?;
        let mut calls: Vec<(&str, Value)> = vec![
            ("getblockcount", json!([])),
            ("getblockhash", json!([tip.height])),
        ];
        for h in heights {
            calls.push(("getblockhash", json!([h])));
        }
        let mut res = rpc.batch(&calls)?.into_iter();
        let count =
            res.next()
                .expect("asked")?
                .as_u64()
                .ok_or_else(|| WalletError::Internal("getblockcount".into()))? as u32;
        let at_tip = res
            .next()
            .expect("asked")
            .ok()
            .and_then(|v| v.as_str().map(str::to_string));
        if at_tip.as_deref() != Some(tip.block_hash.as_str()) {
            return Err(WalletError::NotSynced(format!(
                "the node's chain changed at or below block {} since the wallet scanned it; the next sync catches up",
                tip.height
            )));
        }
        let mut map = HashMap::new();
        for (h, r) in heights.iter().zip(res) {
            map.insert(*h, r.ok().and_then(|v| v.as_str().map(str::to_string)));
        }
        Ok((count, map))
    }

    /// Deposits after `cursor` with at least `minconf` confirmations, at most `limit`
    /// (API v4.2). Needs the node (block hashes for the cursors). See the module docs for
    /// the guarantees.
    pub fn list_deposits(
        &self,
        cursor: Option<&str>,
        minconf: u32,
        limit: usize,
    ) -> Result<DepositPage> {
        if minconf == 0 {
            return Err(WalletError::InvalidAmount(
                "minconf must be at least 1 (the wallet does not scan the mempool)".into(),
            ));
        }
        let limit = limit.clamp(1, MAX_PAGE);
        let cursor = cursor
            .filter(|c| !c.is_empty())
            .map(Cursor::parse)
            .transpose()?;
        let st = self
            .data
            .sapling
            .as_ref()
            .ok_or_else(|| WalletError::NotSynced("no scan yet".into()))?;
        let scanned = st.scanned_height().ok_or_else(|| {
            WalletError::NotSynced("the wallet has not scanned any blocks yet".into())
        })?;
        let horizon = (scanned + 1).saturating_sub(minconf);
        let mut page = DepositPage {
            deposits: vec![],
            next_cursor: cursor.as_ref().map(Cursor::encode),
            more: false,
            horizon_height: horizon,
            scanned_height: scanned,
            minconf,
            is_final: minconf >= FINAL_CONFIRMATIONS,
            catching_up: false,
            reorg: None,
        };
        let rpc = Rpc::new(self.data.rpc.clone())?;
        let mut want = vec![];
        if let Some(c) = &cursor {
            want.push(c.height);
        }
        if horizon > 0 {
            want.push(horizon);
        }
        let (_, hashes) = self.node_hashes(&rpc, &want)?;
        if let Some(c) = &cursor {
            let node_hash = hashes.get(&c.height).cloned().flatten();
            let same = node_hash.as_deref() == Some(c.block_hash.as_str());
            if same && c.height > scanned {
                // A rescan, or the scan is behind the node: no deposits until it is past the cursor.
                page.catching_up = true;
                return Ok(page);
            }
            if !same {
                // The cursor's block is not on the node's chain (a different block there, or
                // a chain now shorter than the cursor): a reorg at or below the cursor.
                let h = c.height.min(scanned).saturating_sub(REORG_DEPTH);
                let (_, hh) = self.node_hashes(&rpc, &[h])?;
                let hash =
                    hh.get(&h).cloned().flatten().ok_or_else(|| {
                        WalletError::NotSynced(format!("no block {h} on the node"))
                    })?;
                page.reorg = Some(ReorgNotice {
                    cursor_height: c.height,
                    rewind_cursor: Cursor {
                        height: h,
                        block_hash: hash,
                        after: None,
                    }
                    .encode(),
                });
                return Ok(page);
            }
        }
        let all: Vec<Deposit> = self
            .deposits()
            .into_iter()
            .filter(|d| d.height <= horizon)
            .collect();
        let after: Vec<Deposit> = all
            .into_iter()
            .filter(|d| cursor.as_ref().is_none_or(|c| c.before(&key_of(d))))
            .collect();
        page.more = after.len() > limit;
        page.deposits = after.into_iter().take(limit).collect();
        if page.more {
            let last = page.deposits.last().expect("limit >= 1");
            let hash = match &last.block_hash {
                Some(h) => h.clone(),
                None => {
                    let (_, hh) = self.node_hashes(&rpc, &[last.height])?;
                    hh.get(&last.height)
                        .cloned()
                        .flatten()
                        .ok_or_else(|| WalletError::NotSynced("block hash".into()))?
                }
            };
            page.next_cursor = Some(
                Cursor {
                    height: last.height,
                    block_hash: hash,
                    after: Some((last.txid.clone(), last.pool.clone(), last.output_index)),
                }
                .encode(),
            );
        } else if horizon > 0 && cursor.as_ref().is_none_or(|c| horizon >= c.height) {
            let hash =
                hashes.get(&horizon).cloned().flatten().ok_or_else(|| {
                    WalletError::NotSynced(format!("no block {horizon} on the node"))
                })?;
            page.next_cursor = Some(
                Cursor {
                    height: horizon,
                    block_hash: hash,
                    after: None,
                }
                .encode(),
            );
        }
        Ok(page)
    }

    /// Deposits with fewer than `minconf` confirmations (a snapshot, no cursor; they can
    /// still be reversed by a reorg). Unmined transactions are not seen: the wallet does not
    /// scan the mempool.
    pub fn pending_deposits(&self, minconf: u32) -> Vec<Deposit> {
        self.deposits()
            .into_iter()
            .filter(|d| d.confirmations < minconf)
            .collect()
    }

    /// The diversifier index of one of this account's external addresses (Sapling, or a
    /// unified address whose receivers are ours), or `InvalidAddress`.
    pub fn own_address_index(&self, address: &str) -> Result<u64> {
        let net = self.data.network;
        let a = address.trim();
        let not_ours =
            || WalletError::InvalidAddress(format!("{a} is not a deposit address of this wallet"));
        if let Some(pa) = crate::sapling::decode_address(net, a) {
            return match self.view.sapling_index_of(&pa) {
                Some((j, zip32::Scope::External)) => u64::try_from(j).map_err(|_| not_ours()),
                _ => Err(not_ours()),
            };
        }
        if let Some(r) = crate::orchard_pool::decode_unified(net, a)? {
            let s = r
                .sapling
                .and_then(|pa| self.view.sapling_index_of(&pa))
                .filter(|(_, s)| *s == zip32::Scope::External)
                .map(|x| x.0);
            let o = r
                .orchard
                .and_then(|oa| self.view.orchard_index_of(&oa))
                .filter(|(_, s)| *s == orchard::keys::Scope::External)
                .map(|x| x.0);
            return match (s, o) {
                (Some(x), Some(y)) if x != y => Err(WalletError::InvalidAddress(format!(
                    "{a}: its receivers are at different indices"
                ))),
                (Some(x), _) | (None, Some(x)) => u64::try_from(x).map_err(|_| not_ours()),
                (None, None) => Err(not_ours()),
            };
        }
        Err(WalletError::InvalidAddress(format!(
            "{a} is not a Sapling or unified address of {net}"
        )))
    }

    /// The deposits of one address (or of its diversifier index, `address` = "#<index>").
    pub fn received_by_address(&self, address: &str, minconf: u32) -> Result<AddressReceived> {
        let j = match address.trim().strip_prefix('#') {
            Some(n) => n
                .parse::<u64>()
                .map_err(|_| WalletError::InvalidAddress(address.into()))?,
            None => self.own_address_index(address)?,
        };
        let book = self.book_by_index();
        let entry = book.get(&j);
        let deps: Vec<Deposit> = self
            .deposits()
            .into_iter()
            .filter(|d| d.diversifier_index == j)
            .collect();
        let shown = match entry {
            Some(e) => e.address.clone(),
            None if address.trim().starts_with('#') => deps
                .first()
                .map(|d| d.address.clone())
                .unwrap_or_else(|| address.trim().to_string()),
            None => address.trim().to_string(),
        };
        Ok(AddressReceived {
            address: shown,
            diversifier_index: j,
            label: entry.and_then(|e| e.label.clone()),
            in_address_book: entry.is_some(),
            minconf,
            received: deps
                .iter()
                .filter(|d| d.confirmations >= minconf)
                .map(|d| d.value)
                .sum(),
            pending: deps
                .iter()
                .filter(|d| d.confirmations < minconf)
                .map(|d| d.value)
                .sum(),
            deposits: deps,
        })
    }

    /// Balance by confirmations (API v4.2), from local data.
    pub fn exchange_balance(&self, minconf: u32) -> ExchangeBalance {
        let st = self.data.sapling.as_ref();
        let scanned = st.and_then(|s| s.scanned_height());
        let full = self.view.scope() == ViewScope::Full;
        let (mut sapling, mut orchard, mut unconfirmed) = (0u64, 0u64, 0u64);
        if let (Some(st), Some(s)) = (st, scanned) {
            let conf = |h: u32| s.saturating_sub(h) + 1;
            for n in st.notes().iter().filter(|n| n.spent_in.is_none()) {
                if conf(n.height) >= minconf {
                    sapling += n.value
                } else {
                    unconfirmed += n.value
                }
            }
            for n in st.orchard_notes().iter().filter(|n| n.spent_in.is_none()) {
                if conf(n.height) >= minconf {
                    orchard += n.value
                } else {
                    unconfirmed += n.value
                }
            }
        }
        let (spendable_now, pending_change) = if self.is_watch_only() {
            (None, None)
        } else {
            let b = self.local_balance();
            let orchard_now = if self.orchard_active() {
                b.orchard_spendable
            } else {
                0
            };
            (
                Some(b.shielded_spendable + orchard_now),
                Some(b.shielded_pending + b.orchard_pending),
            )
        };
        ExchangeBalance {
            watch_only: self.is_watch_only(),
            view: self.view.scope(),
            spends_visible: full,
            scanned_height: scanned,
            minconf,
            sapling,
            orchard,
            unconfirmed,
            total: sapling + orchard + unconfirmed,
            spendable_now,
            pending_change,
        }
    }

    /// Where `txid` is: one of our sends (pending, mined, expired, rejected) or a deposit.
    pub fn tx_status(&self, txid: &str) -> TxStatus {
        let txid = txid.trim().to_ascii_lowercase();
        let st = self.data.sapling.as_ref();
        let scanned = st.and_then(|s| s.scanned_height()).unwrap_or(0);
        let record = self.data.exchange.sends.values().find(|r| r.txid == txid);
        let mut s = TxStatus {
            txid: txid.clone(),
            status: "unknown".into(),
            height: None,
            confirmations: 0,
            is_final: false,
            expiry_height: record.map(|r| r.expiry_height),
            request_id: record.map(|r| r.request_id.clone()),
            error: record.and_then(|r| r.rejected.clone()),
        };
        if let Some(h) = st.and_then(|x| x.txs.get(&txid)).and_then(|t| t.height) {
            s.status = "mined".into();
            s.height = Some(h);
            s.confirmations = scanned.saturating_sub(h) + 1;
            s.is_final = s.confirmations >= FINAL_CONFIRMATIONS;
            return s;
        }
        if let Some(p) = self.data.pending.iter().find(|p| p.txid == txid) {
            s.status = "pending".into();
            s.expiry_height = Some(p.expiry_height);
            return s;
        }
        if let Some(r) = record {
            s.status = if r.rejected.is_some() {
                "rejected".into()
            } else if scanned >= r.expiry_height + REORG_DEPTH {
                // Unmined, and its last valid block is final: it can never be mined.
                "expired".into()
            } else {
                // Dropped from pending but neither mined nor past expiry in the scan: a sync
                // will settle it.
                "pending".into()
            };
        }
        s
    }

    /// Checks a withdrawal address (API v4.2): what `exchange_send` would do with it now.
    pub fn validate_address(&self, address: &str) -> AddressCheck {
        let a = address.trim();
        let net = self.data.network;
        let mut c = AddressCheck {
            address: a.to_string(),
            kind: "invalid".into(),
            valid: false,
            can_withdraw_to: false,
            pays_pool: None,
            own_index: self.own_address_index(a).ok(),
            reason: None,
        };
        let sapling = self.sapling_allowed();
        if crate::sapling::decode_address(net, a).is_some() {
            c.kind = "sapling".into();
            c.valid = true;
            if sapling {
                c.can_withdraw_to = true;
                c.pays_pool = Some("sapling".into());
            } else {
                c.reason = Some(format!("a Sapling address: Zecnero {net} is Orchard only, so no transaction can pay it"));
            }
            return c;
        }
        match crate::orchard_pool::decode_unified(net, a) {
            Ok(Some(r)) => {
                c.kind = "unified".into();
                c.valid = true;
                if r.orchard.is_some() && self.orchard_active() {
                    c.can_withdraw_to = true;
                    c.pays_pool = Some("orchard".into());
                } else if !sapling {
                    c.reason = Some(format!(
                        "no Orchard receiver: Zecnero {net} is Orchard only, so only a unified address with an Orchard receiver can be paid"
                    ));
                } else if r.sapling.is_some() {
                    c.can_withdraw_to = true;
                    c.pays_pool = Some("sapling".into());
                } else if r.orchard.is_some() {
                    c.reason = Some("only an Orchard receiver, and Orchard payments start at the network upgrade NU1".into());
                } else {
                    c.reason = Some("no shielded receiver: Zecnero payments are shielded".into());
                }
                return c;
            }
            Err(e) => {
                c.reason = Some(e.to_string());
                return c;
            }
            Ok(None) => {}
        }
        match crate::keys::parse_destination(net, a) {
            Ok(_) => {
                c.kind = "transparent".into();
                c.valid = true;
                c.reason = Some(if self.shielded_only() {
                    "a transparent address: Zecnero payments are shielded; transparent addresses only receive mined coins".into()
                } else {
                    "a transparent address: exchange withdrawals pay Sapling or unified addresses only".into()
                });
            }
            Err(e) => c.reason = Some(e.to_string()),
        }
        c
    }

    /// Sync position for pollers, from local data.
    pub fn sync_status(&self) -> SyncStatus {
        let s = self.sync_state();
        SyncStatus {
            network: self.data.network,
            watch_only: self.is_watch_only(),
            view: self.view.scope(),
            birthday: s.birthday,
            scanned_height: s.scanned_height,
            node_tip: s.node_tip,
            caught_up: s.caught_up,
            final_confirmations: FINAL_CONFIRMATIONS,
            address_book: self.data.exchange.addresses.len(),
        }
    }

    /// The record of a withdrawal by request id.
    pub fn send_record(&self, request_id: &str) -> Option<&SendRecord> {
        self.data.exchange.sends.get(request_id)
    }

    /// A withdrawal (API v4.2): pays `payments` (Sapling or unified addresses, with optional
    /// text memos) from the wallet's shielded notes in one transaction, under the wallet's
    /// rules (`preview_send_many_shielded`: transparent recipients are refused under
    /// shielded-only, i.e. from NU1, so always on Mainnet; Orchard from NU1). Idempotent by
    /// `request_id`: the transaction is signed and recorded under that id in the wallet file
    /// before it is broadcast, and a repeated call with the same id never builds another
    /// transaction: it returns the record and, while the transaction is neither mined nor
    /// expired nor rejected, broadcasts exactly the same transaction again. The same id with
    /// different payments is refused. Refused on a watch-only wallet.
    pub fn exchange_send(&mut self, request_id: &str, payments: &[Payment]) -> Result<SendRecord> {
        self.require_spend("a withdrawal needs a spending key")?;
        let rid = checked_request_id(request_id)?;
        let norm: Vec<Payment> = payments
            .iter()
            .map(|p| Payment {
                to: p.to.trim().to_string(),
                amount: p.amount,
                memo: p.memo.clone().filter(|m| !m.is_empty()),
            })
            .collect();
        if let Some(r) = self.data.exchange.sends.get(rid).cloned() {
            if r.shield {
                return Err(WalletError::Refused(format!(
                    "request_id {rid} was already used for a shield"
                )));
            }
            if r.payments != norm {
                return Err(WalletError::Refused(format!(
                    "request_id {rid} was already used for different payments"
                )));
            }
            self.rebroadcast_if_pending(&r);
            return Ok(r);
        }
        let preview = self.preview_send_many_shielded(&norm)?;
        let signed = self.sign_send(&preview)?;
        self.record_then_broadcast(rid, norm, false, preview.fee, signed)
    }

    /// Shields mature transparent coins, mined coinbase included, into the wallet's own
    /// Orchard address (API v4.3): what a pool paid from its coinbase needs before it can pay
    /// out, as `zecnero-wallet shield` does. At most `max_inputs` coins (default and cap 150),
    /// largest first; immature coinbase waits for a later call (`immature_coinbase`).
    /// Idempotent by `request_id` exactly as `exchange_send` is; a request id is either a
    /// withdrawal's or a shield's. Refused on a watch-only wallet.
    pub fn exchange_shield(
        &mut self,
        request_id: &str,
        max_inputs: Option<usize>,
    ) -> Result<SendRecord> {
        self.require_spend("shielding needs a spending key")?;
        let rid = checked_request_id(request_id)?;
        if let Some(r) = self.data.exchange.sends.get(rid).cloned() {
            if !r.shield {
                return Err(WalletError::Refused(format!(
                    "request_id {rid} was already used for a withdrawal"
                )));
            }
            self.rebroadcast_if_pending(&r);
            return Ok(r);
        }
        let preview = self.shield_impl(
            None,
            crate::shield::Pool::Orchard,
            max_inputs.unwrap_or(crate::tx::MAX_INPUTS),
        )?;
        let signed = self.sign_send(&preview)?;
        self.record_then_broadcast(rid, vec![], true, preview.fee, signed)
    }

    /// Broadcasts a recorded transaction again while it is pending. Its outcome changes
    /// nothing here: a refusal now may only mean it is already mined (and not scanned yet),
    /// so only the chain decides (`tx_status`: mined, or expired).
    fn rebroadcast_if_pending(&self, r: &SendRecord) {
        if self.tx_status(&r.txid).status == "pending" {
            let _ = Rpc::new(self.data.rpc.clone())
                .and_then(|rpc| rpc.send_raw_transaction(&r.raw_hex, &r.txid));
        }
    }

    /// Records a signed transaction under `rid` in the wallet file, then broadcasts it.
    fn record_then_broadcast(
        &mut self,
        rid: &str,
        payments: Vec<Payment>,
        shield: bool,
        fee: u64,
        signed: crate::wallet::SignedTransaction,
    ) -> Result<SendRecord> {
        let record = SendRecord {
            request_id: rid.to_string(),
            txid: signed.txid.clone(),
            payments,
            shield,
            fee,
            expiry_height: signed.expiry_height,
            created: crate::wallet::now(),
            raw_hex: signed.raw_hex.clone(),
            rejected: None,
        };
        self.data
            .exchange
            .sends
            .insert(rid.to_string(), record.clone());
        self.keep_for_rebroadcast(&signed);
        self.save()?;
        let result = signed.send(&self.data.rpc);
        self.record_broadcast(&signed, &result)?;
        match result {
            // Refused by the node, or before it (HTTP 413): `record_broadcast` has freed the
            // inputs, so it must not stay pending.
            Err(e @ (WalletError::Rpc { .. } | WalletError::TooLarge(_))) => {
                // A JSON-RPC caller cannot halve the input cap as the CLI does: the next
                // request spends fewer inputs (session-only).
                if matches!(e, WalletError::TooLarge(_)) {
                    self.halve_input_cap();
                }
                let mut r = record;
                r.rejected = Some(e.to_string());
                self.data.exchange.sends.insert(rid.to_string(), r);
                self.save()?;
                Err(e)
            }
            // Not known to have reached the node: it stays pending; a retry with the same
            // request id broadcasts it again.
            _ => Ok(record),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::str::FromStr;

    #[test]
    fn cursor_roundtrip_and_order() {
        let h = "ab".repeat(32);
        let t = "cd".repeat(32);
        for s in [format!("v1:10:{h}"), format!("v1:10:{h}:{t}:orchard:3")] {
            assert_eq!(Cursor::parse(&s).unwrap().encode(), s);
        }
        for b in [
            "",
            "v2:1:00",
            "v1:x:00",
            &format!("v1:1:{h}:{t}:transparent:0"),
            &format!("v1:1:{h}:zz:sapling:0"),
            "v1:1:short",
        ] {
            assert!(Cursor::parse(b).is_err(), "{b}");
        }
        let whole = Cursor::parse(&format!("v1:10:{h}")).unwrap();
        let mid = Cursor::parse(&format!("v1:10:{h}:{t}:sapling:1")).unwrap();
        let k = |height, tx: &str, p, i| (height, tx.to_string(), p, i);
        assert!(!whole.before(&k(10, &t, 1, 9)) && whole.before(&k(11, "00", 0, 0)));
        assert!(
            !mid.before(&k(10, &t, 0, 1))
                && mid.before(&k(10, &t, 0, 2))
                && mid.before(&k(10, &t, 1, 0))
        );
        assert!(!mid.before(&k(9, "ff", 1, 9)) && mid.before(&k(10, &"ff".repeat(32), 0, 0)));
    }

    #[test]
    fn memo_fields_text_empty_and_binary() {
        let text = hex::encode(
            zcash_protocol::memo::MemoBytes::from(
                zcash_protocol::memo::Memo::from_str("cust-42").unwrap(),
            )
            .as_array(),
        );
        assert_eq!(memo_fields(&text), (Some("cust-42".into()), None));
        let empty = hex::encode(zcash_protocol::memo::MemoBytes::empty().as_array());
        assert_eq!(memo_fields(&empty), (None, None));
        let mut bin = vec![0xF5u8, 1, 2];
        bin.resize(512, 0);
        assert_eq!(
            memo_fields(&hex::encode(bin)),
            (None, Some("f50102".into()))
        );
    }

    use crate::{Network, RpcConfig, WalletError};

    fn offline() -> RpcConfig {
        let mut rpc = RpcConfig::default_for(Network::Regtest);
        rpc.url = "http://127.0.0.1:1".into();
        rpc
    }

    fn watch_refused<T: std::fmt::Debug>(r: Result<T>) -> bool {
        matches!(r, Err(WalletError::WatchOnly(_)))
    }

    #[test]
    fn watch_only_from_each_key_never_spends() {
        let dir = tempfile::tempdir().unwrap();
        let (hot, _) = Wallet::create(
            &dir.path().join("hot.wallet"),
            "pw",
            Network::Regtest,
            offline(),
        )
        .unwrap();
        assert!(!hot.is_watch_only());
        assert!(matches!(
            hot.export_viewing_keys("wrong"),
            Err(WalletError::WrongPassphrase)
        ));
        let e = hot.export_viewing_keys("pw").unwrap();
        let ufvk = e.ufvk.clone().unwrap();
        let x = e.sapling_extfvk.clone().unwrap();
        for (name, key, scope) in [
            ("ufvk", ufvk.clone(), ViewScope::Full),
            ("uivk", e.uivk.clone(), ViewScope::Incoming),
            ("x", x.clone(), ViewScope::Full),
            (
                "suivk",
                e.sapling_uivk.clone().unwrap(),
                ViewScope::Incoming,
            ),
        ] {
            let p = dir.path().join(format!("{name}.wallet"));
            let mut w = Wallet::import_viewing_key(&p, "pw2", Network::Regtest, offline(), &key, 5)
                .unwrap();
            assert!(w.is_watch_only() && w.view_scope() == scope, "{name}");
            assert_eq!(
                w.sapling_address().unwrap().address,
                hot.sapling_address().unwrap().address,
                "{name}"
            );
            assert_eq!(w.sync_state().birthday, 5);
            // Every spend path, the seed and transparent keys: refused.
            let z = hot.sapling_address().unwrap().address;
            assert!(
                watch_refused(w.preview_send_shielded(&z, 100_000, None)),
                "{name}"
            );
            assert!(
                watch_refused(w.preview_send_memo(&z, 100_000, None)),
                "{name}"
            );
            assert!(
                watch_refused(w.preview_send_many_shielded(&[Payment {
                    to: z.clone(),
                    amount: 100_000,
                    memo: None
                }])),
                "{name}"
            );
            assert!(watch_refused(w.preview_shield()), "{name}");
            assert!(
                watch_refused(w.preview_shield_to(crate::Pool::Orchard)),
                "{name}"
            );
            assert!(watch_refused(w.preview_sweep(&z)), "{name}");
            assert!(
                watch_refused(w.exchange_send(
                    "r1",
                    &[Payment {
                        to: z.clone(),
                        amount: 100_000,
                        memo: None
                    }]
                )),
                "{name}"
            );
            assert!(watch_refused(w.reveal_seed("pw2")), "{name}");
            assert!(watch_refused(w.new_receive_address()), "{name}");
            assert!(watch_refused(w.receive_address()), "{name}");
            assert!(
                watch_refused(
                    w.import_wif("cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA", None)
                ),
                "{name}"
            );
            assert!(!w.verify_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"));
            assert!(w.addresses().is_empty());
            // Deposit addresses work without a spending key; unified only with an Orchard key.
            let d = w
                .new_deposit_address(DepositAddressKind::Sapling, Some("c".into()))
                .unwrap();
            assert!(d.address.starts_with("nregtestsapling1"));
            let has_orchard = name == "ufvk" || name == "uivk";
            assert_eq!(
                w.new_deposit_address(DepositAddressKind::Unified, None)
                    .is_ok(),
                has_orchard,
                "{name}"
            );
            // Re-export: a watch-only wallet gives back at most what it has.
            let back = w.export_viewing_keys("pw2").unwrap();
            // A full key re-exports as a UFVK (from a Sapling extfvk: a Sapling-only UFVK).
            assert_eq!(back.ufvk.is_some(), scope == ViewScope::Full, "{name}");
            if name == "ufvk" {
                assert_eq!(
                    (
                        &back.ufvk,
                        &back.uivk,
                        &back.sapling_uivk,
                        &back.sapling_ivk
                    ),
                    (&e.ufvk, &e.uivk, &e.sapling_uivk, &e.sapling_ivk)
                );
                assert!(back.sapling_extfvk.is_none(), "no chain code in a UFVK");
            }
            if name == "x" {
                assert_eq!(back.sapling_extfvk.as_deref(), Some(x.as_str()));
            }
            drop(w);
            // The file has no seed field (a wallet before v4.2 refuses it) and reopens watch-only.
            let (_, pt) = crate::storage::read_encrypted(&p, "pw2").unwrap();
            let v: Value = serde_json::from_slice(&pt).unwrap();
            assert!(
                v.get("seed_phrase").is_none()
                    && v["watch_only"]["viewing_key"] == json!(key.trim()),
                "{name}"
            );
            let w = Wallet::open(&p, "pw2").unwrap();
            assert!(
                w.is_watch_only() && w.deposit_addresses().len() == 1 + usize::from(has_orchard)
            );
        }
        // Wrong network, a spending key, garbage: refused, no file written.
        let p = dir.path().join("bad.wallet");
        let t = crate::viewkey::ViewingKeys::full(
            crate::sapling::SaplingKeys::from_seed(Network::Testnet, &[1; 64]).dfvk,
            crate::orchard_pool::OrchardKeys::from_seed(Network::Testnet, &[1; 64])
                .unwrap()
                .fvk,
        )
        .encode_ufvk(Network::Testnet)
        .unwrap();
        assert!(matches!(
            Wallet::import_viewing_key(&p, "pw", Network::Regtest, offline(), &t, 1),
            Err(WalletError::WrongNetwork { .. })
        ));
        assert!(Wallet::import_viewing_key(
            &p,
            "pw",
            Network::Regtest,
            offline(),
            "zmr-secret-extended-key-regtest1qq",
            1
        )
        .is_err());
        assert!(!p.exists());
    }

    fn sapling_note(
        addr: &sapling::PaymentAddress,
        txid: &str,
        idx: u32,
        h: u32,
        v: u64,
        internal: bool,
        memo: &str,
    ) -> crate::sapling::NoteRec {
        let m = zcash_protocol::memo::MemoBytes::from(
            zcash_protocol::memo::Memo::from_str(memo).unwrap(),
        );
        crate::sapling::NoteRec {
            txid: txid.into(),
            output_index: idx,
            height: h,
            value: v,
            internal,
            recipient: hex::encode(addr.to_bytes()),
            rseed: String::new(),
            nullifier: format!("{txid}{idx}"),
            memo: hex::encode(m.as_array()),
            witness: String::new(),
            spent_in: None,
            spent_height: None,
        }
    }

    /// Attribution from scanned notes, offline: each note lands on its diversifier index and
    /// address-book entry, whichever receiver of a unified address was paid; change is not a
    /// deposit; the order is the cursor order.
    #[test]
    fn attribution_by_diversifier_index() {
        let dir = tempfile::tempdir().unwrap();
        let (mut w, _) = Wallet::create(
            &dir.path().join("e.wallet"),
            "pw",
            Network::Regtest,
            offline(),
        )
        .unwrap();
        let a = w
            .new_deposit_address(DepositAddressKind::Sapling, Some("alice".into()))
            .unwrap();
        let b = w
            .new_deposit_address(DepositAddressKind::Unified, Some("bob".into()))
            .unwrap();
        let c = w
            .new_deposit_address(DepositAddressKind::Sapling, None)
            .unwrap();
        assert!(a.index < b.index && b.index < c.index);
        let a_pa = crate::sapling::decode_address(Network::Regtest, &a.address).unwrap();
        let b_ua = crate::orchard_pool::decode_unified(Network::Regtest, &b.address)
            .unwrap()
            .unwrap();
        assert!(
            b_ua.p2pkh.is_none() && b_ua.p2sh.is_none(),
            "deposit unified addresses have no transparent receiver"
        );
        let (b_s, b_o) = (b_ua.sapling.unwrap(), b_ua.orchard.unwrap());
        // An index never handed out (someone with the viewing key made it).
        let (j9, x_pa) = w.view.sapling_address_from(1000).unwrap();
        let change = w.view.sapling_change_address().unwrap();
        let t1 = "11".repeat(32);
        let t2 = "22".repeat(32);
        let t3 = "33".repeat(32);
        let rho = orchard::note::Rho::from_bytes(&[1; 32]).unwrap();
        let rseed = (0u8..=255)
            .find_map(|x| orchard::note::RandomSeed::from_bytes([x; 32], &rho).into_option())
            .unwrap();
        let onote = orchard::Note::from_parts(
            b_o,
            orchard::value::NoteValue::from_raw(7_000),
            rho,
            rseed,
            orchard::note::NoteVersion::V2,
        )
        .unwrap();
        let st = w.data.sapling.as_mut().unwrap();
        st.tip = Some(crate::sapling::ScanPoint {
            height: 40,
            block_hash: "00".repeat(32),
            tree: "000000".into(),
            notes: vec![
                sapling_note(&b_s, &t2, 1, 12, 2_000, false, "bob via sapling"),
                sapling_note(&a_pa, &t1, 0, 10, 1_000, false, "cust-alice"),
                sapling_note(&change, &t1, 1, 10, 9_999, true, ""),
                sapling_note(&x_pa, &t3, 0, 39, 3_000, false, ""),
            ],
            orchard_tree: "000000".into(),
            orchard_notes: vec![crate::orchard_pool::OrchardNoteRec::new(
                t2.clone(),
                0,
                12,
                &onote,
                false,
                [5; 32],
                &[0xF6; 1]
                    .iter()
                    .chain([0u8; 511].iter())
                    .copied()
                    .collect::<Vec<_>>()
                    .try_into()
                    .unwrap(),
            )],
        });
        st.note_blocks.insert(12, "ab".repeat(32));
        let d = w.deposits();
        let ids: Vec<&str> = d.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(
            ids,
            vec![
                format!("{t1}:sapling:0"),
                format!("{t2}:sapling:1"),
                format!("{t2}:orchard:0"),
                format!("{t3}:sapling:0")
            ]
        );
        assert_eq!(
            (
                d[0].address.as_str(),
                d[0].label.as_deref(),
                d[0].memo.as_deref(),
                d[0].confirmations
            ),
            (a.address.as_str(), Some("alice"), Some("cust-alice"), 31)
        );
        for x in &d[1..3] {
            assert_eq!(
                (x.address.as_str(), x.label.as_deref(), x.diversifier_index),
                (b.address.as_str(), Some("bob"), b.index),
                "{x:?}"
            );
        }
        assert_eq!(
            (d[1].pool.as_str(), d[2].pool.as_str(), d[2].memo.clone()),
            ("sapling", "orchard", None)
        );
        assert_eq!(d[1].block_hash.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(d[0].spent, Some(false));
        assert_eq!(
            (
                d[3].in_address_book,
                d[3].diversifier_index,
                d[3].confirmations
            ),
            (false, j9 as u64, 2)
        );
        // Per address.
        let r = w.received_by_address(&b.address, 21).unwrap();
        assert_eq!(
            (r.received, r.pending, r.deposits.len(), r.label.as_deref()),
            (9_000, 0, 2, Some("bob"))
        );
        let r = w
            .received_by_address(&crate::sapling::encode_address(Network::Regtest, &b_s), 1)
            .unwrap();
        assert_eq!(
            (r.diversifier_index, r.received),
            (b.index, 9_000),
            "the Sapling receiver alone resolves to the same entry"
        );
        assert_eq!(w.received_by_address(&c.address, 1).unwrap().received, 0);
        assert_eq!(
            w.received_by_address(&format!("#{}", a.index), 1)
                .unwrap()
                .received,
            1_000
        );
        let r = w
            .received_by_address(&crate::sapling::encode_address(Network::Regtest, &x_pa), 21)
            .unwrap();
        assert_eq!((r.received, r.pending), (0, 3_000));
        assert!(
            w.received_by_address(
                &crate::sapling::encode_address(Network::Regtest, &change),
                1
            )
            .is_err(),
            "change is not a deposit address"
        );
        assert_eq!(w.pending_deposits(21).len(), 1);
        // Balance by confirmations (change counts in the balance, not as a deposit).
        let bal = w.exchange_balance(21);
        assert_eq!(
            (
                bal.sapling,
                bal.orchard,
                bal.unconfirmed,
                bal.spends_visible
            ),
            (1_000 + 2_000 + 9_999, 7_000, 3_000, true)
        );
        // Withdrawal checks: transparent never; own addresses recognised.
        let c2 = w.validate_address("nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND");
        assert_eq!(
            (c2.kind.as_str(), c2.can_withdraw_to),
            ("transparent", false)
        );
        let c3 = w.validate_address(&b.address);
        assert_eq!(
            (c3.kind.as_str(), c3.can_withdraw_to, c3.own_index),
            ("unified", true, Some(b.index))
        );
        assert!(!w.validate_address("garbage").valid);
    }

    /// A withdrawal or a shield that the node, or a proxy in front of it, refused as too large
    /// (HTTP 413) never reached the node, and `record_broadcast` frees its inputs at once (API
    /// v4.5): the call says `TooLarge` and its record is rejected. Fails if the call succeeds
    /// and `tx_status` says pending while its inputs are free for the next withdrawal.
    #[test]
    fn a_withdrawal_too_large_for_the_node_is_not_pending() {
        use crate::wallet::tests::{regtest_wallet, with_coins};
        let _g = crate::params::REGTEST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mut w = regtest_wallet(dir.path());
        with_coins(&mut w, 200, &[100_000_000]);
        let p = w
            .preview_send("nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND", 10_000_000)
            .unwrap();
        let signed = w.sign_send(&p).unwrap();
        let txid = signed.txid.clone();
        assert_eq!(w.tx_status(&txid).status, "pending");
        assert_eq!(w.local_balance().spendable, 0);
        let page = "<html><head><title>413 Request Entity Too Large</title></head></html>";
        w.data.rpc =
            crate::rpc::RpcConfig::custom(&crate::rpc::tests::fake_node(vec![(413, page.into())]))
                .unwrap();
        let r = w.record_then_broadcast("w1", vec![], false, p.fee, signed);
        assert!(matches!(r, Err(WalletError::TooLarge(_))), "{r:?}");
        assert_eq!(w.local_balance().spendable, 100_000_000);
        let s = w.tx_status(&txid);
        assert_eq!(
            (s.status.as_str(), s.request_id.as_deref()),
            ("rejected", Some("w1"))
        );
        assert!(s.error.is_some_and(|e| e.contains("413")));
    }

    /// A withdrawal or a shield refused as too large (HTTP 413) halves the session's input
    /// cap, as the CLI does on `TooLarge` (API v4.5): a `serve` caller cannot, so the next
    /// request spends fewer inputs. A node's refusal leaves the cap. Fails if the next
    /// request takes as many inputs as the one the node, or its proxy, refused as too large.
    #[test]
    fn a_withdrawal_too_large_for_the_node_halves_the_input_cap() {
        use crate::wallet::tests::{regtest_wallet, with_coins};
        let _g = crate::params::REGTEST_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        let mut w = regtest_wallet(dir.path());
        with_coins(&mut w, 200, &[300_000_000, 200_000_000, 100_000_000]);
        while w.input_cap() > 2 {
            w.halve_input_cap().unwrap();
        }
        let refused =
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -26, "message": "bad-txns"}});
        let page = "<html><head><title>413 Request Entity Too Large</title></head></html>";
        w.data.rpc = crate::rpc::RpcConfig::custom(&crate::rpc::tests::fake_node(vec![
            (200, refused.to_string()),
            (413, page.into()),
        ]))
        .unwrap();
        let to = "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND";
        let p = w.preview_sweep(to).unwrap();
        assert_eq!(p.inputs, 2);
        let signed = w.sign_send(&p).unwrap();
        let r = w.record_then_broadcast("w1", vec![], false, p.fee, signed);
        assert!(matches!(r, Err(WalletError::Rpc { .. })), "{r:?}");
        assert_eq!(w.input_cap(), 2);
        let p = w.preview_sweep(to).unwrap();
        let signed = w.sign_send(&p).unwrap();
        let r = w.record_then_broadcast("w2", vec![], false, p.fee, signed);
        assert!(matches!(r, Err(WalletError::TooLarge(_))), "{r:?}");
        assert_eq!(w.input_cap(), 1);
        let p = w.preview_shield().unwrap();
        assert_eq!((p.inputs, p.total_in), (1, 300_000_000));
    }
}
