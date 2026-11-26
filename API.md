# zecnero-wallet library API (for the Tauri command layer)

Status: **v4.5** (wallet 0.4.1, NU2 on the Testnet; multisig Orchard). The body below describes v1.3; every change since then is in the
changelog at the bottom, and v3.0 there is the current contract for node modes, syncing and the
send gate. Crate name `zecnero-wallet`, Rust path `zecnero_wallet`.

## Ground rules

- **Blocking, not async.** Every call that touches the node does blocking HTTP
  (`ureq`) with a timeout (default 15 s). From Tauri, call it inside
  `tauri::async_runtime::spawn_blocking` (or `std::thread`), never on the main
  thread. Since v3.0 a caller that keeps the wallet behind a lock should not
  hold that lock during network I/O at all: see "Syncing without the lock" below.
- `Wallet` is `Send` but not `Sync`: keep it in `Mutex<Option<Wallet>>` in Tauri
  state. `None` means locked. Dropping the `Wallet` locks it (secrets zeroized).
- All amounts are `u64` **zatoshis** (1 ZMR = 100,000,000). Use
  `format_zmr(u64) -> String` and `parse_zmr(&str) -> Result<u64>` for display
  and input. Never use floats.
- Payments are **shielded-only** on Mainnet and the Testnet since v3.2: a transparent
  recipient is refused with `WalletError::ShieldedOnly` (see the changelog). This v1.3 body
  predates Sapling (v2.1); unified (`nu…`) destinations are accepted since v4.0.
- Networks: `Testnet` and `Regtest`. `Mainnet` returns
  `WalletError::MainnetNotSupported` until the SLIP-44 coin type is decided
  (a later change of coin type would change every derived address).
- Every public type below derives `serde::Serialize` (and the inputs
  `Deserialize`), so they can be returned straight from Tauri commands.
  `WalletError` serializes as `{ "kind": "InsufficientFunds", "message": "..." , ...fields }`.

## Types

```rust
pub type Zatoshis = u64;

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Debug)]
pub enum Network { Testnet, Regtest }

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct RpcConfig {
    /// Must be a loopback URL, e.g. "http://127.0.0.1:18732". Non-loopback hosts are refused.
    pub url: String,
    /// Path to zecnerod's `.cookie` file (contents `__cookie__:<password>`).
    /// `None` = no auth (only for nodes run with enable_cookie_auth = false).
    pub cookie_path: Option<PathBuf>,
    pub timeout_secs: u64,               // default 15
}
impl RpcConfig { pub fn default_for(network: Network) -> RpcConfig; }
// Testnet: http://127.0.0.1:18732, ~/.cache/zecnerod/.cookie (Linux) / %LOCALAPPDATA%\zecnerod\.cookie (Windows),
// or .cookie in the cache's zebra folder when only that folder of an older install exists
// (the defaults zecnerod itself uses when cookie_dir is not configured)

/// Returned exactly once by create(). Zeroized on drop. Show it, then drop it.
pub struct SeedPhrase { /* private */ }
impl SeedPhrase {
    pub fn words(&self) -> Vec<String>;   // 24 words
    pub fn phrase(&self) -> &str;         // space separated
}

#[derive(Serialize)]
pub enum AddressKind { Receive, Change, Imported }

#[derive(Serialize)]
pub struct AddressInfo {
    pub address: String,          // "nm..." on Testnet/Regtest
    pub kind: AddressKind,
    pub index: Option<u32>,       // BIP-44 address index; None for imported keys
    pub path: Option<String>,     // "m/44'/1'/0'/0/3"
    pub label: Option<String>,
}

#[derive(Serialize)]
pub struct Balance {
    pub tip_height: u32,
    /// Spendable now by this wallet (non-coinbase confirmed UTXOs, plus coinbase that
    /// is mature AND transparently spendable on this network, see below), minus
    /// UTXOs locked by unconfirmed sends from this wallet.
    pub spendable: Zatoshis,
    /// Coinbase outputs younger than 100 blocks.
    pub immature: Zatoshis,
    /// Mature coinbase outputs that consensus only allows to be spent into a shielded
    /// output (Zcash §7.1.2 rule, kept by Zecnero on Testnet/Mainnet). A
    /// transparent-only wallet cannot spend these. Always 0 on Regtest when the
    /// node allows unshielded coinbase spends.
    pub coinbase_shield_only: Zatoshis,
    /// Change/outputs of our own unconfirmed sends.
    pub pending_incoming: Zatoshis,
    pub total: Zatoshis,          // sum of all of the above
}

#[derive(Serialize)]
pub struct HistoryEntry {
    pub txid: String,
    pub height: Option<u32>,      // None = in mempool / unconfirmed
    pub confirmations: u32,
    pub time: Option<i64>,        // block time, unix seconds
    /// Net effect on the wallet, signed zatoshis (negative = sent).
    pub net: i64,
    pub fee: Option<Zatoshis>,    // known when all inputs are ours
    pub is_coinbase: bool,
    pub counterparties: Vec<String>, // external destination addresses for sends
}

#[derive(Serialize, Clone)]
pub struct SendPreview {
    pub id: String,               // opaque; pass back to confirm_send
    pub to: String,
    pub amount: Zatoshis,
    pub fee: Zatoshis,            // ZIP-317 conventional fee, never more
    pub change: Zatoshis,         // 0 if no change output
    pub change_address: Option<String>, // always an address of this wallet
    pub inputs: u32,
    pub total_in: Zatoshis,
    pub dust_added_to_fee: Zatoshis, // always 0 since v4.4
    pub is_sweep: bool,
    pub expiry_height: u32,
}

#[derive(Serialize)]
pub struct SentTransaction { pub txid: String, pub preview: SendPreview }

#[derive(Serialize)]
pub struct NodeStatus {
    pub reachable: bool,
    pub chain: Option<String>,    // "test" / "regtest" / "main"
    pub network_matches: bool,    // node chain == wallet network
    pub blocks: Option<u32>,
    pub best_block_hash: Option<String>,
    pub verification_progress: Option<f64>,
    pub synced: bool,             // heuristic: progress >= 0.9999
    pub error: Option<String>,
}

#[derive(Serialize)]
pub struct SyncReport { pub tip_height: u32, pub new_addresses: u32, pub utxos: u32 }
```

## Functions

```rust
// ---- lifecycle -------------------------------------------------------------
impl Wallet {
    /// Creates a new wallet file (fails with FileExists if present). Returns the
    /// unlocked wallet and the 24-word seed. The seed is also stored encrypted in the file.
    pub fn create(path: &Path, passphrase: &str, network: Network, rpc: RpcConfig)
        -> Result<(Wallet, SeedPhrase), WalletError>;

    /// Restores from 24 words (12/15/18/21 also accepted), then scans the node for
    /// used addresses (gap limit 20 on both chains). Scanning needs the node; if it
    /// is unreachable the wallet is still created and `sync()` can be called later.
    pub fn restore(path: &Path, passphrase: &str, words: &str, network: Network, rpc: RpcConfig)
        -> Result<Wallet, WalletError>;

    /// Checks a mnemonic without creating anything (word list + checksum).
    pub fn validate_seed_phrase(words: &str) -> Result<(), WalletError>;

    /// Opens and decrypts. Wrong passphrase -> WrongPassphrase (no other detail).
    pub fn open(path: &Path, passphrase: &str) -> Result<Wallet, WalletError>;

    /// "Did you write it down?" check: true iff `words` equals this wallet's seed.
    pub fn verify_seed(&self, words: &str) -> bool;

    /// Re-reveals the seed (GUI should ask for the passphrase again first).
    pub fn reveal_seed(&self, passphrase: &str) -> Result<SeedPhrase, WalletError>;

    pub fn change_passphrase(&mut self, old: &str, new: &str) -> Result<(), WalletError>;

    pub fn network(&self) -> Network;
    pub fn path(&self) -> &Path;

    // ---- settings / node -------------------------------------------------------
    pub fn rpc_config(&self) -> &RpcConfig;
    /// Validates (loopback only) and persists into the wallet file.
    pub fn set_rpc_config(&mut self, rpc: RpcConfig) -> Result<(), WalletError>;
    pub fn node_status(&self) -> NodeStatus;          // never errors; see .reachable/.error

    // ---- addresses -------------------------------------------------------------
    pub fn addresses(&self) -> Vec<AddressInfo>;
    /// The first receive address with no history (does not advance).
    pub fn receive_address(&mut self) -> Result<AddressInfo, WalletError>;
    /// Always derives the next receive address and persists it.
    pub fn new_receive_address(&mut self) -> Result<AddressInfo, WalletError>;
    /// Imports a zecnero-keygen WIF key (compressed, network prefix checked).
    /// Returns the address. The imported key is stored encrypted in the wallet file.
    pub fn import_wif(&mut self, wif: &str, label: Option<String>) -> Result<AddressInfo, WalletError>;

    // ---- chain data --------------------------------------------------------------
    /// Refreshes UTXOs, discovers used addresses (gap limit), clears pending sends
    /// that confirmed or expired. balance()/history() call it implicitly.
    pub fn sync(&mut self) -> Result<SyncReport, WalletError>;
    pub fn balance(&mut self) -> Result<Balance, WalletError>;
    pub fn history(&mut self, limit: usize) -> Result<Vec<HistoryEntry>, WalletError>;

    // ---- sending -----------------------------------------------------------------
    /// Selects inputs and computes the ZIP-317 fee and change. Signs nothing.
    pub fn preview_send(&mut self, to: &str, amount: Zatoshis) -> Result<SendPreview, WalletError>;
    /// Everything spendable to `to`, minus the fee, no change output.
    pub fn preview_sweep(&mut self, to: &str) -> Result<SendPreview, WalletError>;
    /// Signs and broadcasts exactly the previewed transaction. Fails with
    /// PreviewStale if any input was spent since, or the preview is > 10 min old.
    pub fn confirm_send(&mut self, preview: &SendPreview) -> Result<SentTransaction, WalletError>;
}

pub fn format_zmr(z: Zatoshis) -> String;              // "1.23450000"
pub fn parse_zmr(s: &str) -> Result<Zatoshis, WalletError>; // max 8 decimals
pub fn default_wallet_path(network: Network) -> PathBuf;
```

## Errors

```rust
#[derive(thiserror::Error, Debug)]
pub enum WalletError {
    WrongPassphrase,
    FileExists(PathBuf),
    FileNotFound(PathBuf),
    CorruptWalletFile(String),
    UnsupportedWalletVersion(u32),
    InvalidSeedPhrase(String),
    InvalidKey(String),               // bad WIF / wrong network prefix
    InvalidAddress(String),
    ShieldedNotSupported(String),
    WrongNetwork { expected: Network, found: String },
    MainnetNotSupported,
    InvalidAmount(String),
    AmountBelowDust { amount: Zatoshis, dust: Zatoshis },
    InsufficientFunds { needed: Zatoshis, spendable: Zatoshis },
    FeeCapExceeded { fee: Zatoshis, cap: Zatoshis },
    TooManyInputs { max: usize },     // sweep in several transactions
    TooLarge(String),                 // HTTP 413: never reached the node; fewer inputs (v4.5)
    PreviewStale(String),
    NodeUnreachable(String),
    CookieUnreadable(String),
    NodeNetworkMismatch { wallet: Network, node: String },
    NonLoopbackRpc(String),
    Rpc { code: i64, message: String },   // node rejected (e.g. sendrawtransaction)
    Io(String),
    Refused(String),                  // v3.1: a multisig check refused (see changelog)
    Internal(String),
}
```

## Node modes (v3.0)

`RpcConfig.mode` says how the wallet reaches a node:

| Mode | URL | Credentials | Peers / synced |
|---|---|---|---|
| `Public` | `PUBLIC_NODE_URL` (`https://node.zecnero.org`, Testnet only) | none, ever | `GET /health` |
| `OwnNode` | loopback only | zecnerod's cookie | `getpeerinfo` |
| `Custom` | `https://`, or `http://` on loopback | none | `/health` if served, else `getpeerinfo` |

`RpcConfig::public(network)`, `RpcConfig::own_node(network)` (= `default_for`) and
`RpcConfig::custom(url)` build them; wallet files from before v3.0 have no `mode` and open as
`OwnNode`. TLS is rustls with the webpki roots. Transient failures (unreachable, HTTP 429 with
`Retry-After`, 502-504) are retried after 1, 2, 4 and 8 s in `Public` and `Custom` mode, then
reported as `NodeUnreachable` or `NodeBusy`; `sendrawtransaction` is never repeated once the
request may have reached the node. The exact calls and their parameters are listed in
`~/zecnero/gateway-methods.md` (the public node's allowlist).

What a node that is not yours learns: the IP address; every transaction sent through it; the
wallet's transparent addresses, including the 20 unused look-ahead addresses of each chain,
because transparent coins and history are looked up by address (so it can link them to each
other and to the IP); and the range of blocks the wallet downloads (from its birthday). It does
not learn the keys, which shielded addresses or notes are the wallet's, the shielded balance,
or any shielded amount or memo: every block is downloaded and trial-decrypted locally, and the
node is never asked about a shielded transaction.

## Syncing without the lock (v3.0)

`Wallet::sync()` still does everything. A caller that keeps the wallet behind a mutex (the GUI)
runs rounds in three steps instead, and holds the lock only for the first and the last:

```rust
let job: SyncJob = wallet.begin_sync()?;                 // local, quick, under the lock
let out: SyncOutcome = job.run(Some(Duration::from_secs(3))); // network I/O, no wallet access
let report: SyncReport = wallet.finish_sync(out)?;       // local, quick, saves, under the lock
```

`report.done` is true once the wallet has caught up. With `wallet.set_auto_sync(false)`,
`balance`, `history`, the previews and `sign_send` use the last round and never touch the
network; `local_balance()`, `local_history(n)`, `current_addresses()`, `sync_state()` and
`last_node_view()` never do in any case. Signing happens under the lock (`sign_send`),
broadcasting without it (`SignedTransaction::send(&RpcConfig)`), then
`wallet.record_broadcast(&signed, &result)` applies the outcome.

**Send gate.** Every preview and `sign_send` requires that the wallet has scanned exactly to
the node's tip, that its transparent state is from that tip, and that the node has peers
(own node: `getpeerinfo`; public node: `/health` peers and `synced` != false). Regtest is
exempt from the peer checks. zecnerod's time-based `verificationprogress` is never used.
Otherwise `WalletError::NotSynced(reason)`.

## Safety properties the GUI can rely on

- Change always goes to a fresh wallet change address (`m/44'/c'/0'/1/i`),
  derived and persisted to disk **before** the transaction is broadcast.
- Fee is ZIP-317 (`5000 * max(2, max(inputs, outputs))` zats for P2PKH) and is
  hard-capped at 0.01 ZMR (`FEE_CAP`); a preview above the cap is refused.
- Outputs below the node's dust threshold are refused. No remainder is ever added to
  the fee (v4.4): shielded change is kept as a note however small (notes have no dust
  rule); transparent change below the threshold, or a remainder that does not pay for
  a change output, makes the wallet spend another note or coin, or refuse the payment
  when none is left.
- Transactions are v5 with the consensus branch ID for the block they target,
  `params::branch_id_for(network, tip + 1)`: 0x03524D5A (NU2) on Mainnet from height 1;
  on the Testnet 0x01524D5A below `TESTNET_NU1_HEIGHT`, 0x02524D5A from it and 0x03524D5A
  from `TESTNET_NU2_HEIGHT`. Never v6 (v4.1).
- UTXOs spent by an unconfirmed send are locked locally until it confirms or
  passes its expiry height (tip + 40).

## Changelog

- v1 (2026-09-24): initial.
- v1.1 (2026-09-24), additive only:
  - `Wallet::set_regtest_coinbase_spendable(&mut self, on: bool) -> Result<()>` (Regtest
    only). Declares that the Regtest node runs with
    `should_allow_unshielded_coinbase_spends = true`, so mature coinbase is `spendable`
    instead of `coinbase_shield_only`. On Testnet it is always shield-only (consensus).
  - `NodeStatus.chain` is `"test"` for both Testnet and Regtest (zecnerod reports that for
    both). `network_matches` tells them apart by the Regtest genesis hash.
  - Modules `zecnero_wallet::{keys, params, rpc, storage, tx}` are public for tests and
    tooling; the GUI should only need the items above.
  - Constants re-exported: `FEE_CAP` (1,000,000 zats), `COINBASE_MATURITY` (100),
    `ZECNERO_BRANCH_ID` (0x01524D5A), `ZATS_PER_ZMR`.
  - CLI env vars are `ZWALLET_PASSPHRASE`, `ZWALLET_SEED`, `ZWALLET_WIF` (not `ZECNERO_*`:
    zecnerod parses every `ZECNERO_*` variable as node config and refuses to start).
- v1.2 (2026-09-24), additive, plus one behaviour change:
  - New error `WalletError::WalletInUse(PathBuf)` (kind `"WalletInUse"`). `create`,
    `restore` and `open` take an exclusive lock on `<wallet>.lock` and hold it until the
    `Wallet` is dropped. The GUI should drop (lock) the wallet when the user locks it or
    quits, and show "open in another program" for this error.
  - Testnet: mature coinbase is now `spendable` when the node's genesis is the Testnet
    whose zecnerod allows unshielded coinbase spends (zecnerod 19a186671). Any other
    genesis, or before the first sync, it stays `coinbase_shield_only`.
- v1.3 (2026-09-24), additive: `Wallet::transparent_coinbase_spendable(&self) -> bool`,
  the coinbase policy as of the last sync (false before the first sync). The Testnet genesis
  it keys on is final: `004aa9ae…1df0a8`, zecnerod launch commit 33e177fd7.
- v2.0 (2026-09-24, phase 2), behaviour change: **Mainnet coinbase rule on every network.**
  Mature coinbase is `coinbase_shield_only` by default on Testnet and Regtest too; it has to
  be shielded before it can be spent onward. The genesis-hash detection
  (`params::TESTNET_UNSHIELDED_COINBASE_GENESIS`) is removed.
  - New `Wallet::set_allow_unshielded_coinbase(&mut self, on: bool) -> Result<()>`:
    session-only opt-in (never saved), for Zecnero Testnet and a Regtest node configured with
    `should_allow_unshielded_coinbase_spends`. CLI: `--testnet-allow-unshielded-coinbase`.
    Mainnet has no wallet support yet; when it does, this call will return an error there.
  - `set_regtest_coinbase_spendable` is kept as a deprecated alias of the above, and is now
    session-only.
  - `transparent_coinbase_spendable()` reports the opt-in.
  - GUI: the settings flag must be passed on every unlock. It is not stored in the wallet file.
- v2.1 (2026-09-24), additive only: **Sapling.**
  - `Wallet::sapling_address(&self) -> Result<AddressInfo>` and
    `Wallet::new_sapling_address(&mut self) -> Result<AddressInfo>`. The new
    `AddressKind::Sapling` variant is used for these. `addresses()` still lists
    transparent addresses only.
  - `Wallet::preview_shield(&mut self) -> Result<SendPreview>`: all mature coinbase plus
    spendable transparent coins (max 150 inputs) into the wallet's own Sapling address.
    This is the "Shield" button for mined coins. Confirm it with `confirm_send`.
  - `Wallet::preview_send_shielded(&mut self, to: &str, amount: Zatoshis, memo: Option<&str>)`:
    spends Sapling notes to a transparent or Sapling address. Change goes to the wallet's
    Sapling change address.
  - `Wallet::preview_send_memo(&mut self, to, amount, memo)`: as `preview_send`
    (transparent inputs). `preview_send` now also accepts a Sapling `to`, in which case the
    change is shielded. A memo with a transparent `to` returns `InvalidAddress`.
  - `Wallet::restore_with_birthday(path, passphrase, words, network, rpc, birthday: u32)`
    and `Wallet::rescan(&mut self, birthday: Option<u32>) -> Result<SyncReport>`.
    New wallets start scanning at the tip, and `restore` scans from height 1.
  - `Balance` gains `shielded_spendable` and `shielded_pending`. `total` includes them.
    `spendable` still means transparent spendable.
  - `SendPreview` gains `kind` ("transparent" | "shield" | "shielded"), `memo` and
    `notes` (the number of Sapling notes spent). `inputs` counts transparent inputs only.
  - `HistoryEntry` gains `shielded: bool` and `memos: Vec<String>`. History includes
    shielded transactions.
  - Sending from Sapling needs the Groth16 params. They are loaded from `~/.zcash-params`,
    `<data dir>/zecnero-wallet/params`, or next to the executable (the GUI zip fallback),
    else downloaded from https://downloads.zecnero.org/. Every copy is BLAKE2b-checked against
    zcash_proofs' pinned hashes. The first shielded confirm can therefore take a while.
  - Orchard/unified addresses are refused (`ShieldedNotSupported`): Orchard is gated.
- v2.2 (2026-09-24), additive only:
  - New error `WalletError::ParamsDownload(String)` (kind `"ParamsDownload"`). Sapling
    parameter fetches are now over HTTPS (rustls), and failures are no longer reported as
    `NodeUnreachable`.
  - `Wallet::preview_sweep_from(&mut self, from: &str, to: &str)`: sweeps only the coins
    of one wallet address, e.g. a just-imported key. Coinbase is included only with the
    opt-in.
  - `Wallet::preview_shield_from(&mut self, from: &str)`: shields only that address's coins,
    including mature coinbase.
  - `Wallet::scan_progress(&self) -> Arc<ScanProgress>` (`scanned`/`target` AtomicU32
    heights). Take the handle before a long `sync`/`rescan`/`balance` and poll it from
    another thread.
- v2.2.1 (2026-09-24), fix: `sapling_address()` returns the most recently generated address
  (the default one until `new_sapling_address()` is first called). This is persisted, so it
  survives reopen and rescan. `new_sapling_address()` always returns an address different
  from all earlier ones.
- v2.2.2 (2026-09-24), fix: for this wallet's shielded sends, `HistoryEntry.counterparties`
  now includes the Sapling recipient, recovered with the wallet's outgoing viewing key.
  Before this it was empty after confirmation, so the GUI showed "Moved between your
  addresses". It is found in the live rerun.
- v2.3 (2026-09-24), additive: **Mainnet.** `Network::Mainnet` (serialized `"Mainnet"`), coin
  type **8733** (SLIP-44, confirmed; hardened 0x8000221D). Paths are `m/44'/8733'/0'/c/i` and
  Sapling `m_Sapling/32'/8733'/0'`. Addresses are N1/N3 and `ns1…`. Default RPC is
  127.0.0.1:8732, and the node must report chain `"main"`. `set_allow_unshielded_coinbase(true)`
  returns an error on Mainnet. Testnet and Regtest keep coin type 1, and their derived
  addresses are unchanged. New `Network::coin_type()` and `params::MAINNET_COIN_TYPE`.
  `parse_zmr`, `"mainnet".parse::<Network>()` and the CLI `--network mainnet` are accepted.
- v2.4 (2026-09-26), additive only, for the pool's payouts:
  - `Wallet::preview_send_many_shielded(&mut self, payments: &[Payment]) -> Result<SendPreview>`:
    spends Sapling notes to up to `MAX_RECIPIENTS` (50) distinct transparent or Sapling addresses
    in one transaction. `Payment { to, amount, memo: Option<String> }`. Change goes to the
    wallet's Sapling change address, as for `preview_send_shielded`.
  - `SendPreview` gains `recipients: Vec<Payment>`, filled for a multi-recipient preview (then
    `to` is the first recipient and `amount` the total) and empty otherwise.
  - `Wallet::sign_send(&mut self, &SendPreview) -> Result<SignedTransaction>` signs and records
    the transaction as pending (its inputs are locked) without broadcasting it.
    `SignedTransaction { txid, raw_hex, expiry_height, preview }`.
    `Wallet::broadcast(&mut self, &SignedTransaction) -> Result<SentTransaction>` sends it, and
    unlocks the inputs if the node rejects it. `confirm_send` is now exactly `sign_send` then
    `broadcast`, with unchanged behaviour. A caller can store the txid before broadcasting, and
    a signed transaction that is never broadcast unlocks its inputs after its expiry height.
  - `shield::ShieldedPlan` gains `more: Vec<PlannedPayment>` (serde default), and `payments()` /
    `paid()` helpers.
- v3.0 (2026-09-26): **node modes, syncing without holding the wallet, local reads.** Breaking:
  `RpcConfig` gained `mode: NodeMode` (serde default `OwnNode`, so old files still open, but a
  struct literal needs it); `receive_address` no longer asks the node (first address with no
  known transaction, from local data); `rpc::Rpc::send_raw_transaction` takes the txid too.
  - `NodeMode { Public, OwnNode, Custom }`, `PUBLIC_NODE_URL`, `RpcConfig::public`, `::own_node`,
    `::custom`, `::describe`; `rpc::Health` from `GET /health`; `Rpc::batch`, `Rpc::health`,
    `Rpc::call_once`. See "Node modes".
  - `Wallet::begin_sync`, `SyncJob::run`, `Wallet::finish_sync`, `Wallet::set_auto_sync`,
    `Wallet::sync_state() -> WalletSyncState`, `Wallet::last_node_view() -> Option<&NodeView>`,
    `Wallet::check_send_gate`, `sync::send_gate`. `SyncReport` gained `done` and
    `scanned_height`. See "Syncing without the lock".
  - Local reads: `local_balance`, `local_history`, `current_addresses`. Transparent coins and
    transactions are kept in the wallet file, and every transaction that received or spent a
    note is recorded by the scan, so history needs no `getrawtransaction` for shielded
    transactions and nothing at all once a transaction is 21 blocks deep.
  - `SignedTransaction::send(&RpcConfig)` and `Wallet::record_broadcast` (the parts of
    `broadcast`, so broadcasting can happen without the wallet's lock); "transaction already
    exists in mempool" counts as sent.
  - `Wallet::reset_scan(birthday)` (rescan without syncing) and
    `Wallet::restore_without_sync(path, passphrase, words, network, rpc, birthday)`.
  - New errors: `NodeBusy`, `InvalidNodeUrl`, `NoPublicNode`, `NotSynced`. `NodeStatus` gained
    `mode`, `health`, `rate_limited`; `is_synced_mode` covers all modes.
  - Scanning: blocks come in JSON-RPC batches of 20 from a prefetch thread; the block hash is
    computed from the header with the previous-hash chain checked (no `getblockhash` per
    block); checkpoints only for the last 21 blocks; `sapling::scan` takes the network, the
    viewing key and a time budget. Plain-HTTP requests use a fresh connection (a reused one
    cost 46-50 ms per request from Windows to zecnerod in WSL). Blocks 1-2100 of Testnet:
    10.6 -> 4,355 blocks/s from Windows, 3,406 -> 11,354 on Linux.
  - A node more than 20 blocks behind the wallet is treated as lagging (`NotSynced`), not as a
    reorg: the wallet keeps its state.
- v3.1 (2026-09-26), additive only:
  - New module `zecnero_wallet::multisig` behind the `zecnero-multisig` binary: spending from a
    P2SH m-of-n address with a partially signed transaction file (JSON, `format`
    `"zecnero-multisig-pst"`, `version` 1). `Multisig::{parse, from_pubkeys, address,
    check_address}`, `find_key_order`, `fetch_utxos`, `plan`, `create`, `review`, `sign`,
    `combine`, `finalize`. The GUI does not use it.
  - New error `WalletError::Refused(String)` (kind `"Refused"`): a multisig check refused
    (wrong or duplicate key, a file that does not match its transaction, missing signatures,
    the Mainnet coinbase rule). No existing function returns it.
- v3.2 (2026-09-27): **shielded-only payments** (docs/plans/shielded-only.md). Behaviour change
  on Mainnet (from genesis) and on the Testnet from its network upgrade.
  - The rule: from `Network::shielded_only_height()` (Mainnet 1; Testnet
    `params::TESTNET_SHIELDED_ONLY_HEIGHT`, which must equal zecnerod's activation height of
    the Testnet network upgrade; Regtest `None`) transparent outputs exist only in coinbase.
    `Network::shielded_only_at(height)`.
  - `Wallet::shielded_only(&self) -> bool`: whether a payment built now (for the block after
    the node's tip) falls under the rule. `Wallet::set_shielded_only(&mut self, on: bool)`
    forces it on for this session, for a Regtest node run with
    `transparent_outputs_only_in_coinbase = true` (whose setting the wallet cannot see);
    `false` returns to the network's own rule and never relaxes it. CLI:
    `--regtest-shielded-only`.
  - While it applies, every transparent recipient is refused with the new error
    `WalletError::ShieldedOnly(String)` (kind `"ShieldedOnly"`): `preview_send`,
    `preview_send_memo`, `preview_send_shielded` (no z->t), `preview_send_many_shielded`,
    `preview_sweep`, `preview_sweep_from`, and again at signing. The message says to pay a
    Sapling address and to shield mined coins first. A transparent-funded send to a Sapling
    address is t->z with Sapling change, as before. `tx::build_and_sign` (t->t) refuses any
    transaction whose target or expiry is at or above the activation height.
  - Boundary: `params::expiry_for(network, target, transparent_outputs)`. A transaction
    with transparent outputs built before activation gets its expiry capped at
    `activation - 1`, so it is either mined under the old rules or expires; it can never be
    mined after activation, where it would be invalid. Any transaction's expiry is also capped
    below a change of consensus branch within its 40-block window (as zcashd does), so a
    network upgrade with a new branch id needs no further wallet change here.
    `SendPreview.expiry_height` shows the capped value.
  - `preview_sweep(to)` and `preview_sweep_from(from, to)` accept a Sapling `to` on every
    network: all spendable transparent coins into one Sapling output, no change (`kind`
    "transparent", `is_sweep` true).
- v3.2, also (NU1, 2026-09-27): the consensus branch id follows the network upgrade schedule.
  `params::branch_id_for(network, height)` is 0x01524D5A (`ZECNERO_BRANCH_ID`, Genesis) below NU1
  and 0x02524D5A (`ZECNERO_NU1_BRANCH_ID`) from NU1: Mainnet from height 1, Testnet from
  `params::TESTNET_NU1_HEIGHT` (16,529, read from the vendored zcash_protocol), Regtest from the
  node's configured "NU6.2" height, read from `getblockchaininfo` "upgrades" at each sync.
  Shielded-only is an NU1 rule, so it starts at the same height on every network. The node's
  `consensus.nextblock` must equal the branch id the wallet expects for the next block, and on
  Mainnet/Testnet the node's NU1 height must equal the wallet's; otherwise sync fails with
  "update the wallet or the node". No expiry crosses the branch change. Wallets older than this
  (0.2.1) cannot sign on the Testnet from block 16,529.
- v3.2, also (zecnero-multisig, 2026-09-27), additive:
  - New module `zecnero_wallet::multisig::ceremony` (offline key ceremony for the founder
    keys): `dice_to_entropy` (99 rolls as one base-6 number, big-endian, no hash),
    `parse_rolls`, `dice_warning`, `mnemonic_from_entropy`, `resolve_word` (full word or its
    first 4 letters), `CeremonyKey::from_seed` (the key at `m/44'/coin'/0'/0/0`, the wallet's
    first transparent key; `key_path`), `recovery_kit`, `self_sha256`. The GUI does not use it.
  - Multisig spends follow shielded-only and NU1: `multisig::{shielded_only(network, marked,
    last_height), check_shielded_only, plan_with(.., regtest_shielded_only, last_height),
    multisig_expiry}`; the rule comes from `Network::shielded_only_height()`. `create` builds
    with `branch_id_for(network, target)` and caps the expiry below a branch change (and below
    shielded-only activation when there are transparent outputs); `review` requires the
    transaction's branch id to equal `branch_id_for` at the creation target and at the expiry.
    New `Pst` fields (serde default, omitted when unset): `shielded_only` (bool) and
    `regtest_nu1_height` (Regtest only: the node's NU1 height at creation, so offline signers
    know the schedule). `Review.shielded_only`.
- v3.2, also (zecnero-multisig keygen, 2026-09-29), additive: `multisig::ceremony::{os_entropy
  (getrandom(2) directly on Linux, no fallback; fails on error or all zeros), EntropySource
  {Dice, OsRng} (as_str "dice"/"os-rng", describe), key_record(key, source) (the public
  record keygen --out writes, ending "entropy: <source>"), MAINNET_OS_RNG_CONFIRMATION,
  MAINNET_OS_RNG_SUPPORTED, mainnet_os_rng_confirmed}`. The GUI does not use them.
- v3.2, also (zecnero-multisig, 2026-10-23), additive: `multisig::Review.{branch_id,
  branch_height}`, the consensus branch id the spend is signed for (checked as before) and the
  block it is the network's id for; `Review::summary` shows them on a `Branch id:` line.
  `ceremony::recovery_kit` gives the spending steps under the network's rules (change to a
  shielded address with `--change` and `--expect-change` where a spend has no transparent
  outputs), and its Mainnet text names no branch id.
- v3.2, also (zecnero-multisig, 2026-10-23), behaviour change: `multisig::plan_with` never adds
  change below the dust limit to the fee: it takes another coin, or refuses (`Refused`, saying
  how much more or less to pay) when none is left. Sapling change has no dust limit.
  `Plan.dust_to_fee` is always 0, and `review` refuses a fee above ZIP-317.
- v4.0 (2026-09-27): **Orchard and unified addresses.** Additive for callers, but the wallet
  file format changes (version 2) and a v0.2.x wallet cannot open a version 2 file.
  - Orchard keys from the seed: `m_Orchard/32'/coin_type'/0'` (coin type 1 on Testnet/Regtest,
    8733 on Mainnet). Module `zecnero_wallet::orchard_pool`.
  - `Wallet::unified_address(&self) -> Result<AddressInfo>` and
    `Wallet::new_unified_address(&mut self)`: ZIP-316 unified address with Orchard, Sapling
    (same diversifier index as `sapling_address`) and transparent (the `current_addresses`
    one) receivers. New `AddressKind::Unified`. HRPs `nu` / `nutest` / `nuregtest`.
  - Every `to` accepts a unified address: its Orchard receiver is paid, else Sapling, else
    transparent. A memo is allowed with a unified recipient. Zcash `u1…` addresses and
    unified addresses of another Zecnero network are refused (`InvalidAddress` /
    `WrongNetwork`).
  - `preview_send_shielded` and `preview_send_many_shielded` spend Sapling and Orchard notes
    (the recipient's pool first). Change goes to the wallet's Orchard change address when an
    Orchard note is spent (or only Orchard is paid), else to its Sapling change address, as
    before. `preview_send` (transparent funds) to a unified address shields into Orchard.
  - `Wallet::preview_shield_to(&mut self, pool: Pool)` and
    `Wallet::preview_shield_from_to(&mut self, from: &str, pool: Pool)`; `Pool { Sapling,
    Orchard }` re-exported. `preview_shield` is unchanged (Sapling).
  - `Balance` gains `orchard_spendable` and `orchard_pending` (in `total`).
    `shielded_spendable` / `shielded_pending` stay Sapling only.
  - `SendPreview` gains `orchard_notes` (of `notes`) and `own_pool` ("sapling" | "orchard" |
    "" for transparent). `notes` counts both pools.
  - `HistoryEntry` gains `orchard: bool`; `shielded` is also set for Orchard.
    `counterparties` of Orchard sends are Orchard-only unified addresses recovered with the
    outgoing viewing key.
  - Scan: Orchard actions are trial-decrypted in the same pass as Sapling outputs; the
    Orchard commitment tree and one witness per unspent note live in the same 21 checkpoints,
    so a reorg rewinds both pools to the same block. Spends are recognized by nullifier.
  - After signing, every Orchard output is decrypted with the outgoing viewing keys and must
    match the preview exactly; the planned Orchard and Sapling nullifiers must be in the
    transaction; fee = transparent in - out + Sapling and Orchard value balances.
  - `params::check_linked_constants` also refuses a build whose zcash_protocol maps Zecnero's
    branch (`Nu6`) to any Orchard revision other than `V2` (the fixed post-NU6.2 circuit), and
    non-Zecnero unified HRPs. The GUI's `[patch.crates-io]` must point at the same vendored
    zcash_protocol as this crate.
  - Wallet file version 2. `Wallet::open` migrates a version 1 file (0.2.x): it copies it to
    `<wallet>.v1.bak`, keeps keys, addresses, labels, imported keys, pending sends and the
    transparent state, restarts the shielded scan from the birthday (the old checkpoints have
    no Orchard tree) and writes version 2 at once.
  - Orchard only from NU1 (2026-09-30). `Network::nu1_height()` (Mainnet 1, Testnet
    `TESTNET_NU1_HEIGHT`, Regtest the node's "NU6.2" height as last synced, `None` without one)
    and `Network::orchard_at(height)`; `Wallet::orchard_active()` is `orchard_at(tip + 1)`.
    Before NU1 the wallet builds no Orchard bundle, because the Testnet's pre-NU1 nodes map the
    Genesis branch to the old Orchard circuit: `preview_shield_to(Pool::Orchard)` and
    `preview_shield_from_to(.., Pool::Orchard)` shield to Sapling (`own_pool` is "sapling");
    a unified recipient is paid through its Sapling receiver (same memo; `to` stays the unified
    address), or refused with `WalletError::Refused` when it has none; Orchard notes are not
    selected and change stays in Sapling. `sign_send` and the builder refuse any Orchard part
    below NU1 as well (a reorg back across NU1). A Regtest node without an NU1 height counts
    as before NU1. Nothing changes from NU1 on (Mainnet: from height 1).
- v4.2 (2026-10-01; v4.1 is NU2 on nu2/wallet): **exchange tooling: viewing keys, watch-only wallets, deposits,
  withdrawals.** Additive; the file format stays version 2. Guide: docs/exchange-integration.md.
  - Module `viewkey`: `ViewingKeys` (Sapling and Orchard, each full or incoming),
    `viewkey::decode(network, s)` (unified full `nuview…` / incoming `nuivk…` viewing keys,
    ZIP-316, and the ZIP-32 Sapling extended full viewing key `nxviews…`; Zcash keys, other
    networks' keys, spending keys and bare Sapling `nivks…`/`nviews…` keys are refused with
    `InvalidKey` / `WrongNetwork`), `ViewScope { Full, Incoming }`, `ViewingKeyExport`, and
    the CLI warnings `FULL_KEY_WARNING`, `INCOMING_KEY_WARNING`. Account 0; coin type 8733 on
    Mainnet. No transparent key is ever exported.
  - `Wallet::export_viewing_keys(&self, passphrase) -> Result<ViewingKeyExport>` (`ufvk`,
    `uivk`, `sapling_extfvk`, `sapling_uivk` (Sapling-only UIVK), `sapling_ivk` (bare
    `nivks…`, spec "Sapling Encodings"; not importable: no diversifier key)).
  - Watch-only wallets: `Wallet::import_viewing_key(path, passphrase, network, rpc, key,
    birthday)`, `is_watch_only()`, `view_scope()`. The file holds the viewing key (encrypted as
    usual) and no `seed_phrase`, so a wallet before v4.2 refuses to open it. It scans like any
    wallet (an incoming key: external scope only, no nullifiers, so spends, change and
    outgoing payments are not seen and `Balance` counts everything received), shows history
    and balances, and refuses every preview, `sign_send`, `confirm_send`, `reveal_seed`,
    `import_wif` and transparent address with the new error `WalletError::WatchOnly` (kind
    `"WatchOnly"`). It has no transparent addresses; `unified_address` gives its Orchard and
    Sapling receivers only.
  - `Wallet::shielded_unified_address(j)`: the unified address with Orchard and Sapling
    receivers (no transparent one) at diversifier index `j`.
  - Module `exchange` (methods on `Wallet`): `new_deposit_address(kind, label)` (address book
    in the wallet file, field `exchange`), `deposit_addresses()`, `deposits()` (every
    external-scope note as a `Deposit`: id `<txid>:<pool>:<index>`, height, block hash,
    confirmations, value, attributed address / diversifier index / label, memo, spent),
    `list_deposits(cursor, minconf, limit) -> DepositPage` (reorg-safe cursors, final from
    `FINAL_CONFIRMATIONS` = 21; needs the node), `pending_deposits(minconf)`,
    `received_by_address(address | "#<index>", minconf)`, `own_address_index(address)`,
    `exchange_balance(minconf)`, `tx_status(txid)`, `validate_address(address)`,
    `sync_status()`, `exchange_send(request_id, payments)` (idempotent by request id; signed
    and recorded before broadcast; the wallet's shielded-only rule refuses transparent
    recipients), `send_record(request_id)`.
  - `exchange::server`: `serve`, `bind`, `serve_on`, `ServeOptions`, `load_or_create_token`:
    a JSON-RPC 2.0 server over HTTP, 127.0.0.1 by default, bearer token, background sync.
    CLI `serve`.
  - Scan: `sapling::scan_view` and `sapling::tx_info_view` (any `ViewingKeys`;
    `scan`/`tx_info` keep their signatures), `sync::tx_info_from_verbose_view`.
    `SaplingState.note_blocks` (hash of each block that brought a note; serde default,
    rewound with the scan). A watch-only sync round asks the node nothing about transparent
    addresses.
  - CLI: `viewing-key`, `import-viewing-key`, `deposit-address`, `deposit-addresses`,
    `deposits`, `received`, `serve`; `ZWALLET_VIEWING_KEY`.
  - Downgrade note: a wallet before v4.2 that opens and rewrites a hot wallet file drops the
    `exchange` part (address book labels, withdrawal records); attribution by diversifier
    index is unaffected.
- v4.3 (2026-10-15, wallet 0.3.2): **Mainnet is Orchard only; shields go to Orchard.**
  From height 1 no Mainnet transaction has a Sapling Spend or Output (docs/plans/shielded-only.md,
  decided 2026-10-14). The Testnet keeps Sapling. Regtest follows the node's `orchard_only`
  setting, which the wallet cannot see, through a session switch.
  - `Network::sapling_allowed_at(height)` (Mainnet false after genesis; Testnet and Regtest
    true). `Wallet::sapling_allowed()`: false on Mainnet, true on the Testnet, on Regtest false
    after `Wallet::set_orchard_only(true)` (Regtest only, session only; CLI
    `--regtest-orchard-only`). Where it is false:
    - a Sapling address, and a unified address without an Orchard receiver, are refused as
      recipients by every preview with the new error `WalletError::OrchardOnly` (kind
      `"OrchardOnly"`); `preview_shield_to(Pool::Sapling)` too, before any node is asked;
    - change always goes to Orchard, Sapling notes are never selected, `sign_send` refuses a
      plan with a Sapling part, and `shield::build` (new `sapling_allowed` argument) refuses
      such a plan and any built transaction that carries a Sapling bundle;
    - `sapling_address()` and `new_sapling_address()` are refused (`OrchardOnly`);
      `current_addresses()` returns the unified address as its second element;
    - unified addresses carry the Orchard receiver only, and address indices step by one
      (every Orchard index is valid), so a watch-only copy holding only the Orchard key hands
      out the same indices;
    - `exchange`: `new_deposit_address(Sapling, ..)` is refused; `validate_address` gives
      `can_withdraw_to: false` with a `reason` for Sapling addresses and unified addresses
      without an Orchard receiver.
  - Mainnet keys: a seeded Mainnet wallet scans, exports and makes addresses with the Orchard
    key only (`ViewingKeys::orchard_only`). `export_viewing_keys` on Mainnet gives `ufvk` and
    `uivk` with the Orchard item only and no Sapling forms. `viewkey::decode` on Mainnet ignores
    a key's Sapling item and refuses a key with no Orchard item (`InvalidKey`).
  - Unified addresses never carry a transparent receiver, on every network (`unified_address`
    is `shielded_unified_address` at the current index). The transparent address is for mined
    coins only: `receive_address`.
  - `preview_shield()` and `preview_shield_from(from)` shield into Orchard (Sapling before
    NU1, where the network has Sapling). `Pool`'s serde default stays Sapling for old previews.
  - `Wallet::immature_coinbase() -> Option<(Zatoshis, u32)>`: immature coinbase and the first
    block in which some of it can be shielded. `preview_shield` still answers
    `InsufficientFunds` when nothing is mature.
  - `exchange_shield(request_id, max_inputs)`: mature transparent coins, coinbase included,
    into the wallet's Orchard address, idempotent by request id like `exchange_send`.
    `SendRecord.shield` (serde default false). JSON-RPC method `shield {request_id,
    max_inputs?}`.
  - `params::check_linked_constants` also refuses a build whose vendored Mainnet coin type is
    not 8733.
  - CLI: `--regtest-orchard-only`; `shield` defaults to `--pool orchard`; `receive` (alias
    `mining-address`) prints a "coinbase only" label on standard error and the address alone
    on standard output; `shield` with only immature coinbase says from which block it can be
    shielded, and after a shield says what is still immature; `new` shows the unified address
    first; `z-address` and `viewing-key --sapling` are refused on Mainnet.
- v4.4 (wallet 0.4.0, NU2 on the Testnet; on v4.3, replacing v4.1 of nu2/wallet, which was never on
  this line):
  **NU2: branch id 0x03524D5A, and the Testnet is Orchard only from NU2.** NU2 (RandomX v2,
  docs/plans/nu2-randomx-v2.md) changes the proof of work and the consensus branch id, and from
  it no Testnet transaction, coinbase included, may have a Sapling Spend or Output (zecnerod
  `check::sapling_shielded_allowed`). Sapling notes not moved to Orchard before NU2 can never be
  spent. The wallet file stays version 2.
  - `params::ZECNERO_NU2_BRANCH_ID` (0x03524D5A, `BranchId::Nu6_3`), `params::TESTNET_NU2_HEIGHT`
    (read from the vendored zcash_protocol: a placeholder until the NU2 freeze re-sets it in
    zecnerod; the wallet has no copy of its own), `params::set_regtest_nu2_height(Option<u32>)`
    and `params::regtest_nu2_height() -> Option<u32>` (Regtest's NU2, "NU6.3", read from
    `getblockchaininfo` "upgrades" on every sync, or set by a caller that knows the node's
    configuration). `Network::nu2_height()`. On the Testnet the node's NU1 and NU2 heights
    must equal the wallet's. `params::branch_schedule` and `upgrade_name` list NU2, so the
    recovery kit prints it. No expiry crosses NU2.
  - Mainnet's activation heights are the vendored `MAIN_NETWORK` ones (`ZecneroParams` asks
    the vendored crate), so Mainnet's branch id from block 1 (0x02524D5A or 0x03524D5A, set at
    the gate) is decided in zecnerod alone; tests compare with the vendored schedule.
    `check_linked_constants` refuses a build where Mainnet's first branch is not NU1's or NU2's.
  - Transactions stay **v5** (`params::TX_VERSION`). zcash_primitives' `Builder` defaults to v6
    for `Nu6_3`, which zecnerod refuses; every builder proposes v5, and
    `shield::new_builder(network, target, config)` is the builder to start from for a caller
    that builds its own transactions. Orchard stays on the fixed circuit across NU2.
  - Orchard only as a height gate: `Network::orchard_only_height()` (Mainnet 1, the Testnet
    `TESTNET_NU2_HEIGHT`, Regtest the node's NU2 height or `None`) and
    `Network::sapling_allowed_at(height)` (below it). `Wallet::sapling_allowed()` follows the
    next block, so every v4.3 rule (Sapling and Sapling-only unified recipients refused with
    `OrchardOnly`, shields and change to Orchard, no Sapling notes selected, no Sapling address,
    unified addresses with the Orchard receiver only, `--pool sapling` refused) applies on the
    Testnet from NU2. The refusals name the height ("Orchard only from block H (NU2)").
    `Wallet::orchard_only_ahead() -> Option<u32>`: the Orchard-only height while it is still
    ahead. `set_orchard_only` (Regtest, session only) still gives Mainnet's rule at every height.
  - Before NU2: change goes to Orchard whenever the network has an Orchard-only height (the
    Testnet; Regtest with NU2), so no new Sapling note is made that NU2 would freeze. A
    transaction that spends or creates a Sapling note expires below the Orchard-only height
    (`params::sapling_expiry`); `shield::build` refuses one that would not, before building and
    again on the built transaction.
  - `Balance.sapling_frozen` (serde default 0): Sapling notes that can never be spent (from
    NU2). They are not in `shielded_spendable` or `total`. **Payout code** (pool, faucet): what
    can be paid is `shielded_spendable + orchard_spendable`; from NU2 `shielded_spendable` is 0.
  - **`Wallet::preview_move_to_orchard(&mut self) -> Result<SendPreview>`**: every spendable
    Sapling note (largest first, at most 150 per transaction) into the wallet's own Orchard
    address, no change, no Sapling output of value (`kind` "move", `own_pool` "orchard",
    `notes` = notes moved); confirm with `confirm_send`, or `sign_send` + `broadcast`. The
    spent notes are locked once signed, so calling it again moves the next ones without
    waiting for a block; stop at `InsufficientFunds { spendable: 0, .. }` (nothing left;
    `spendable > 0`: what is left is worth less than the fee). `OrchardOnly` from NU2,
    `Refused` before NU1. CLI `move-to-orchard [--yes]` repeats it until nothing is left.
  - Payouts are unchanged: `preview_send_shielded(to, amount, memo)` and
    `preview_send_many_shielded(&[Payment])` pay a unified address through its Orchard
    receiver (memo included); from NU2 a Sapling address, or a unified address without an
    Orchard receiver, is refused with `OrchardOnly`.
  - No remainder is added to the fee: wallet sends pay exactly the ZIP-317 fee, and
    `dust_added_to_fee` is always 0. Shielded change is kept as a note however small, below
    the transparent dust limit (54 zats) too. A remainder that is more than the fee without
    change but does not pay for the change output's action, and transparent change below the
    dust limit, make the send spend another note or coin; with none left it is refused with
    `Refused`, saying how much more or less to pay.
  - Multisig: `multisig_expiry` caps below the next branch change after the target (NU1 or
    NU2); new `Pst` field `regtest_nu2_height` (serde default, omitted when unset);
    `multisig::check_orchard_only`: `create` and `review` refuse a Sapling output that could be
    mined where the network is Orchard only (Mainnet; the Testnet from NU2). zecnero-multisig
    pays Sapling and transparent addresses only, so it cannot make such a spend until it pays
    Orchard. A zecnero-multisig that refuses to use the node reports the node's reason.
  - Older wallets (0.3.2 and earlier) cannot sign on the Testnet from NU2 ("node reports
    next-block branch id 03524d5a ...; update the wallet or the node").
  - Text memos (`HistoryEntry.memos`, `SendPreview.memo`, `Deposit.memo`) and text from the
    node (JSON-RPC error messages, HTTP error pages, the strings in its answers) come without
    control characters (C0, DEL, C1); tabs and line breaks become spaces. New
    `zecnero_wallet::display_text(&str) -> String` does the same for other text.
  - A sync broadcasts a pending send again when the node has neither mined it nor holds it in
    its mempool and it has not expired: zecnerod does not put the transactions of a block that
    a reorg removed back into its mempool once the mempool has seen that block. The wallet file
    keeps the signed transaction with each pending send (serde default) once the caller has
    broadcast it (`broadcast`, `record_broadcast` with any outcome but a node refusal, or an
    exchange withdrawal or shield): a transaction from `sign_send` that is never broadcast
    still never leaves the wallet. A send signed by an older wallet is not broadcast again.
- v4.5 (wallet 0.4.1; on v4.4): **multisig spends pay Orchard.** A founder spend (P2SH
  inputs) can pay an Orchard unified address, with Orchard change, wherever the network has
  Orchard (from NU1): Mainnet, and the Testnet before and after NU2. The wallet API is unchanged.
  - `multisig::Dest::Orchard { address, recv }`: `Dest::parse` takes a unified address and pays
    its Orchard receiver; `Dest::{is_orchard, is_shielded}`. `multisig::check_orchard_allowed`
    refuses Orchard before NU1. `multisig::zip317_fee` takes the number of Orchard outputs
    (padded as the Orchard builder pads them).
  - `create` builds the Orchard bundle online: one output per Orchard destination under a random
    outgoing viewing key, padded to two actions, anchored at the empty tree's root (every spend
    is a dummy); it makes the Halo2 proof (no parameter files) and the binding and dummy-spend
    signatures over the ZIP-244 shielded sighash, as it does for Sapling. Offline signers sign
    the transparent inputs only; each input's SIGHASH_ALL digest covers the Orchard actions.
  - File format **version 2** (`multisig::PST_VERSION_ORCHARD`): written only when the spend
    has an Orchard output; adds `pool: "orchard"` outputs and `orchard_ovk` (hex). Every other
    spend is still written as version 1, field for field as 0.4.0 writes it (the informational
    `summary` also names the branch id). Releases up to 0.4.0 refuse a version 2 file when
    loading it ("unsupported format zecnero-multisig-pst version 2"); this release reads 1 and
    2 and refuses other versions.
  - `review` checks the Orchard bundle against the file: version and flags of the branch,
    the empty-tree anchor, the action count the outputs need, every action that decrypts with
    `orchard_ovk` to a nonzero value is a file output (receiver, value, empty memo), the value
    balance is minus their sum, and the proof, binding and spend-authorization signatures
    verify. `Review::orchard_receivers` (the receivers decrypted from the transaction),
    `Review::pays(role, address)`, and `multisig::grouped(s, indent)` (groups of 8 characters).
  - CLI: `sign --expect-to <address>` (required on Mainnet): the payment must go to that
    address (its Orchard receiver, decrypted from the transaction); `--expect-change` compares
    Orchard receivers the same way. `sign` and `inspect` show an Orchard destination and change
    as the unified address and the decrypted receiver, in groups of 8 characters.
  - Input selection (`create`, `--all` and `--amount`): at most the number of inputs whose
    ZIP-317 fee with the spend's outputs is within the 0.01 ZMR cap: 100 with transparent
    outputs only, 99 with a shielded output. `WalletError::TooManyInputs { max }` names that
    number.
  - `Wallet::change_passphrase`: when the save fails, the error is returned and the open wallet
    keeps the old passphrase, so later saves of the session keep the file under it.
- v4.5, also (2026-11-07, branch change/split-sends-by-size; after wallet 0.4.1):
  **transactions too large for a node.**
  - `WalletError::TooLarge(String)` (`kind` "TooLarge"): the node, or a proxy in front of it,
    refused the request as too large (HTTP 413, an HTML page from nginx or JSON from
    zecnero-gateway). The transaction never reached the node, so `record_broadcast` drops the
    pending send and its inputs are free at once (before, nginx's 413 was `NodeUnreachable` and
    kept the inputs locked until the expiry height).
  - `Wallet::input_cap()` and `Wallet::halve_input_cap() -> Option<usize>`: session-only, the
    inputs of each pool one transaction spends (150 until halved; None once it is 1). Every plan
    (sends, sweeps, shields, moves) takes at most that many; a move also stays within zecnerod's
    largest transaction by `shield::estimated_size` (`shield::MAX_TX_BYTES`, 2,000,000 bytes).
    Callers that get `TooLarge` halve the cap and preview again; the CLI's `send`, `sweep`,
    `shield` and `move-to-orchard` do it, down to one input.
  - `exchange_send` and `exchange_shield` return `TooLarge` too, and the record is rejected
    (`tx_status` "rejected", `error` the 413 message), as for a node's refusal. They halve the
    input cap themselves, as a `serve` caller cannot: the next withdrawal or shield of the
    session spends fewer inputs.
  - `shield::estimated_size(network, target, &Shape) -> Result<u64>`: an upper bound on a v5
    transaction's size, padded as the fee is (an Orchard action is 3,156 bytes with its share of
    the proof).
  - An HTTP 503 whose JSON error message starts with "busy" is `NodeBusy` and is retried, also
    for `sendrawtransaction`: zecnero-gateway answers it before it forwards anything (its caps on
    requests in flight, or a full queue for the node).
- v4.5, also (2026-11-25, zecnero-multisig), additive:
  - `multisig::fetch_inputs(rpc, network, address, tip, &[(txid, vout)]) -> Result<Vec<Utxo>>`:
    those of the outpoints that are unspent outputs of the address, checked as `fetch_utxos`
    checks them against transactions fetched fresh from the node, fetching only their
    transactions. `create` and `broadcast` check the inputs they spend with it: before, each
    fetched the transaction of every coin at the address (the founder address gains 1,152 a
    day).
- v4.5, also (2026-11-25), behaviour change: `sign_send` loads the Sapling parameters
  (`sapling::load_prover`, which downloads them from the Zecnero mirror when none are found)
  only for a plan with a Sapling spend or output. Orchard and transparent payments, every
  payment on Mainnet, never read or download them. `shield::build` takes the prover as
  `Option<&LocalTxProver>`; None with a Sapling spend or output is `Internal`.
- v4.5, also (2026-11-25), behaviour change: `params::check_linked_constants` refuses a build
  whose vendored schedule does not start Mainnet under NU2 (0x03524D5A, Zecnero spec §6,
  2026.1.2). Before, it also took NU1's 0x02524D5A (v4.4), so a build against an older
  zecnerod tree (founder/gate-v1, the 0.3.2 kit's) ran and signed Mainnet spends for NU1.
