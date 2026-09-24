# zecnero-wallet status

## Estimate
Given at start (2026-09-24): ~5 h agent time. Actual: done in one session, same day.

## Progress
- [x] API.md v1 (early deliverable for the Tauri GUI), now v1.1 (additive only)
- [x] Library: BIP-39 24 words, BIP-44 m/44'/1'/0'/{0,1}/i, WIF import (zecnero-keygen format),
      Argon2id + XChaCha20-Poly1305 wallet file with atomic writes, loopback-only RPC with
      cookie auth, ZIP-317 fees, fee cap, v5 signing under branch 0x01524D5A
- [x] CLI: new, restore, import, addresses, balance, history, receive, send, sweep, status
- [x] Unit tests (19) + cross-process lock test
- [x] Testnet coinbase spendable per zecnerod 19a186671 (genesis-keyed, see below)
- [x] Exclusive wallet-file lock
- [x] Regtest end-to-end test against a real zecnerod: mine, mature, send, confirm, sweep,
      restore, imported-key spend
- [x] Linux release build
- [x] Windows build (x86_64-pc-windows-gnu, mingw cross). The .exe was run natively on this
      Windows host against the WSL regtest node and read a Linux-written wallet file.

## Exact commands
```sh
cd ~/zecnero/zecnero-wallet
cargo test                                   # 19 unit + 1 lock test; e2e is #[ignore]d
cargo clippy --all-targets
# Testnet policy against a running non-mining Testnet node:
ZWALLET_TESTNET_RPC=http://127.0.0.1:PORT ZWALLET_TESTNET_COOKIE=/path/.cookie \
  cargo test --release --test testnet_policy -- --ignored --nocapture
# End-to-end (starts its own ephemeral Regtest zecnerod on random 127.0.0.1 ports, no peers):
ZECNEROD_BIN=../zecnerod/target/release/zecnerod \
  cargo test --release --test regtest_e2e -- --ignored --nocapture
cargo build --release                        # target/release/zecnero-wallet
cargo build --release --target x86_64-pc-windows-gnu --bin zecnero-wallet
```
Last results (2026-09-24, after the coinbase/lock change): unit `19 passed; 0 failed`, lock
`1 passed`, e2e `1 passed; 0 failed` (24 s), clippy clean;
both builds OK. target/ is ~1 GB.

## CLI on Cole's Testnet node
Its cookie is not in zecnerod's default place, so pass it once (it is saved in the wallet):
```sh
zecnero-wallet --network testnet --rpc-url http://127.0.0.1:18732 \
  --cookie ~/.local/share/zecnero/.cookie new
```

## Consensus values (checked against zecnerod source)
- Branch ID 0x01524D5A: `zecnerod/vendor/zcash_protocol/src/consensus.rs` (BranchId::Nu6),
  `zebra-chain/src/parameters/network_upgrade.rs`. Regtest node reports
  `consensus.nextblock = "01524d5a"`; the wallet refuses a node that reports anything else.
- Prefixes: `vendor/zcash_protocol/src/constants/{mainnet,testnet,regtest}.rs`:
  N1 0x0BD3 / N3 0x0BD8 / nm 0x19C4 / n2 0x1959; WIF 0x80 / 0xEF.
- Coin type: Testnet/Regtest 1. Mainnet is still Zcash's 133 with
  `TODO(zecnero): decide the SLIP-44 coin type`, so the wallet refuses Mainnet.
- The vendored crate goes in through `[patch.crates-io]`. zcash_primitives is pinned
  `=0.30.0` and orchard `=0.15.3`: with 0.30.1 cargo quietly resolved upstream
  zcash_protocol 0.10.6 and dropped the patch, which would have signed under Zcash's branch.
  `params::check_linked_constants()` runs on every create/open and refuses to work if that
  happens again.

## Coinbase spending (updated after zecnerod 19a186671)
Zecnero keeps Zcash §7.1.2 on Mainnet: transparent coinbase can only be spent into a
shielded output. zecnerod 19a186671 (Agent 1) sets `should_allow_unshielded_coinbase_spends`
to true for the default public Testnet (`zebra-chain/src/parameters/network/testnet.rs`).
zecnerod exposes that setting over no RPC (checked `zebra-rpc/src`), so the wallet
decides from the node's genesis hash, `getblockhash 0`:
- Testnet, genesis == `params::TESTNET_UNSHIELDED_COINBASE_GENESIS`
  (`004aa9ae10c69d42dfba2ecd1485aab0881109c73d49796336a5c976461df0a8`, zecnerod's
  `TESTNET_GENESIS_HASH`): mature coinbase is spendable.
- Any other genesis, or before the first sync: `coinbase_shield_only`, never selected.
- Regtest: follows `set_regtest_coinbase_spendable` (the node's config file value).
- Mainnet: refused entirely for now. When it is added it must stay shield-only.

**Resolved:** the final Testnet genesis is `004aa9ae…1df0a8` at zecnerod launch commit
`33e177fd741bbcb00892118b9bc480b399737d93`. That is the value pinned here. Checked against a
live, non-mining Testnet node (release binary sha256
`5811fe65dd993306fbb441ae6a337737f11e9e3baf0604af0811f36fe2fb681e`): `getblockhash 0`
matches and `transparent_coinbase_spendable() == true` after sync
(`tests/testnet_policy.rs`).

## Wallet file lock
`create`/`restore`/`open` take an exclusive `fs2` lock on `<wallet>.lock` and hold it for the
life of the `Wallet`. A second opener (GUI, CLI, same or another process) gets
`WalletInUse`. Tests: `storage::tests::lock_is_exclusive_and_released_on_drop`,
`wallet::tests::create_open_import_addresses`, `tests/lock.rs` (library holds it, CLI
process is refused, then succeeds after drop).

## Open risks
- The lock is advisory, via flock/LockFileEx. Copying the wallet file elsewhere and opening both
  copies is not prevented.
- Zeroize is best effort. Seed and keys are zeroized in our structs, but serde_json and
  secp256k1 make intermediate copies.
- History and address discovery use one RPC per address/tx. Fine on Testnet, slow for
  wallets with thousands of coinbase outputs.
- Testnet vs Regtest are told apart by the Regtest genesis hash, since zecnerod reports
  chain "test" for both.
