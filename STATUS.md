# zecnero-wallet status

## Estimate
Given at start (2026-09-24): ~5 h agent time. Actual: done in one session, same day.

## Progress
- [x] API.md v1 (early deliverable for the Tauri GUI), now v1.1 (additive only)
- [x] Library: BIP-39 24 words, BIP-44 m/44'/1'/0'/{0,1}/i, WIF import (zecnero-keygen format),
      Argon2id + XChaCha20-Poly1305 wallet file with atomic writes, loopback-only RPC with
      cookie auth, ZIP-317 fees, fee cap, v5 signing under branch 0x01524D5A
- [x] CLI: new, restore, import, addresses, balance, history, receive, send, sweep, status
- [x] Unit tests (17)
- [x] Regtest end-to-end test against a real zecnerod: mine, mature, send, confirm, sweep,
      restore, imported-key spend
- [x] Linux release build
- [x] Windows build (x86_64-pc-windows-gnu, mingw cross). The .exe was run natively on this
      Windows host against the WSL regtest node and read a Linux-written wallet file.

## Exact commands
```sh
cd ~/zecnero/zecnero-wallet
cargo test                                   # 17 unit tests; e2e is #[ignore]d
cargo clippy --all-targets
# End-to-end (starts its own ephemeral Regtest zecnerod on random 127.0.0.1 ports, no peers):
ZECNEROD_BIN=../zecnerod/target/release/zecnerod \
  cargo test --release --test regtest_e2e -- --ignored --nocapture
cargo build --release                        # target/release/zecnero-wallet
cargo build --release --target x86_64-pc-windows-gnu --bin zecnero-wallet
```
Last results (2026-09-24): unit `17 passed; 0 failed`; e2e `1 passed; 0 failed` (67 s);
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

## Key finding: mined coins cannot be spent by this wallet on Testnet
Zecnero keeps Zcash §7.1.2 (spec "Coinbase Transactions": "Other rules on spending coinbase
outputs are as in §7.1.2"). zecnerod `zebra-chain/src/transaction.rs`
`coinbase_spend_restriction` returns `DisallowCoinbaseSpend` for any tx with transparent
outputs unless the network is Regtest with `should_allow_unshielded_coinbase_spends`. So
coinbase paid to nmNLhptc… (or any miner address) can only be spent into a shielded output.
The wallet shows it as `coinbase_shield_only` and never selects it. Miners need a shielding
wallet (or a consensus decision) before they can move mined coins.

## Open risks
- Two processes (GUI and CLI) writing the same wallet file at once can lose one side's
  update. Worst case is a reused change address or a pending lock lost; the node then
  rejects the double spend. No coin loss, but add a lock file before the GUI ships.
- Zeroize is best effort. Seed and keys are zeroized in our structs, but serde_json and
  secp256k1 make intermediate copies.
- History and address discovery use one RPC per address/tx. Fine on Testnet, slow for
  wallets with thousands of coinbase outputs.
- Testnet vs Regtest are told apart by the Regtest genesis hash, since zecnerod reports
  chain "test" for both.
