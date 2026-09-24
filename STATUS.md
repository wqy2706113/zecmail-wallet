# zecnero-wallet status

## Estimate (2026-09-24, start)
- API.md for the GUI: done (v1).
- Library core (keys, encrypted file, RPC, coin selection, v5 signing): ~2.5 h
- CLI: ~1 h
- Regtest end-to-end test + Linux/Windows builds: ~1.5 h
- Total ~5 h of agent time, assuming the vendored zcash_protocol patch builds cleanly.

## Progress
- [x] API.md v1
- [ ] library
- [ ] CLI
- [ ] unit tests
- [ ] regtest e2e
- [ ] Linux release build
- [ ] Windows build

## Key finding (read this)
Zecnero keeps Zcash's §7.1.2 rule (spec §"Coinbase Transactions": "Other rules on
spending coinbase outputs are as in §7.1.2"; zecnerod
`zebra-chain/src/transaction.rs` `coinbase_spend_restriction` returns
`DisallowCoinbaseSpend` unless the tx has no transparent outputs or the network
is Regtest with `should_allow_unshielded_coinbase_spends`). So **mined coinbase
coins on Testnet/Mainnet cannot be spent by a transparent-only wallet.** The
wallet reports them as `coinbase_shield_only` and never selects them outside Regtest.
