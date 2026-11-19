# Integrating Zecnero (ZMR): a guide for exchanges and custodians

How to take ZMR deposits and pay ZMR withdrawals with `zecnero-wallet` (the exchange tooling,
wallet API v4.2). Spec references are to `zecnero-protocol.tex` by section title and `\label`.

## 1. The one thing that is different: payments are shielded

**A Zecnero transaction that is not a coinbase transaction has no transparent outputs**, on
Mainnet from block 1 (Transaction Encoding and Consensus, `sec:txencoding`; the rule arrives
with the network upgrade NU1, which Mainnet has from genesis). So:

- **Deposits and withdrawals are shielded, and on Mainnet they are Orchard only**: from block
  1 no Mainnet transaction has a Sapling Spend or Output, so every deposit and withdrawal goes
  through a unified address (`nu1…`) with an Orchard receiver. A Sapling address (`ns1…`)
  still parses, and `z_validateaddress` on the node still calls it valid, but no Mainnet
  transaction can pay it: the wallet refuses it (`OrchardOnly`). The Testnet keeps Sapling
  until its network upgrade NU2, and is Orchard only from NU2 as well.
  There is no "Bitcoin-like transparent address" integration.
- A transparent address (`N1…` P2PKH, `N3…` P2SH) can only receive **mined coins**. Nobody
  can send you a transparent deposit, and **a withdrawal to a transparent address is invalid
  by consensus**: the wallet refuses it (`ShieldedOnly`).
- Coinbase outputs must be shielded before they move, after 100 blocks of maturity (Coinbase
  Transactions, `sec:coinbaserules`). A miner deposits the shielded coins, like anyone else.
- Change always goes to a shielded address of the sender.

## 2. Network parameters

(Network Parameters, `sec:networkparams`; Encodings of Addresses and Keys, `sec:addressencodings`.)

| | Mainnet |
|---|---|
| Ticker / unit | ZMR; 1 ZMR = 10^8 zatoshis. Every amount in the API is an integer number of zatoshis |
| P2P / node RPC port | 8733 / 8732 (node RPC is loopback-only by default, cookie auth) |
| Exchange JSON-RPC (this wallet) | 127.0.0.1:8735 by default (Testnet and Regtest 18735) |
| Deposit addresses | unified `nu1…` with an Orchard receiver only (no Sapling, no transparent receiver) |
| Transparent addresses | `N1…`, `N3…`: mining only |
| Viewing keys | unified full `nuview1…` and unified incoming `nuivk1…`, each with the Orchard item only; Mainnet has no Sapling viewing keys, and a Mainnet key's Sapling item, if another tool adds one, is ignored |
| SLIP-44 / ZIP-32 coin type | 8733 (Testnet and Regtest: 1) |
| Block time | 75 s target; ASERT difficulty, half-life 1 h |
| Transactions | version 5 only; ZIP-317 fees |
| Consensus branch id | per height: take it from the node (`getblockchaininfo` `consensus`), never hard-code it. The wallet checks it against the node on every sync |
| Maximum reorganization depth | 20 blocks (`sec:reorglimit`) |
| Coinbase maturity | 100 blocks |

**Never reuse keys between Mainnet and the Testnet**: the encodings differ, but the networks
can share a branch id.

## 3. Architecture

`zecnerod` (a Zebra fork) is a full node with **no wallet**: no `z_sendmany`, no
`z_listreceivedbyaddress`. The wallet is `zecnero-wallet`: it downloads every block from your
own node and trial-decrypts it locally, so the node learns nothing about which notes are yours.
There is no lightwalletd and no zcashd for Zecnero. Run your own `zecnerod` (`--node own`);
the public node is for end users, not for a venue.

The recommended layout separates **seeing** from **spending**:

```
                    customers' wallets
                           |  (shielded payments)
                           v
  +------------------- zecnerod (your node) --------------------+
  |                                                             |
  v                                                             v
deposit service: WATCH-ONLY wallet                 withdrawal service: HOT wallet
(incoming or full viewing key of the               (the seed of the same account;
 deposit account; no spending key)                  small balance; refuses transparent)
  - hands out deposit addresses                      - pays withdrawals (idempotent)
  - attributes and lists deposits                    - consolidates deposits
  zecnero-wallet serve  (127.0.0.1)                  zecnero-wallet serve (127.0.0.1)
        ^                                                    ^
        |  JSON-RPC, bearer token                            |
        +-------------- exchange back end -------------------+

cold reserve: another seed, kept offline; its full viewing key in a second
watch-only wallet shows the reserve balance at any time.
```

- **Deposit account = the hot wallet's account.** Deposits land on addresses of the hot
  wallet's seed, so the hot wallet can spend them without another transaction.
- **The deposit service holds only a viewing key** (`viewing-key --incoming` gives the
  incoming viewing key: it sees every deposit, but not spends, change or withdrawals; the full
  viewing key also sees those). A compromise of the customer-facing deposit service leaks
  privacy, never funds.
- **Exactly one wallet hands out deposit addresses** (the watch-only deposit service).
  Addresses are numbered by a diversifier index; a hot wallet and a watch-only copy of the same
  account each count from their own position, so two issuers would give the same address to
  two customers.
- **The hot wallet** keeps a working balance. Top it up from cold storage by hand (see
  section 9 for what that involves today), and move the excess back.
- **Cold reserve**: a separate seed. Watch it with a watch-only wallet made from its full
  viewing key.

### Setting it up

```sh
# Hot wallet (withdrawal service). Write the 24 words down; they are the only backup.
zecnero-wallet --network mainnet --wallet hot.wallet --node own new
# Its viewing keys. The command warns about what each one reveals.
zecnero-wallet --network mainnet --wallet hot.wallet viewing-key --incoming   # nuivk1...
zecnero-wallet --network mainnet --wallet hot.wallet viewing-key              # nuview1...
zecnero-wallet --network mainnet --wallet hot.wallet viewing-key --json       # every form
# Deposit service: a watch-only wallet from the incoming (or full) viewing key, scanning from
# the hot wallet's creation height. The key is read from ZWALLET_VIEWING_KEY or the terminal.
zecnero-wallet --network mainnet --wallet deposits.wallet --node own import-viewing-key --birthday <height>
# Servers (each keeps its wallet open and synced; token in <wallet>.rpc-token, mode 0600).
zecnero-wallet --network mainnet --wallet deposits.wallet serve
zecnero-wallet --network mainnet --wallet hot.wallet serve --listen 127.0.0.1:8736
```

`ZWALLET_PASSPHRASE` supplies the wallet passphrase to a service (keep it in the service
manager's secret store, not in a unit file).

## 4. Deposits and attribution

**One address per customer.** Give each customer their own deposit address:
`new_deposit_address {"label": "<your customer id>"}`. Every address of the account is
derived from one diversifier index; detection costs the same for one address or a million,
because all of them share one viewing key.

- **Unified** (`kind: "unified"`, the default): on Mainnet an Orchard receiver only, **no
  Sapling and no transparent receiver**. On the Testnet before NU2 it also has a Sapling
  receiver at the same index; a sender's wallet pays the Orchard receiver (or the Sapling one if it has no
  Orchard), and both land on the same index, so on the same customer.
- **Sapling** (`kind: "sapling"`): Testnet before NU2 only (`ntestsapling1…`), for senders
  whose wallet only knows Sapling. Refused on Mainnet and on the Testnet from NU2
  (`OrchardOnly`). Sapling notes left at NU2 can never be spent: move them before it
  (`move-to-orchard`).

A deposit is attributed by decrypting the receiving address's diversifier with the viewing
key: it does not depend on the memo, on the amount or on the sender. Each deposit reports
`address` (what you handed out), `diversifier_index`, `label`, `pool` (`sapling`/`orchard`),
`txid`, `output_index`, `height`, `block_hash`, `confirmations`, `value` (zatoshis), and the
memo (`memo` for text, `memo_hex` for binary).

Your database stays the source of truth for address -> customer: the wallet's labels are a
convenience (and a wallet older than API v4.2 that rewrites the file drops them).

**Memo policy.** Do not attribute by memo. Memos are shown for support (a customer who wrote
an order number), but the address is the key. A single shared address with a memo tag works
technically, but every customer who forgets the tag becomes a support ticket: avoid it.

### Polling: `list_deposits` and its cursor

```json
{"jsonrpc":"2.0","id":1,"method":"list_deposits","params":{"cursor":"<from last time, or omit>","minconf":21,"limit":100}}
```

returns `{deposits, next_cursor, more, horizon_height, scanned_height, minconf, final,
catching_up, reorg?}`. Deposits come in a fixed order, `(height, txid, pool, output index)`,
that depends only on the chain. The cursor names a position in that order and the hash of the
block at that height (`v1:<height>:<hash>[:<txid>:<pool>:<index>]`).

The loop:

1. Call with your stored cursor (none the first time).
2. Credit each deposit **idempotently by `id`** (`<txid>:<pool>:<index>`, stable forever).
3. Store `next_cursor` **in the same database transaction** as the credits.
4. If `more` is true, call again at once; else wait (a block comes every 75 s).

**Guarantees with `minconf >= 21` (the default, `final: true`)**: a listed deposit can never be
reversed, and no deposit can ever appear before your cursor, so you never miss and never
double-count, across server restarts, wallet rescans and reorgs. Why: zecnerod never
disconnects more than 20 blocks, so a block with 21 confirmations is final, and only deposits
with 21 confirmations are listed.

- **Rescans** (`rescan`, or a restored wallet): the wallet scans again from its birthday.
  Until it is past your cursor, `list_deposits` returns nothing new and `catching_up: true`;
  then it continues exactly where you were.
- **Node switched or reorganized below the cursor** (only possible with a smaller `minconf`,
  or after pointing the wallet at another chain): the answer has no deposits and
  `reorg: {cursor_height, rewind_cursor}`. Continue from `rewind_cursor` (20 blocks lower);
  deposits you credited above its height that do not come back were reversed.
- If the wallet's last scanned block is no longer the node's block at that height, the call
  fails with `NotSynced` until the next sync round has followed the node: never a stale
  answer.

`pending_deposits {"minconf": 21}` is a snapshot of deposits that are seen but not yet
creditable ("1 of 21 confirmations" in your UI). They can still disappear in a reorg; never
credit from it. The wallet does not scan the mempool: unconfirmed payments are not shown.

`received_by_address {"address": "..."}` (or `{"index": n}`) gives one address's deposits and
totals, `received` (at least `minconf`) and `pending`.

## 5. Withdrawals

```json
{"jsonrpc":"2.0","id":2,"method":"send","params":{"request_id":"wd-000123",
  "payments":[{"address":"nu1...","amount":150000000,"memo":"thanks"},{"address":"nu1...","amount":2500000}]}}
```

- **Recipients**: on Mainnet, unified addresses (`nu1…`) with an Orchard receiver only. A
  Sapling address and a unified address without an Orchard receiver are refused
  (`OrchardOnly`); a transparent address is refused (`ShieldedOnly`). On the Testnet Sapling
  addresses are paid too, until NU2. Check addresses when the customer enters them: `validate_address`
  says `can_withdraw_to`, and `reason` when it is false.
- **Idempotent by `request_id`**: the transaction is signed and recorded under that id in the
  wallet file before it is broadcast. Repeating the call with the same id never builds a
  second transaction; it returns the record and broadcasts exactly the same transaction again
  while it is unmined. The same id with different payments is refused.
- **Status**: `tx_status {"txid": ...}`: `pending`, `mined` (with `confirmations`, `final`
  from 21), `rejected` (the node refused the first broadcast, or it was too large for the node
  or a proxy in front of it, HTTP 413; nothing left the wallet, and its next withdrawal or
  shield spends fewer inputs until `serve` restarts), or
  `expired` (unmined and its expiry height is final: it can never be mined). Only after
  `rejected` or `expired` is it safe to pay the same withdrawal again, under a new id.
- **Batching**: up to 50 payments per transaction, distinct addresses. Notes of the
  recipient's pool are spent first; change goes to the wallet's own internal address.
- **Expiry**: 40 blocks (50 min) after the build height, and never across a network upgrade.
- **Proving** is local. The builder loads `sapling-spend.params` and `sapling-output.params`
  even for Orchard-only transactions (downloaded once and BLAKE2b-checked); an Orchard
  transaction takes a few seconds to prove.
- **Shielding mined coins** (pools that receive coinbase): `shield {"request_id": ...,
  "max_inputs": 150}` moves mature transparent coins, coinbase included, into the wallet's own
  Orchard address, idempotent by `request_id` like `send` (a request id is either a send's or
  a shield's). Coinbase matures after 100 blocks; immature coins wait for the next call.
- **Send gate**: the hot wallet sends only when it has scanned to the node's tip in the last
  sync round and the node has peers; otherwise `NotSynced`.

## 6. Recommended confirmations

**Credit deposits at 21 confirmations** (about 26 minutes at 75 s blocks). That is the
smallest number that is final under the node's rule: a block with 20 confirmations can still
be disconnected by a reorg of 20 blocks, one with 21 cannot (Maximum Reorganization Depth,
`sec:reorglimit`; zecnerod `MAX_BLOCK_REORG_HEIGHT = 20`). It is also what the cursor's
guarantees need.

What 21 does not cover, and what to do:

- **The rule protects synced, honest nodes.** A node that was offline or eclipsed for more
  than 20 blocks can stay on the wrong chain for good: the parts of a split network do not
  reconverge without operators. Run your own node plus a second one, compare their tips (and
  a block explorer's), and stop crediting when they disagree.
- **A young network has little hashrate.** Hashrate can be rented, and an attacker with most
  of it can still reverse up to 20 blocks and censor. For large deposits wait longer: 60 to
  100 confirmations (75 min to 2 h) in the first months is reasonable. The spec intends a
  finality mechanism that does not depend on hashrate before listings
  (Security Considerations, `sec:security`, "Majority attacks"); until then, value-based thresholds are
  yours to set.
- **Coinbase maturity (100)** applies to mined coins only: they must mature and be shielded
  before they move. A deposit is always a shielded note, so it needs no maturity of its own.
- `confirmations` counts from the wallet's last scanned block, never from a node tip the
  wallet has not scanned.

## 7. What a viewing key reveals

| | full viewing key (`nuview1…`, `nxviews1…`) | incoming viewing key (`nuivk1…`) |
|---|---|---|
| incoming payments: amount, memo, receiving address | yes | yes |
| which address / customer received it | yes | yes |
| outgoing payments: recipient, amount, memo | yes | no |
| spends, change, the balance after spends | yes | no (it reports everything received) |
| the sender of a deposit | no (shielded) | no |
| spend funds | **no** | **no** |

Both cover the past and the future of the account, forever: treat them as secrets.
A full viewing key is the right thing to give an auditor or regulator who must see one
account's complete history; it discloses nothing about other accounts. The transparent
(mining) key is never part of an export.

## 8. Keys, files and the server

- **Seed**: 24 BIP-39 words; Orchard `m_Orchard/32'/8733'/0'` (ZIP-32, account 0; Mainnet has
  no Sapling). The seed is the only backup of the hot wallet.
- **Wallet files** are encrypted (Argon2id, XChaCha20-Poly1305), written atomically, and
  locked while open. A watch-only file holds the viewing key, encrypted the same way, and no
  seed. File format 2: wallets before 0.3.0 cannot open them.
- **The server** listens on 127.0.0.1 unless `--allow-non-loopback` (then put TLS and access
  control in front of it). Every request needs `Authorization: Bearer <token>`; the token file
  is created with 32 random bytes and mode 0600. It does not export keys.
- **Fees**: ZIP-317, 5,000 zatoshis per logical action, at least 10,000; a one-output
  Orchard withdrawal with change costs 10,000 zatoshis; a 50-payment batch about 255,000. The
  wallet caps any fee at 0.01 ZMR.

## 9. Not supported

- **Transparent deposits**: impossible by consensus (outputs only in coinbase). Transparent
  addresses are for mining.
- **Unconfirmed (mempool) deposits**: not shown; the wallet scans blocks only.
- **Offline signing of shielded transactions**: the hot wallet signs on the machine that
  holds its seed. Moving funds out of a cold reserve means bringing that seed online in a
  wallet for the transfer (or keeping the reserve in the founder-style transparent multisig,
  which can only pay into shielded addresses).
- **Several accounts per seed**: account 0 only. Use one seed per role.
- **lightwalletd, zcashd-compatible RPC** (`z_sendmany` etc.): neither exists.
- **Upstream librustzcash**: its `zcash_protocol` does not know Zecnero (prefixes, coin type,
  branch ids) and builds invalid transactions. Integrations in Rust use this wallet's library
  or zecnerod's vendored `zcash_protocol`.

## 10. Checklist

- [ ] zecnerod Mainnet release, synced, RPC on loopback; a second node to compare tips
- [ ] Hot wallet (seed backed up offline) and a watch-only deposit service from its viewing key
- [ ] One issuer of deposit addresses; one unified address (Orchard) per customer; your DB maps them
- [ ] Credit at 21+ confirmations (more for large amounts), idempotently by deposit `id`,
      storing `next_cursor` with the credits
- [ ] Withdrawal addresses checked with `validate_address`; transparent and Sapling refused on Mainnet
- [ ] Every withdrawal has a unique `request_id`; re-pay only after `rejected` or `expired`
- [ ] Alerts: node tip stale or diverging, `NotSynced` for long, the server's `last_error`
- [ ] Security issues: security@zecnero.org
