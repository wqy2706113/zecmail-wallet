# zecnero-wallet

Command-line wallet and Rust library for Zecnero (ZMR). It holds your keys, scans for your coins and signs on your computer, and reaches the network through the public node, your own zecnerod, or a node URL you choose.

Every Zecnero payment is shielded. Transparent outputs exist only in mining rewards, which must be shielded before they can be spent. Mainnet enforces this from block 1. The testnet enforces it from its network upgrade (NU1). Mainnet is also Orchard only: no Mainnet transaction can pay a Sapling address, so payments go to unified addresses (`nu1…`) with an Orchard receiver. The testnet becomes Orchard only at its network upgrade NU2: from then no transaction can spend or pay Sapling, so move any Sapling balance to Orchard before NU2 with `move-to-orchard`.

[![License: MIT OR Apache-2.0](docs/badges/license.svg)](#license)
[![Release 0.4.2](docs/badges/release.svg)](https://zecnero.org/wallets)
[![Status: testnet beta](docs/badges/testnet-beta.svg)](#status)

Each command is followed by what it printed.

```sh
zecnero-wallet --network regtest status
```

```text
Wallet passphrase:
Node: your node at http://127.0.0.1:38752
{
  "reachable": true,
  "chain": "test",
  "network_matches": true,
  "blocks": 105,
  "best_block_hash": "82b235f53e472432d1e4aaf2cd525dcf94470c93c7cb36c8dd6e59a62b783756",
  "verification_progress": 1.0,
  "peers": 0,
  "synced": true,
  "error": null,
  "mode": "OwnNode",
  "health": null,
  "rate_limited": false
}
Wallet: scanned to 105, transparent as of 105 (birthday 106)
```

```sh
zecnero-wallet --network regtest balance
```

```text
Wallet passphrase:
Height:            112
Spendable:         0.00000000 ZMR
Immature coinbase: 6.25000000 ZMR (needs 100 confirmations; the first can be shielded in block 212)
Mined, must be shielded: 68.75000000 ZMR  (shield it first: zecnero-wallet shield)
Pending change:    0.00000000 ZMR
Shielded (Sapling): 0.00000000 ZMR spendable, 0.00000000 ZMR pending
Shielded (Orchard): 0.00000000 ZMR spendable, 0.00000000 ZMR pending
Total:             75.00000000 ZMR
```

```sh
zecnero-wallet --network regtest receive
```

```text
Wallet passphrase:
Transparent mining address, COINBASE ONLY: for block rewards from your miner or a pool. Nothing else can pay it. Payers use your unified address (unified-address). Shield mined coins into Orchard with `shield`.
nm9VmBRktiv9tomS59mQURvdbLrpanG7bYF
```

```sh
zecnero-wallet --network regtest unified-address
```

```text
Wallet passphrase:
nuregtest12xpp7d8kkghy9zdl5mw90c83y4g9c3cw0x7fgjcujnw5c7ypp3flfcvysc4h8mglf6zv5ud2q2ffzw092lykae4uf9nw50ypxpufsqp423pvuplvj0evgdkysqsggqvza35xnc5cfxt8wxjuleqwns35g6n90qq7wuxemx2qgu0wvswl
```

```sh
zecnero-wallet --network regtest shield
```

```text
Wallet passphrase:
  Shield mined/transparent coins into this wallet's Orchard address
  To:          nuregtest1kqqh4nzn9mjdkuu6xzhwlvrvn67jeku7lp4dx6qvfj9pjwqrd7q2k82kgal8tx8sw7yvsgsaswue20v4s6sueuyr6h5tsne99v2qvgq3
  Amount:      68.74935000 ZMR
  Fee:         0.00065000 ZMR (ZIP-317)
  Change:      none
  Inputs:      11 transparent, 0 shielded notes (0 Orchard) (68.75000000 ZMR)
  Total spent: 68.75000000 ZMR
Send? Type 'yes' to confirm: yes
Shielding sent. txid 5fce6562e93412480ceb692433abbe9bf797ba1998f36b8da842ec2c3c694b0a
Still immature: 6.25000000 ZMR of mined coins; shield again from block 212.
```

```sh
zecnero-wallet --network regtest send nuregtest1sxdwcgws9deazzpfh4mc0ez3mqvq4p2s2fa7svfvarsulwpvckglyhzr62fa8t7q84us98ugcmz6666ddp3jfcqkptvmmf4nnlpaylwse5nqqpp8z4q8stshzsasf3k7lmff09589y7fyy0ln68ptgqqhhpwzr7mryec3x0luu96ktpq 1.5 --from-shielded --memo 'Thanks for the coffee'
```

```text
Wallet passphrase:
  Send from shielded (Orchard) funds
  To:          nuregtest1sxdwcgws9deazzpfh4mc0ez3mqvq4p2s2fa7svfvarsulwpvckglyhzr62fa8t7q84us98ugcmz6666ddp3jfcqkptvmmf4nnlpaylwse5nqqpp8z4q8stshzsasf3k7lmff09589y7fyy0ln68ptgqqhhpwzr7mryec3x0luu96ktpq
  Memo:        Thanks for the coffee
  Amount:      1.50000000 ZMR
  Fee:         0.00010000 ZMR (ZIP-317)
  Change:      67.24925000 ZMR -> nuregtest1kqqh4nzn…qvgq3 (this wallet)
  Inputs:      0 transparent, 1 shielded notes (1 Orchard) (68.74935000 ZMR)
  Total spent: 1.50010000 ZMR
Send? Type 'yes' to confirm: yes
Sent. txid 213a3e441f187681e17b37dc2579365fcf56d20405143c894883285c73ec8cb6
```

```sh
zecnero-wallet --network regtest history --limit 3
```

```text
Wallet passphrase:
213a3e441f187681e17b37dc2579365fcf56d20405143c894883285c73ec8cb6      114 -1.50010000 ZMR fee 0.00010000 shielded (Orchard) to nuregtest1h597svac…u4ry
5fce6562e93412480ceb692433abbe9bf797ba1998f36b8da842ec2c3c694b0a      113 -0.00065000 ZMR fee 0.00065000 shielded (Orchard)
42639de81d64e19a5d43c83ad8606eb47a53d1d462d459292e05cb03bf6cdf05      112 +6.25000000 ZMR coinbase
```

These were recorded with 0.3.2 on a local Regtest node with NU1 from block 1 (a Regtest node has no peers, so `peers` is 0), which is why the addresses start with `nm` and `nuregtest`. The `status` output is from 0.2.1 as rebuilt on 2026-09-26, on a different Regtest node from the other commands. On Testnet the unified address starts with `nutest` and, before NU2, also has a Sapling receiver; on Mainnet with `nu`, Orchard only. The send pays another wallet's unified address. A block was mined between the shield and the next command, and again after the send. The passphrase was given on standard input, so the prompt and the typed `yes` are shown as a terminal shows them, and two addresses are shortened with `…`; nothing else was changed.

## Status

| | |
|---|---|
| **Works today** | Transparent, Sapling and Orchard from one 24-word seed, and a unified address (`nutest1…`) with Orchard and Sapling receivers and no transparent one. Balances, history, shielding mined coins into Orchard in one step (`shield`), sends to unified and Sapling addresses, memos (up to 512 bytes, shielded recipients only), importing a `zecnero-keygen` key, restore with a birthday height, rescan, and the exchange tooling (viewing keys, watch-only wallets, deposits, withdrawals, `serve`). Mainnet's rules are in: Orchard only (no Sapling addresses, sends or change; unified addresses with an Orchard receiver only; viewing keys with the Orchard part only), coin type 8733. The Testnet's NU2 is in: branch id `0x03524D5A` and the same Orchard-only rules from NU2, with `move-to-orchard` to move a Sapling balance to Orchard before it. New wallets use the public node at node.zecnero.org by default; your own zecnerod or another node URL work too. There is no light server: the wallet downloads whole blocks and finds its notes itself. |
| **Not yet** | Mainnet: not launched. |
| **Network** | Testnet only. Testnet coins have no value. |

## Download

Release pages: [zecnero.org/wallets](https://zecnero.org/wallets). Files for 0.4.2, the recommended release, are at <https://downloads.zecnero.org/wallet-v0.4.2/>:

| File | What |
|---|---|
| `zecnero-wallet-linux-x86_64` | this wallet, Linux x86-64 |
| `zecnero-wallet.exe` | this wallet, Windows x86-64 |
| `SHA256SUMS` | checksums |
| `SHA256SUMS.asc` | signature over `SHA256SUMS` |

The desktop wallet for Windows is [zecnero-wallet-gui](https://gitlab.com/zecnero/zecnero-wallet-gui).

**Coming from 0.4.1.** 0.4.2 brings together 0.4.1 and the wallet fixes made since 0.4.0, with those of a review before the Mainnet release. A send stays pending until its block is 20 blocks deep: if a reorganization removes the block, the wallet broadcasts the send again instead of showing its coins as spendable. The balance counts a pending send's change once. A transaction too large for the node (HTTP 413) frees its coins at once, and `send`, `sweep`, `shield` and `move-to-orchard` try again with fewer coins; `serve` records such a withdrawal as rejected and spends fewer coins on the next one. Amounts above the money supply are refused. `--node own` reads zecnerod's cookie where a new install writes it (`~/.cache/zecnerod/.cookie`) and never a Zcash Zebra node's. Orchard and transparent payments, every Mainnet payment among them, no longer load or download the Sapling parameters. A build that would sign Mainnet under any branch but NU2's (`0x03524D5A`) refuses to run. In `zecnero-multisig`, `create` and `broadcast` fetch only the transactions of the coins they spend. Files for 0.4.1 stay at <https://downloads.zecnero.org/wallet-v0.4.1/>.

**Coming from 0.4.0.** 0.4.2 also has 0.4.1's changes: `zecnero-multisig`, the founder multisig tool, which is not in these files, can pay an Orchard unified address, with Orchard change, and `create` takes no more coins than the 0.01 ZMR fee cap pays for (99 to a shielded address). In the library, a passphrase change that fails to save keeps the old passphrase. Files for 0.4.0 stay at <https://downloads.zecnero.org/wallet-v0.4.0/>.

**Coming from 0.3.2.** 0.4.2, like 0.4.0, replaces 0.3.2 as the recommended release, for the Testnet's network upgrade NU2. NU2 changes the consensus branch id to `0x03524D5A` and makes the Testnet Orchard only: from NU2 no transaction can spend or pay Sapling. Wallets older than 0.4.0 stop sending at NU2. Before NU2, run `zecnero-wallet move-to-orchard` to move any Sapling balance into your Orchard address: Sapling notes left at NU2 can never be spent (`balance` shows them as frozen). 0.4.2 opens 0.3.x wallet files as they are. Files for 0.3.2 stay at <https://downloads.zecnero.org/wallet-v0.3.2/>.

**Coming from 0.2.2.** 0.4.2, like 0.3.2, replaces 0.2.2. It adds Orchard, unified addresses and the exchange tooling, and shields mined coins into Orchard by default. It uses wallet file format 2, which 0.2.2 cannot open. The first time it opens a 0.2.x wallet, it copies the file unchanged to `<wallet file>.v1.bak` (for example `testnet.wallet.v1.bak`, next to `testnet.wallet`), rewrites the wallet file in format 2 and scans the shielded pools again from the wallet's birthday. It does not replace a `.v1.bak` that already exists. To go back to 0.2.2, close the wallet and copy the `.v1.bak` file over the wallet file. Files for 0.2.2 stay at <https://downloads.zecnero.org/wallet-v0.2.2/>.

Check the signature before you run anything. The release key fingerprint is `FFFC 8AC0 2BF7 B4B4 50B4 3B1F 6532 09A3 44E7 5767`. Compare it by eye with what gpg prints; gpg says "Good signature" for any key you have imported.

Linux:

```sh
curl -fLO https://downloads.zecnero.org/wallet-v0.4.2/zecnero-wallet-linux-x86_64
curl -fLO https://downloads.zecnero.org/wallet-v0.4.2/SHA256SUMS
curl -fLO https://downloads.zecnero.org/wallet-v0.4.2/SHA256SUMS.asc
curl -fsSL https://zecnero.org/zecnero.asc | gpg --import
gpg --fingerprint 653209A344E75767
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
chmod +x zecnero-wallet-linux-x86_64
```

`sha256sum` must print `zecnero-wallet-linux-x86_64: OK`.

Windows (PowerShell, with [Gpg4win](https://www.gpg4win.org/) installed):

```powershell
$base = "https://downloads.zecnero.org/wallet-v0.4.2"
foreach ($f in "zecnero-wallet.exe", "SHA256SUMS", "SHA256SUMS.asc") { curl.exe -fLO "$base/$f" }
curl.exe -fLO https://zecnero.org/zecnero.asc
$gpg = "C:\Program Files\GnuPG\bin\gpg.exe"
& $gpg --import zecnero.asc
& $gpg --fingerprint 653209A344E75767
& $gpg --verify SHA256SUMS.asc SHA256SUMS
$f = "zecnero-wallet.exe"
$expected = (Select-String -Path SHA256SUMS -Pattern " $f$").Line.Split(" ")[0]
if ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -eq $expected) { "OK  $f" } else { "MISMATCH  $f" }
```

If the signature is bad or the hash does not match, delete the file and do not run it.

## Quick start

From nothing to a received Testnet payment. No node is needed: a new wallet uses the public node.

**1. Create a wallet.** It asks for a passphrase twice, then shows the 24 words once. Write them down.

```sh
./zecnero-wallet-linux-x86_64 new
```

On Windows, run `.\zecnero-wallet.exe new` in PowerShell.

**2. Get an address and check the balance.** `balance` first brings the wallet up to date with the network.

```sh
./zecnero-wallet-linux-x86_64 unified-address
./zecnero-wallet-linux-x86_64 balance
```

`unified-address` prints the address to give payers (`nutest1…`): an Orchard receiver and a Sapling one. `z-address` prints a Sapling-only address (`ntestsapling1…`) for payers whose wallet has no unified support; Mainnet has none. `receive` prints your transparent mining address (`nm…`, `N1…` on Mainnet): it is for block rewards only, nothing else can pay it. A new wallet shows `Total: 0.00000000 ZMR`.

**3. Receive coins.** Paste your address into the faucet at [faucet.zecnero.org](https://faucet.zecnero.org) (it asks you to pass a captcha first; it pays Sapling addresses until it is updated for unified ones), mine some with the [mining guide](https://zecnero.org/mine) and shield the rewards with `shield`, or ask someone on Testnet to send you some. Once the payment has one confirmation, `balance` shows it under `Shielded (Orchard)` or `Shielded (Sapling)`, and `history` shows the transaction and its memo.

`status` shows the node, its peers, and how far the wallet has scanned. Sending waits until the wallet has scanned up to the node's tip.

### Which node, and what it can see

`--node public` (the default for a new Testnet wallet), `--node own` (zecnerod on this computer, with its cookie; `--rpc-url` and `--cookie` imply it) or `--node custom --node-url https://...` (http only for 127.0.0.1). The choice is saved in the wallet file; an existing wallet keeps its node until you pass one of these flags.

A node you do not run can see your IP address; every transaction you send, and when; and your transparent addresses with their balances and history, because the wallet looks up their coins by address, so the node can tell that they belong together. It also sees which blocks the wallet downloads, which shows roughly when the wallet was created. It cannot see your keys or recovery phrase, which shielded addresses and notes are yours, your shielded balance, or the amounts and memos of shielded transactions, which stay encrypted: the wallet downloads every block and finds its notes itself. The public node is run by the Zecnero project behind Cloudflare. For full privacy, run your own node.

### What the wallet trusts its node for

The wallet believes its node about the chain. It checks that the node is on the wallet's network with the same network upgrades (NU1 and NU2 heights, branch id) and that the blocks it downloads link up, but it does not check proof of work or the consensus rules. So the node decides:

- **Chain data**: which blocks make up the chain, the tip height, and so how many confirmations a payment has.
- **Balances**: your transparent coins are what the node lists for your addresses, and your shielded balance is what the wallet finds in the blocks the node sends.
- **Fees**: the wallet works out the ZIP-317 fee itself and refuses one above 0.01 ZMR, so the node does not set it. The fee `history` shows for a transaction is worked out from what the node returns.
- **Broadcast**: a transaction you send reaches the network only through the node.

What this means for you: a node that lies can show a payment that is not on the real chain, hide one that is, show the wrong balance or number of confirmations, or keep your transactions off the network. A send it holds back stays pending until it expires, at most 40 blocks (about 50 minutes) after it was built, and then its coins can be spent again. It cannot spend your coins or learn your keys, and it cannot change who you pay, how much, or the fee, because the wallet builds and signs every transaction itself. Only a node you run yourself needs no trust: with the public node you trust the Zecnero project and Cloudflare, and with a custom node whoever runs it. Before you treat a large payment as received, check it on your own node.

### Your own node

You need a Testnet zecnerod with RPC on. Download and verify `zecnerod` as in steps 02 and 03 of the [mining guide](https://zecnero.org/mine). Then give it a config with RPC on loopback and start it:

```sh
mkdir -p ~/.config/zecnero
cat > ~/.config/zecnero/zecnerod.toml <<'EOF'
[network]
network = "Testnet"
initial_testnet_peers = ["seed1.zecnero.org:18733", "seed2.zecnero.org:18733", "172.93.167.19:18733", "81.92.192.104:18733"]

[rpc]
listen_addr = "127.0.0.1:18732"
EOF
./zecnerod --config ~/.config/zecnero/zecnerod.toml start
```

If you already run a node from the mining guide, add the `[rpc]` section to its config instead: without it the node opens no RPC port and the wallet cannot reach it. The node writes its cookie to `~/.cache/zecnerod/.cookie` (`~/.cache/zebra/.cookie` when an older install created that folder and `~/.cache/zecnerod` does not exist), which is where the wallet looks by default. Then create the wallet with `new --node own`, or switch an existing one with `--node own balance`.

`status` shows `synced: true` when the node reports a tip and has at least one connected peer. It never uses the node's `verificationprogress`, which is estimated from the clock and the 75-second block target and stays below 1.0 whenever blocks come slower than that.

On Windows, the node runs in WSL2 and `zecnero-wallet.exe` runs in PowerShell. Pass the cookie through the WSL share once; it is saved in the wallet file:

```powershell
.\zecnero-wallet.exe --cookie \\wsl.localhost\Ubuntu-22.04\home\you\.cache\zecnerod\.cookie new
```

Replace `Ubuntu-22.04` with your distro name (`wsl -l`) and `you` with your WSL user name.

### Commands

`zecnero-wallet --help` lists them. All take `--network` (`testnet` is the default), `--wallet`, `--node`, `--node-url`, `--rpc-url`, `--cookie` and `--no-cookie`.

| Command | What it does |
|---|---|
| `new` | Create a wallet and show its 24-word seed once |
| `restore [--birthday H]` | Restore from a seed phrase; the shielded scan starts at height H (default 1) |
| `import [--label L]` | Import a WIF key printed by `zecnero-keygen` |
| `addresses` | List transparent addresses with their derivation paths |
| `receive [--new]` (`mining-address`) | Transparent mining address, coinbase only: for block rewards from your miner or a pool |
| `z-address [--new]` | Sapling receive address; `--new` gives a fresh diversified one. Testnet before NU2 only |
| `unified-address [--new]` (`ua`) | Unified address, the one to give payers: Orchard (and Sapling on the Testnet before NU2) receivers, no transparent one |
| `balance` | Spendable, immature, must-be-shielded, pending and shielded amounts |
| `history [--limit N]` | Recent transactions and memos (default 20) |
| `send ADDRESS AMOUNT [--memo M] [--from-shielded] [--yes]` | Send; shows a preview and asks for `yes` unless `--yes` |
| `sweep ADDRESS [--from A] [--yes]` | Send all spendable transparent funds |
| `shield [--from A] [--pool orchard\|sapling] [--yes]` | Move mature mined coins and other transparent coins into your Orchard address in one step (`--pool sapling` on the Testnet before NU2 only). Coins still immature are named with the block they can be shielded in |
| `move-to-orchard [--yes]` | Move every Sapling note into your Orchard address (up to 150 notes per transaction, repeated until none is left). On the Testnet Sapling notes can be spent only before NU2: a Sapling balance not moved by then can never be spent |
| `rescan [--birthday H]` | Drop the shielded scan state and scan again |
| `status` | Node status as JSON, and how far the wallet has scanned |
| `sync` | Bring the wallet up to date now (other commands do this when they need it) |
| `viewing-key [--incoming] [--sapling] [--json]` | Print the wallet's viewing keys (unified full `nuview1…`, incoming `nuivk1…`, Sapling `nxviews1…` / `nivks1…`), after a warning about what each reveals. On Mainnet the unified keys carry the Orchard part only and there are no Sapling forms |
| `import-viewing-key --birthday H` | Create a **watch-only** wallet from a viewing key: it scans, shows deposits and balances, and never spends |
| `deposit-address [--kind sapling\|unified] [--label L]`, `deposit-addresses` | Exchanges: hand out a deposit address and list the address book |
| `deposits [--cursor C] [--minconf N]`, `received ADDRESS` | Exchanges: deposits after a cursor, per-address receive history (`--json` everywhere) |
| `serve [--listen A] [--token-file F]` | Exchanges and pools: a local JSON-RPC server (bearer token) for deposits, balances, withdrawals and shielding mined coins |

Mined coins must be shielded before they can be spent. That is the Mainnet rule, and the Testnet's since its network upgrade (NU1). Before NU1, `--testnet-allow-unshielded-coinbase` lifted it for one command on the Testnet. On Regtest, `--regtest-orchard-only` gives a wallet Mainnet's Orchard-only rule at every height; a Regtest node with NU2 is Orchard only from its NU2 height, which the wallet reads from the node.

Exchanges and custodians: see [docs/exchange-integration.md](docs/exchange-integration.md) (watch-only deposit service, attribution, reorg-safe polling, withdrawals, confirmations).

For scripts, the passphrase, seed phrase, WIF key and viewing key can come from `ZWALLET_PASSPHRASE`, `ZWALLET_SEED`, `ZWALLET_WIF` and `ZWALLET_VIEWING_KEY`, or from stdin when it is not a terminal. Environment variables can be read by other processes of the same user, so prefer the prompt.

## Build from source

Tested on Ubuntu 22.04 (WSL2) with rustc and cargo 1.98.1, and the build also passes with 1.91.0. `Cargo.toml` declares `rust-version = "1.85"`; there is no `rust-toolchain` file. The build takes zecnerod's vendored `zcash_protocol` by path, so clone zecnerod next to this repository.

Linux:

```sh
sudo apt install build-essential git
mkdir zecnero && cd zecnero
git clone https://gitlab.com/zecnero/zecnerod.git
git clone https://gitlab.com/zecnero/zecnero-wallet.git
cd zecnero-wallet
cargo build --release --locked
./target/release/zecnero-wallet --version
```

Install Rust from [rustup.rs](https://rustup.rs) first if you do not have it.

Windows: the release `.exe` is cross-compiled from Linux with MinGW. A native MSVC build has not been tested.

```sh
sudo apt install gcc-mingw-w64-x86-64
rustup target add x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-pc-windows-gnu --bin zecnero-wallet
```

The binary is `target/x86_64-pc-windows-gnu/release/zecnero-wallet.exe`.

Tests:

```sh
cargo test
```

The Regtest end-to-end tests start their own zecnerod and are ignored by default. [STATUS.md](STATUS.md) has the exact commands and the last results. The library API is in [API.md](API.md).

If the build links upstream Zcash's `zcash_protocol` instead of the vendored one, the wallet notices at startup (wrong branch ID or address prefixes) and refuses to run.

## How it works

This is a full-node wallet: there is no light server. Everything comes from a zecnerod over JSON-RPC: the public node (`https://node.zecnero.org`, a gateway that answers only the nine calls this wallet makes, with no credentials sent), your own node (loopback only, with the node's cookie file for auth), or a custom URL (`https://`, or `http://` on loopback). The wallet downloads every block from its birthday on, trial-decrypts the Sapling outputs itself, and asks the node about transparent coins by address. Keys and signing never leave your computer.

| | Testnet | Regtest | Mainnet |
|---|---|---|---|
| Default node for a new wallet | public node | your own node | your own node |
| Own node RPC URL | `http://127.0.0.1:18732` | `http://127.0.0.1:18732` | `http://127.0.0.1:8732` |

The default cookie path is zecnerod's default: `~/.cache/zecnerod/.cookie` on Linux, `%LOCALAPPDATA%\zecnerod\.cookie` on Windows, or the same file in a `zebra` folder there when an older install created that folder and the `zecnerod` one does not exist. `--node`, `--node-url`, `--rpc-url` and `--cookie` are saved in the wallet file when you pass them. Wallet files from before the node setting existed keep using your own node.

Sending waits until the wallet has scanned exactly to the node's tip, its transparent balance is from that tip, and the node has peers. It never goes by the node's time-based `verificationprogress`.

Keys come from one BIP-39 seed of 24 words:

- Transparent: BIP-44 `m/44'/coin'/0'/change/index`.
- Sapling: ZIP-32 `m_Sapling/32'/coin'/0'`.
- Orchard: ZIP-32 `m_Orchard/32'/coin'/0'`.
- `coin` is 1 on Testnet and Regtest, and 8733 (the SLIP-44 coin type) on Mainnet.

Transactions are v5, signed for the consensus branch id of the block they will be mined in (it changes at network upgrades: on the Testnet `0x01524D5A` before NU1, `0x02524D5A` from NU1 and `0x03524D5A` from NU2; on Mainnet one id from height 1, `0x02524D5A` (NU1) or `0x03524D5A` (NU2), as the node release sets it), with ZIP-317 fees. Shielded sends need the Sapling parameters (about 51 MB). The wallet looks for them in `~/.zcash-params` (Linux) or `%APPDATA%\ZcashParams` (Windows), then in `<data dir>/zecnero-wallet/params`, then beside the executable. If they are missing it downloads `sapling-spend.params` and `sapling-output.params` from <https://downloads.zecnero.org/> into `<data dir>/zecnero-wallet/params`, and uses them only if their BLAKE2b-512 hashes match the ones pinned in `zcash_proofs` 0.30.

Wallet files live in the data directory, one per network (`testnet.wallet`, `regtest.wallet`, `mainnet.wallet`), with a `.lock` file next to each:

| OS | Default wallet file |
|---|---|
| Linux | `~/.local/share/zecnero-wallet/testnet.wallet` (or `$XDG_DATA_HOME/zecnero-wallet/`) |
| Windows | `%APPDATA%\zecnero-wallet\testnet.wallet` |
| macOS (source builds only, untested) | `~/Library/Application Support/zecnero-wallet/testnet.wallet` |

The desktop wallet uses the same file, so the CLI and the GUI see the same wallet. Only one program can have a wallet open at a time.

## Security

- **Where keys are stored.** The seed phrase, imported keys and wallet state are kept in the wallet file, encrypted. The wallet talks to the node you chose (the public node, your own, or a custom URL) and, once, to downloads.zecnero.org for the Sapling parameters. Private keys never leave your machine; see "Which node, and what it can see" for what a node learns.
- **Trust in the node.** The wallet takes the chain, your transparent coins and the number of confirmations from its node, and does not check proof of work. Use your own node for payments that matter; see "What the wallet trusts its node for".
- **Encryption.** Your passphrase goes through Argon2id (64 MiB memory, 3 passes, 1 lane, 16-byte random salt) to a 256-bit key. The wallet data is sealed with XChaCha20-Poly1305 under a random 24-byte nonce. The file header (format, version, network, KDF parameters, nonce) is authenticated as associated data, so it cannot be changed without the file failing to open. Every save draws a fresh salt and nonce and writes atomically (temp file, fsync, rename). On Linux the file is created with mode 0600.
- **Backup.** The 24 words are the backup. `new` shows them once; write them down offline. Anyone with the words can spend your coins. Keys imported with `import` are not derived from the seed, so keep your `zecnero-keygen` output as well.
- **Restore.** `restore` reads the words from the terminal and asks for a new passphrase. Pass `--birthday` with a height from before the wallet's first transaction to make the shielded scan faster; the default of 1 scans the whole chain.
- **Limits.** Secrets are zeroized in the wallet's own structures, but some libraries make copies that are not. The file lock stops two programs opening the same file; it does not stop you copying the file and opening both copies.

Report vulnerabilities to **security@zecnero.org**, not in a public issue. You can encrypt the report to the release key (`653209A344E75767`, published at <https://zecnero.org/zecnero.asc>). See [CONTRIBUTING.md](CONTRIBUTING.md).

## Related repositories

- [zecnerod](https://gitlab.com/zecnero/zecnerod): the full node this wallet talks to
- [zecnero-wallet-gui](https://gitlab.com/zecnero/zecnero-wallet-gui): the Windows desktop wallet, built on this library
- [xmrig-zecnero](https://gitlab.com/zecnero/xmrig-zecnero): the CPU miner
- [zecnero-bridge](https://gitlab.com/zecnero/zecnero-bridge): connects the node to the miner
- [zecnero-explorer](https://gitlab.com/zecnero/zecnero-explorer): the block explorer at [explorer.zecnero.org](https://explorer.zecnero.org)

## License

`Cargo.toml` declares the license as `MIT OR Apache-2.0`, at your option, the same as zecnerod. The texts are in [`LICENSE-APACHE`](LICENSE-APACHE) and [`LICENSE-MIT`](LICENSE-MIT).
