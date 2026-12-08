//! zecnero-wallet CLI: a Zecnero wallet (transparent, Sapling and Orchard) that talks to the public
//! node, your own zecnerod, or a node at a URL you choose. Keys, scanning and signing stay
//! on this computer in every case.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use zecnero_wallet::{
    default_wallet_path, format_zmr, parse_zmr, Network, NodeMode, RpcConfig, SendPreview, SentTransaction, Wallet,
    WalletError,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "zecnero-wallet",
    version,
    about = "Zecnero wallet: transparent, Sapling and Orchard, using the public node, your own zecnerod or a node URL",
    after_help = PRIVACY
)]
struct Cli {
    /// testnet, regtest or mainnet.
    #[arg(long, global = true, default_value = "testnet")]
    network: String,
    /// Wallet file (default: <data dir>/zecnero-wallet/<network>.wallet).
    #[arg(long, global = true)]
    wallet: Option<PathBuf>,
    /// How to reach a node: public (the default for new Testnet wallets), own (zecnerod on
    /// this computer, with its cookie) or custom (--node-url). Saved into the wallet.
    #[arg(long, global = true)]
    node: Option<String>,
    /// Node URL for --node custom: https://..., or http:// on 127.0.0.1 only.
    #[arg(long, global = true)]
    node_url: Option<String>,
    /// Your own zecnerod's RPC URL (loopback only); implies --node own. Saved into the wallet.
    #[arg(long, global = true)]
    rpc_url: Option<String>,
    /// Path to your own zecnerod's .cookie file; implies --node own. Saved into the wallet.
    #[arg(long, global = true)]
    cookie: Option<PathBuf>,
    /// Disable cookie auth (node has enable_cookie_auth = false).
    #[arg(long, global = true)]
    no_cookie: bool,
    /// Allow spending mature coinbase into transparent outputs for this command only.
    /// Only Zecnero Testnet before its network upgrade (NU1), and a Regtest node configured
    /// for it, accept this. Mainnet consensus requires mined coins to be shielded first, so
    /// this is refused there; the Testnet requires the same from NU1 on.
    #[arg(long, global = true)]
    testnet_allow_unshielded_coinbase: bool,
    /// Regtest only: refuse transparent recipients, for a node run with
    /// `transparent_outputs_only_in_coinbase = true`. Mainnet and the Testnet follow their
    /// own rule (Testnet: from its network upgrade).
    #[arg(long, global = true)]
    regtest_shielded_only: bool,
    /// Regtest only: behave as on Mainnet, which is Orchard only at every height: no Sapling
    /// payments, shields or change, and unified addresses with an Orchard receiver only. A
    /// Regtest node with NU2 is Orchard only from its NU2 height, which the wallet reads from
    /// the node without this.
    #[arg(long, global = true)]
    regtest_orchard_only: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new wallet and show its 24-word seed once.
    New,
    /// Restore a wallet from a seed phrase (read from the terminal or stdin).
    Restore {
        /// Height to start the shielded scan from (default 1, a full scan).
        #[arg(long, default_value_t = 1)]
        birthday: u32,
    },
    /// Import a WIF private key as printed by zecnero-keygen (read from the terminal or stdin).
    Import {
        #[arg(long)]
        label: Option<String>,
    },
    /// Sign a message (read from stdin) with a WIF private key, Bitcoin signmessage style with
    /// the "Zecnero Signed Message:" prefix. Needs no wallet file. The key is read from
    /// ZWALLET_WIF or the terminal and is never printed. Prints {"address", "signature"}.
    SignMessage,
    /// List wallet addresses.
    Addresses,
    /// Show balance (spendable, immature coinbase, shield-only coinbase, pending).
    Balance,
    /// Show recent transactions.
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show the transparent mining address (first unused; N1... on Mainnet, nm... on the
    /// Testnet). COINBASE ONLY: miners and pools pay block rewards to it, nothing else can (on
    /// Mainnet, and on the Testnet from its network upgrade NU1). Give payers your unified
    /// address (unified-address). Shield mined coins into Orchard with `shield`. --new always
    /// derives a fresh one. The address alone goes to standard output.
    #[command(alias = "mining-address")]
    Receive {
        #[arg(long)]
        new: bool,
    },
    /// Send AMOUNT ZMR to ADDRESS: a unified address (paid to its Orchard receiver) or, on the
    /// Testnet before NU2, a Sapling address. Mainnet, and the Testnet from NU2, are Orchard
    /// only. Payments are shielded-only on Mainnet, and on the Testnet from its network upgrade
    /// NU1: transparent addresses then only receive mined coins. Spends transparent funds, with
    /// shielded change, or shielded funds (Orchard, and Sapling on the Testnet before NU2) with
    /// --from-shielded.
    Send {
        address: String,
        /// Amount in ZMR, e.g. 1.5
        amount: String,
        /// Text memo (Sapling and unified recipients only, up to 512 bytes).
        #[arg(long)]
        memo: Option<String>,
        /// Spend shielded notes (Sapling and Orchard) instead of transparent coins.
        #[arg(long)]
        from_shielded: bool,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Send all spendable transparent funds to ADDRESS (no change). ADDRESS must be a unified
    /// (or, on the Testnet before NU2, Sapling) address where payments are shielded-only.
    Sweep {
        address: String,
        /// Only sweep the coins of this wallet address (e.g. an imported key).
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        yes: bool,
    },
    /// Show the node's status and how far the wallet has scanned.
    Status,
    /// Sync with the node now (normally every command that needs it does this).
    Sync,
    /// Show the Sapling (shielded) receive address. --new derives a fresh diversified one.
    /// The Testnet before NU2 and Regtest only: Mainnet, and the Testnet from NU2, are Orchard
    /// only, use unified-address.
    ZAddress {
        #[arg(long)]
        new: bool,
    },
    /// Show the unified address, the one to give payers: an Orchard receiver, plus a Sapling
    /// one on the Testnet before NU2; never a transparent one. --new moves to fresh receivers.
    #[command(alias = "ua")]
    UnifiedAddress {
        #[arg(long)]
        new: bool,
    },
    /// Shield mined (mature coinbase) and other transparent coins into this wallet's Orchard
    /// address, in one step. Needed before mined coins can be spent (Mainnet rule). Coinbase
    /// matures 100 blocks after it was mined; immature coins wait for the next shield.
    Shield {
        /// Only shield the coins of this wallet address (e.g. an imported key).
        #[arg(long)]
        from: Option<String>,
        /// orchard (default) or, on the Testnet before NU2, sapling.
        #[arg(long, default_value = "orchard")]
        pool: String,
        #[arg(long)]
        yes: bool,
    },
    /// Move every Sapling note into this wallet's Orchard address. On the Testnet Sapling
    /// notes can be spent only before NU2: from NU2 the network is Orchard only and a Sapling
    /// balance not moved can never be spent. Up to 150 notes per transaction, half as many after a
    /// node refuses one as too large; repeats until none is left. Mined (transparent) coins are moved with `shield`.
    MoveToOrchard {
        #[arg(long)]
        yes: bool,
    },
    /// Forget shielded scan state and rescan from BIRTHDAY (default: the wallet's birthday).
    Rescan {
        #[arg(long)]
        birthday: Option<u32>,
    },
    /// Print this wallet's viewing keys, after a warning about what they reveal. Default: the
    /// unified full viewing key (nuview1...), which shows every incoming and outgoing payment
    /// and the balance. --incoming: the unified incoming viewing key (nuivk1...), which shows
    /// incoming payments only. --sapling: the Sapling-only forms (extended full viewing key
    /// nxviews1..., or with --incoming the bare incoming viewing key nivks1...). --json: every
    /// form at once, with the Sapling-only nuivk1... a watch-only wallet can import.
    /// The passphrase is asked again. Viewing keys cannot spend.
    ViewingKey {
        #[arg(long)]
        incoming: bool,
        #[arg(long)]
        sapling: bool,
        #[arg(long)]
        json: bool,
    },
    /// Create a WATCH-ONLY wallet from a viewing key (read from ZWALLET_VIEWING_KEY, the
    /// terminal or stdin): it scans from --birthday, shows deposits and balances, and never
    /// spends. A full viewing key (nuview1..., nxview...) also sees spends and outgoing
    /// payments; an incoming one (nuivk1...) sees incoming payments only.
    ImportViewingKey {
        /// Height to start scanning from: the account's first transaction or earlier.
        #[arg(long)]
        birthday: u32,
    },
    /// Exchange: hand out a fresh deposit address (unified by default when the wallet has an
    /// Orchard key, else Sapling), recorded in the address book with --label.
    DepositAddress {
        /// sapling or unified.
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Exchange: the deposit address book.
    DepositAddresses {
        #[arg(long)]
        json: bool,
    },
    /// Exchange: deposits after --cursor with at least --minconf confirmations (default 21,
    /// final), oldest first, and the next cursor. Syncs first.
    Deposits {
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 21)]
        minconf: u32,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Exchange: what one deposit address (or "#<index>") received.
    Received {
        address: String,
        #[arg(long, default_value_t = 21)]
        minconf: u32,
        #[arg(long)]
        json: bool,
    },
    /// Exchange: run the local JSON-RPC server (see docs/exchange-integration.md). It keeps
    /// the wallet open and synced. Clients send "Authorization: Bearer <token>", the token
    /// from --token-file (default <wallet>.rpc-token, created with a fresh token if missing).
    Serve {
        /// Default 127.0.0.1:8735 (Mainnet) or 127.0.0.1:18735 (Testnet, Regtest).
        #[arg(long)]
        listen: Option<std::net::SocketAddr>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Seconds between sync rounds once caught up.
        #[arg(long, default_value_t = 15)]
        sync_interval: u64,
        /// minconf when a request gives none.
        #[arg(long, default_value_t = 21)]
        minconf: u32,
        /// Listen on a non-loopback address (put TLS and access control in front of it).
        #[arg(long)]
        allow_non_loopback: bool,
    },
}

fn read_secret(prompt: &str, env: &str) -> Result<Zeroizing<String>, WalletError> {
    if let Ok(v) = std::env::var(env) {
        return Ok(Zeroizing::new(v));
    }
    if std::io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).map(Zeroizing::new).map_err(WalletError::from)
    } else {
        let mut s = String::new();
        std::io::stdin().lock().read_line(&mut s)?;
        Ok(Zeroizing::new(s.trim_end_matches(['\r', '\n']).to_string()))
    }
}

fn passphrase(confirm: bool) -> Result<Zeroizing<String>, WalletError> {
    let p = read_secret("Wallet passphrase: ", "ZWALLET_PASSPHRASE")?;
    if confirm && std::env::var_os("ZWALLET_PASSPHRASE").is_none() {
        let q = read_secret("Repeat passphrase: ", "__never__")?;
        if *p != *q {
            return Err(WalletError::Internal("passphrases do not match".into()));
        }
    }
    if p.is_empty() {
        return Err(WalletError::Internal("empty passphrase".into()));
    }
    Ok(p)
}

/// Signs and broadcasts `p`. When the node, or a proxy in front of it, refuses the transaction as
/// too large (HTTP 413: it never reached the node), halves the wallet's input cap, previews again
/// with `again`, asks again unless `yes`, and sends that, down to one input of each pool. Returns
/// the txid, or None when a new preview is cancelled.
fn send_splitting(
    w: &mut Wallet,
    mut p: SendPreview,
    yes: bool,
    again: impl Fn(&mut Wallet) -> Result<SendPreview, WalletError>,
) -> Result<Option<String>, WalletError> {
    loop {
        let m = match sign_and_broadcast(w, &p) {
            Ok(s) => return Ok(Some(s.txid)),
            Err(WalletError::TooLarge(m)) => m,
            Err(e) => return Err(e),
        };
        let Some(n) = w.halve_input_cap() else {
            return Err(WalletError::TooLarge(m));
        };
        eprintln!("{m}\nTrying again with at most {n} inputs of each pool in one transaction.");
        p = match again(w) {
            Ok(p) => p,
            Err(WalletError::InsufficientFunds { .. }) => {
                return Err(WalletError::TooLarge(format!(
                    "{m}; {n} inputs of each pool do not cover the amount: send less at a time, or use a node \
                     that takes larger transactions"
                )))
            }
            Err(e) => return Err(e),
        };
        if !yes && !confirm(&p)? {
            return Ok(None);
        }
    }
}

/// `Wallet::confirm_send`, except for what a failed broadcast says. After a busy or unreachable
/// node the library keeps the send pending (`Wallet::record_broadcast`) and the next sync
/// broadcasts it again, so the error says that in place of the node's own text, which may say to
/// try again: a second send would spend other notes, and both could be mined.
fn sign_and_broadcast(w: &mut Wallet, p: &SendPreview) -> Result<SentTransaction, WalletError> {
    let signed = w.sign_send(p)?;
    w.broadcast(&signed).map_err(|e| {
        let kept = format!(
            "the node did not confirm the payment. It is saved as pending, and the next sync (any command that \
             reads the node, such as `balance`) sends it again, so it may still be paid. Don't send it again. If \
             it isn't mined by block {}, it expires and its funds can be spent again.",
            signed.expiry_height
        );
        match e {
            WalletError::NodeBusy(_) => WalletError::NodeBusy(kept),
            WalletError::NodeUnreachable(_) => WalletError::NodeUnreachable(kept),
            e => e,
        }
    })
}

fn confirm(p: &SendPreview) -> Result<bool, WalletError> {
    let what = match (p.kind.as_str(), p.own_pool.as_str()) {
        ("shield", "orchard") => "Shield mined/transparent coins into this wallet's Orchard address",
        ("shield", _) => "Shield mined/transparent coins into this wallet's Sapling address",
        ("move", _) => "Move Sapling notes into this wallet's Orchard address",
        ("shielded", _) if p.orchard_notes > 0 && p.orchard_notes == p.notes => "Send from shielded (Orchard) funds",
        ("shielded", _) if p.orchard_notes > 0 => "Send from shielded (Sapling and Orchard) funds",
        ("shielded", _) => "Send from shielded (Sapling) funds",
        _ => "Send from transparent funds",
    };
    println!("  {what}");
    println!("  To:          {}", p.to);
    if let Some(m) = &p.memo {
        println!("  Memo:        {m}");
    }
    println!("  Amount:      {} ZMR", format_zmr(p.amount));
    println!("  Fee:         {} ZMR (ZIP-317{})", format_zmr(p.fee),
        if p.dust_added_to_fee > 0 { format!(", includes {} zats dust change", p.dust_added_to_fee) } else { String::new() });
    match &p.change_address {
        Some(a) => println!("  Change:      {} ZMR -> {} (this wallet)", format_zmr(p.change), a),
        None => println!("  Change:      none"),
    }
    println!(
        "  Inputs:      {} transparent, {} shielded notes ({} Orchard) ({} ZMR)",
        p.inputs,
        p.notes,
        p.orchard_notes,
        format_zmr(p.total_in)
    );
    println!("  Total spent: {} ZMR", format_zmr(p.amount + p.fee));
    print!("Send? Type 'yes' to confirm: ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim() == "yes")
}

const PRIVACY: &str = "Privacy: with the public node (and any node that is not yours), keys, \
balances, and which notes are yours stay on this computer, and shielded amounts and memos stay \
encrypted. The node sees your IP address, every transaction you send, your transparent addresses \
(the wallet asks for their coins by address) and the range of blocks the wallet downloads. Run \
your own zecnerod (--node own) to keep all of that to yourself.";

/// The node settings asked for on the command line, if any.
fn requested_node(cli: &Cli, network: Network) -> Result<Option<RpcConfig>, WalletError> {
    let own_flags = cli.rpc_url.is_some() || cli.cookie.is_some() || cli.no_cookie;
    let mode = match cli.node.as_deref() {
        Some(m) => Some(m.parse::<NodeMode>()?),
        None if own_flags => Some(NodeMode::OwnNode),
        None if cli.node_url.is_some() => Some(NodeMode::Custom),
        None => None,
    };
    let Some(mode) = mode else { return Ok(None) };
    if own_flags && mode != NodeMode::OwnNode {
        return Err(WalletError::InvalidNodeUrl("--rpc-url, --cookie and --no-cookie are for --node own".into()));
    }
    Ok(Some(match mode {
        NodeMode::Public => RpcConfig::public(network)?,
        NodeMode::Custom => {
            let u = cli
                .node_url
                .as_deref()
                .ok_or_else(|| WalletError::InvalidNodeUrl("--node custom needs --node-url".into()))?;
            RpcConfig::custom(u)?
        }
        NodeMode::OwnNode => {
            let mut rpc = RpcConfig::default_for(network);
            if let Some(u) = &cli.rpc_url {
                rpc.url = u.clone();
            }
            if let Some(c) = &cli.cookie {
                rpc.cookie_path = Some(c.clone());
            }
            if cli.no_cookie {
                rpc.cookie_path = None;
            }
            rpc
        }
    }))
}

/// A new wallet uses the public node where there is one, else your own node.
fn default_node(network: Network) -> RpcConfig {
    RpcConfig::public(network).unwrap_or_else(|_| RpcConfig::default_for(network))
}

fn run(cli: Cli) -> Result<(), WalletError> {
    let network: Network = cli.network.parse()?;
    let path = cli.wallet.clone().unwrap_or_else(|| default_wallet_path(network));
    let requested = requested_node(&cli, network)?;
    let rpc = requested.clone().unwrap_or_else(|| default_node(network));

    match cli.cmd {
        Cmd::SignMessage => {
            let wif = read_secret("WIF private key: ", "ZWALLET_WIF")?;
            let sk = zecnero_wallet::keys::parse_wif(network, &wif)?;
            drop(wif);
            let mut message = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut message)?;
            let (address, signature) = zecnero_wallet::signmessage::sign(network, &sk, &message);
            println!("{}", serde_json::json!({ "address": address, "signature": signature }));
            return Ok(());
        }
        Cmd::New => {
            let pw = passphrase(true)?;
            let (w, seed) = Wallet::create(&path, &pw, network, rpc)?;
            println!("Created {} wallet at {}", network, w.path().display());
            println!("\nWrite down these 24 words. They are the only backup of this wallet:\n");
            for (i, word) in seed.words().iter().enumerate() {
                print!("{:>2}. {:<10}", i + 1, word);
                if i % 6 == 5 {
                    println!();
                }
            }
            if let Ok(u) = w.unified_address() {
                println!("\nUnified address (give it to payers): {}", u.address);
            }
            if let Ok(z) = w.sapling_address() {
                println!(
                    "Sapling address (Testnet payers without unified support): {}",
                    z.address
                );
            }
            println!(
                "Transparent mining address (coinbase only): {}",
                w.addresses()[0].address
            );
            println!("Node: {}", w.rpc_config().describe());
            if w.rpc_config().mode != NodeMode::OwnNode {
                println!("\n{PRIVACY}");
            }
            return Ok(());
        }
        Cmd::ImportViewingKey { birthday } => {
            let key = read_secret(
                "Viewing key (nuview1..., nuivk1... or nxview...): ",
                "ZWALLET_VIEWING_KEY",
            )?;
            let pw = passphrase(true)?;
            let mut w = Wallet::import_viewing_key(&path, &pw, network, rpc, &key, birthday)?;
            drop(key);
            let scope = match w.view_scope() {
                zecnero_wallet::ViewScope::Full => {
                    "full viewing key: incoming, outgoing and spends"
                }
                zecnero_wallet::ViewScope::Incoming => {
                    "incoming viewing key: incoming payments only"
                }
            };
            println!(
                "Created a WATCH-ONLY {} wallet at {} ({scope}).",
                network,
                w.path().display()
            );
            println!("It never holds a spending key and refuses every send.");
            match w.sync() {
                Ok(r) => println!("Synced to height {}.", r.tip_height),
                Err(e) => println!("Not synced yet ({e}); run `sync` when the node is up."),
            }
            return Ok(());
        }
        Cmd::Restore { birthday } => {
            let words = read_secret("Seed phrase (24 words): ", "ZWALLET_SEED")?;
            Wallet::validate_seed_phrase(&words)?;
            let pw = passphrase(true)?;
            let mut w = Wallet::restore_with_birthday(&path, &pw, &words, network, rpc, birthday)?;
            println!("Restored {} wallet at {}", network, w.path().display());
            match w.sync() {
                Ok(r) => println!("Synced to height {}: {} addresses, {} UTXOs", r.tip_height, w.addresses().len(), r.utxos),
                Err(e) => println!("Not synced yet ({e}); run `balance` when the node is up."),
            }
            return Ok(());
        }
        _ => {}
    }

    let pw = passphrase(false)?;
    let mut w = Wallet::open(&path, &pw)?;
    if w.network() != network {
        return Err(WalletError::WrongNetwork { expected: network, found: w.network().to_string() });
    }
    if let Some(r) = requested {
        w.set_rpc_config(r)?;
    }
    if cli.testnet_allow_unshielded_coinbase {
        w.set_allow_unshielded_coinbase(true)?;
    }
    if cli.regtest_shielded_only {
        if network != Network::Regtest {
            return Err(WalletError::Internal("--regtest-shielded-only is for Regtest; Mainnet and the Testnet follow their own rule".into()));
        }
        w.set_shielded_only(true)?;
    }
    if cli.regtest_orchard_only {
        if network != Network::Regtest {
            return Err(WalletError::Internal("--regtest-orchard-only is for Regtest; Mainnet and the Testnet follow their own rule".into()));
        }
        w.set_orchard_only(true)?;
    }

    if w.is_watch_only() {
        eprintln!("(watch-only wallet: it cannot spend)");
    }

    match cli.cmd {
        Cmd::New | Cmd::Restore { .. } | Cmd::SignMessage | Cmd::ImportViewingKey { .. } => {
            unreachable!()
        }
        Cmd::ViewingKey {
            incoming,
            sapling,
            json,
        } => {
            let pw = read_secret("Wallet passphrase again: ", "ZWALLET_PASSPHRASE")?;
            let e = w.export_viewing_keys(&pw)?;
            if json {
                eprintln!(
                    "WARNING: {}\n\nWARNING: {}\n",
                    zecnero_wallet::viewkey::FULL_KEY_WARNING,
                    zecnero_wallet::viewkey::INCOMING_KEY_WARNING
                );
                println!("{}", serde_json::to_string_pretty(&e).unwrap_or_default());
                return Ok(());
            }
            let pools = if network.sapling_allowed_at(1) {
                "Sapling + Orchard"
            } else {
                "Orchard"
            };
            if sapling && !network.sapling_allowed_at(1) {
                return Err(WalletError::OrchardOnly(format!("Zecnero {network} is Orchard only: there is no Sapling viewing key, use `viewing-key`")));
            }
            let (key, warning, what) = match (incoming, sapling) {
                (false, false) => (e.ufvk.clone(), zecnero_wallet::viewkey::FULL_KEY_WARNING, format!("Unified full viewing key ({pools})")),
                (false, true) => (e.sapling_extfvk.clone(), zecnero_wallet::viewkey::FULL_KEY_WARNING, "Sapling extended full viewing key".to_string()),
                (true, false) => (Some(e.uivk.clone()), zecnero_wallet::viewkey::INCOMING_KEY_WARNING, format!("Unified incoming viewing key ({pools})")),
                (true, true) => (e.sapling_ivk.clone(), zecnero_wallet::viewkey::INCOMING_KEY_WARNING,
                    "Sapling incoming viewing key (bare ivk: it cannot make addresses; for a watch-only zecnero-wallet use `viewing-key --incoming`, or `sapling_uivk` from --json)".to_string()),
            };
            let key = key.ok_or_else(|| WalletError::WatchOnly("this wallet cannot export that key (a watch-only wallet exports at most what it imported)".into()))?;
            eprintln!("WARNING: {warning}\n");
            eprintln!(
                "{what}, {network}, account 0. The transparent (mining) key is not included."
            );
            println!("{key}");
        }
        Cmd::DepositAddress { kind, label, json } => {
            let kind = match kind {
                Some(k) => k.parse()?,
                None if w.unified_address().is_ok() => {
                    zecnero_wallet::exchange::DepositAddressKind::Unified
                }
                None => zecnero_wallet::exchange::DepositAddressKind::Sapling,
            };
            let e = w.new_deposit_address(kind, label)?;
            if json {
                println!("{}", serde_json::to_string(&e).unwrap_or_default());
            } else {
                println!("{}", e.address);
            }
        }
        Cmd::DepositAddresses { json } => {
            let book = w.deposit_addresses();
            if json {
                println!("{}", serde_json::to_string_pretty(book).unwrap_or_default());
            } else {
                for e in book {
                    println!(
                        "{:>6} {:<8} {}{}",
                        e.index,
                        format!("{:?}", e.kind),
                        e.address,
                        e.label
                            .as_ref()
                            .map(|l| format!("  [{l}]"))
                            .unwrap_or_default()
                    );
                }
            }
        }
        Cmd::Deposits {
            cursor,
            minconf,
            limit,
            json,
        } => {
            w.sync()?;
            let page = w.list_deposits(cursor.as_deref(), minconf, limit)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&page).unwrap_or_default()
                );
            } else {
                if let Some(r) = &page.reorg {
                    println!(
                        "REORG below the cursor (height {}): list again from {}",
                        r.cursor_height, r.rewind_cursor
                    );
                }
                for d in &page.deposits {
                    println!(
                        "{} {:>8} {:>4} conf {} ZMR {} {}{}{}",
                        d.id,
                        d.height,
                        d.confirmations,
                        format_zmr(d.value),
                        d.pool,
                        d.address,
                        d.label
                            .as_ref()
                            .map(|l| format!(" [{l}]"))
                            .unwrap_or_default(),
                        d.memo
                            .as_ref()
                            .map(|m| format!(" memo: {m}"))
                            .unwrap_or_default()
                    );
                }
                println!("next cursor: {}", page.next_cursor.unwrap_or_default());
                if page.more {
                    println!("(more: ask again with the next cursor)");
                }
            }
        }
        Cmd::Received {
            address,
            minconf,
            json,
        } => {
            w.sync()?;
            let r = w.received_by_address(&address, minconf)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
            } else {
                println!(
                    "{} (index {}{}): {} ZMR with {}+ confirmations, {} ZMR pending, {} deposits",
                    r.address,
                    r.diversifier_index,
                    r.label
                        .as_ref()
                        .map(|l| format!(", {l}"))
                        .unwrap_or_default(),
                    format_zmr(r.received),
                    r.minconf,
                    format_zmr(r.pending),
                    r.deposits.len()
                );
            }
        }
        Cmd::Serve {
            listen,
            token_file,
            sync_interval,
            minconf,
            allow_non_loopback,
        } => {
            let listen = listen.unwrap_or_else(|| {
                let port = if network == Network::Mainnet {
                    8735
                } else {
                    18735
                };
                std::net::SocketAddr::from(([127, 0, 0, 1], port))
            });
            let token_path = token_file.unwrap_or_else(|| {
                let mut n = w
                    .path()
                    .file_name()
                    .map(|n| n.to_os_string())
                    .unwrap_or_default();
                n.push(".rpc-token");
                w.path().with_file_name(n)
            });
            let token = zecnero_wallet::exchange::server::load_or_create_token(&token_path)?;
            let opts = zecnero_wallet::exchange::server::ServeOptions {
                listen,
                token,
                sync_interval: std::time::Duration::from_secs(sync_interval.max(1)),
                default_minconf: minconf,
                allow_non_loopback,
            };
            let listener = zecnero_wallet::exchange::server::bind(&opts)?;
            eprintln!(
                "Serving {} {}wallet {} on http://{} (token in {}); default minconf {minconf}.",
                network,
                if w.is_watch_only() { "watch-only " } else { "" },
                w.path().display(),
                listener.local_addr()?,
                token_path.display()
            );
            let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            zecnero_wallet::exchange::server::serve_on(listener, w, opts, stop)?;
        }
        Cmd::Import { label } => {
            let wif = read_secret("WIF private key: ", "ZWALLET_WIF")?;
            let a = w.import_wif(&wif, label)?;
            println!("Imported {}", a.address);
            if let Ok(b) = w.balance() {
                println!("Wallet balance now: {} ZMR spendable", format_zmr(b.spendable));
            }
        }
        Cmd::Addresses => {
            if w.is_watch_only() {
                println!("A watch-only wallet has no transparent addresses. Its shielded addresses: z-address, unified-address, deposit-addresses.");
            }
            for a in w.addresses() {
                println!("{}  {:<8} {}{}", a.address, format!("{:?}", a.kind), a.path.unwrap_or_default(),
                    a.label.map(|l| format!("  [{l}]")).unwrap_or_default());
            }
        }
        Cmd::Balance => {
            let b = w.balance()?;
            if w.is_watch_only() {
                match w.view_scope() {
                    zecnero_wallet::ViewScope::Full => println!("Watch-only (full viewing key): balances are exact; this wallet cannot spend."),
                    zecnero_wallet::ViewScope::Incoming => println!(
                        "Watch-only (incoming viewing key): amounts are everything RECEIVED since the birthday; spends are not visible. This wallet cannot spend."
                    ),
                }
            }
            println!("Height:            {}", b.tip_height);
            println!("Spendable:         {} ZMR", format_zmr(b.spendable));
            match w.immature_coinbase() {
                Some((_, h)) => println!(
                    "Immature coinbase: {} ZMR (needs {} confirmations; the first can be shielded in block {h})",
                    format_zmr(b.immature),
                    zecnero_wallet::COINBASE_MATURITY
                ),
                None => println!("Immature coinbase: {} ZMR (needs {} confirmations)", format_zmr(b.immature), zecnero_wallet::COINBASE_MATURITY),
            }
            if b.coinbase_shield_only > 0 {
                // The Testnet exception ends at its network upgrade (NU1): the same binary runs
                // on both sides of it, so the note follows the height of the next block.
                let note = if network == Network::Testnet && !network.shielded_only_at(b.tip_height + 1) {
                    format!(
                        "Mainnet rule; on Testnet until block {}, --testnet-allow-unshielded-coinbase spends it directly",
                        zecnero_wallet::params::TESTNET_NU1_HEIGHT
                    )
                } else {
                    "shield it first: zecnero-wallet shield".to_string()
                };
                println!("Mined, must be shielded: {} ZMR  ({note})", format_zmr(b.coinbase_shield_only));
            }
            println!("Pending change:    {} ZMR", format_zmr(b.pending_incoming));
            println!("Shielded (Sapling): {} ZMR spendable, {} ZMR pending", format_zmr(b.shielded_spendable), format_zmr(b.shielded_pending));
            println!("Shielded (Orchard): {} ZMR spendable, {} ZMR pending", format_zmr(b.orchard_spendable), format_zmr(b.orchard_pending));
            if b.sapling_frozen > 0 {
                println!(
                    "Sapling, frozen:   {} ZMR (cannot be spent: Zecnero {network} is Orchard only{})",
                    format_zmr(b.sapling_frozen),
                    network.orchard_only_height().filter(|h| *h > 1).map(|h| format!(" from block {h}")).unwrap_or_default()
                );
            }
            if let Some(h) = w.orchard_only_ahead().filter(|_| b.shielded_spendable > 0) {
                println!(
                    "  Move the Sapling balance to Orchard before block {h} (NU2), after which Sapling notes can never be \
                     spent: zecnero-wallet move-to-orchard"
                );
            }
            println!("Total:             {} ZMR", format_zmr(b.total));
        }
        Cmd::History { limit } => {
            for h in w.history(limit)? {
                let sign = if h.net < 0 { "-" } else { "+" };
                println!("{} {:>8} {}{} ZMR{}{}{}",
                    h.txid,
                    h.height.map(|x| x.to_string()).unwrap_or_else(|| "pending".into()),
                    sign, format_zmr(h.net.unsigned_abs()),
                    h.fee.map(|f| format!(" fee {}", format_zmr(f))).unwrap_or_default(),
                    if h.is_coinbase { " coinbase" } else if h.orchard { " shielded (Orchard)" } else if h.shielded { " shielded" } else { "" },
                    if h.counterparties.is_empty() { String::new() } else { format!(" to {}", h.counterparties.join(",")) });
                for m in &h.memos {
                    println!("    memo: {m}");
                }
            }
        }
        Cmd::Receive { new } => {
            let a = if new { w.new_receive_address()? } else { w.receive_address()? };
            eprintln!(
                "Transparent mining address, COINBASE ONLY: for block rewards from your miner or a pool. Nothing else can \
                 pay it. Payers use your unified address (unified-address). Shield mined coins into Orchard with `shield`."
            );
            println!("{}", a.address);
        }
        Cmd::Send { address, amount, memo, from_shielded, yes } => {
            let z = parse_zmr(&amount)?;
            let p = if from_shielded {
                w.preview_send_shielded(&address, z, memo.as_deref())?
            } else {
                w.preview_send_memo(&address, z, memo.as_deref())?
            };
            if address.trim().starts_with("nu") && !w.orchard_active() {
                eprintln!("Before the network upgrade NU1 the unified address is paid through its Sapling receiver.");
            }
            if !yes && !confirm(&p)? {
                println!("Cancelled.");
                return Ok(());
            }
            let again = |w: &mut Wallet| {
                if from_shielded {
                    w.preview_send_shielded(&address, z, memo.as_deref())
                } else {
                    w.preview_send_memo(&address, z, memo.as_deref())
                }
            };
            match send_splitting(&mut w, p, yes, again)? {
                Some(txid) => println!("Sent. txid {txid}"),
                None => println!("Cancelled."),
            }
        }
        Cmd::Sweep { address, from, yes } => {
            let preview = |w: &mut Wallet| match &from {
                Some(f) => w.preview_sweep_from(f, &address),
                None => w.preview_sweep(&address),
            };
            let p = preview(&mut w)?;
            if !yes && !confirm(&p)? {
                println!("Cancelled.");
                return Ok(());
            }
            match send_splitting(&mut w, p, yes, preview)? {
                Some(txid) => println!("Sent. txid {txid}"),
                None => println!("Cancelled."),
            }
        }
        Cmd::ZAddress { new } => {
            let a = if new { w.new_sapling_address()? } else { w.sapling_address()? };
            println!("{}", a.address);
        }
        Cmd::UnifiedAddress { new } => {
            let a = if new { w.new_unified_address()? } else { w.unified_address()? };
            println!("{}", a.address);
        }
        Cmd::Shield { from, pool, yes } => {
            let pool = match pool.to_ascii_lowercase().as_str() {
                "sapling" => zecnero_wallet::Pool::Sapling,
                "orchard" | "unified" => zecnero_wallet::Pool::Orchard,
                other => {
                    return Err(WalletError::Internal(format!(
                        "unknown pool {other}: use orchard or sapling"
                    )))
                }
            };
            let preview = match &from {
                Some(f) => w.preview_shield_from_to(f, pool),
                None => w.preview_shield_to(pool),
            };
            let p = match preview {
                Ok(p) => p,
                Err(WalletError::InsufficientFunds { spendable: 0, .. })
                    if w.immature_coinbase().is_some() =>
                {
                    let (z, h) = w.immature_coinbase().expect("checked");
                    return Err(WalletError::Refused(format!(
                        "nothing to shield yet: {} ZMR of mined coins is immature (coinbase needs {} confirmations); the first \
                         can be shielded in block {h}",
                        format_zmr(z),
                        zecnero_wallet::COINBASE_MATURITY
                    )));
                }
                Err(e) => return Err(e),
            };
            if pool == zecnero_wallet::Pool::Orchard && p.own_pool != "orchard" {
                eprintln!("Before the network upgrade NU1 coins are shielded into Sapling, not Orchard.");
            }
            if let Some(h) = w.orchard_only_ahead().filter(|_| p.own_pool == "sapling") {
                eprintln!("Sapling notes can be spent only until block {} (NU2 is at block {h}): then use move-to-orchard.", h - 1);
            }
            if !yes && !confirm(&p)? {
                println!("Cancelled.");
                return Ok(());
            }
            let again = |w: &mut Wallet| match &from {
                Some(f) => w.preview_shield_from_to(f, pool),
                None => w.preview_shield_to(pool),
            };
            match send_splitting(&mut w, p, yes, again)? {
                Some(txid) => println!("Shielding sent. txid {txid}"),
                None => {
                    println!("Cancelled.");
                    return Ok(());
                }
            }
            if let Some((z, h)) = w.immature_coinbase() {
                println!(
                    "Still immature: {} ZMR of mined coins; shield again from block {h}.",
                    format_zmr(z)
                );
            }
        }
        Cmd::MoveToOrchard { yes } => {
            let mut moved = 0u32;
            loop {
                let p = match w.preview_move_to_orchard() {
                    Ok(p) => p,
                    Err(WalletError::InsufficientFunds { spendable, .. }) => {
                        if spendable > 0 {
                            println!(
                                "{} ZMR of Sapling notes is worth less than the fee to move it, and stays in Sapling.",
                                format_zmr(spendable)
                            );
                        } else if moved == 0 {
                            println!("No Sapling notes to move.");
                        }
                        break;
                    }
                    Err(e) => return Err(e),
                };
                if let Some(h) = w.orchard_only_ahead() {
                    eprintln!(
                        "Sapling notes can be spent until block {}: from block {h} (NU2) the network is Orchard only. This \
                         transaction expires at block {}.",
                        h - 1,
                        p.expiry_height
                    );
                }
                if !yes && !confirm(&p)? {
                    println!("Cancelled.");
                    return Ok(());
                }
                let s = match sign_and_broadcast(&mut w, &p) {
                    Ok(s) => s,
                    // Never reached the node: the next preview moves fewer notes at once.
                    Err(WalletError::TooLarge(m)) => match w.halve_input_cap() {
                        Some(n) => {
                            eprintln!("{m}\nTrying again with at most {n} notes in one transaction.");
                            continue;
                        }
                        None => return Err(WalletError::TooLarge(m)),
                    },
                    Err(e) => return Err(e),
                };
                moved += 1;
                println!("Move sent. txid {}", s.txid);
            }
            if moved > 0 {
                println!("{moved} move transaction(s) sent: the amounts are Orchard once mined (see `balance`).");
            }
        }
        Cmd::Rescan { birthday } => {
            let r = w.rescan(birthday)?;
            println!("Rescanned to height {}", r.tip_height);
        }
        Cmd::Status => {
            let s = w.node_status();
            println!("Node: {}", w.rpc_config().describe());
            println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default());
            let st = w.sync_state();
            if w.is_watch_only() {
                println!("Wallet: WATCH-ONLY ({:?} viewing key)", w.view_scope());
            }
            println!(
                "Wallet: scanned to {}, transparent as of {} (birthday {})",
                st.scanned_height.map(|h| h.to_string()).unwrap_or_else(|| "nothing yet".into()),
                st.transparent_height,
                st.birthday
            );
        }
        Cmd::Sync => {
            let r = w.sync()?;
            println!(
                "Synced to block {}: {} new addresses, {} unspent transparent outputs",
                r.tip_height, r.new_addresses, r.utxos
            );
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    // Double-clicked in Explorer, Windows gives this process a console of its
    // own and closes it the moment we exit, so the user only saw a flash.
    // In that case say what this program is and wait for Enter.
    let own_console = launched_in_own_console() && std::io::stdin().is_terminal();
    if own_console && std::env::args_os().len() <= 1 {
        println!("This is the Zecnero command-line wallet. It is used from a terminal, for example:\n");
        println!("    zecnero-wallet.exe balance");
        println!("    zecnero-wallet.exe --help\n");
        println!("Looking for the desktop app? Download zecnero-wallet-gui-<version>-win64.zip,");
        println!("extract the whole folder and run zecnero-wallet-gui.exe from it.\n");
        let _ = <Cli as clap::CommandFactory>::command().print_help();
        pause();
        return ExitCode::SUCCESS;
    }
    let code = match Cli::try_parse() {
        Ok(cli) => match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        Err(e) => {
            let _ = e.print();
            if e.use_stderr() {
                ExitCode::from(2)
            } else {
                ExitCode::SUCCESS
            }
        }
    };
    if own_console {
        pause();
    }
    code
}

fn pause() {
    print!("\nPress Enter to close this window.");
    let _ = std::io::stdout().flush();
    let _ = std::io::stdin().lock().read_line(&mut String::new());
}

/// True when this process is the only one attached to its console, which is
/// what happens when it is started from Explorer rather than a terminal.
#[cfg(windows)]
fn launched_in_own_console() -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetConsoleProcessList(list: *mut u32, count: u32) -> u32;
    }
    let mut ids = [0u32; 2];
    // SAFETY: the buffer holds `ids.len()` entries.
    let n = unsafe { GetConsoleProcessList(ids.as_mut_ptr(), ids.len() as u32) };
    n == 1
}

#[cfg(not(windows))]
fn launched_in_own_console() -> bool {
    false
}
