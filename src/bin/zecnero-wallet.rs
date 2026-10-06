//! zecnero-wallet CLI: a Zecnero wallet (transparent, Sapling and Orchard) that talks to the public
//! node, your own zecnerod, or a node at a URL you choose. Keys, scanning and signing stay
//! on this computer in every case.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use zecnero_wallet::{
    default_wallet_path, format_zmr, parse_zmr, Network, NodeMode, RpcConfig, SendPreview, Wallet, WalletError,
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
    /// Show a transparent (nm...) receive address (first unused). --new always derives a fresh
    /// one. On Mainnet, and on the Testnet from its network upgrade (NU1), only mining rewards
    /// can be paid to it: give payers your Sapling address (z-address).
    Receive {
        #[arg(long)]
        new: bool,
    },
    /// Send AMOUNT ZMR to ADDRESS: a Sapling or unified address (a unified address is paid to
    /// its Orchard receiver). Payments are shielded-only on Mainnet, and on the Testnet from its
    /// network upgrade: transparent addresses then only receive mined coins. Spends transparent
    /// funds, with shielded change, or shielded funds (Sapling and Orchard notes) with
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
    /// Send all spendable transparent funds to ADDRESS (no change). ADDRESS must be a Sapling
    /// address where payments are shielded-only.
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
    ZAddress {
        #[arg(long)]
        new: bool,
    },
    /// Show the unified address (Orchard, Sapling and transparent receivers). --new moves
    /// to fresh shielded receivers.
    #[command(alias = "ua")]
    UnifiedAddress {
        #[arg(long)]
        new: bool,
    },
    /// Shield mined (mature coinbase) and other transparent coins into this wallet's
    /// Sapling address, or its Orchard address (the unified address's pool) with
    /// --pool orchard. Needed before mined coins can be spent (Mainnet rule).
    Shield {
        /// Only shield the coins of this wallet address (e.g. an imported key).
        #[arg(long)]
        from: Option<String>,
        /// sapling (default) or orchard.
        #[arg(long, default_value = "sapling")]
        pool: String,
        #[arg(long)]
        yes: bool,
    },
    /// Forget shielded scan state and rescan from BIRTHDAY (default: the wallet's birthday).
    Rescan {
        #[arg(long)]
        birthday: Option<u32>,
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

fn confirm(p: &SendPreview) -> Result<bool, WalletError> {
    let what = match (p.kind.as_str(), p.own_pool.as_str()) {
        ("shield", "orchard") => "Shield mined/transparent coins into this wallet's Orchard address",
        ("shield", _) => "Shield mined/transparent coins into this wallet's Sapling address",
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
            println!("\nFirst transparent address (mining rewards): {}", w.addresses()[0].address);
            if let Ok(z) = w.sapling_address() {
                println!("Sapling address (for payments): {}", z.address);
            }
            println!("Node: {}", w.rpc_config().describe());
            if w.rpc_config().mode != NodeMode::OwnNode {
                println!("\n{PRIVACY}");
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

    match cli.cmd {
        Cmd::New | Cmd::Restore { .. } | Cmd::SignMessage => unreachable!(),
        Cmd::Import { label } => {
            let wif = read_secret("WIF private key: ", "ZWALLET_WIF")?;
            let a = w.import_wif(&wif, label)?;
            println!("Imported {}", a.address);
            if let Ok(b) = w.balance() {
                println!("Wallet balance now: {} ZMR spendable", format_zmr(b.spendable));
            }
        }
        Cmd::Addresses => {
            for a in w.addresses() {
                println!("{}  {:<8} {}{}", a.address, format!("{:?}", a.kind), a.path.unwrap_or_default(),
                    a.label.map(|l| format!("  [{l}]")).unwrap_or_default());
            }
        }
        Cmd::Balance => {
            let b = w.balance()?;
            println!("Height:            {}", b.tip_height);
            println!("Spendable:         {} ZMR", format_zmr(b.spendable));
            println!("Immature coinbase: {} ZMR (needs {} confirmations)", format_zmr(b.immature), zecnero_wallet::COINBASE_MATURITY);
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
            let s = w.confirm_send(&p)?;
            println!("Sent. txid {}", s.txid);
        }
        Cmd::Sweep { address, from, yes } => {
            let p = match from {
                Some(f) => w.preview_sweep_from(&f, &address)?,
                None => w.preview_sweep(&address)?,
            };
            if !yes && !confirm(&p)? {
                println!("Cancelled.");
                return Ok(());
            }
            let s = w.confirm_send(&p)?;
            println!("Sent. txid {}", s.txid);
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
                other => return Err(WalletError::Internal(format!("unknown pool {other}: use sapling or orchard"))),
            };
            let p = match from {
                Some(f) => w.preview_shield_from_to(&f, pool)?,
                None => w.preview_shield_to(pool)?,
            };
            if pool == zecnero_wallet::Pool::Orchard && p.own_pool != "orchard" {
                eprintln!("Before the network upgrade NU1 coins are shielded into Sapling, not Orchard.");
            }
            if !yes && !confirm(&p)? {
                println!("Cancelled.");
                return Ok(());
            }
            let s = w.confirm_send(&p)?;
            println!("Shielding sent. txid {}", s.txid);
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
