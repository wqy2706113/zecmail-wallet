//! zecnero-multisig: spend from a P2SH m-of-n multisig address (such as the founder
//! address) with a partially signed transaction file that the key holders sign one after
//! another, each on their own computer.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use zecnero_wallet::multisig::ceremony::{self, CeremonyKey, EntropySource, DICE_ROLLS, MAINNET_OS_RNG_CONFIRMATION, SEED_WORDS};
use zecnero_wallet::multisig::{self, Amount, Dest, Multisig, Pst, Review};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{format_zmr, Network, NodeMode, RpcConfig, SeedPhrase, WalletError};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "zecnero-multisig",
    version,
    about = "Spend from a Zecnero P2SH multisig address (such as the founder address) with a partially signed transaction file",
    after_help = WORKFLOW
)]
struct Cli {
    /// testnet, regtest or mainnet. Required by keygen, verify-seed and redeem-script, which
    /// make keys and addresses for one network. Commands that read a file use the file's
    /// network (if given, it must agree); balance, create and pubkey default to testnet.
    #[arg(long, global = true)]
    network: Option<String>,
    /// How to reach a node: public (the default on Testnet), own (zecnerod on this
    /// computer, with its cookie) or custom (--node-url).
    #[arg(long, global = true)]
    node: Option<String>,
    /// Node URL for --node custom: https://..., or http:// on 127.0.0.1 only.
    #[arg(long, global = true)]
    node_url: Option<String>,
    /// Your own zecnerod's RPC URL (loopback only); implies --node own.
    #[arg(long, global = true)]
    rpc_url: Option<String>,
    /// Path to your own zecnerod's .cookie file; implies --node own.
    #[arg(long, global = true)]
    cookie: Option<PathBuf>,
    /// Your own zecnerod has cookie auth disabled.
    #[arg(long, global = true)]
    no_cookie: bool,
    /// Regtest only: apply the shielded-only rule (no transparent outputs), as a Regtest
    /// zecnerod with that option on does. Mainnet always applies it, Testnet from the upgrade.
    #[arg(long, global = true)]
    shielded_only: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List the address's unspent outputs: value, height, confirmations, coinbase or not.
    Balance { address: String },
    /// Build an unsigned spend and save it for the key holders to sign.
    Create {
        /// The multisig (P2SH) address to spend from.
        #[arg(long)]
        from: String,
        /// The redeem script, hex (or give --pubkeys and --m instead).
        #[arg(long, conflicts_with = "pubkeys")]
        redeem_script: Option<String>,
        /// The multisig's public keys, hex, comma-separated, in the order of the redeem
        /// script (if the order is unknown, the tool finds the one matching --from).
        #[arg(long, requires = "m")]
        pubkeys: Option<String>,
        /// Signatures required (with --pubkeys).
        #[arg(long)]
        m: Option<u8>,
        /// Destination: an Orchard unified address (paid through its Orchard receiver; from
        /// NU1), a Sapling address where the network still has Sapling (the Testnet before NU2;
        /// never on Mainnet), or a transparent address where allowed (Regtest; the Testnet
        /// before NU1; never on Mainnet).
        #[arg(long)]
        to: String,
        /// Amount in ZMR, e.g. 12.5
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        amount: Option<String>,
        /// Send everything spendable (up to 100 inputs, 99 to a shielded address) less the fee,
        /// with no change.
        #[arg(long)]
        all: bool,
        /// Where change goes. Under shielded-only (Mainnet; Testnet from NU1): an Orchard
        /// unified address (or a Sapling address where the network still has Sapling),
        /// required unless the coins cover the amount and fee exactly (or --all). Otherwise
        /// the default is back to --from.
        #[arg(long)]
        change: Option<String>,
        /// Blocks until the transaction expires if not mined (0: never).
        #[arg(long, default_value_t = multisig::DEFAULT_EXPIRY_BLOCKS)]
        expiry_blocks: u32,
        /// Output file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign with one key, read from a hidden prompt (offline).
    Sign {
        file: PathBuf,
        /// Read the private key (WIF, as zecnero-keygen prints it) from a hidden terminal
        /// prompt. Keys are never read from arguments, files or the environment.
        #[arg(long, required_unless_present = "seed_prompt", conflicts_with = "seed_prompt")]
        key_prompt: bool,
        /// Read a 24-word seed word by word from a hidden terminal prompt and sign with its
        /// key at m/44'/coin'/0'/0/0 (as made by `keygen --dice`).
        #[arg(long)]
        seed_prompt: bool,
        /// The destination, typed from the payment request (never copied from the file): the
        /// payment must go to it (for an Orchard payment, to its Orchard receiver, as
        /// decrypted from the transaction). Required on Mainnet.
        #[arg(long)]
        expect_to: Option<String>,
        /// The change address, when change does not go back to the multisig address (on
        /// Mainnet, coinbase must be spent to shielded outputs, so change from founder outputs
        /// goes to an Orchard unified address). Without it, change anywhere but the multisig
        /// is refused. For Orchard change, its Orchard receiver is compared.
        #[arg(long)]
        expect_change: Option<String>,
        /// Save the signed copy here instead of updating FILE.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Merge the signatures of two copies of the same spend.
    Combine {
        a: PathBuf,
        b: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Show the spend and its signatures.
    Inspect { file: PathBuf },
    /// Add the signatures to the transaction and send it to the node.
    Broadcast { file: PathBuf },
    /// Print the redeem script and address for m of the given public keys, in that order,
    /// and the recovery kit (offline).
    RedeemScript {
        #[arg(long)]
        m: u8,
        /// Public keys, hex, comma-separated.
        #[arg(long)]
        pubkeys: String,
        /// Write the recovery kit (public data and instructions, no secrets) to this file.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Make a 24-word seed from 99 dice rolls or from the operating system's random number
    /// generator, and print its key's public key and address (offline). Runs only on a
    /// terminal: the words are shown on the terminal only, never written to a file or a pipe.
    Keygen {
        /// The entropy comes from 99 rolls of a six-sided die, typed at a hidden prompt.
        /// The key record says `entropy: dice`.
        #[arg(long, required_unless_present = "random", conflicts_with = "random")]
        dice: bool,
        /// The entropy is 256 bits from the operating system's random number generator (the
        /// Linux getrandom system call, no fallback), no dice. The key record says `entropy:
        /// os-rng`. On Mainnet it first shows the entropy source and makes a key only if
        /// MAINNET is then typed at the terminal; no option or environment variable skips
        /// that.
        #[arg(long)]
        random: bool,
        /// Show the rolls as they are typed (default: hidden).
        #[arg(long, requires = "dice")]
        echo: bool,
        /// Also write the public key record (network, path, public key, address, entropy
        /// source; no secrets) to this file. Nothing is written otherwise.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Type a 24-word seed (hidden, word by word) and print its key's public key and
    /// address, to check a backup (offline).
    VerifySeed {
        /// The public key recorded for this seed: prints MATCH or MISMATCH (exit status 1).
        #[arg(long)]
        expect_pubkey: Option<String>,
    },
    /// Print the public key of a private key (WIF), read from a hidden prompt.
    Pubkey {
        #[arg(long, required = true)]
        key_prompt: bool,
    },
}

const WORKFLOW: &str = "Key ceremony (offline, each command with --network): `keygen --dice` or `keygen --random` (on Mainnet, --random \
asks you to type MAINNET) per key holder -> `verify-seed` of each backup -> `redeem-script --out kit.txt`.\n\
Spending: `create` (needs a node; pays an Orchard unified address, with Orchard change) -> \
`sign --seed-prompt` (or --key-prompt) with --expect-to and --expect-change typed from the request, by \
each key holder, offline, on the same file in turn or on copies with --out and then `combine` -> \
`broadcast` (needs a node). Only `balance`, `create` and `broadcast` use the network. Every command \
re-reads the transaction inside the file and refuses a file that does not match it.";

fn network_of(cli: &Cli) -> Result<Network, WalletError> {
    cli.network.as_deref().unwrap_or("testnet").parse()
}

/// The network for a command that makes keys or addresses: --network, with no default, so
/// that a key, an address or a recovery kit is never made for a network nobody named.
fn required_network(cli: &Cli, command: &str) -> Result<Network, WalletError> {
    match cli.network.as_deref() {
        Some(n) => n.parse(),
        None => Err(WalletError::Refused(format!(
            "{command} needs --network mainnet, testnet or regtest (no default: keys and addresses differ per network)"
        ))),
    }
}

/// The file's network; an explicit --network must agree.
fn check_file_network(cli: &Cli, p: &Pst) -> Result<(), WalletError> {
    if let Some(n) = &cli.network {
        let n: Network = n.parse()?;
        if n != p.network {
            return Err(WalletError::Refused(format!("the file is for {}, not {n}", p.network)));
        }
    }
    Ok(())
}

fn node_config(cli: &Cli, network: Network) -> Result<RpcConfig, WalletError> {
    let own_flags = cli.rpc_url.is_some() || cli.cookie.is_some() || cli.no_cookie;
    let mode = match cli.node.as_deref() {
        Some(m) => m.parse::<NodeMode>()?,
        None if own_flags => NodeMode::OwnNode,
        None if cli.node_url.is_some() => NodeMode::Custom,
        None if network == Network::Testnet => NodeMode::Public,
        None => NodeMode::OwnNode,
    };
    if own_flags && mode != NodeMode::OwnNode {
        return Err(WalletError::InvalidNodeUrl("--rpc-url, --cookie and --no-cookie are for --node own".into()));
    }
    Ok(match mode {
        NodeMode::Public => RpcConfig::public(network)?,
        NodeMode::Custom => RpcConfig::custom(
            cli.node_url.as_deref().ok_or_else(|| WalletError::InvalidNodeUrl("--node custom needs --node-url".into()))?,
        )?,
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
    })
}

fn connect(cli: &Cli, network: Network) -> Result<(Rpc, u32), WalletError> {
    let rpc = Rpc::new(node_config(cli, network)?)?;
    let tip = multisig::node_tip(&rpc, network)?;
    eprintln!("Node: {}, tip {tip}", rpc.config().describe());
    Ok((rpc, tip))
}

fn ask_yes(question: &str) -> Result<bool, WalletError> {
    print!("{question} Type 'yes' to confirm: ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    Ok(s.trim() == "yes")
}

fn need_terminal(what: &str) -> Result<(), WalletError> {
    if !std::io::stdin().is_terminal() {
        return Err(WalletError::Refused(format!(
            "no terminal: {what} can only be typed at a prompt on a terminal, never given through a pipe, a file, an argument or the \
             environment"
        )));
    }
    Ok(())
}

/// Reads one WIF key from a hidden prompt on the terminal.
fn read_key(network: Network) -> Result<secp256k1::SecretKey, WalletError> {
    need_terminal("the private key")?;
    let wif = Zeroizing::new(rpassword::prompt_password("Private key (WIF, input hidden): ")?);
    zecnero_wallet::keys::parse_wif(network, &wif)
}

/// Reads 99 dice rolls from the terminal, a line at a time, showing the count.
fn read_rolls(echo: bool) -> Result<Zeroizing<Vec<u8>>, WalletError> {
    need_terminal("the dice rolls")?;
    println!("Roll one six-sided die {DICE_ROLLS} times and type each face (1-6). Type them in any number of lines;");
    println!("spaces are ignored. A line with any other character is discarded and not counted.");
    let mut rolls = Zeroizing::new(Vec::with_capacity(DICE_ROLLS));
    while rolls.len() < DICE_ROLLS {
        let prompt = format!("Rolls {}/{DICE_ROLLS}{}: ", rolls.len(), if echo { "" } else { " (input hidden)" });
        let line = Zeroizing::new(if echo {
            print!("{prompt}");
            std::io::stdout().flush()?;
            let mut s = String::new();
            if std::io::stdin().lock().read_line(&mut s)? == 0 {
                return Err(WalletError::Refused("input ended before 99 rolls".into()));
            }
            s
        } else {
            rpassword::prompt_password(prompt)?
        });
        match ceremony::parse_rolls(line.trim_end_matches(['\r', '\n'])) {
            Ok(r) if rolls.len() + r.len() > DICE_ROLLS => {
                return Err(WalletError::Refused(format!(
                    "that line would make {} rolls, more than {DICE_ROLLS}; start again",
                    rolls.len() + r.len()
                )))
            }
            Ok(r) => rolls.extend_from_slice(&r),
            Err(e) => println!("{e}"),
        }
    }
    println!("Rolls {DICE_ROLLS}/{DICE_ROLLS}: done.");
    Ok(rolls)
}

/// Reads a 24-word seed word by word from a hidden prompt; each word is checked against the
/// BIP-39 list (full word or first four letters), then the checksum.
fn read_seed() -> Result<SeedPhrase, WalletError> {
    need_terminal("the seed phrase")?;
    println!("Type the {SEED_WORDS} words one at a time (the full word or its first 4 letters). Input is hidden.");
    let mut phrase = Zeroizing::new(String::with_capacity(SEED_WORDS * 9));
    let mut n = 0;
    while n < SEED_WORDS {
        let typed = Zeroizing::new(rpassword::prompt_password(format!("Word {} of {SEED_WORDS}: ", n + 1))?);
        match ceremony::resolve_word(&typed) {
            Some(w) => {
                if n > 0 {
                    phrase.push(' ');
                }
                phrase.push_str(w);
                n += 1;
            }
            None => println!("Not a BIP-39 word (or not a unique 4-letter start); type word {} again.", n + 1),
        }
    }
    SeedPhrase::parse(&phrase).map_err(|_| {
        WalletError::InvalidSeedPhrase(
            "the checksum does not match: a word is wrong or out of order. Nothing was derived; start again".into(),
        )
    })
}

/// keygen prints the seed words to standard output: refuse unless that is a terminal, so
/// they never land in a file or a pipe (`keygen > file`, `keygen | tee file`).
fn need_terminal_output() -> Result<(), WalletError> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        return Err(WalletError::Refused(
            "no terminal: keygen shows the seed words on a terminal only; run it in a terminal window without redirecting \
             or piping its output (no '>', no '| tee')"
                .into(),
        ));
    }
    Ok(())
}

/// Discards whatever was typed (or pasted) before this point and is still unread, so a
/// confirmation cannot come from type-ahead: it must be typed after the question is shown.
fn discard_typeahead() {
    #[cfg(unix)]
    // SAFETY: tcflush on standard input (a terminal, checked by the caller); no memory access.
    unsafe {
        libc::tcflush(0, libc::TCIFLUSH);
    }
}

/// Mainnet `keygen --random`: the entropy source was just shown; a key is made only when
/// MAINNET is typed at the terminal after this question (type-ahead is discarded first).
fn confirm_mainnet_os_rng() -> Result<(), WalletError> {
    println!();
    println!("This makes a MAINNET key from the operating system's random number generator, not from dice.");
    println!("The key is only as good as this computer, its kernel and this program: use the verified binary,");
    println!("offline (Tails). The public key record and the screen will say \"entropy: os-rng\".");
    println!("To use dice instead, stop here and run: zecnero-multisig --network mainnet keygen --dice");
    discard_typeahead();
    print!("Type {MAINNET_OS_RNG_CONFIRMATION} (capitals) and Enter to make the key; anything else stops: ");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().lock().read_line(&mut s)?;
    if !ceremony::mainnet_os_rng_confirmed(&s) {
        return Err(WalletError::Refused(format!("not confirmed ({MAINNET_OS_RNG_CONFIRMATION} was not typed): no key was made")));
    }
    Ok(())
}

fn clear_screen() {
    // Clear the screen and the scrollback, so the words do not stay on the terminal.
    print!("\x1b[H\x1b[2J\x1b[3J");
    let _ = std::io::stdout().flush();
}

fn print_key(k: &CeremonyKey) {
    println!("Network:         {}", k.network);
    println!("Derivation path: {}", k.path);
    println!("Public key:      {}", k.pubkey);
    println!("Address:         {}", k.address);
}

fn print_review(r: &Review) {
    print!("{}", r.summary());
    print!("{}", r.signature_status());
}

fn load_reviewed(cli: &Cli, path: &Path) -> Result<(Pst, Review), WalletError> {
    let p = Pst::load(path)?;
    check_file_network(cli, &p)?;
    let r = multisig::review(&p)?;
    Ok((p, r))
}

fn run(cli: &Cli) -> Result<(), WalletError> {
    zecnero_wallet::params::check_linked_constants()?;
    match &cli.cmd {
        Cmd::Balance { address } => {
            let network = network_of(cli)?;
            let (rpc, tip) = connect(cli, network)?;
            let utxos = multisig::fetch_utxos(&rpc, network, address, tip, false)?;
            println!("{address} ({network}), tip {tip}");
            println!("{:<69} {:>18} {:>8} {:>6} {:>9}  status", "outpoint", "value (ZMR)", "height", "conf", "coinbase");
            let (mut sp, mut im, mut pend) = (0u64, 0u64, 0u64);
            let (mut nsp, mut nim) = (0usize, 0usize);
            for u in &utxos {
                let status = if u.confirmations == 0 {
                    pend += u.value;
                    "unconfirmed"
                } else if u.mature() {
                    sp += u.value;
                    nsp += 1;
                    "spendable"
                } else {
                    im += u.value;
                    nim += 1;
                    "immature"
                };
                println!(
                    "{:<69} {:>18} {:>8} {:>6} {:>9}  {status}",
                    format!("{}:{}", u.txid, u.vout),
                    format_zmr(u.value),
                    u.height,
                    u.confirmations,
                    if u.coinbase { "yes" } else { "no" }
                );
            }
            println!("Spendable: {} ZMR ({nsp} outputs)", format_zmr(sp));
            println!("Immature:  {} ZMR ({nim} coinbase outputs under {} confirmations)", format_zmr(im), zecnero_wallet::COINBASE_MATURITY);
            if pend > 0 {
                println!("Unconfirmed: {} ZMR", format_zmr(pend));
            }
            if network == Network::Mainnet && utxos.iter().any(|u| u.coinbase) {
                println!("Mainnet: coinbase outputs can only be spent into shielded (Orchard) outputs.");
            }
        }
        Cmd::Create { from, redeem_script, pubkeys, m, to, amount, all, change, expiry_blocks, out } => {
            let network = network_of(cli)?;
            if out.exists() {
                return Err(WalletError::FileExists(out.clone()));
            }
            let ms = match (redeem_script, pubkeys) {
                (Some(h), _) => {
                    let b = hex::decode(h.trim()).map_err(|_| WalletError::Refused("--redeem-script is not hex".into()))?;
                    Multisig::parse(&b)?
                }
                (None, Some(list)) => {
                    let pks = multisig::parse_pubkeys(list)?;
                    let m = m.ok_or_else(|| WalletError::Refused("--pubkeys needs --m".into()))?;
                    let given = Multisig::from_pubkeys(m, &pks)?;
                    if given.check_address(network, from).is_ok() {
                        given
                    } else {
                        let found = multisig::find_key_order(network, from, m, &pks).ok_or_else(|| {
                            WalletError::Refused(format!("no order of these {} keys with m = {m} gives {from}", pks.len()))
                        })?;
                        eprintln!("Note: the keys are in another order in this address's redeem script; using that order.");
                        found
                    }
                }
                (None, None) => return Err(WalletError::Refused("give --redeem-script, or --pubkeys and --m".into())),
            };
            ms.check_address(network, from)?;
            println!("Multisig {from}: {}-of-{}, redeem script matches the address", ms.m, ms.n());
            for (i, pk) in ms.pubkeys.iter().enumerate() {
                println!("  key {}: {}", i + 1, hex::encode(pk.serialize()));
            }
            let to_d = Dest::parse(network, to)?;
            let change_d = Dest::parse(network, change.as_deref().unwrap_or(from))?;
            let amount = match (amount, all) {
                (Some(a), false) => Amount::Exact(multisig::parse_amount(a)?),
                (None, true) => Amount::All,
                _ => return Err(WalletError::Refused("give --amount or --all".into())),
            };
            let (rpc, tip) = connect(cli, network)?;
            let utxos = multisig::fetch_utxos(&rpc, network, from, tip, false)?;
            if cli.shielded_only && network != Network::Regtest {
                return Err(WalletError::Refused("--shielded-only is for Regtest; Mainnet always applies the rule and Testnet from its upgrade height".into()));
            }
            let target = tip + 1;
            let last = Some(multisig::multisig_expiry(network, target, *expiry_blocks)).filter(|e| *e != 0);
            let plan = multisig::plan_with(network, target, &ms, &utxos, to_d, amount, change_d, cli.shielded_only, last)?;
            // Re-check the chosen coins against fresh data (value, script, coinbase flag).
            let spent: Vec<(&str, u32)> = plan
                .inputs
                .iter()
                .map(|u| (u.txid.as_str(), u.vout))
                .collect();
            let fresh = multisig::fetch_inputs(&rpc, network, from, tip, &spent)?;
            for u in &plan.inputs {
                if !fresh.iter().any(|f| f == u) {
                    return Err(WalletError::PreviewStale(format!("{}:{} changed on the node", u.txid, u.vout)));
                }
            }
            let prover = if plan.to.is_sapling() || plan.change.as_ref().is_some_and(|(d, _)| d.is_sapling()) {
                eprintln!("Loading the Sapling parameters and making the Sapling proof...");
                Some(zecnero_wallet::sapling::load_prover()?)
            } else {
                None
            };
            if plan.to.is_orchard() || plan.change.as_ref().is_some_and(|(d, _)| d.is_orchard()) {
                eprintln!("Making the Orchard proof (no parameter files; this takes a few seconds)...");
            }
            let mut pst = multisig::create(network, tip, *expiry_blocks, &ms, &plan, prover.as_ref())?;
            pst.shielded_only |= cli.shielded_only;
            let r = multisig::review(&pst)?;
            println!();
            print!("{}", r.summary());
            if plan.dust_to_fee > 0 {
                println!("  (the fee includes {} zatoshis of change too small for an output)", plan.dust_to_fee);
            }
            pst.save(out, false)?;
            println!(
                "Saved {} (unsigned). Each key holder now runs, offline: zecnero-multisig sign {} --seed-prompt (or --key-prompt)",
                out.display(),
                out.display()
            );
        }
        Cmd::Sign { file, key_prompt: _, seed_prompt, expect_to, expect_change, out } => {
            let (mut p, r) = load_reviewed(cli, file)?;
            if let Some(o) = out {
                if o.exists() {
                    return Err(WalletError::FileExists(o.clone()));
                }
            }
            print_review(&r);
            match expect_to.as_deref() {
                None if p.network == Network::Mainnet => {
                    return Err(WalletError::Refused(
                        "on Mainnet, sign needs --expect-to <destination>, typed from the payment request (never copied \
                         from the file); not signing"
                            .into(),
                    ))
                }
                None => {}
                Some(x) if r.pays("payment", x)? => {
                    println!("Checked: the payment goes to {x}, the address given with --expect-to.")
                }
                Some(x) => {
                    return Err(WalletError::Refused(format!(
                        "the payment does not go to {x}, the address given with --expect-to (for an Orchard payment, the \
                         Orchard receiver decrypted from the transaction is compared); not signing"
                    )))
                }
            }
            for o in r.outputs.iter().filter(|o| o.role == "change") {
                if o.address != r.from {
                    if !expect_change.as_deref().map(|x| r.pays("change", x)).transpose()?.unwrap_or(false) {
                        return Err(WalletError::Refused(format!(
                            "the change ({} ZMR) goes to {}, not back to the multisig {}; not signing \
                             (if that address is right, sign with --expect-change <that address>)",
                            format_zmr(o.value),
                            o.address,
                            r.from
                        )));
                    }
                    println!(
                        "Checked: the change goes to {}, the address given with --expect-change.",
                        expect_change.as_deref().unwrap_or_default()
                    );
                }
            }
            if r.outputs.iter().any(|o| o.role == "change" && o.address == r.from) {
                println!("Checked: the change goes back to the same multisig address {}.", r.from);
            }
            let mut sk = if *seed_prompt {
                let seed = read_seed()?;
                let k = CeremonyKey::from_seed(p.network, &seed)?;
                println!("Seed key {} ({})", k.pubkey, k.path);
                *k.secret()
            } else {
                read_key(p.network)?
            };
            let res = (|| {
                let pos = multisig::check_signer(&p, &r, &sk)?;
                println!("This key is key {} of {} ({}).", pos + 1, r.n, r.pubkeys[pos]);
                if !ask_yes(&format!("Sign all {} inputs of transaction {}?", r.inputs, r.txid))? {
                    return Err(WalletError::Refused("not signed".into()));
                }
                multisig::sign(&mut p, &sk)
            })();
            sk.non_secure_erase();
            res?;
            let dest = out.as_ref().unwrap_or(file);
            p.save(dest, out.is_none())?;
            let r = multisig::review(&p)?;
            println!("Signed. Saved {}.", dest.display());
            print!("{}", r.signature_status());
            if r.is_complete() {
                println!("Enough signatures: zecnero-multisig broadcast {}", dest.display());
            }
        }
        Cmd::Combine { a, b, out } => {
            let (pa, _) = load_reviewed(cli, a)?;
            let (pb, _) = load_reviewed(cli, b)?;
            let c = multisig::combine(&pa, &pb)?;
            c.save(out, false)?;
            let r = multisig::review(&c)?;
            print_review(&r);
            println!("Saved {}.", out.display());
        }
        Cmd::Inspect { file } => {
            let (p, r) = load_reviewed(cli, file)?;
            print_review(&r);
            for (i, inp) in p.inputs.iter().enumerate() {
                println!(
                    "  input {i}: {}:{} {} ZMR{} sighash {}",
                    inp.txid,
                    inp.vout,
                    format_zmr(inp.value),
                    if inp.coinbase { " coinbase" } else { "" },
                    inp.sighash
                );
            }
            println!("All checks passed: the file matches its transaction, and every signature verifies.");
        }
        Cmd::Broadcast { file } => {
            let (p, r) = load_reviewed(cli, file)?;
            print!("{}", r.summary());
            let f = multisig::finalize(&p)?;
            let (rpc, tip) = connect(cli, p.network)?;
            if p.expiry_height != 0 && tip + 3 >= p.expiry_height {
                return Err(WalletError::Refused(format!(
                    "the transaction expires at block {} and the tip is {tip}; create a new one",
                    p.expiry_height
                )));
            }
            let spent: Vec<(&str, u32)> =
                p.inputs.iter().map(|i| (i.txid.as_str(), i.vout)).collect();
            let utxos = multisig::fetch_inputs(&rpc, p.network, &p.multisig.address, tip, &spent)?;
            for i in &p.inputs {
                match utxos.iter().find(|u| u.txid == i.txid && u.vout == i.vout) {
                    Some(u) if u.value == i.value && u.mature() => {}
                    Some(_) => return Err(WalletError::Refused(format!("{}:{} is not spendable yet", i.txid, i.vout))),
                    None => return Err(WalletError::Refused(format!("{}:{} is already spent (or unknown to the node)", i.txid, i.vout))),
                }
            }
            let got = rpc.send_raw_transaction(&hex::encode(&f.raw), &f.txid)?;
            if got != f.txid {
                return Err(WalletError::Internal(format!("the node reports txid {got}, expected {}", f.txid)));
            }
            println!("Broadcast. Fee {} ZMR.", format_zmr(f.fee));
            println!("txid {}", f.txid);
            if let Some(link) = multisig::explorer_link(p.network, &f.txid) {
                println!("{link}");
            }
        }
        Cmd::RedeemScript { m, pubkeys, out } => {
            let network = required_network(cli, "redeem-script")?;
            if let Some(o) = out {
                if o.exists() {
                    return Err(WalletError::FileExists(o.clone()));
                }
            }
            let ms = Multisig::from_pubkeys(*m, &multisig::parse_pubkeys(pubkeys)?)?;
            println!("redeem script: {}", hex::encode(&ms.script));
            println!("address:       {} ({network}, {}-of-{})", ms.address(network), ms.m, ms.n());
            for (i, pk) in ms.pubkeys.iter().enumerate() {
                println!("key {}:         {}", i + 1, hex::encode(pk.serialize()));
            }
            if let Some(o) = out {
                let kit = ceremony::recovery_kit(network, &ms, env!("CARGO_PKG_VERSION"), ceremony::self_sha256().as_deref());
                multisig::write_atomic(o, kit.as_bytes())?;
                println!("Recovery kit (no secrets) saved to {}.", o.display());
            }
        }
        Cmd::Keygen { dice: _, random, echo, out } => {
            let network = required_network(cli, "keygen")?;
            let source = if *random { EntropySource::OsRng } else { EntropySource::Dice };
            if source == EntropySource::OsRng && network == Network::Mainnet && !ceremony::MAINNET_OS_RNG_SUPPORTED {
                return Err(WalletError::Refused(
                    "keygen --random on Mainnet needs Linux (the getrandom system call, no fallback); use --dice".into(),
                ));
            }
            if let Some(o) = out {
                if o.exists() {
                    return Err(WalletError::FileExists(o.clone()));
                }
            }
            need_terminal_output()?;
            println!("Key ceremony, {network}. Key path {}. This command never uses the network.", ceremony::key_path(network));
            println!("Entropy source: {}.", source.describe());
            let entropy = match source {
                EntropySource::OsRng => {
                    if network == Network::Mainnet {
                        confirm_mainnet_os_rng()?;
                    }
                    ceremony::os_entropy()?
                }
                EntropySource::Dice => {
                    let rolls = read_rolls(*echo)?;
                    if let Some(w) = ceremony::dice_warning(&rolls) {
                        println!("WARNING: {w}");
                    }
                    ceremony::dice_to_entropy(&rolls)?
                }
            };
            let seed = ceremony::mnemonic_from_entropy(&entropy)?;
            drop(entropy);
            let key = CeremonyKey::from_seed(network, &seed)?;
            println!();
            if source == EntropySource::OsRng && network != Network::Mainnet {
                println!("Your 24 words. Write them down in order (on paper for a rehearsal), then check them with verify-seed:");
            } else {
                println!("Your 24 words. Write them down in order (on steel), then check them with verify-seed:");
            }
            {
                let words = Zeroizing::new(seed.words());
                for (i, w) in words.iter().enumerate() {
                    println!("  {:>2}. {w}", i + 1);
                }
            }
            drop(seed);
            println!();
            print_key(&key);
            println!("Entropy:         {}", source.as_str());
            print!("Press Enter when the words are written down (the screen is then cleared)...");
            std::io::stdout().flush()?;
            let mut s = String::new();
            std::io::stdin().lock().read_line(&mut s)?;
            clear_screen();
            println!("The words are no longer on screen. Record this public key for the multisig:");
            print_key(&key);
            println!("Entropy:         {}", source.as_str());
            if let Some(o) = out {
                multisig::write_atomic(o, ceremony::key_record(&key, source).as_bytes())?;
                println!("Public key record (no secrets) saved to {}.", o.display());
            }
            println!("Next: zecnero-multisig --network {} verify-seed --expect-pubkey {}", network.to_string().to_lowercase(), key.pubkey);
        }
        Cmd::VerifySeed { expect_pubkey } => {
            let network = required_network(cli, "verify-seed")?;
            let want = match expect_pubkey {
                Some(h) => Some(hex::encode(multisig::parse_pubkeys(h)?.first().ok_or_else(|| WalletError::Refused("empty --expect-pubkey".into()))?.serialize())),
                None => None,
            };
            let seed = read_seed()?;
            let key = CeremonyKey::from_seed(network, &seed)?;
            drop(seed);
            println!("Seed checksum OK.");
            print_key(&key);
            if let Some(w) = want {
                if w == key.pubkey {
                    println!("MATCH: this seed is the key {w}");
                } else {
                    println!("MISMATCH: expected {w}, this seed gives {}", key.pubkey);
                    return Err(WalletError::Refused("the seed does not match the expected public key".into()));
                }
            }
        }
        Cmd::Pubkey { key_prompt: _ } => {
            let network = network_of(cli)?;
            let mut sk = read_key(network)?;
            let pk = multisig::pubkey_hex(&sk);
            sk.non_secure_erase();
            println!("{pk}");
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match Cli::try_parse() {
        Ok(cli) => match run(&cli) {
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
    }
}
