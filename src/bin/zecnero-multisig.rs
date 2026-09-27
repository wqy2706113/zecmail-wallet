//! zecnero-multisig: spend from a P2SH m-of-n multisig address (such as the founder
//! address) with a partially signed transaction file that the key holders sign one after
//! another, each on their own computer.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use zecnero_wallet::multisig::{self, Amount, Dest, Multisig, Pst, Review};
use zecnero_wallet::rpc::Rpc;
use zecnero_wallet::{format_zmr, Network, NodeMode, RpcConfig, WalletError};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "zecnero-multisig",
    version,
    about = "Spend from a Zecnero P2SH multisig address (such as the founder address) with a partially signed transaction file",
    after_help = WORKFLOW
)]
struct Cli {
    /// testnet, regtest or mainnet. Commands that read a file use the file's network.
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
        /// Destination: a transparent address or a Sapling address.
        #[arg(long)]
        to: String,
        /// Amount in ZMR, e.g. 12.5
        #[arg(long, conflicts_with = "all", required_unless_present = "all")]
        amount: Option<String>,
        /// Send everything spendable (up to 100 inputs) less the fee, with no change.
        #[arg(long)]
        all: bool,
        /// Where change goes (default: back to --from). A Sapling address is allowed.
        #[arg(long)]
        change: Option<String>,
        /// Blocks until the transaction expires if not mined (0: never).
        #[arg(long, default_value_t = multisig::DEFAULT_EXPIRY_BLOCKS)]
        expiry_blocks: u32,
        /// Output file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Sign with one private key, read from a hidden prompt.
    Sign {
        file: PathBuf,
        /// Read the private key (WIF, as zecnero-keygen prints it) from a hidden terminal
        /// prompt. Required: keys are never read from arguments, files or the environment.
        #[arg(long, required = true)]
        key_prompt: bool,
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
    /// Print the redeem script and address for m of the given public keys, in that order.
    RedeemScript {
        #[arg(long)]
        m: u8,
        /// Public keys, hex, comma-separated.
        #[arg(long)]
        pubkeys: String,
    },
    /// Print the public key of a private key (WIF), read from a hidden prompt.
    Pubkey {
        #[arg(long, required = true)]
        key_prompt: bool,
    },
}

const WORKFLOW: &str = "Workflow: `create` (needs a node) -> `sign --key-prompt` by each key holder, on the \
same file in turn or on copies with --out and then `combine` -> `broadcast` (needs a node). \
`sign`, `combine` and `inspect` work offline. Every command re-reads the transaction inside \
the file and refuses a file that does not match it.";

fn network_of(cli: &Cli) -> Result<Network, WalletError> {
    cli.network.as_deref().unwrap_or("testnet").parse()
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

/// Reads one WIF key from a hidden prompt on the terminal.
fn read_key(network: Network) -> Result<secp256k1::SecretKey, WalletError> {
    if !std::io::stdin().is_terminal() {
        return Err(WalletError::Refused(
            "no terminal: the private key is only read from a hidden prompt on a terminal, never from a pipe, a file, \
             an argument or the environment"
                .into(),
        ));
    }
    let wif = Zeroizing::new(rpassword::prompt_password("Private key (WIF, input hidden): ")?);
    zecnero_wallet::keys::parse_wif(network, &wif)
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
                println!("Mainnet: coinbase outputs can only be spent into shielded (Sapling) outputs.");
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
            let plan = multisig::plan(network, tip + 1, &ms, &utxos, to_d, amount, change_d)?;
            // Re-check the chosen coins against fresh data (value, script, coinbase flag).
            let fresh = multisig::fetch_utxos(&rpc, network, from, tip, true)?;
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
            let pst = multisig::create(network, tip, *expiry_blocks, &ms, &plan, prover.as_ref())?;
            let r = multisig::review(&pst)?;
            println!();
            print!("{}", r.summary());
            if plan.dust_to_fee > 0 {
                println!("  (the fee includes {} zatoshis of change too small for an output)", plan.dust_to_fee);
            }
            pst.save(out, false)?;
            println!("Saved {} (unsigned). Each key holder now runs: zecnero-multisig sign {} --key-prompt", out.display(), out.display());
        }
        Cmd::Sign { file, key_prompt: _, out } => {
            let (mut p, r) = load_reviewed(cli, file)?;
            if let Some(o) = out {
                if o.exists() {
                    return Err(WalletError::FileExists(o.clone()));
                }
            }
            print_review(&r);
            let mut sk = read_key(p.network)?;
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
            let utxos = multisig::fetch_utxos(&rpc, p.network, &p.multisig.address, tip, true)?;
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
        Cmd::RedeemScript { m, pubkeys } => {
            let network = network_of(cli)?;
            let ms = Multisig::from_pubkeys(*m, &multisig::parse_pubkeys(pubkeys)?)?;
            println!("redeem script: {}", hex::encode(&ms.script));
            println!("address:       {} ({network}, {}-of-{})", ms.address(network), ms.m, ms.n());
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
