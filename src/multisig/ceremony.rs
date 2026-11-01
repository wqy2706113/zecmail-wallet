//! The offline key ceremony for a multisig's keys (the founder 2-of-3): a 24-word seed from
//! 99 dice rolls or from the operating system's random number generator, the one transparent
//! key each seed stands for, and the public recovery kit.
//!
//! The entropy source of each key ([`EntropySource`]) is shown and written into its public
//! key record (`entropy: dice` / `entropy: os-rng`). Dice need nothing but the rolls and can
//! be checked by hand; the OS generator ([`os_entropy`], getrandom(2) with no fallback) needs
//! trust in the computer and the program. On Mainnet the tool asks for
//! [`MAINNET_OS_RNG_CONFIRMATION`] typed at the terminal before using the OS generator.
//!
//! # Dice to entropy
//!
//! The 99 rolls r_1 .. r_99 (each 1..6) are read as the digits of one base-6 number, first
//! roll most significant, with face 6 as digit 5 and face 1 as digit 0:
//!
//! ```text
//! N = sum_{i=1}^{99} (r_i - 1) * 6^(99 - i)          0 <= N <= 6^99 - 1
//! ```
//!
//! and the 256 bits of BIP-39 entropy are N written as 32 bytes, big-endian. No hash and no
//! modular reduction: 6^99 ~ 2^255.91 is below 2^256, so N always fits, and different roll
//! sequences always give different entropy. Fair dice make N uniform on [0, 6^99), which is
//! 255.91 bits, 0.09 bits short of a uniform 256-bit value. The only visible effect is that
//! the top bit is 1 with probability (6^99 - 2^255) / 6^99 ~ 0.47 instead of 0.5; a 255.9-bit
//! key is far beyond any search, and BIP-39 checksums and BIP-32 derivation do not need
//! uniform entropy. Taking N "mod 2^256" is the same thing, since N < 2^256.
//!
//! Why not a hash, as Coldcard and SeedSigner do (both SHA-256 the rolls typed as a string of
//! digits and use the digest as the entropy, asking for at least 99 rolls for 24 words): the
//! exact conversion can be checked with pencil and paper or `bc`, needs no hash
//! implementation to trust, and makes the tool's claim ("these words are exactly your rolls")
//! verifiable. The price is that the words differ from the ones those devices would show
//! for the same rolls; a hash would also absorb bad dice, which this method does not, so the
//! tool warns about implausible face counts.
//!
//! # The key
//!
//! Each seed (empty BIP-39 passphrase) stands for exactly one key, the wallet's first
//! transparent receiving key: `m/44'/8733'/0'/0/0` on Mainnet, `m/44'/1'/0'/0/0` on Testnet
//! and Regtest ([`crate::keys::derive_secret`] with the external chain, index 0). Restoring
//! the seed in zecnero-wallet shows the same key's address as its first transparent address.

use secp256k1::SecretKey;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use super::Multisig;
use crate::error::{Result, WalletError};
use crate::keys::{self, Chain, SeedPhrase};
use crate::params::Network;

/// Rolls of a six-sided die for 24 words: ceil(256 / log2 6) = 99.
pub const DICE_ROLLS: usize = 99;
/// Words in the seed phrase the ceremony uses.
pub const SEED_WORDS: usize = 24;
/// The key's chain and index under `m/44'/coin'/0'`.
pub const KEY_CHAIN: Chain = Chain::External;
pub const KEY_INDEX: u32 = 0;

fn refused(msg: impl Into<String>) -> WalletError {
    WalletError::Refused(msg.into())
}

/// The documented derivation path of a ceremony key.
pub fn key_path(network: Network) -> String {
    keys::derivation_path(network, KEY_CHAIN, KEY_INDEX)
}

/// Checks one line of typed rolls: digits 1-6, with spaces allowed between them. Returns the
/// rolls, or an error naming the first bad character's position (never its neighbours).
pub fn parse_rolls(line: &str) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(line.len()));
    for (i, c) in line.chars().enumerate() {
        match c {
            '1'..='6' => out.push(c as u8 - b'0'),
            ' ' | '\t' | ',' => {}
            _ => return Err(refused(format!("character {} is not a die face 1-6; that line was discarded", i + 1))),
        }
    }
    Ok(out)
}

/// 99 rolls -> 32 bytes of entropy, exactly as in the module documentation.
pub fn dice_to_entropy(rolls: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    if rolls.len() != DICE_ROLLS {
        return Err(refused(format!("expected exactly {DICE_ROLLS} rolls, got {}", rolls.len())));
    }
    let mut n = Zeroizing::new([0u8; 32]);
    for &r in rolls {
        if !(1..=6).contains(&r) {
            return Err(refused("a roll is not 1-6"));
        }
        // n = n * 6 + (r - 1), big-endian.
        let mut carry = (r - 1) as u16;
        for b in n.iter_mut().rev() {
            let v = *b as u16 * 6 + carry;
            *b = v as u8;
            carry = v >> 8;
        }
        if carry != 0 {
            // Unreachable: 6^99 < 2^256.
            return Err(WalletError::Internal("dice entropy overflow".into()));
        }
    }
    Ok(n)
}

/// Where a ceremony key's 256 bits of entropy came from. keygen shows it and writes it into
/// the public key record (`entropy: dice` or `entropy: os-rng`), so the ceremony log says how
/// each key was made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySource {
    /// 99 rolls of a six-sided die, typed at a hidden prompt ([`dice_to_entropy`]).
    Dice,
    /// The operating system's random number generator ([`os_entropy`]).
    OsRng,
}

impl EntropySource {
    /// The token in the key record: `dice` or `os-rng`.
    pub fn as_str(self) -> &'static str {
        match self {
            EntropySource::Dice => "dice",
            EntropySource::OsRng => "os-rng",
        }
    }

    /// One line for the screen, naming the source exactly.
    pub fn describe(self) -> &'static str {
        match self {
            EntropySource::Dice => {
                "dice: 99 rolls of a six-sided die, read as one base-6 number and used directly as the 256-bit BIP-39 entropy"
            }
            #[cfg(target_os = "linux")]
            EntropySource::OsRng => {
                "os-rng: 32 bytes (256 bits) from the Linux kernel's random number generator through the getrandom \
                 system call (flags 0: it waits until the kernel generator is seeded), used directly as the BIP-39 \
                 entropy; no dice, no fallback"
            }
            #[cfg(not(target_os = "linux"))]
            EntropySource::OsRng => "os-rng: 32 bytes (256 bits) from the operating system's random number generator, no dice",
        }
    }
}

/// What must be typed at the terminal before `keygen --random` makes a Mainnet key.
pub const MAINNET_OS_RNG_CONFIRMATION: &str = "MAINNET";

/// Mainnet keys from the operating system's generator are made only where [`os_entropy`]
/// calls getrandom(2) directly, with no fallback (Linux, which is what Tails runs).
pub const MAINNET_OS_RNG_SUPPORTED: bool = cfg!(target_os = "linux");

/// True when the line typed at the confirmation prompt is exactly
/// [`MAINNET_OS_RNG_CONFIRMATION`] (capitals; surrounding spaces and the line end ignored).
pub fn mainnet_os_rng_confirmed(typed: &str) -> bool {
    typed.trim() == MAINNET_OS_RNG_CONFIRMATION
}

/// 32 bytes of entropy from the operating system's random number generator, for
/// `keygen --random`. On Linux this is the getrandom(2) system call with flags 0 (it blocks
/// until the kernel's generator is initialised, then never blocks), called directly: any
/// error, including a kernel without getrandom, fails with no key made and no fallback to
/// /dev/urandom or anything else. All zeros (a broken generator) fails too.
pub fn os_entropy() -> Result<Zeroizing<[u8; 32]>> {
    let mut n = Zeroizing::new([0u8; 32]);
    fill_os_random(&mut n[..])?;
    if n.iter().all(|b| *b == 0) {
        return Err(WalletError::Internal("the operating system's random number generator returned zeros; no key was made".into()));
    }
    Ok(n)
}

#[cfg(target_os = "linux")]
fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    let mut got = 0;
    while got < buf.len() {
        let rest = &mut buf[got..];
        // SAFETY: getrandom writes at most rest.len() bytes into rest.
        let r = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if r < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(WalletError::Internal(format!("getrandom failed ({e}); no key was made")));
        }
        if r == 0 {
            return Err(WalletError::Internal("getrandom returned no bytes; no key was made".into()));
        }
        got += r as usize;
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn fill_os_random(buf: &mut [u8]) -> Result<()> {
    use rand::RngCore;
    rand::rngs::OsRng
        .try_fill_bytes(buf)
        .map_err(|e| WalletError::Internal(format!("the operating system's random number generator failed ({e}); no key was made")))
}

/// The public key record keygen writes with `--out`: network, path, public key, address and
/// entropy source. Nothing secret.
pub fn key_record(key: &CeremonyKey, entropy: EntropySource) -> String {
    format!(
        "network: {}\npath: {}\npubkey: {}\naddress: {}\nentropy: {}\n",
        key.network,
        key.path,
        key.pubkey,
        key.address,
        entropy.as_str()
    )
}

/// A warning when the face counts are implausible for a fair die (a roll typed wrongly, a
/// loaded die, or not rolling at all). Expected count per face 16.5; a fair die gives a count
/// outside 4..=32 with probability about 1e-4 per face.
pub fn dice_warning(rolls: &[u8]) -> Option<String> {
    let mut counts = [0usize; 6];
    for &r in rolls {
        if (1..=6).contains(&r) {
            counts[(r - 1) as usize] += 1;
        }
    }
    let bad = counts.iter().any(|&c| !(4..=32).contains(&c));
    let longest = rolls.chunk_by(|a, b| a == b).map(|c| c.len()).max().unwrap_or(0);
    if bad || longest >= 8 {
        counts.zeroize();
        return Some("the rolls do not look like a fair die (a face is far too common or too rare, or a long run of one face). Roll again with a real die unless you are testing.".into());
    }
    counts.zeroize();
    None
}

/// The 24-word phrase for 32 bytes of entropy.
pub fn mnemonic_from_entropy(entropy: &[u8; 32]) -> Result<SeedPhrase> {
    let m = bip0039::Mnemonic::<bip0039::English>::from_entropy(entropy.to_vec())
        .map_err(|e| WalletError::Internal(format!("bip39: {e}")))?;
    SeedPhrase::parse(m.phrase())
}

/// A word as typed from a backup: the full word, or its first four letters (BIP-39 English
/// words are unique in their first four), case-insensitive. None when not in the word list.
pub fn resolve_word(typed: &str) -> Option<&'static str> {
    use bip0039::Language;
    let t = Zeroizing::new(typed.trim().to_lowercase());
    if let Some(i) = bip0039::English::index_of(t.as_str()) {
        return Some(bip0039::English::word_of(i));
    }
    if t.len() >= 4 {
        if let [w] = bip0039::English::words_by_prefix(t.as_str()) {
            return Some(w);
        }
    }
    None
}

/// The ceremony key of a seed phrase: public data plus the secret key (erased on drop).
pub struct CeremonyKey {
    pub network: Network,
    pub path: String,
    pub pubkey: String,
    pub address: String,
    secret: SecretKey,
}

impl CeremonyKey {
    pub fn from_seed(network: Network, seed: &SeedPhrase) -> Result<CeremonyKey> {
        if seed.words().len() != SEED_WORDS {
            return Err(WalletError::InvalidSeedPhrase(format!("the ceremony uses {SEED_WORDS} words")));
        }
        let s = seed.to_seed();
        let secret = keys::derive_secret(network, &s[..], KEY_CHAIN, KEY_INDEX)?;
        Ok(CeremonyKey {
            network,
            path: key_path(network),
            pubkey: hex::encode(keys::pubkey_of(&secret).serialize()),
            address: keys::address_of(network, &secret),
            secret,
        })
    }

    pub fn secret(&self) -> &SecretKey {
        &self.secret
    }
}

impl Drop for CeremonyKey {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}

/// SHA-256 of the running executable, hex, for the recovery kit.
pub fn self_sha256() -> Option<String> {
    let bytes = std::fs::read(std::env::current_exe().ok()?).ok()?;
    Some(hex::encode(Sha256::digest(bytes)))
}

/// The recovery kit: everything needed to find and spend the multisig again, given m of the
/// seeds, and nothing secret.
pub fn recovery_kit(network: Network, ms: &Multisig, tool_version: &str, tool_sha256: Option<&str>) -> String {
    let mut s = String::new();
    let address = ms.address(network);
    s += "ZECNERO MULTISIG RECOVERY KIT\n";
    s += "=============================\n";
    s += "This file contains NO secrets. It is safe to copy, print and store with each seed backup.\n\n";
    s += &format!("Network:          {network}\n");
    s += &format!("Multisig:         {}-of-{} P2SH\n", ms.m, ms.n());
    s += &format!("P2SH address:     {address}\n");
    s += "Public keys, in redeem script order (the order matters: it defines the address):\n";
    for (i, pk) in ms.pubkeys.iter().enumerate() {
        s += &format!("  key {}: {}\n", i + 1, hex::encode(pk.serialize()));
    }
    s += &format!("Redeem script:    {}\n", hex::encode(&ms.script));
    s += &format!("Derivation path:  {} of each 24-word seed, empty BIP-39 passphrase\n", key_path(network));
    s += &format!("Created with:     zecnero-multisig {tool_version}\n");
    s += &format!("Tool SHA-256:     {}\n\n", tool_sha256.unwrap_or("unknown"));
    let net = format!("--network {}", network.to_string().to_lowercase());
    s += &format!(
        "TO CHECK A SEED BACKUP (offline):\n\
         \x20 zecnero-multisig {net} verify-seed --expect-pubkey <key N above>\n\
         \x20 Type the 24 words (or their first 4 letters). It must print MATCH.\n\n\
         TO REBUILD THE ADDRESS (offline):\n\
         \x20 zecnero-multisig {net} redeem-script --m {m} --pubkeys <key 1>,<key 2>,<key 3>\n\
         \x20 It must print the redeem script and the P2SH address above.\n\n",
        m = ms.m,
    );
    s += &spend_section(network, ms);
    s += "Without the tool: any wallet that can sign a P2SH multisig input with a BIP-32 key at\n\
          the path above, a ZIP-244 (v5) sighash and the consensus branch id below can spend it.\n\
          Signatures go in the scriptSig as OP_0 <sig>... <redeem script>, in key order.\n\n";
    s += &branch_id_section(network, tool_version);
    s
}

/// The kit's spending steps under the network's rules. Where transactions may have no
/// transparent outputs (Mainnet from height 1, the Testnet from NU1), change cannot go back
/// to the multisig: it goes to a shielded address given to `create` with `--change` and to
/// `sign` with `--expect-change`, or `--all` leaves none. Mainnet, and the Testnet from NU2,
/// are also Orchard only; `sign` checks the destination with `--expect-to` (required on
/// Mainnet).
fn spend_section(network: Network, ms: &Multisig) -> String {
    let address = ms.address(network);
    let net = format!("--network {}", network.to_string().to_lowercase());
    let (m, n) = (ms.m, ms.n());
    let mut s = format!("TO SPEND ({m} of the {n} seeds needed):\n");
    let Some(from) = network.shielded_only_height() else {
        s += &format!(
            "\x20 1. Online:  zecnero-multisig {net} create --from {address} \\\n\
             \x20               --redeem-script <redeem script above> --to <address> --amount <ZMR> --out spend.psbt\n\
             \x20 2. Offline, key holder A: zecnero-multisig {net} sign spend.psbt --seed-prompt\n\
             \x20    Check the destination, amount, fee, branch id and that change goes back to {address}.\n\
             \x20 3. Offline, key holder B: the same, on the file A signed (or on a copy, then `combine`).\n\
             \x20 4. Online:  zecnero-multisig {net} broadcast spend.psbt\n\n"
        );
        if network == Network::Regtest {
            s += "  From the node's NU1 height, change cannot go back to the multisig: use the steps of the\n\
                  \x20 Testnet kit (--change and --expect-change, or --all).\n\n";
        }
        return s;
    };
    let when = if from <= 1 {
        String::new()
    } else {
        format!(" from block {from} (NU1),")
    };
    s += &format!(
        "\x20 On {network},{when} a spend has no transparent outputs,\n\
         \x20 and the coins this address receives are mined (coinbase) coins, which can only be spent\n\
         \x20 into shielded outputs. So the change never goes back to the multisig address: it goes to\n\
         \x20 a shielded address of yours, given to `create` with --change and to `sign` with\n\
         \x20 --expect-change. With --all instead of --amount and --change, everything spendable is\n\
         \x20 sent, less the fee, with no change.\n"
    );
    match network.orchard_only_height() {
        Some(_) if network == Network::Mainnet => {
            s += "  Mainnet is Orchard only: the destination and the change are unified addresses with an\n\
                  \x20 Orchard receiver. `sign` needs --expect-to <destination> on Mainnet and shows the Orchard\n\
                  \x20 receiver it decrypts from the transaction, in groups of 8 characters: check it.\n";
        }
        Some(h) => {
            s += &format!(
                "\x20 From block {h} (NU2), {network} is Orchard only: the destination and the change are\n\
                 \x20 unified addresses with an Orchard receiver. `sign` shows the Orchard receiver it\n\
                 \x20 decrypts from the transaction, in groups of 8 characters: check it.\n"
            );
        }
        None => {}
    }
    s += &format!(
        "\x20 1. Online:  zecnero-multisig {net} create --from {address} \\\n\
         \x20               --redeem-script <redeem script above> --to <address> --amount <ZMR> \\\n\
         \x20               --change <your shielded address> --out spend.psbt\n\
         \x20 2. Offline, key holder A: zecnero-multisig {net} sign spend.psbt --seed-prompt \\\n\
         \x20               --expect-to <destination> --expect-change <your shielded address>\n\
         \x20    Check the destination, amount, fee, change address and branch id it shows.\n\
         \x20 3. Offline, key holder B: the same, on the file A signed (or on a copy, then `combine`).\n\
         \x20 4. Online:  zecnero-multisig {net} broadcast spend.psbt\n\n"
    );
    s
}

/// The kit's branch id section: how the id is chosen, shown and checked, and, except on
/// Mainnet, the ids this build knows. The id depends on the network and the height and
/// changes at network upgrades, so no single number is given as the one to use. Mainnet's id
/// from height 1 is the one its launch release activates there, so the Mainnet kit names
/// none.
fn branch_id_section(network: Network, tool_version: &str) -> String {
    let mut s = String::from(
        "CONSENSUS BRANCH ID (part of what is signed; it depends on the network and the block height):\n\
         \x20 A spend is signed for the branch id of the block it will be mined in, and the ZIP-244\n\
         \x20 sighash commits to it: a signature made for another id is not valid. `create` takes the\n\
         \x20 id for the node's next block from the network and the height, refuses if the node's\n\
         \x20 `getblockchaininfo` \"consensus\" -> \"nextblock\" is a different id, and records it in the\n\
         \x20 spend file. `sign` shows it on the offline computer (\"Branch id:\") before the seed is\n\
         \x20 typed, and refuses an id that is not the one for the file's network and height. A network\n\
         \x20 upgrade changes the id: then use a tool release that knows the upgrade (an older one\n\
         \x20 refuses rather than sign for the wrong id). Without the tool, use the node's \"nextblock\"\n\
         \x20 value, and an expiry height below the next upgrade.\n",
    );
    if network == Network::Mainnet {
        s += "  Mainnet's id from height 1 is the one its launch release activates there, and each later\n\
              \x20 upgrade changes it. This kit names no id: take it from the node, and check the one\n\
              \x20 `sign` shows.\n";
        return s;
    }
    s += &format!("\x20 Branch ids zecnero-multisig {tool_version} signs with on {network}:\n");
    for (h, b) in crate::params::branch_schedule(network) {
        let id = u32::from(b);
        let name = crate::params::upgrade_name(id).map(|n| format!(" ({n})")).unwrap_or_default();
        s += &format!("    0x{id:08X}{name} from height {h}\n");
    }
    if network == Network::Regtest {
        s += "    NU1, NU2: from the node's configured heights\n";
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shared vectors, also checked by tests/vectors/check_ceremony_vectors.py, an
    /// independent implementation (Python standard library only).
    const VECTORS: &str = include_str!("../../tests/vectors/ceremony-vectors.json");

    fn rolls_of(s: &str) -> Vec<u8> {
        parse_rolls(s).unwrap().to_vec()
    }

    #[test]
    fn entropy_edges() {
        let ones = vec![1u8; 99];
        assert_eq!(*dice_to_entropy(&ones).unwrap(), [0u8; 32]);
        let mut last6 = ones.clone();
        last6[98] = 6;
        let mut want = [0u8; 32];
        want[31] = 5;
        assert_eq!(*dice_to_entropy(&last6).unwrap(), want);
        // All sixes: 6^99 - 1 = 2^99 * 3^99 - 1, below 2^256 (checked with Python's integers).
        let max = dice_to_entropy(&[6u8; 99]).unwrap();
        assert_eq!(hex::encode(*max), "f0bb8a1bbde9163b9e053e8f918bf8e4d34034d7ffffffffffffffffffffffff");
        assert!(dice_to_entropy(&[1u8; 98]).is_err());
        assert!(dice_to_entropy(&[1u8; 100]).is_err());
        let mut seven = vec![1u8; 99];
        seven[3] = 7;
        assert!(dice_to_entropy(&seven).is_err());
    }

    #[test]
    fn roll_parsing() {
        assert_eq!(rolls_of("1 2,3\t456"), vec![1, 2, 3, 4, 5, 6]);
        for bad in ["0", "7", "1a", "12-3", "é"] {
            assert!(parse_rolls(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn word_resolution() {
        assert_eq!(resolve_word("abandon"), Some("abandon"));
        assert_eq!(resolve_word("ABAN"), Some("abandon"));
        assert_eq!(resolve_word("zoo"), Some("zoo"));
        assert_eq!(resolve_word("aba"), None); // three letters: not unique
        assert_eq!(resolve_word("abandonx"), None);
        assert_eq!(resolve_word("xyzzy"), None);
    }

    #[test]
    fn fairness_warning() {
        assert!(dice_warning(&[1u8; 99]).is_some());
        let fair: Vec<u8> = (0..99).map(|i| (i * 5 % 6 + 1) as u8).collect();
        assert!(dice_warning(&fair).is_none());
    }

    #[test]
    fn shared_vectors() {
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let cases = v["cases"].as_array().unwrap();
        assert!(cases.len() >= 3);
        for c in cases {
            let rolls = rolls_of(c["rolls"].as_str().unwrap());
            let e = dice_to_entropy(&rolls).unwrap();
            assert_eq!(hex::encode(*e), c["entropy"].as_str().unwrap());
            let seed = mnemonic_from_entropy(&e).unwrap();
            assert_eq!(seed.phrase(), c["mnemonic"].as_str().unwrap());
            assert_eq!(hex::encode(&seed.to_seed()[..]), c["bip39_seed"].as_str().unwrap());
            for (net, key) in [(Network::Mainnet, "mainnet"), (Network::Testnet, "testnet"), (Network::Regtest, "regtest")] {
                let k = CeremonyKey::from_seed(net, &seed).unwrap();
                let want = &c[key];
                assert_eq!(k.path, want["path"].as_str().unwrap());
                assert_eq!(k.pubkey, want["pubkey"].as_str().unwrap(), "{key}");
                assert_eq!(k.address, want["address"].as_str().unwrap(), "{key}");
            }
        }
        // The 2-of-3 of the first three cases, in that order.
        for (net, key) in [(Network::Mainnet, "mainnet"), (Network::Testnet, "testnet"), (Network::Regtest, "regtest")] {
            let want = &v["multisig_2_of_3"][key];
            let pks: Vec<_> = cases[..3]
                .iter()
                .map(|c| {
                    let pk = hex::decode(c[key]["pubkey"].as_str().unwrap()).unwrap();
                    secp256k1::PublicKey::from_slice(&pk).unwrap()
                })
                .collect();
            let ms = Multisig::from_pubkeys(2, &pks).unwrap();
            assert_eq!(hex::encode(&ms.script), want["redeem_script"].as_str().unwrap());
            assert_eq!(ms.address(net), want["address"].as_str().unwrap(), "{key}");
        }
    }

    #[test]
    fn os_entropy_is_fresh() {
        let a = os_entropy().unwrap();
        let b = os_entropy().unwrap();
        assert_ne!(*a, *b);
        assert_ne!(*a, [0u8; 32]);
        assert_eq!(mnemonic_from_entropy(&a).unwrap().words().len(), SEED_WORDS);
    }

    #[test]
    fn mainnet_confirmation_is_exact() {
        assert!(mainnet_os_rng_confirmed("MAINNET"));
        assert!(mainnet_os_rng_confirmed("MAINNET\n"));
        assert!(mainnet_os_rng_confirmed("  MAINNET \r\n"));
        for no in ["", "\n", "mainnet", "Mainnet", "yes", "y", "MAINNET!", "MAIN NET", "TESTNET", "MAINNETMAINNET"] {
            assert!(!mainnet_os_rng_confirmed(no), "{no:?}");
        }
        assert_eq!(MAINNET_OS_RNG_SUPPORTED, cfg!(target_os = "linux"));
    }

    /// The public record names the entropy source and carries nothing secret.
    #[test]
    fn key_record_names_the_entropy_source() {
        let seed = mnemonic_from_entropy(&[7u8; 32]).unwrap();
        let k = CeremonyKey::from_seed(Network::Mainnet, &seed).unwrap();
        for (src, token) in [(EntropySource::Dice, "dice"), (EntropySource::OsRng, "os-rng")] {
            let rec = key_record(&k, src);
            assert_eq!(
                rec,
                format!("network: Mainnet\npath: m/44'/8733'/0'/0/0\npubkey: {}\naddress: {}\nentropy: {token}\n", k.pubkey, k.address)
            );
            assert!(src.describe().starts_with(token));
            let words = seed.words();
            assert!(!words.windows(2).any(|w| rec.contains(&w.join(" "))));
            assert!(!rec.contains(&hex::encode(k.secret().secret_bytes())));
        }
    }

    /// Mainnet parameters: coin type 8733, P2PKH "N1..." and P2SH "N3..." addresses.
    #[test]
    fn mainnet_path_and_encodings() {
        assert_eq!(key_path(Network::Mainnet), "m/44'/8733'/0'/0/0");
        assert_eq!(key_path(Network::Testnet), "m/44'/1'/0'/0/0");
        assert_eq!(key_path(Network::Regtest), "m/44'/1'/0'/0/0");
        let seed = mnemonic_from_entropy(&[0u8; 32]).unwrap();
        let k = CeremonyKey::from_seed(Network::Mainnet, &seed).unwrap();
        // Same seed, same path, through the wallet's own derivation.
        let direct = keys::derive_secret(Network::Mainnet, &seed.to_seed()[..], Chain::External, 0).unwrap();
        assert_eq!(k.secret(), &direct);
        let pk = keys::pubkey_of(&direct);
        assert_eq!(k.address, keys::encode_p2pkh(Network::Mainnet, &keys::hash160(&pk)));
        let ms = Multisig::from_pubkeys(1, &[pk]).unwrap();
        let a = ms.address(Network::Mainnet);
        assert!(k.address.starts_with("N1") && a.starts_with("N3"), "{} {a}", k.address);
        assert_eq!(crate::keys::parse_destination(Network::Mainnet, &a).unwrap(), keys::Destination::P2sh(ms.script_hash()));
        assert!(crate::keys::parse_destination(Network::Testnet, &a).is_err(), "a Mainnet address is not valid on Testnet");
    }

    #[test]
    fn kit_has_no_secrets_and_all_the_public_data() {
        let v: serde_json::Value = serde_json::from_str(VECTORS).unwrap();
        let c = &v["cases"][0];
        let seed = SeedPhrase::parse(c["mnemonic"].as_str().unwrap()).unwrap();
        let k = CeremonyKey::from_seed(Network::Mainnet, &seed).unwrap();
        let ms = Multisig::from_pubkeys(1, &[keys::pubkey_of(k.secret())]).unwrap();
        let kit = recovery_kit(Network::Mainnet, &ms, "9.9.9", Some("ab"));
        assert!(kit.contains(&k.pubkey) && kit.contains(&ms.address(Network::Mainnet)) && kit.contains("m/44'/8733'/0'/0/0"));
        assert!(kit.contains("1-of-1") && kit.contains(&hex::encode(&ms.script)) && kit.contains("9.9.9"));
        // Kit text uses ordinary English, some of it BIP-39 words; no two seed words in a row.
        let words = seed.words();
        for pair in words.windows(2) {
            assert!(!kit.contains(&pair.join(" ")), "seed words in the kit");
        }
        assert!(!kit.contains(&hex::encode(k.secret().secret_bytes())));
        // Mainnet's id from block 1 is its launch release's: the kit names no id (never the
        // Genesis branch, nor this build's own schedule) and says where to take it from.
        for id in ["01524d5a", "02524d5a", "03524d5a"] {
            assert!(!kit.to_ascii_lowercase().contains(id), "{id}: {kit}");
        }
        assert!(kit.contains("\"nextblock\"") && kit.contains("This kit names no id"), "{kit}");
    }

    /// The spending steps follow the network's rules. On Mainnet a spend has no transparent
    /// outputs and is Orchard only, so the change never goes back to the multisig: `create`
    /// takes --change, `sign` --expect-change (or --all, no change), and every command names
    /// the network. The signer is told to check the branch id `sign` shows.
    #[test]
    fn kit_spend_steps_per_network() {
        let ms = Multisig::from_pubkeys(
            2,
            &[1u8, 2, 3].map(|i| keys::pubkey_of(&SecretKey::from_slice(&[i; 32]).unwrap())),
        )
        .unwrap();
        let kit = recovery_kit(Network::Mainnet, &ms, "9.9.9", None);
        let address = ms.address(Network::Mainnet);
        assert!(!kit.contains("change goes back to"), "{kit}");
        assert!(
            kit.contains("change never goes back to the multisig address"),
            "{kit}"
        );
        assert!(
            kit.contains("--change <your shielded address>")
                && kit.contains("--expect-change <your shielded address>"),
            "{kit}"
        );
        assert!(
            kit.contains("With --all") && kit.contains("Mainnet is Orchard only"),
            "{kit}"
        );
        assert!(
            kit.contains("--expect-to <destination>")
                && kit.contains("needs --expect-to <destination> on Mainnet"),
            "{kit}"
        );
        for step in [
            format!("zecnero-multisig --network mainnet create --from {address}"),
            "zecnero-multisig --network mainnet sign spend.psbt --seed-prompt".into(),
            "zecnero-multisig --network mainnet broadcast spend.psbt".into(),
        ] {
            assert!(kit.contains(&step), "{step}: {kit}");
        }
        assert!(
            kit.contains("branch id it shows") && kit.contains("\"Branch id:\""),
            "{kit}"
        );
        // The Testnet: no transparent outputs from NU1, and Orchard only from NU2.
        let kit = recovery_kit(Network::Testnet, &ms, "9.9.9", None);
        let (nu1, nu2) = (
            crate::params::TESTNET_NU1_HEIGHT,
            crate::params::TESTNET_NU2_HEIGHT,
        );
        assert!(
            kit.contains(&format!(
                "On Testnet, from block {nu1} (NU1), a spend has no transparent outputs"
            )),
            "{kit}"
        );
        assert!(
            kit.contains(&format!("From block {nu2} (NU2), Testnet is Orchard only")),
            "{kit}"
        );
        assert!(!kit.contains("change goes back to"), "{kit}");
        assert!(
            kit.contains("--expect-change <your shielded address>"),
            "{kit}"
        );
    }

    #[test]
    fn kit_branch_ids_per_network() {
        let ms = Multisig::from_pubkeys(1, &[keys::pubkey_of(&SecretKey::from_slice(&[7; 32]).unwrap())]).unwrap();
        let kit = recovery_kit(Network::Testnet, &ms, "9.9.9", None);
        let nu1 = crate::params::TESTNET_NU1_HEIGHT;
        let nu2 = crate::params::TESTNET_NU2_HEIGHT;
        assert!(kit.contains("0x01524D5A (Genesis) from height 1\n"), "{kit}");
        assert!(kit.contains(&format!("0x02524D5A (NU1) from height {nu1}\n")), "{kit}");
        assert!(kit.contains(&format!("0x03524D5A (NU2) from height {nu2}\n")), "{kit}");
    }
}
