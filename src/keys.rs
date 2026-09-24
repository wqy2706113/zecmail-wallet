//! Seed phrases, BIP-44 transparent key derivation, WIF import and address encoding.

use ripemd::Ripemd160;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use zcash_protocol::consensus::NetworkConstants;
use zcash_transparent::keys::{AccountPrivKey, NonHardenedChildIndex, TransparentKeyScope};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, WalletError};
use crate::params::Network;

/// A BIP-39 seed phrase. Zeroized on drop.
pub struct SeedPhrase(Zeroizing<String>);

impl SeedPhrase {
    pub fn generate() -> SeedPhrase {
        let m = bip0039::Mnemonic::<bip0039::English>::generate(bip0039::Count::Words24);
        SeedPhrase(Zeroizing::new(m.phrase().to_string()))
    }

    /// Parses and normalizes (lowercase, single spaces). Checks word list and checksum.
    pub fn parse(words: &str) -> Result<SeedPhrase> {
        let norm = Zeroizing::new(
            words.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" "),
        );
        let n = norm.split(' ').count();
        if ![12, 15, 18, 21, 24].contains(&n) {
            return Err(WalletError::InvalidSeedPhrase(format!(
                "expected 24 words (or 12/15/18/21), got {n}"
            )));
        }
        bip0039::Mnemonic::<bip0039::English>::validate(norm.as_str())
            .map_err(|e| WalletError::InvalidSeedPhrase(e.to_string()))?;
        Ok(SeedPhrase(norm))
    }

    pub fn phrase(&self) -> &str {
        &self.0
    }

    pub fn words(&self) -> Vec<String> {
        self.0.split(' ').map(str::to_string).collect()
    }

    /// The 64-byte BIP-39 seed (empty BIP-39 passphrase).
    pub fn to_seed(&self) -> Zeroizing<[u8; 64]> {
        let m = bip0039::Mnemonic::<bip0039::English>::from_phrase(self.0.as_str())
            .expect("validated at construction");
        Zeroizing::new(m.to_seed(""))
    }
}

impl std::fmt::Debug for SeedPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SeedPhrase(<redacted>)")
    }
}

/// External (receive) or internal (change) BIP-44 chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Chain {
    External = 0,
    Internal = 1,
}

/// Derives the secret key at `m/44'/coin'/0'/chain/index`.
pub fn derive_secret(network: Network, seed: &[u8], chain: Chain, index: u32) -> Result<SecretKey> {
    let params = network.params();
    let acct = AccountPrivKey::from_seed(&params, seed, zip32::AccountId::ZERO)
        .map_err(|e| WalletError::Internal(format!("bip32: {e}")))?;
    let idx = NonHardenedChildIndex::from_index(index)
        .ok_or_else(|| WalletError::Internal("address index out of range".into()))?;
    let scope = match chain {
        Chain::External => TransparentKeyScope::EXTERNAL,
        Chain::Internal => TransparentKeyScope::INTERNAL,
    };
    acct.derive_secret_key(scope, idx)
        .map_err(|e| WalletError::Internal(format!("bip32: {e}")))
}

pub fn derivation_path(network: Network, chain: Chain, index: u32) -> String {
    format!("m/44'/{}'/0'/{}/{}", network.params().coin_type(), chain as u32, index)
}

pub fn pubkey_of(sk: &SecretKey) -> PublicKey {
    PublicKey::from_secret_key(&Secp256k1::signing_only(), sk)
}

/// HASH160 of the compressed public key.
pub fn hash160(pk: &PublicKey) -> [u8; 20] {
    Ripemd160::digest(Sha256::digest(pk.serialize())).into()
}

/// Base58Check P2PKH address for `network`.
pub fn encode_p2pkh(network: Network, hash: &[u8; 20]) -> String {
    let mut v = network.params().b58_pubkey_address_prefix().to_vec();
    v.extend_from_slice(hash);
    bs58::encode(v).with_check().into_string()
}

pub fn address_of(network: Network, sk: &SecretKey) -> String {
    encode_p2pkh(network, &hash160(&pubkey_of(sk)))
}

/// A parsed transparent destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    P2pkh([u8; 20]),
    P2sh([u8; 20]),
}

impl Destination {
    pub fn to_transparent(&self) -> zcash_transparent::address::TransparentAddress {
        use zcash_transparent::address::TransparentAddress;
        match self {
            Destination::P2pkh(h) => TransparentAddress::PublicKeyHash(*h),
            Destination::P2sh(h) => TransparentAddress::ScriptHash(*h),
        }
    }
}

/// Parses a destination address. Only Zecnero transparent addresses of `network` are
/// accepted; shielded/unified/TEX addresses get `ShieldedNotSupported`.
pub fn parse_destination(network: Network, addr: &str) -> Result<Destination> {
    let addr = addr.trim();
    if let Ok(bytes) = bs58::decode(addr).with_check(None).into_vec() {
        if bytes.len() == 22 {
            let prefix = [bytes[0], bytes[1]];
            let mut hash = [0u8; 20];
            hash.copy_from_slice(&bytes[2..]);
            let p = network.params();
            if prefix == p.b58_pubkey_address_prefix() {
                return Ok(Destination::P2pkh(hash));
            }
            if prefix == p.b58_script_address_prefix() {
                return Ok(Destination::P2sh(hash));
            }
            // Zecnero Mainnet transparent prefixes (spec §5.11).
            if prefix == [0x0B, 0xD3] || prefix == [0x0B, 0xD8] {
                return Err(WalletError::WrongNetwork {
                    expected: network,
                    found: "Mainnet".into(),
                });
            }
        }
        return Err(WalletError::InvalidAddress(format!(
            "{addr} is not a Zecnero {network} transparent address (Zcash t-addresses are not valid here)"
        )));
    }
    if let Ok(za) = zcash_address::ZcashAddress::try_from_encoded(addr) {
        let _ = za;
        return Err(WalletError::ShieldedNotSupported(addr.to_string()));
    }
    Err(WalletError::InvalidAddress(addr.to_string()))
}

/// Decodes a WIF key as printed by `zecnero-keygen` (network secret-key prefix, 32 bytes,
/// `0x01` compressed flag, Base58Check).
pub fn parse_wif(network: Network, wif: &str) -> Result<SecretKey> {
    let mut bytes = Zeroizing::new(
        bs58::decode(wif.trim())
            .with_check(None)
            .into_vec()
            .map_err(|_| WalletError::InvalidKey("not a Base58Check WIF key".into()))?,
    );
    let res = (|| {
        if bytes.len() == 33 {
            return Err(WalletError::InvalidKey(
                "uncompressed WIF keys are not supported (zecnero-keygen emits compressed keys)"
                    .into(),
            ));
        }
        if bytes.len() != 34 || bytes[33] != 0x01 {
            return Err(WalletError::InvalidKey("unexpected WIF length/format".into()));
        }
        let want = network.params().b58_secret_key_prefix();
        if bytes[0] != want[0] {
            let found = if bytes[0] == 0x80 { "Mainnet" } else { "an unknown network" };
            return Err(WalletError::WrongNetwork { expected: network, found: found.into() });
        }
        SecretKey::from_slice(&bytes[1..33])
            .map_err(|_| WalletError::InvalidKey("secret out of range".into()))
    })();
    bytes.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    // Vectors from zecnerod zebra-utils/src/lib.rs `keygen_test_vectors` (public test secrets).
    #[test]
    fn keygen_wif_vectors() {
        let sk = parse_wif(Network::Testnet, "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA")
            .unwrap();
        assert_eq!(address_of(Network::Testnet, &sk), "nmH2sBPxwa1KyUGqPf37WMsk9ZQrWM7uZ67");
        let sk = parse_wif(Network::Regtest, "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZoforEvMaELZnkp")
            .unwrap();
        assert_eq!(address_of(Network::Regtest, &sk), "nmFjRjhupgdgVhG9GW8USBQyWhoJ84tLMND");
        assert!(matches!(
            parse_wif(Network::Testnet, "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"),
            Err(WalletError::WrongNetwork { .. })
        ));
    }

    #[test]
    fn destinations() {
        let n = Network::Testnet;
        assert!(matches!(parse_destination(n, "nmH2sBPxwa1KyUGqPf37WMsk9ZQrWM7uZ67"), Ok(Destination::P2pkh(_))));
        assert!(matches!(
            parse_destination(n, "N1Bm72r9hZ9WvgLEDJiM3gPKNH4Ku4n3BGR"),
            Err(WalletError::WrongNetwork { .. })
        ));
        // Zcash testnet t-address.
        assert!(matches!(
            parse_destination(n, "tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU"),
            Err(WalletError::InvalidAddress(_))
        ));
        assert!(matches!(parse_destination(n, "garbage"), Err(WalletError::InvalidAddress(_))));
    }

    #[test]
    fn bip44_derivation_path_and_determinism() {
        // BIP-39 test mnemonic (public, all-"abandon" vector).
        let p = SeedPhrase::parse("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        let seed = p.to_seed();
        let a = derive_secret(Network::Testnet, &seed[..], Chain::External, 0).unwrap();
        let b = derive_secret(Network::Testnet, &seed[..], Chain::External, 0).unwrap();
        let c = derive_secret(Network::Testnet, &seed[..], Chain::Internal, 0).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(address_of(Network::Testnet, &a).starts_with("nm"));
        assert_eq!(derivation_path(Network::Testnet, Chain::Internal, 7), "m/44'/1'/0'/1/7");
        // Independent anchor: the widely published Bitcoin testnet BIP-44 vector for this
        // mnemonic at m/44'/1'/0'/0/0 is mkpZhYtJu2r87Js3pDiWJDmPte2NRZ8bJV. Same path, same
        // key, so the same HASH160 under Zecnero's "nm" prefix.
        let btc = bs58::decode("mkpZhYtJu2r87Js3pDiWJDmPte2NRZ8bJV").with_check(None).into_vec().unwrap();
        assert_eq!(&btc[1..], &hash160(&pubkey_of(&a))[..]);
    }

    #[test]
    fn seed_phrase_validation() {
        assert!(SeedPhrase::parse("abandon abandon").is_err());
        let s = SeedPhrase::generate();
        assert_eq!(s.words().len(), 24);
        assert!(SeedPhrase::parse(&s.phrase().to_uppercase()).is_ok());
    }
}
