//! Bitcoin-style signed messages with Zecnero's prefix, made with a transparent (`nm…`) key.
//!
//! The format is Bitcoin's `signmessage`: a 65-byte recoverable signature, base64, over
//! `double-SHA-256(varstr("Zecnero Signed Message:\n") || varstr(message))`. The first byte is
//! `27 + 4 + recovery id` (the key is compressed, as every WIF from zecnero-keygen is).
//! zecnero-pool checks these for payout address registrations (`src/register.rs`).

use base64::Engine;
use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

use crate::keys::{address_of, encode_p2pkh};
use crate::params::Network;

/// The signed-message prefix.
pub const MAGIC: &str = "Zecnero Signed Message:\n";

fn varstr(out: &mut Vec<u8>, s: &[u8]) {
    match s.len() {
        n if n < 0xfd => out.push(n as u8),
        n if n <= 0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        n => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
    out.extend_from_slice(s);
}

/// The hash a signed message signs.
pub fn digest(message: &str) -> [u8; 32] {
    let mut data = vec![];
    varstr(&mut data, MAGIC.as_bytes());
    varstr(&mut data, message.as_bytes());
    Sha256::digest(Sha256::digest(&data)).into()
}

/// Signs `message` with `sk`; returns the key's `nm…` address and the base64 signature.
pub fn sign(network: Network, sk: &SecretKey, message: &str) -> (String, String) {
    let msg = Message::from_digest(digest(message));
    let (recid, sig) = Secp256k1::signing_only()
        .sign_ecdsa_recoverable(&msg, sk)
        .serialize_compact();
    let mut out = Vec::with_capacity(65);
    out.push(27 + 4 + recid.to_i32() as u8);
    out.extend_from_slice(&sig);
    (
        address_of(network, sk),
        base64::engine::general_purpose::STANDARD.encode(out),
    )
}

/// The `nm…` address whose key made `signature` over `message`, or `None`.
pub fn recover_address(network: Network, message: &str, signature: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(signature.trim())
        .ok()?;
    if bytes.len() != 65 || !(27..=34).contains(&bytes[0]) {
        return None;
    }
    let recid = RecoveryId::from_i32(i32::from((bytes[0] - 27) & 3)).ok()?;
    let sig = RecoverableSignature::from_compact(&bytes[1..], recid).ok()?;
    let key = Secp256k1::verification_only()
        .recover_ecdsa(&Message::from_digest(digest(message)), &sig)
        .ok()?;
    let ser = if bytes[0] >= 31 {
        key.serialize().to_vec()
    } else {
        key.serialize_uncompressed().to_vec()
    };
    use ripemd::Ripemd160;
    let h: [u8; 20] = Ripemd160::digest(Sha256::digest(&ser)).into();
    Some(encode_p2pkh(network, &h))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::parse_wif;

    // The key of zecnero-pool's register.rs tests.
    const WIF: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";
    const Z: &str =
        "ntestsapling1gys8lu7cdxlpcmqu3wx5pppqcdmpwulwkwwajp6xtj84mvnjlez70e6thh9ux2ehlp7zne22wqv";

    fn payout_message(t: &str) -> String {
        format!("Zecnero pool payout address\n{t}\n{Z}")
    }

    #[test]
    fn known_vector_for_a_pool_payout_registration() {
        let sk = parse_wif(Network::Testnet, WIF).unwrap();
        let t = address_of(Network::Testnet, &sk);
        let (addr, sig) = sign(Network::Testnet, &sk, &payout_message(&t));
        assert_eq!(addr, t);
        // RFC 6979 signatures are deterministic; the same as zecnero-pool sign-payout-address.
        assert_eq!(sig, KNOWN_SIGNATURE, "{addr} {sig}");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(&sig)
            .unwrap();
        assert_eq!(raw.len(), 65);
        assert!((31..=34).contains(&raw[0]), "compressed-key header");
        assert_eq!(
            recover_address(Network::Testnet, &payout_message(&t), &sig).as_deref(),
            Some(t.as_str())
        );
    }

    #[test]
    fn a_changed_message_or_signature_recovers_another_address_or_none() {
        let sk = parse_wif(Network::Testnet, WIF).unwrap();
        let t = address_of(Network::Testnet, &sk);
        let (_, sig) = sign(Network::Testnet, &sk, &payout_message(&t));
        assert_ne!(
            recover_address(Network::Testnet, &format!("{}x", payout_message(&t)), &sig).as_deref(),
            Some(t.as_str())
        );
        assert_eq!(
            recover_address(Network::Testnet, &payout_message(&t), "not base64!"),
            None
        );
        assert_eq!(
            recover_address(Network::Testnet, &payout_message(&t), "AAAA"),
            None
        );
    }

    #[test]
    fn varstr_lengths() {
        let mut v = vec![];
        varstr(&mut v, &[0u8; 252]);
        assert_eq!(v[0], 252);
        let mut v = vec![];
        varstr(&mut v, &[0u8; 253]);
        assert_eq!(&v[..3], &[0xfd, 253, 0]);
    }

    const KNOWN_SIGNATURE: &str =
        "H7XS47aLA+041/dRZngFxe3JdW0O7cSDqLFTSwTGl3/RWSgS92ELkyhoy1RWNkmKawt41OnCH6b40t/3brzM5Hw=";
}
