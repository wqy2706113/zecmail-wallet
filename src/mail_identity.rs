use ring::digest::{digest, SHA256};
use ring::signature::{
    Ed25519KeyPair, KeyPair,
    UnparsedPublicKey, ED25519,
};
use serde::{Deserialize, Serialize};

const DOMAIN: &[u8] = b"ZecMail Identity Card v1\0";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityPayload {
    pub version: u8,
    pub alias: String,
    pub network: String,
    pub reply_address: String,
    pub public_key: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCard {
    pub payload: IdentityPayload,
    pub signature: String,
}

pub fn validate_alias(alias: &str) -> bool {
    let b = alias.as_bytes();

    if b.len() < 3 || b.len() > 32 {
        return false;
    }

    let alnum = |c: u8| {
        c.is_ascii_lowercase() || c.is_ascii_digit()
    };

    alnum(b[0])
        && alnum(b[b.len() - 1])
        && b.iter().all(|&c| {
            alnum(c) || c == b'-' || c == b'_'
        })
}

fn validate_payload(
    p: &IdentityPayload
) -> Result<(), String> {
    if p.version != 1 {
        return Err("Unsupported version".into());
    }

    if !validate_alias(&p.alias) {
        return Err("Invalid alias".into());
    }

    if !matches!(
        p.network.as_str(),
        "mainnet" | "testnet" | "regtest"
    ) {
        return Err("Invalid network".into());
    }

    if p.reply_address.is_empty()
        || p.reply_address.len() > 1024
        || !p.reply_address.is_ascii()
        || p.reply_address.bytes().any(
            |b| b.is_ascii_whitespace()
                || b.is_ascii_control()
        )
    {
        return Err("Invalid reply address".into());
    }

    if p.public_key.len() != 64 {
        return Err("Invalid public key".into());
    }

    let key = hex::decode(&p.public_key)
        .map_err(|_| "Invalid public key")?;

    if hex::encode(key) != p.public_key {
        return Err("Non-canonical public key".into());
    }

    Ok(())
}

fn signing_bytes(
    payload: &IdentityPayload
) -> Result<Vec<u8>, String> {
    let mut bytes = DOMAIN.to_vec();

    bytes.extend(
        serde_json::to_vec(payload)
            .map_err(|_| "Encoding failed")?
    );

    Ok(bytes)
}

pub fn create_card(
    seed: &[u8; 32],
    alias: &str,
    network: &str,
    address: &str,
) -> Result<IdentityCard, String> {
    let key = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| "Invalid identity key")?;

    let payload = IdentityPayload {
        version: 1,
        alias: alias.to_owned(),
        network: network.to_owned(),
        reply_address: address.to_owned(),
        public_key: hex::encode(
            key.public_key().as_ref()
        ),
    };

    validate_payload(&payload)?;

    let signature = key.sign(
        &signing_bytes(&payload)?
    );

    Ok(IdentityCard {
        payload,
        signature: hex::encode(signature.as_ref()),
    })
}

pub fn verify_card(
    card: &IdentityCard
) -> Result<String, String> {
    validate_payload(&card.payload)?;

    let public_key = hex::decode(
        &card.payload.public_key
    ).map_err(|_| "Invalid public key")?;

    if card.signature.len() != 128 {
        return Err("Invalid signature length".into());
    }

    let signature = hex::decode(
        &card.signature
    ).map_err(|_| "Invalid signature")?;

    UnparsedPublicKey::new(
        &ED25519,
        &public_key,
    ).verify(
        &signing_bytes(&card.payload)?,
        &signature,
    ).map_err(|_| "Signature verification failed")?;

    Ok(hex::encode(
        digest(&SHA256, &public_key).as_ref()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Test fixtures only. Never use these keys in a wallet.
    const SEED: [u8; 32] = [7; 32];

    #[test]
    fn identity_roundtrip() {
        let card = create_card(
            &SEED,
            "wanq",
            "mainnet",
            "test-address",
        ).unwrap();

        assert_eq!(
            verify_card(&card).unwrap().len(),
            64
        );
    }

    #[test]
    fn tampered_alias_rejected() {
        let mut card = create_card(
            &SEED,
            "wanq",
            "mainnet",
            "test-address",
        ).unwrap();

        card.payload.alias = "alice".into();

        assert!(verify_card(&card).is_err());
    }

    #[test]
    fn tampered_address_rejected() {
        let mut card = create_card(
            &SEED,
            "wanq",
            "mainnet",
            "test-address",
        ).unwrap();

        card.payload.reply_address =
            "another-address".into();

        assert!(verify_card(&card).is_err());
    }

    #[test]
    fn same_alias_different_identity() {
        let a = create_card(
            &SEED, "wanq", "mainnet", "test-address"
        ).unwrap();

        let b = create_card(
            &[8; 32], "wanq", "mainnet", "test-address"
        ).unwrap();

        assert_ne!(
            verify_card(&a).unwrap(),
            verify_card(&b).unwrap()
        );
    }

    #[test]
    fn alias_rules() {
        assert!(validate_alias("wanq"));
        assert!(validate_alias("212131"));
        assert!(validate_alias("alice-01"));
        assert!(!validate_alias("a"));
        assert!(!validate_alias("Alice"));
        assert!(!validate_alias("alice@zecmail"));
        assert!(!validate_alias("-alice"));
    }
}
