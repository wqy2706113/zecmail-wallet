// ZecMail v2 independent encryption identity.

use std::path::Path;

use ring::signature::{
    Ed25519KeyPair, KeyPair,
    UnparsedPublicKey, ED25519,
};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    Network,
    mail_identity::{IdentityCard, verify_card},
    storage,
};

const DOMAIN: &[u8] =
    b"ZecMail Encryption Identity v2\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionPayload {
    pub version: u8,
    pub identity: IdentityCard,
    pub encryption_key: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptionCard {
    pub payload: EncryptionPayload,
    pub signature: String,
}

fn signing_bytes(
    payload: &EncryptionPayload,
) -> Result<Vec<u8>, String> {
    let mut bytes = DOMAIN.to_vec();

    bytes.extend(
        serde_json::to_vec(payload)
            .map_err(|_| "Identity encoding failed")?
    );

    Ok(bytes)
}

pub fn create_binding(
    signing_seed: &[u8; 32],
    identity: IdentityCard,
    encryption_key: &[u8; 32],
) -> Result<EncryptionCard, String> {
    verify_card(&identity)?;

    let key = Ed25519KeyPair::from_seed_unchecked(
        signing_seed
    ).map_err(|_| "Invalid signing key")?;

    if hex::encode(key.public_key().as_ref())
        != identity.payload.public_key
    {
        return Err("Identity signing key mismatch".into());
    }

    let payload = EncryptionPayload {
        version: 2,
        identity,
        encryption_key: hex::encode(encryption_key),
    };

    let signature =
        key.sign(&signing_bytes(&payload)?);

    let card = EncryptionCard {
        payload,
        signature: hex::encode(signature.as_ref()),
    };

    verify_binding(&card)?;

    Ok(card)
}

pub fn verify_binding(
    card: &EncryptionCard,
) -> Result<[u8; 32], String> {
    if card.payload.version != 2 {
        return Err("Unsupported encryption identity".into());
    }

    verify_card(&card.payload.identity)?;

    let public = hex::decode(
        &card.payload.encryption_key
    ).map_err(|_| "Invalid encryption key")?;

    let public: [u8; 32] = public
        .try_into()
        .map_err(|_| "Invalid encryption key length")?;

    if public == [0u8; 32]
        || hex::encode(public)
            != card.payload.encryption_key
    {
        return Err("Invalid encryption key".into());
    }

    if card.signature.len() != 128 {
        return Err("Invalid binding signature".into());
    }

    let signer = hex::decode(
        &card.payload.identity.payload.public_key
    ).map_err(|_| "Invalid identity key")?;

    let signature = hex::decode(
        &card.signature
    ).map_err(|_| "Invalid binding signature")?;

    UnparsedPublicKey::new(
        &ED25519,
        &signer,
    ).verify(
        &signing_bytes(&card.payload)?,
        &signature,
    ).map_err(|_| "Encryption key binding failed")?;

    Ok(public)
}

pub(crate) fn validate_password(
    password: &str,
) -> Result<(), String> {
    if password.chars().count() < 16
        || password.len() > 1024
        || password.trim().is_empty()
    {
        return Err(
            "Mail password must contain at least 16 characters"
                .into()
        );
    }

    Ok(())
}

pub(crate) fn store_new(
    path: &Path,
    network: Network,
    password: &str,
    owner: &[u8; 32],
    secret: &[u8; 32],
) -> Result<(), String> {
    validate_password(password)?;

    if path.try_exists().map_err(|e| e.to_string())? {
        return Err(
            "Mail encryption vault already exists".into()
        );
    }

    // Owner identity + independent random secret.
    let mut plaintext =
        Zeroizing::new([0u8; 64]);

    plaintext[..32].copy_from_slice(owner);
    plaintext[32..].copy_from_slice(secret);

    storage::write_encrypted(
        path,
        network,
        password,
        &plaintext[..],
    ).map_err(|e| e.to_string())?;

    Ok(())
}

pub(crate) fn load_secret(
    path: &Path,
    network: Network,
    password: &str,
    owner: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, String> {
    let (stored_network, plaintext) =
        storage::read_encrypted(
            path,
            password,
        ).map_err(|_| {
            "Cannot unlock mail encryption vault"
        })?;

    let plaintext = Zeroizing::new(plaintext);

    if stored_network != network
        || plaintext.len() != 64
        || &plaintext[..32] != owner
    {
        return Err(
            "Mail vault does not match this identity"
                .into()
        );
    }

    let mut secret =
        Zeroizing::new([0u8; 32]);

    secret.copy_from_slice(&plaintext[32..]);

    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_crypto;
    use crate::mail_identity::create_card;

    const SIGNER: [u8; 32] = [7; 32];

    fn example() -> EncryptionCard {
        let identity = create_card(
            &SIGNER,
            "alice",
            "regtest",
            "test-address",
        ).unwrap();

        let secret =
            mail_crypto::generate_secret().unwrap();

        create_binding(
            &SIGNER,
            identity,
            &mail_crypto::public_key(&secret),
        ).unwrap()
    }

    #[test]
    fn binding_roundtrip() {
        let card = example();

        assert!(verify_binding(&card).is_ok());
    }

    #[test]
    fn tampered_encryption_key_rejected() {
        let mut card = example();

        card.payload.encryption_key =
            hex::encode([9u8; 32]);

        assert!(verify_binding(&card).is_err());
    }

    #[test]
    fn tampered_identity_rejected() {
        let mut card = example();

        card.payload.identity.payload.alias =
            "bob".into();

        assert!(verify_binding(&card).is_err());
    }

    #[test]
    fn wrong_signing_key_rejected() {
        let card = example();

        assert!(create_binding(
            &[8; 32],
            card.payload.identity,
            &[9; 32],
        ).is_err());
    }

    #[test]
    fn zero_encryption_key_rejected() {
        let card = example();

        assert!(create_binding(
            &SIGNER,
            card.payload.identity,
            &[0; 32],
        ).is_err());
    }

    #[test]
    fn short_password_rejected() {
        assert!(validate_password("123456").is_err());
    }

    #[test]
    fn encrypted_vault_roundtrip() {
        struct TempDir(std::path::PathBuf);

        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        let dir = std::env::temp_dir().join(
            format!(
                "zecmail-test-{:032x}",
                rand::random::<u128>()
            )
        );

        std::fs::create_dir(&dir).unwrap();

        let dir = TempDir(dir);
        let path = dir.0.join("test.vault");

        let secret =
            mail_crypto::generate_secret().unwrap();

        let owner = [5u8; 32];

        // Test password only.
        let password =
            "test-only-encryption-password";

        store_new(
            &path,
            Network::Regtest,
            password,
            &owner,
            &secret,
        ).unwrap();

        let recovered = load_secret(
            &path,
            Network::Regtest,
            password,
            &owner,
        ).unwrap();

        assert_eq!(&secret[..], &recovered[..]);

        assert!(load_secret(
            &path,
            Network::Regtest,
            "incorrect-password",
            &owner,
        ).is_err());

        assert!(load_secret(
            &path,
            Network::Regtest,
            password,
            &[6; 32],
        ).is_err());

        assert!(load_secret(
            &path,
            Network::Mainnet,
            password,
            &owner,
        ).is_err());

        // Existing private keys must not be overwritten.
        assert!(store_new(
            &path,
            Network::Regtest,
            password,
            &owner,
            &[8; 32],
        ).is_err());

        let recovered = load_secret(
            &path,
            Network::Regtest,
            password,
            &owner,
        ).unwrap();

        assert_eq!(&secret[..], &recovered[..]);
    }
}
