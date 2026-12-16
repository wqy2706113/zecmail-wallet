// ZecMail independent encryption layer.
// RFC 9180 HPKE: X25519 / HKDF-SHA256 / ChaCha20Poly1305.

use hpke::{
    aead::ChaCha20Poly1305,
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    Deserializable,
    Serializable,
    Kem as KemTrait,
    OpModeS,
    OpModeR,
};

use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

type Kem = X25519HkdfSha256;
type Aead = ChaCha20Poly1305;
type Kdf = HkdfSha256;

const INFO: &[u8] = b"ZecMail/HPKE/v2";
const MAX_PLAINTEXT: usize = 4096;
const TAG_SIZE: usize = 16;

// Independent random input for the mail encryption key.
// Never derive this from the wallet recovery phrase.
pub fn generate_secret()
    -> Result<Zeroizing<[u8; 32]>, String>
{
    let mut secret = Zeroizing::new([0u8; 32]);

    SystemRandom::new()
        .fill(&mut secret[..])
        .map_err(|_| "Secure random generation failed")?;

    Ok(secret)
}

pub fn public_key(
    secret: &[u8; 32],
) -> [u8; 32] {
    let (_, public) =
        Kem::derive_keypair(secret);

    let bytes = public.to_bytes();

    let mut result = [0u8; 32];
    result.copy_from_slice(&bytes);

    result
}

pub struct SealedMail {
    pub encapped_key: [u8; 32],
    pub ciphertext: Vec<u8>,
}

pub fn encrypt(
    recipient_public_key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<SealedMail, String> {
    if plaintext.is_empty()
        || plaintext.len() > MAX_PLAINTEXT
    {
        return Err("Invalid plaintext length".into());
    }

    if aad.is_empty() || aad.len() > 1024 {
        return Err("Invalid mail context".into());
    }

    let public =
        <Kem as KemTrait>::PublicKey::from_bytes(
            recipient_public_key
        ).map_err(|_| "Invalid encryption public key")?;

    let (encapped, ciphertext) =
        hpke::single_shot_seal::<Aead, Kdf, Kem, _>(
            &OpModeS::Base,
            &public,
            INFO,
            plaintext,
            aad,
            &mut rand::rngs::OsRng,
        ).map_err(|_| "HPKE encryption failed")?;

    let bytes = encapped.to_bytes();

    let mut encapped_key = [0u8; 32];
    encapped_key.copy_from_slice(&bytes);

    Ok(SealedMail {
        encapped_key,
        ciphertext,
    })
}

pub fn decrypt(
    secret: &[u8; 32],
    sealed: &SealedMail,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    if sealed.ciphertext.len() <= TAG_SIZE
        || sealed.ciphertext.len()
            > MAX_PLAINTEXT + TAG_SIZE
    {
        return Err("Invalid ciphertext length".into());
    }

    if aad.is_empty() || aad.len() > 1024 {
        return Err("Invalid mail context".into());
    }

    let (private, _) =
        Kem::derive_keypair(secret);

    let encapped =
        <Kem as KemTrait>::EncappedKey::from_bytes(
            &sealed.encapped_key
        ).map_err(|_| "Invalid encapsulated key")?;

    let plaintext =
        hpke::single_shot_open::<Aead, Kdf, Kem>(
            &OpModeR::Base,
            &private,
            &encapped,
            INFO,
            &sealed.ciphertext,
            aad,
        ).map_err(|_| "Mail decryption failed")?;

    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Public test context; never a real secret.
    const AAD: &[u8] =
        b"zecmail-v2/mainnet/test-message-001";

    #[test]
    fn encryption_roundtrip() {
        let secret = generate_secret().unwrap();
        let public = public_key(&secret);

        let message =
            "ZecMail 双层加密测试".as_bytes();

        let sealed =
            encrypt(&public, message, AAD).unwrap();

        let opened =
            decrypt(&secret, &sealed, AAD).unwrap();

        assert_eq!(opened.as_slice(), message);
    }

    #[test]
    fn wrong_recipient_rejected() {
        let alice = generate_secret().unwrap();
        let bob = generate_secret().unwrap();

        let sealed = encrypt(
            &public_key(&alice),
            b"Private mail",
            AAD,
        ).unwrap();

        assert!(decrypt(
            &bob, &sealed, AAD
        ).is_err());
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let secret = generate_secret().unwrap();

        let mut sealed = encrypt(
            &public_key(&secret),
            b"Private mail",
            AAD,
        ).unwrap();

        sealed.ciphertext[0] ^= 1;

        assert!(decrypt(
            &secret, &sealed, AAD
        ).is_err());
    }

    #[test]
    fn tampered_context_rejected() {
        let secret = generate_secret().unwrap();

        let sealed = encrypt(
            &public_key(&secret),
            b"Private mail",
            AAD,
        ).unwrap();

        assert!(decrypt(
            &secret,
            &sealed,
            b"different-message",
        ).is_err());
    }

    #[test]
    fn fresh_encapsulation_for_every_mail() {
        let secret = generate_secret().unwrap();
        let public = public_key(&secret);

        let a = encrypt(
            &public, b"same message", AAD
        ).unwrap();

        let b = encrypt(
            &public, b"same message", AAD
        ).unwrap();

        assert_ne!(
            a.encapped_key, b.encapped_key
        );

        assert_ne!(
            a.ciphertext, b.ciphertext
        );
    }

    #[test]
    fn independent_identity_keys() {
        let a = generate_secret().unwrap();
        let b = generate_secret().unwrap();

        assert_ne!(
            public_key(&a),
            public_key(&b)
        );
    }

    #[test]
    fn invalid_length_rejected() {
        let secret = generate_secret().unwrap();
        let public = public_key(&secret);

        assert!(encrypt(
            &public, b"", AAD
        ).is_err());

        assert!(encrypt(
            &public, &[0u8; 4097], AAD
        ).is_err());
    }

    #[test]
    fn invalid_public_key_rejected() {
        assert!(encrypt(
            &[0u8; 32],
            b"Private mail",
            AAD,
        ).is_err());
    }

    #[test]
    fn tampered_encapsulation_rejected() {
        let secret = generate_secret().unwrap();

        let mut sealed = encrypt(
            &public_key(&secret),
            b"Private mail",
            AAD,
        ).unwrap();

        sealed.encapped_key = [0u8; 32];

        assert!(decrypt(
            &secret, &sealed, AAD
        ).is_err());
    }
}
