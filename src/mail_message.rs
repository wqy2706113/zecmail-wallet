// ZecMail signed message protocol v1.

use ring::signature::{
    Ed25519KeyPair, KeyPair,
    UnparsedPublicKey, ED25519,
};

use serde::{Deserialize, Serialize};
use crate::mail_identity::{
    IdentityCard, verify_card,
};

const DOMAIN: &[u8] = b"ZecMail Signed Message v1\0";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailPayload {
    pub version: u8,
    pub id: String,
    pub sender: IdentityCard,
    pub recipient: String,
    pub subject: String,
    pub body: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedMail {
    pub payload: MailPayload,
    pub signature: String,
}

fn validate(p: &MailPayload) -> Result<(), String> {
    if p.version != 1 {
        return Err("Unsupported mail version".into());
    }

    if p.id.len() != 32 ||
        !p.id.bytes().all(|b| {
            b.is_ascii_digit() ||
            (b'a'..=b'f').contains(&b)
        })
    {
        return Err("Invalid message ID".into());
    }

    if p.recipient.is_empty()
        || p.recipient.len() > 1024
        || !p.recipient.is_ascii()
        || p.recipient.bytes().any(|b| {
            b.is_ascii_whitespace() ||
            b.is_ascii_control()
        })
    {
        return Err("Invalid mail recipient".into());
    }

    if p.subject.trim().is_empty()
        || p.subject.len() > 256
        || p.body.trim().is_empty()
        || p.body.len() > 4096
    {
        return Err("Invalid message length".into());
    }

    verify_card(&p.sender)?;

    Ok(())
}

fn signing_bytes(
    payload: &MailPayload,
) -> Result<Vec<u8>, String> {
    let mut data = DOMAIN.to_vec();

    data.extend(
        serde_json::to_vec(payload)
            .map_err(|_| "Mail encoding failed")?
    );

    Ok(data)
}

pub fn sign_mail(
    seed: &[u8; 32],
    payload: MailPayload,
) -> Result<SignedMail, String> {
    validate(&payload)?;

    let key = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| "Invalid identity key")?;

    let public_key = hex::encode(
        key.public_key().as_ref()
    );

    if public_key != payload.sender.payload.public_key {
        return Err("Sender identity key mismatch".into());
    }

    let signature =
        key.sign(&signing_bytes(&payload)?);

    Ok(SignedMail {
        payload,
        signature: hex::encode(signature.as_ref()),
    })
}

pub fn verify_mail(
    mail: &SignedMail,
) -> Result<String, String> {
    validate(&mail.payload)?;

    if mail.signature.len() != 128 {
        return Err("Invalid mail signature".into());
    }

    let key = hex::decode(
        &mail.payload.sender.payload.public_key
    ).map_err(|_| "Invalid public key")?;

    let signature = hex::decode(
        &mail.signature
    ).map_err(|_| "Invalid mail signature")?;

    UnparsedPublicKey::new(
        &ED25519,
        &key,
    ).verify(
        &signing_bytes(&mail.payload)?,
        &signature,
    ).map_err(|_| "Mail signature verification failed")?;

    verify_card(&mail.payload.sender)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_identity::create_card;

    // Test fixture only.
    const SEED: [u8; 32] = [7; 32];

    fn example() -> SignedMail {
        let sender = create_card(
            &SEED,
            "alice",
            "mainnet",
            "test-sender-address",
        ).unwrap();

        sign_mail(
            &SEED,
            MailPayload {
                version: 1,
                id: "0123456789abcdef0123456789abcdef".into(),
                sender,
                recipient: "test-recipient-address".into(),
                subject: "Hello ZecMail".into(),
                body: "你好，这是一封签名测试邮件。".into(),
            }
        ).unwrap()
    }

    #[test]
    fn signed_mail_roundtrip() {
        let mail = example();
        assert!(verify_mail(&mail).is_ok());
    }

    #[test]
    fn tampered_body_rejected() {
        let mut mail = example();
        mail.payload.body = "Modified body".into();
        assert!(verify_mail(&mail).is_err());
    }

    #[test]
    fn tampered_subject_rejected() {
        let mut mail = example();
        mail.payload.subject = "Modified subject".into();
        assert!(verify_mail(&mail).is_err());
    }

    #[test]
    fn tampered_recipient_rejected() {
        let mut mail = example();
        mail.payload.recipient = "another-address".into();
        assert!(verify_mail(&mail).is_err());
    }

    #[test]
    fn tampered_sender_rejected() {
        let mut mail = example();
        mail.payload.sender.payload.alias = "bob".into();
        assert!(verify_mail(&mail).is_err());
    }

    #[test]
    fn tampered_id_rejected() {
        let mut mail = example();
        mail.payload.id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into();
        assert!(verify_mail(&mail).is_err());
    }

    #[test]
    fn wrong_signing_key_rejected() {
        let mail = example();

        assert!(
            sign_mail(&[8; 32], mail.payload).is_err()
        );
    }

    #[test]
    fn json_roundtrip() {
        let mail = example();

        let json =
            serde_json::to_string(&mail).unwrap();

        let decoded: SignedMail =
            serde_json::from_str(&json).unwrap();

        assert!(verify_mail(&decoded).is_ok());
    }
}
