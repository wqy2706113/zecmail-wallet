// ZecMail encrypted outgoing mail archive.

use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub txid: String,
    pub message: crate::mail_message::SignedMail,
    pub amount: u64,
    pub fee: u64,
    pub expiry_height: u32,
    pub created: u64,
    pub state: String,
}

#[derive(Serialize)]
pub struct OutboxView {
    pub record: OutboxRecord,
    pub confirmations: u32,
    pub height: Option<u32>,
    pub status: String,
}
