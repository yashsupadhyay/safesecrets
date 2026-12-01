use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "safesecret";
pub const VERSION: u16 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHeader {
    pub format: String,
    pub version: u16,
    pub vault_id: [u8; 16],
    pub salt: [u8; 32],
    pub verification_tag: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedRecord {
    pub format: String,
    pub version: u16,
    pub vault_id: [u8; 16],
    pub record_id: [u8; 16],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}
