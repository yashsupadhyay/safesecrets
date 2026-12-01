#![forbid(unsafe_code)]

mod crypto;
mod error;
mod format;
mod key;
mod vault;

pub use crypto::{decrypt_record, encrypt_record};
pub use error::{Error, Result};
pub use format::{EncryptedRecord, VaultHeader};
pub use key::MasterKey;
pub use vault::{create_vault_header, verify_vault};
