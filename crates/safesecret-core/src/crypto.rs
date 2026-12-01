use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::format::{FORMAT, VERSION};
use crate::{EncryptedRecord, Error, MasterKey, Result};

const RECORD_INFO: &[u8] = b"safesecret/v1/record-key";

fn derive_record_key(
    master: &MasterKey,
    vault_salt: &[u8; 32],
    vault_id: &[u8; 16],
    record_id: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>> {
    let hk = Hkdf::<Sha256>::new(Some(vault_salt), master.bytes());
    let mut info = Vec::with_capacity(RECORD_INFO.len() + 32);
    info.extend_from_slice(RECORD_INFO);
    info.extend_from_slice(vault_id);
    info.extend_from_slice(record_id);

    let mut key = Zeroizing::new([0_u8; 32]);
    hk.expand(&info, key.as_mut())
        .map_err(|_| Error::Authentication)?;
    Ok(key)
}

fn associated_data(vault_id: &[u8; 16], record_id: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(13 + 2 + 32);
    aad.extend_from_slice(b"safesecret/v1");
    aad.extend_from_slice(&VERSION.to_be_bytes());
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(record_id);
    aad
}

pub fn encrypt_record(
    master: &MasterKey,
    vault_salt: &[u8; 32],
    vault_id: [u8; 16],
    plaintext: &[u8],
) -> Result<EncryptedRecord> {
    let mut record_id = [0_u8; 16];
    let mut nonce = [0_u8; 24];
    getrandom::fill(&mut record_id).map_err(|_| Error::Randomness)?;
    getrandom::fill(&mut nonce).map_err(|_| Error::Randomness)?;

    let key = derive_record_key(master, vault_salt, &vault_id, &record_id)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Authentication)?;
    let aad = associated_data(&vault_id, &record_id);
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;

    Ok(EncryptedRecord {
        format: FORMAT.to_owned(),
        version: VERSION,
        vault_id,
        record_id,
        nonce,
        ciphertext,
    })
}

pub fn decrypt_record(
    master: &MasterKey,
    vault_salt: &[u8; 32],
    record: &EncryptedRecord,
) -> Result<Zeroizing<Vec<u8>>> {
    if record.format != FORMAT || record.version != VERSION {
        return Err(Error::UnsupportedFormat);
    }

    let key = derive_record_key(master, vault_salt, &record.vault_id, &record.record_id)?;
    let cipher =
        XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| Error::Authentication)?;
    let aad = associated_data(&record.vault_id, &record.record_id);
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&record.nonce),
            Payload {
                msg: &record.ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Authentication)?;
    Ok(Zeroizing::new(plaintext))
}
