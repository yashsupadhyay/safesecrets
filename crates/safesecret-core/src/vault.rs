use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::format::{VaultHeader, FORMAT, VERSION};
use crate::{Error, MasterKey, Result};

type HmacSha256 = Hmac<Sha256>;

const VERIFICATION_INFO: &[u8] = b"safesecret/v1/vault-verification";
const VERIFICATION_CONTEXT: &[u8] = b"safesecret/v1/vault-header";

pub fn create_vault_header(master_key: &MasterKey) -> Result<VaultHeader> {
    let mut vault_id = [0_u8; 16];
    let mut salt = [0_u8; 32];

    getrandom::fill(&mut vault_id)
        .map_err(|_| Error::Randomness)?;

    getrandom::fill(&mut salt)
        .map_err(|_| Error::Randomness)?;

    let verification_tag =
        compute_verification_tag(master_key, &salt, &vault_id)?;

    Ok(VaultHeader {
        format: FORMAT.to_owned(),
        version: VERSION,
        vault_id,
        salt,
        verification_tag,
    })
}

pub fn verify_vault(
    master_key: &MasterKey,
    header: &VaultHeader,
) -> Result<()> {
    if header.format != FORMAT || header.version != VERSION {
        return Err(Error::UnsupportedFormat);
    }

    let verification_key =
        derive_verification_key(master_key, &header.salt)?;

    let mut mac =
        HmacSha256::new_from_slice(verification_key.as_ref())
            .map_err(|_| Error::Authentication)?;

    mac.update(VERIFICATION_CONTEXT);
    mac.update(&header.version.to_be_bytes());
    mac.update(&header.vault_id);
    mac.update(&header.salt);

    mac.verify_slice(&header.verification_tag)
        .map_err(|_| Error::Authentication)
}

fn compute_verification_tag(
    master_key: &MasterKey,
    salt: &[u8; 32],
    vault_id: &[u8; 16],
) -> Result<[u8; 32]> {
    let verification_key =
        derive_verification_key(master_key, salt)?;

    let mut mac =
        HmacSha256::new_from_slice(verification_key.as_ref())
            .map_err(|_| Error::Authentication)?;

    mac.update(VERIFICATION_CONTEXT);
    mac.update(&VERSION.to_be_bytes());
    mac.update(vault_id);
    mac.update(salt);

    let bytes = mac.finalize().into_bytes();

    let mut tag = [0_u8; 32];
    tag.copy_from_slice(&bytes);

    Ok(tag)
}

fn derive_verification_key(
    master_key: &MasterKey,
    salt: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>> {
    let hkdf =
        Hkdf::<Sha256>::new(Some(salt), master_key.bytes());

    let mut key = Zeroizing::new([0_u8; 32]);

    hkdf.expand(VERIFICATION_INFO, key.as_mut())
        .map_err(|_| Error::Authentication)?;

    Ok(key)
}