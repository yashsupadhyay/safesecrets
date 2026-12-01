use bech32::{Bech32m, Hrp};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result};

const HRP: &str = "sskey";
const KEY_LEN: usize = 32;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; KEY_LEN]);

impl MasterKey {
    pub fn generate() -> Result<Self> {
        let mut bytes = [0_u8; KEY_LEN];
        getrandom::fill(&mut bytes).map_err(|_| Error::Randomness)?;
        Ok(Self(bytes))
    }

    pub fn parse(encoded: &str) -> Result<Self> {
        let (hrp, data) = bech32::decode(encoded.trim()).map_err(|_| Error::InvalidKey)?;
        if hrp != Hrp::parse(HRP).map_err(|_| Error::InvalidKey)? || data.len() != KEY_LEN {
            return Err(Error::InvalidKey);
        }
        let mut bytes = [0_u8; KEY_LEN];
        bytes.copy_from_slice(&data);
        Ok(Self(bytes))
    }

    pub fn expose_once(&self) -> Result<String> {
        bech32::encode::<Bech32m>(Hrp::parse(HRP).map_err(|_| Error::InvalidKey)?, &self.0)
            .map_err(|_| Error::InvalidKey)
    }

    pub(crate) fn bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}
