//! A secret kept under a passphrase: scrypt (N = 2^15, r = 8, p = 3) and ChaCha20-Poly1305.
//!
//! The parameters are written next to the ciphertext, so they can be raised later. Key files of
//! the server, the CLI and the MCP servers share this format; `testdata/passphrase.json` holds a
//! vector for every implementation.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::error::CoreError;

const LOG_N: u8 = 15;
const R: u32 = 8;
const P: u32 = 3;
/// 1 GiB of memory: a file must not be able to ask for more.
const MAX_LOG_N: u8 = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedSecret {
    pub kdf: String,
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

impl EncryptedSecret {
    pub fn seal(passphrase: &str, secret: &[u8]) -> Result<Self, CoreError> {
        let (mut salt, mut nonce) = ([0u8; 16], [0u8; 12]);
        rand::rngs::OsRng.fill_bytes(&mut salt);
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher(passphrase, &salt, LOG_N, R, P)?
            .encrypt(Nonce::from_slice(&nonce), secret)
            .map_err(|_| CoreError::CryptoError("encryption failed".into()))?;
        Ok(Self {
            kdf: "scrypt".into(),
            log_n: LOG_N,
            r: R,
            p: P,
            salt: B64.encode(salt),
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        })
    }

    pub fn open(&self, passphrase: &str) -> Result<Vec<u8>, CoreError> {
        let bad = |m: &str| CoreError::CryptoError(m.into());
        if self.kdf != "scrypt" || self.log_n > MAX_LOG_N || self.r > 32 || self.p > 16 {
            return Err(bad("unsupported key derivation"));
        }
        let decode = |s: &str| B64.decode(s).map_err(|_| bad("invalid base64url"));
        let nonce: [u8; 12] = decode(&self.nonce)?
            .try_into()
            .map_err(|_| bad("the nonce must have 12 bytes"))?;
        cipher(passphrase, &decode(&self.salt)?, self.log_n, self.r, self.p)?
            .decrypt(Nonce::from_slice(&nonce), &*decode(&self.ciphertext)?)
            .map_err(|_| bad("wrong passphrase, or the file is damaged"))
    }
}

fn cipher(
    passphrase: &str,
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
) -> Result<ChaCha20Poly1305, CoreError> {
    let invalid = |e: String| CoreError::CryptoError(format!("scrypt: {e}"));
    let params = scrypt::Params::new(log_n, r, p, 32).map_err(|e| invalid(e.to_string()))?;
    let mut key = [0u8; 32];
    scrypt::scrypt(passphrase.as_bytes(), salt, &params, &mut key)
        .map_err(|e| invalid(e.to_string()))?;
    Ok(ChaCha20Poly1305::new(Key::from_slice(&key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_with_the_right_passphrase_only() {
        let sealed = EncryptedSecret::seal("correct horse", b"secret").unwrap();
        assert_eq!(sealed.open("correct horse").unwrap(), b"secret");
        assert!(sealed.open("wrong").is_err());
    }

    #[test]
    fn opens_the_shared_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../../../testdata/passphrase.json")).unwrap();
        let sealed: EncryptedSecret = serde_json::from_value(v["encrypted"].clone()).unwrap();
        let secret = sealed.open(v["passphrase"].as_str().unwrap()).unwrap();
        assert_eq!(hex::encode(secret), v["secret_hex"]);
    }
}
