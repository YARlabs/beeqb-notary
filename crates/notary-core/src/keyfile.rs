//! Key files of the people and agents who sign: `~/.notary/keys/<name>.json`.
//!
//! The secrets are in the file in hex, or encrypted under a passphrase (see
//! [`crate::passphrase`]; the plaintext is the signing key followed by the encryption key). The
//! public halves are always readable, so that a key can be named without opening it.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::keys::{EncryptionKeyPair, SigningKeyPair};
use crate::passphrase::EncryptedSecret;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    key_id: String,
    enc_pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enc_secret_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted: Option<EncryptedSecret>,
}

/// An opened key.
#[derive(Clone)]
pub struct KeyFile {
    pub key_id: String,
    pub enc_pubkey: String,
    signing: [u8; 32],
    encryption: [u8; 32],
}

fn failed(path: &Path, e: impl std::fmt::Display) -> CoreError {
    CoreError::KeyFile(format!("{}: {e}", path.display()))
}

impl KeyFile {
    pub fn generate() -> Self {
        let (sig, enc) = (SigningKeyPair::generate(), EncryptionKeyPair::generate());
        Self {
            key_id: sig.key_id(),
            enc_pubkey: enc.enc_pubkey_string(),
            signing: sig.secret_bytes(),
            encryption: enc.secret_bytes(),
        }
    }

    pub fn signing_key(&self) -> SigningKeyPair {
        SigningKeyPair::from_bytes(&self.signing)
    }

    pub fn encryption_key(&self) -> EncryptionKeyPair {
        EncryptionKeyPair::from_bytes(&self.encryption)
    }

    /// Open the file. `passphrase` is asked only if the file is encrypted.
    pub fn load(
        path: &Path,
        passphrase: impl FnOnce() -> Result<Option<String>, CoreError>,
    ) -> Result<Self, CoreError> {
        let raw = fs::read(path).map_err(|e| failed(path, e))?;
        let stored: Stored = serde_json::from_slice(&raw).map_err(|e| failed(path, e))?;
        let secrets = match (
            &stored.encrypted,
            &stored.signing_secret_hex,
            &stored.enc_secret_hex,
        ) {
            (Some(encrypted), ..) => {
                let passphrase = passphrase()?.ok_or_else(|| {
                    failed(path, "the key is encrypted: set NOTARY_KEY_PASSPHRASE")
                })?;
                encrypted.open(&passphrase).map_err(|e| failed(path, e))?
            }
            (None, Some(signing), Some(encryption)) => {
                hex::decode(format!("{signing}{encryption}")).map_err(|e| failed(path, e))?
            }
            _ => return Err(failed(path, "there is no secret key in it")),
        };
        let secrets: [u8; 64] = secrets
            .try_into()
            .map_err(|_| failed(path, "the secret keys must have 32 bytes each"))?;
        let (signing, encryption) = secrets.split_at(32);
        let key = Self {
            signing: signing.try_into().expect("32 bytes"),
            encryption: encryption.try_into().expect("32 bytes"),
            key_id: stored.key_id,
            enc_pubkey: stored.enc_pubkey,
        };
        if key.signing_key().key_id() != key.key_id
            || key.encryption_key().enc_pubkey_string() != key.enc_pubkey
        {
            return Err(failed(
                path,
                "the public keys do not belong to the secret ones",
            ));
        }
        Ok(key)
    }

    /// Write a new file, encrypted if there is a passphrase. Never over an existing key: it
    /// cannot be recovered.
    pub fn save(&self, path: &Path, passphrase: Option<&str>) -> Result<(), CoreError> {
        if path.exists() {
            return Err(failed(path, "the file exists already"));
        }
        self.write(path, passphrase)
    }

    /// Put the same key back under another passphrase.
    pub fn replace(&self, path: &Path, passphrase: &str) -> Result<(), CoreError> {
        let in_use = Self::load(path, || Ok(Some(passphrase.to_string())))
            .map(|k| k.key_id)
            .or_else(|_| stored_key_id(path))?;
        if in_use != self.key_id {
            return Err(failed(path, "the file holds another key"));
        }
        self.write(path, Some(passphrase))
    }

    fn write(&self, path: &Path, passphrase: Option<&str>) -> Result<(), CoreError> {
        let mut stored = Stored {
            key_id: self.key_id.clone(),
            enc_pubkey: self.enc_pubkey.clone(),
            signing_secret_hex: None,
            enc_secret_hex: None,
            encrypted: None,
        };
        match passphrase {
            Some(p) => {
                let secrets = [self.signing, self.encryption].concat();
                stored.encrypted = Some(EncryptedSecret::seal(p, &secrets)?);
            }
            None => {
                stored.signing_secret_hex = Some(hex::encode(self.signing));
                stored.enc_secret_hex = Some(hex::encode(self.encryption));
            }
        }
        let json = serde_json::to_vec_pretty(&stored).map_err(|e| failed(path, e))?;
        // Private from the first byte, and complete under its final name or not there at all.
        let write = || {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            let tmp = path.with_extension("tmp");
            let _ = fs::remove_file(&tmp);
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options.open(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()?;
            fs::rename(&tmp, path)
        };
        write().map_err(|e: std::io::Error| failed(path, e))
    }
}

fn stored_key_id(path: &Path) -> Result<String, CoreError> {
    let raw = fs::read(path).map_err(|e| failed(path, e))?;
    let stored: Stored = serde_json::from_slice(&raw).map_err(|e| failed(path, e))?;
    Ok(stored.key_id)
}

pub fn default_key_path(name: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".notary")
        .join("keys")
        .join(format!("{name}.json"))
}

/// The passphrase of the key file, if the environment has one: `NOTARY_KEY_PASSPHRASE`, the file
/// named by `NOTARY_KEY_PASSPHRASE_FILE`, or what `NOTARY_KEY_PASSPHRASE_COMMAND` prints, which
/// is how a system keychain is used, e.g. `security find-generic-password -s notary -w`.
pub fn passphrase_from_env() -> Result<Option<String>, CoreError> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let text = if let Some(value) = var("NOTARY_KEY_PASSPHRASE") {
        value
    } else if let Some(path) = var("NOTARY_KEY_PASSPHRASE_FILE") {
        fs::read_to_string(&path).map_err(|e| failed(Path::new(&path), e))?
    } else if let Some(command) = var("NOTARY_KEY_PASSPHRASE_COMMAND") {
        let out = Command::new("sh")
            .args(["-c", &command])
            .stderr(std::process::Stdio::inherit())
            .output()
            .map_err(|e| CoreError::KeyFile(format!("NOTARY_KEY_PASSPHRASE_COMMAND: {e}")))?;
        if !out.status.success() {
            return Err(CoreError::KeyFile(
                "NOTARY_KEY_PASSPHRASE_COMMAND failed".into(),
            ));
        }
        String::from_utf8_lossy(&out.stdout).into_owned()
    } else {
        return Ok(None);
    };
    match text.trim_end_matches(['\r', '\n']) {
        "" => Err(CoreError::KeyFile("the passphrase is empty".into())),
        p => Ok(Some(p.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_and_encrypted_files() {
        let dir = std::env::temp_dir().join(format!("notary-keyfile-{}", std::process::id()));
        let path = dir.join("k.json");
        let key = KeyFile::generate();
        key.save(&path, None).unwrap();
        assert!(key.save(&path, None).is_err());
        assert!(KeyFile::generate().replace(&path, "p").is_err());
        let ask = |p: &'static str| move || Ok(Some(p.to_string()));
        assert_eq!(KeyFile::load(&path, ask("")).unwrap().key_id, key.key_id);
        key.replace(&path, "pass").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&hex::encode(key.signing)) && text.contains(&key.key_id));
        assert!(KeyFile::load(&path, || Ok(None)).is_err());
        assert!(KeyFile::load(&path, ask("other")).is_err());
        let loaded = KeyFile::load(&path, ask("pass")).unwrap();
        assert_eq!(loaded.signing, key.signing);
        assert_eq!(loaded.encryption, key.encryption);
        fs::remove_dir_all(dir).unwrap();
    }
}
