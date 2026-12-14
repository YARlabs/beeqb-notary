use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use notary_core::keys::{EncryptionKeyPair, SigningKeyPair};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyFile {
    pub key_id: String,
    pub enc_pubkey: String,
    pub signing_secret_hex: String,
    pub enc_secret_hex: String,
}

impl KeyFile {
    pub fn generate() -> Self {
        let sig = SigningKeyPair::generate();
        let enc = EncryptionKeyPair::generate();
        Self {
            key_id: sig.key_id(),
            enc_pubkey: enc.enc_pubkey_string(),
            signing_secret_hex: hex::encode(sig.secret_bytes()),
            enc_secret_hex: hex::encode(enc.secret_bytes()),
        }
    }

    pub fn signing_key(&self) -> Result<SigningKeyPair> {
        let bytes = hex::decode(&self.signing_secret_hex).context("invalid signing_secret_hex")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing secret must be 32 bytes"))?;
        Ok(SigningKeyPair::from_bytes(&arr))
    }

    pub fn encryption_key(&self) -> Result<EncryptionKeyPair> {
        let bytes = hex::decode(&self.enc_secret_hex).context("invalid enc_secret_hex")?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("encryption secret must be 32 bytes"))?;
        Ok(EncryptionKeyPair::from_bytes(&arr))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(path, perms)?;
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("failed to read key file {}", path.display()))?;
        let kf: Self = serde_json::from_str(&content)?;
        Ok(kf)
    }
}

pub fn default_key_path(name: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".notary")
        .join("keys")
        .join(format!("{name}.json"))
}
