use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SubsecRound, Utc};
use notary_core::c2sp::{format_c2sp_note_line, sign_c2sp_note_line};
use notary_core::jcs::canonicalize_struct;
use notary_core::keys::{
    SigningKeyPair, sign_checkpoint, sign_federation_cosignature, sign_http_request,
    sign_witness_checkpoint_at, witness_timestamp_rfc3339,
};
use notary_core::types::{Checkpoint, CheckpointPayload, NotaryPublicKeyInfo, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

#[async_trait]
pub trait NotarySigner: Send + Sync {
    fn notary_id(&self) -> &str;
    fn active_key_id(&self) -> String;
    fn public_keys(&self) -> Vec<NotaryPublicKeyInfo>;
    async fn sign_checkpoint(
        &self,
        tree_size: u64,
        root_hash: String,
    ) -> Result<Checkpoint, ApiError>;
    async fn sign_webhook(
        &self,
        method: &str,
        path_and_query: &str,
        timestamp: &str,
        nonce: &str,
        body_sha256_hex: &str,
    ) -> Result<String, ApiError>;
    async fn sign_federation_cosignature(
        &self,
        checkpoint_payload_jcs: &str,
    ) -> Result<String, ApiError>;
    async fn sign_witness_checkpoint_at(
        &self,
        checkpoint_payload_jcs: &str,
        witness_timestamp: DateTime<Utc>,
    ) -> Result<String, ApiError>;
    async fn sign_c2sp_note(&self, body: &str) -> Result<String, ApiError>;
    fn rotate_key(&self) -> NotaryPublicKeyInfo;
}

/// Local Ed25519 signer (for dev/single-node deployments) preserving archived rotated public keys
/// and optionally persisting key state to disk so restarts keep the same `notary_key_id`.
pub struct LocalDevSigner {
    notary_id: String,
    persist_path: Option<PathBuf>,
    inner: Arc<RwLock<SignerState>>,
}

struct SignerState {
    active_key: SigningKeyPair,
    keys: Vec<NotaryPublicKeyInfo>,
}

#[derive(Serialize, Deserialize)]
struct PersistedSignerFile {
    active_secret_hex: String,
    keys: Vec<NotaryPublicKeyInfo>,
}

impl LocalDevSigner {
    pub fn new(notary_id: impl Into<String>, hex_seed: Option<&str>) -> Result<Self, ApiError> {
        Self::with_persistence(notary_id, hex_seed, None)
    }

    pub fn with_persistence(
        notary_id: impl Into<String>,
        hex_seed: Option<&str>,
        persist_path: Option<&Path>,
    ) -> Result<Self, ApiError> {
        if hex_seed.is_none_or(|s| s.trim().is_empty())
            && let Some(path) = persist_path
            && path.exists()
        {
            let raw = fs::read_to_string(path)
                .map_err(|e| ApiError::internal(format!("failed to read signer key file: {e}")))?;
            let parsed: PersistedSignerFile = serde_json::from_str(&raw)
                .map_err(|e| ApiError::internal(format!("invalid signer key file: {e}")))?;
            let bytes = hex::decode(parsed.active_secret_hex.trim())
                .map_err(|e| ApiError::internal(format!("invalid signer secret hex: {e}")))?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| ApiError::internal("signer secret must be 32 bytes"))?;
            return Ok(Self {
                notary_id: notary_id.into(),
                persist_path: Some(path.to_path_buf()),
                inner: Arc::new(RwLock::new(SignerState {
                    active_key: SigningKeyPair::from_bytes(&arr),
                    keys: parsed.keys,
                })),
            });
        }

        let active_key = match hex_seed {
            Some(h) if !h.trim().is_empty() => {
                let bytes = hex::decode(h.trim()).map_err(|e| {
                    ApiError::internal(format!("invalid NOTARY_DEV_SIGNING_KEY: {e}"))
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    ApiError::internal("NOTARY_DEV_SIGNING_KEY must be 32-byte hex")
                })?;
                SigningKeyPair::from_bytes(&arr)
            }
            _ => SigningKeyPair::generate(),
        };

        let info = NotaryPublicKeyInfo {
            notary_key_id: active_key.key_id(),
            pubkey: active_key.key_id(),
            active: true,
            valid_from: Utc::now(),
            rotated_at: None,
        };

        let signer = Self {
            notary_id: notary_id.into(),
            persist_path: persist_path.map(|p| p.to_path_buf()),
            inner: Arc::new(RwLock::new(SignerState {
                active_key,
                keys: vec![info],
            })),
        };
        signer.save_if_configured();
        Ok(signer)
    }

    fn save_if_configured(&self) {
        let Some(ref path) = self.persist_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let guard = self.inner.read().unwrap();
        let data = PersistedSignerFile {
            active_secret_hex: hex::encode(guard.active_key.secret_bytes()),
            keys: guard.keys.clone(),
        };
        let Ok(json) = serde_json::to_string_pretty(&data) else {
            return;
        };
        // The secret is never readable by others, not even for a moment: a temp file created
        // 0600, then renamed over the old one (no half-written key file after a crash).
        let tmp = path.with_extension("tmp");
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let written = opts.open(&tmp).and_then(|mut f| {
            use std::io::Write;
            f.write_all(json.as_bytes())?;
            f.sync_all()
        });
        if written.is_ok() {
            if let Err(e) = fs::rename(&tmp, path) {
                tracing::error!(error = %e, "failed to persist the notary signing key");
            }
        } else {
            let _ = fs::remove_file(&tmp);
            tracing::error!("failed to write the notary signing key file");
        }
    }
}

#[async_trait]
impl NotarySigner for LocalDevSigner {
    fn notary_id(&self) -> &str {
        &self.notary_id
    }

    fn active_key_id(&self) -> String {
        self.inner.read().unwrap().active_key.key_id()
    }

    fn public_keys(&self) -> Vec<NotaryPublicKeyInfo> {
        self.inner.read().unwrap().keys.clone()
    }

    async fn sign_checkpoint(
        &self,
        tree_size: u64,
        root_hash: String,
    ) -> Result<Checkpoint, ApiError> {
        let guard = self.inner.read().unwrap();
        let payload = CheckpointPayload {
            version: PROTOCOL_VERSION,
            notary_id: self.notary_id.clone(),
            notary_key_id: guard.active_key.key_id(),
            tree_size,
            root_hash,
            timestamp: Utc::now().trunc_subsecs(6),
        };
        let jcs = canonicalize_struct(&payload)?;
        let signature = sign_checkpoint(&guard.active_key, &jcs);
        Ok(Checkpoint {
            payload,
            signature,
            witness_cosignatures: Vec::new(),
            timestamp_anchors: Vec::new(),
        })
    }

    async fn sign_webhook(
        &self,
        method: &str,
        path_and_query: &str,
        timestamp: &str,
        nonce: &str,
        body_sha256_hex: &str,
    ) -> Result<String, ApiError> {
        let guard = self.inner.read().unwrap();
        Ok(sign_http_request(
            &guard.active_key,
            method,
            path_and_query,
            timestamp,
            nonce,
            body_sha256_hex,
        ))
    }

    async fn sign_federation_cosignature(
        &self,
        checkpoint_payload_jcs: &str,
    ) -> Result<String, ApiError> {
        let guard = self.inner.read().unwrap();
        Ok(sign_federation_cosignature(
            &guard.active_key,
            checkpoint_payload_jcs,
        ))
    }

    async fn sign_witness_checkpoint_at(
        &self,
        checkpoint_payload_jcs: &str,
        witness_timestamp: DateTime<Utc>,
    ) -> Result<String, ApiError> {
        let guard = self.inner.read().unwrap();
        Ok(sign_witness_checkpoint_at(
            &guard.active_key,
            checkpoint_payload_jcs,
            witness_timestamp,
        ))
    }

    async fn sign_c2sp_note(&self, body: &str) -> Result<String, ApiError> {
        let guard = self.inner.read().unwrap();
        Ok(sign_c2sp_note_line(
            &guard.active_key,
            &self.notary_id,
            body,
        ))
    }

    fn rotate_key(&self) -> NotaryPublicKeyInfo {
        let info = {
            let mut guard = self.inner.write().unwrap();
            let now = Utc::now();
            for k in &mut guard.keys {
                if k.active {
                    k.active = false;
                    k.rotated_at = Some(now);
                }
            }
            let new_key = SigningKeyPair::generate();
            let info = NotaryPublicKeyInfo {
                notary_key_id: new_key.key_id(),
                pubkey: new_key.key_id(),
                active: true,
                valid_from: now,
                rotated_at: None,
            };
            guard.active_key = new_key;
            guard.keys.push(info.clone());
            info
        };
        self.save_if_configured();
        info
    }
}

/// External HTTP KMS/HSM signer adapter (e.g., Vault Transit or KMS signing proxy).
pub struct KmsHttpSigner {
    notary_id: String,
    kms_key_id: String,
    endpoint: String,
    keys: Arc<RwLock<Vec<NotaryPublicKeyInfo>>>,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct KmsSignResp {
    signature: String,
}

impl KmsHttpSigner {
    pub fn new(
        notary_id: impl Into<String>,
        kms_key_id: impl Into<String>,
        endpoint: impl Into<String>,
        public_key_id: impl Into<String>,
    ) -> Self {
        let pk_id = public_key_id.into();
        let info = NotaryPublicKeyInfo {
            notary_key_id: pk_id.clone(),
            pubkey: pk_id,
            active: true,
            valid_from: Utc::now(),
            rotated_at: None,
        };
        Self {
            notary_id: notary_id.into(),
            kms_key_id: kms_key_id.into(),
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            keys: Arc::new(RwLock::new(vec![info])),
            http: reqwest::Client::new(),
        }
    }

    async fn sign_bytes(&self, domain: &str, payload: &str) -> Result<String, ApiError> {
        let url = format!("{}/v1/kms/{}/sign", self.endpoint, self.kms_key_id);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({
                "domain": domain,
                "message": payload,
            }))
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("KMS sign request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(ApiError::internal(format!(
                "KMS sign returned HTTP {}",
                resp.status()
            )));
        }
        let parsed: KmsSignResp = resp
            .json()
            .await
            .map_err(|e| ApiError::internal(format!("KMS response parse failed: {e}")))?;
        Ok(parsed.signature)
    }
}

#[async_trait]
impl NotarySigner for KmsHttpSigner {
    fn notary_id(&self) -> &str {
        &self.notary_id
    }

    fn active_key_id(&self) -> String {
        self.keys
            .read()
            .unwrap()
            .iter()
            .find(|k| k.active)
            .map(|k| k.notary_key_id.clone())
            .unwrap_or_default()
    }

    fn public_keys(&self) -> Vec<NotaryPublicKeyInfo> {
        self.keys.read().unwrap().clone()
    }

    async fn sign_checkpoint(
        &self,
        tree_size: u64,
        root_hash: String,
    ) -> Result<Checkpoint, ApiError> {
        let payload = CheckpointPayload {
            version: PROTOCOL_VERSION,
            notary_id: self.notary_id.clone(),
            notary_key_id: self.active_key_id(),
            tree_size,
            root_hash,
            timestamp: Utc::now().trunc_subsecs(6),
        };
        let jcs = canonicalize_struct(&payload)?;
        let signature = self.sign_bytes("NOTARY-v1/checkpoint", &jcs).await?;
        Ok(Checkpoint {
            payload,
            signature,
            witness_cosignatures: Vec::new(),
            timestamp_anchors: Vec::new(),
        })
    }

    async fn sign_webhook(
        &self,
        method: &str,
        path_and_query: &str,
        timestamp: &str,
        nonce: &str,
        body_sha256_hex: &str,
    ) -> Result<String, ApiError> {
        let msg = format!("{method}\0{path_and_query}\0{timestamp}\0{nonce}\0{body_sha256_hex}");
        self.sign_bytes("NOTARY-v1/http", &msg).await
    }

    async fn sign_federation_cosignature(
        &self,
        checkpoint_payload_jcs: &str,
    ) -> Result<String, ApiError> {
        self.sign_bytes("NOTARY-v1/federation", checkpoint_payload_jcs)
            .await
    }

    async fn sign_witness_checkpoint_at(
        &self,
        checkpoint_payload_jcs: &str,
        witness_timestamp: DateTime<Utc>,
    ) -> Result<String, ApiError> {
        let msg = format!(
            "{checkpoint_payload_jcs}\0{}",
            witness_timestamp_rfc3339(witness_timestamp)
        );
        self.sign_bytes("NOTARY-v1/witness", &msg).await
    }

    async fn sign_c2sp_note(&self, body: &str) -> Result<String, ApiError> {
        let sig_str = self.sign_bytes("c2sp-note", body).await?;
        let encoded = sig_str.strip_prefix("ed25519sig:").unwrap_or(&sig_str);
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| ApiError::internal(format!("KMS C2SP signature decode failed: {e}")))?;
        let arr: [u8; 64] = bytes
            .try_into()
            .map_err(|_| ApiError::internal("KMS C2SP signature must be 64 raw Ed25519 bytes"))?;
        format_c2sp_note_line(&self.notary_id, &self.active_key_id(), &arr)
            .map_err(|e| ApiError::internal(e.to_string()))
    }

    fn rotate_key(&self) -> NotaryPublicKeyInfo {
        self.keys.read().unwrap().last().unwrap().clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};
    use notary_core::keys::verify_checkpoint_signature;

    #[tokio::test]
    async fn kms_http_signer_signs_checkpoint() {
        let kp = SigningKeyPair::generate();
        let kp_clone = kp.clone();
        let app = Router::new().route(
            "/v1/kms/key-1/sign",
            post(move |Json(body): Json<serde_json::Value>| {
                let kp_inner = kp_clone.clone();
                async move {
                    let msg = body["message"].as_str().unwrap();
                    let sig = sign_checkpoint(&kp_inner, msg);
                    Json(serde_json::json!({ "signature": sig }))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let signer = KmsHttpSigner::new(
            "notary.kms.test",
            "key-1",
            format!("http://{addr}"),
            kp.key_id(),
        );
        let cp = signer
            .sign_checkpoint(
                1,
                "sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
            )
            .await
            .unwrap();
        let jcs = canonicalize_struct(&cp.payload).unwrap();
        verify_checkpoint_signature(&kp.key_id(), &jcs, &cp.signature).unwrap();
    }
}
