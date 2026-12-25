use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use notary_core::Timestamp;
use notary_core::c2sp::{format_c2sp_note_line, sign_c2sp_note_line};
use notary_core::jcs::canonicalize_struct;
use notary_core::keys::{
    SigningKeyPair, ed25519_pubkey_from_key_id, sign_checkpoint, sign_federation_cosignature,
    sign_http_request, sign_witness_checkpoint_at, verify_checkpoint_signature,
    witness_timestamp_rfc3339,
};
use notary_core::passphrase::EncryptedSecret;
use notary_core::types::{Checkpoint, CheckpointPayload, NotaryPublicKeyInfo, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::OnceCell;

use crate::config::{KmsKind, Secret};
use crate::error::ApiError;
use crate::log_store::sync_dir;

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
        witness_timestamp: Timestamp,
    ) -> Result<String, ApiError>;
    async fn sign_c2sp_note(&self, body: &str) -> Result<String, ApiError>;
    /// Retire the active key and continue with a new one.
    fn rotate_key(&self) -> Result<NotaryPublicKeyInfo, ApiError>;
}

/// Local Ed25519 signer (for dev/single-node deployments) preserving archived rotated public keys
/// and optionally persisting key state to disk so restarts keep the same `notary_key_id`.
pub struct LocalDevSigner {
    notary_id: String,
    persist_path: Option<PathBuf>,
    passphrase: Option<String>,
    inner: Arc<RwLock<SignerState>>,
}

struct SignerState {
    active_key: SigningKeyPair,
    /// The key came from the configuration and is kept there, not here.
    external: bool,
    keys: Vec<NotaryPublicKeyInfo>,
}

/// In the log directory: the signing key with the history of public keys, and with a KMS the
/// history alone.
pub const KEY_FILE: &str = "notary_keys.json";
pub const PUBLIC_KEYS_FILE: &str = "notary_public_keys.json";

#[derive(Serialize, Deserialize)]
struct PersistedSignerFile {
    /// Empty if the key is encrypted or comes from the configuration.
    #[serde(default)]
    active_secret_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    encrypted_secret: Option<EncryptedSecret>,
    keys: Vec<NotaryPublicKeyInfo>,
}

impl PersistedSignerFile {
    fn has_secret(&self) -> bool {
        !self.active_secret_hex.is_empty() || self.encrypted_secret.is_some()
    }

    fn secret(&self, passphrase: Option<&str>) -> Result<SigningKeyPair, ApiError> {
        let Some(encrypted) = &self.encrypted_secret else {
            if self.active_secret_hex.is_empty() {
                return Err(ApiError::internal(format!(
                    "{KEY_FILE} has no signing key: the notary got it from NOTARY_SIGNING_KEY before; set it again"
                )));
            }
            return key_from_hex(self.active_secret_hex.trim(), KEY_FILE);
        };
        let passphrase = passphrase.ok_or_else(|| {
            ApiError::internal(format!(
                "the signing key in {KEY_FILE} is encrypted: set NOTARY_KEY_PASSPHRASE"
            ))
        })?;
        let bytes = encrypted
            .open(passphrase)
            .map_err(|e| ApiError::internal(format!("{KEY_FILE}: {e}")))?;
        key_from_hex(&hex::encode(bytes), KEY_FILE)
    }
}

/// Whether the key file at `path` holds the signing key itself.
pub fn holds_secret(path: &Path) -> Result<bool, ApiError> {
    Ok(read_json::<PersistedSignerFile>(path)?.is_some_and(|f| f.has_secret()))
}

impl LocalDevSigner {
    pub fn new(notary_id: impl Into<String>, hex_seed: Option<&str>) -> Result<Self, ApiError> {
        Self::with_persistence(notary_id, hex_seed, None, None)
    }

    pub fn with_persistence(
        notary_id: impl Into<String>,
        hex_seed: Option<&str>,
        persist_path: Option<&Path>,
        passphrase: Option<&str>,
    ) -> Result<Self, ApiError> {
        let stored: Option<PersistedSignerFile> = match persist_path {
            Some(path) => read_json(path)?,
            None => None,
        };
        let secret = hex_seed.map(str::trim).filter(|s| !s.is_empty());
        let active_key = match (secret, &stored) {
            (Some(seed), _) => key_from_hex(seed, "NOTARY_SIGNING_KEY")?,
            (None, Some(file)) => file.secret(passphrase)?,
            (None, None) => SigningKeyPair::generate(),
        };
        // Keys the notary used before stay published: receipts signed with them must verify.
        let mut keys = stored.map(|f| f.keys).unwrap_or_default();
        activate_key(&mut keys, &active_key.key_id());
        let state = SignerState {
            active_key,
            external: secret.is_some(),
            keys,
        };
        save_signer(persist_path, passphrase, &state)?;
        Ok(Self {
            notary_id: notary_id.into(),
            persist_path: persist_path.map(Path::to_path_buf),
            passphrase: passphrase.map(str::to_string),
            inner: Arc::new(RwLock::new(state)),
        })
    }
}

fn key_from_hex(hex_seed: &str, what: &str) -> Result<SigningKeyPair, ApiError> {
    let bytes: [u8; 32] = hex::decode(hex_seed)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| ApiError::internal(format!("{what} must be 32 bytes in hex")))?;
    Ok(SigningKeyPair::from_bytes(&bytes))
}

/// Make `key_id` the active key; the one active before becomes a retired one.
fn activate_key(keys: &mut Vec<NotaryPublicKeyInfo>, key_id: &str) {
    let now = Timestamp::now();
    for k in keys.iter_mut() {
        let active = k.notary_key_id == key_id;
        if active {
            k.rotated_at = None;
        } else if k.active {
            k.rotated_at = Some(now);
        }
        k.active = active;
    }
    if !keys.iter().any(|k| k.active) {
        keys.push(NotaryPublicKeyInfo {
            notary_key_id: key_id.to_string(),
            pubkey: key_id.to_string(),
            active: true,
            valid_from: now,
            rotated_at: None,
        });
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, ApiError> {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ApiError::internal(format!(
                "failed to read {}: {e}",
                path.display()
            )));
        }
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| ApiError::internal(format!("invalid file {}: {e}", path.display())))
}

/// Never readable by others, not even for a moment, and never half-written: a temp file created
/// 0600, then renamed over the old one.
fn write_private(path: &Path, value: &impl Serialize) -> Result<(), ApiError> {
    let fail =
        |e: std::io::Error| ApiError::internal(format!("failed to write {}: {e}", path.display()));
    let json = serde_json::to_vec_pretty(value).map_err(|e| ApiError::internal(e.to_string()))?;
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent).map_err(fail)?;
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(&tmp)
        .and_then(|mut f| {
            use std::io::Write;
            f.write_all(&json)?;
            f.sync_all()
        })
        .and_then(|()| fs::rename(&tmp, path))
        .map_err(fail)?;
    sync_dir(parent)
}

fn save_signer(
    path: Option<&Path>,
    passphrase: Option<&str>,
    state: &SignerState,
) -> Result<(), ApiError> {
    let Some(path) = path else { return Ok(()) };
    let secret = state.active_key.secret_bytes();
    let (plain, encrypted) = match passphrase {
        _ if state.external => (String::new(), None),
        Some(p) => (String::new(), Some(EncryptedSecret::seal(p, &secret)?)),
        None => (hex::encode(secret), None),
    };
    write_private(
        path,
        &PersistedSignerFile {
            active_secret_hex: plain,
            encrypted_secret: encrypted,
            keys: state.keys.clone(),
        },
    )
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
            timestamp: Timestamp::now().trunc_micros(),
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
        witness_timestamp: Timestamp,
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

    fn rotate_key(&self) -> Result<NotaryPublicKeyInfo, ApiError> {
        let mut guard = self.inner.write().unwrap();
        let active_key = SigningKeyPair::generate();
        let mut keys = guard.keys.clone();
        activate_key(&mut keys, &active_key.key_id());
        let next = SignerState {
            active_key,
            external: false,
            keys,
        };
        // On disk before it signs anything: a key lost in a crash could not be used again.
        save_signer(
            self.persist_path.as_deref(),
            self.passphrase.as_deref(),
            &next,
        )?;
        *guard = next;
        guard
            .keys
            .last()
            .cloned()
            .ok_or_else(|| ApiError::internal("no active key"))
    }
}

/// Signs with a key that never leaves its KMS.
pub struct KmsHttpSigner {
    notary_id: String,
    kms_key_id: String,
    endpoint: String,
    keys: Vec<NotaryPublicKeyInfo>,
    active_key_id: String,
    http: reqwest::Client,
    kind: KmsKind,
    token: Option<Secret>,
    /// The version of the Transit key that has the public key we expect.
    vault_version: OnceCell<u64>,
}

impl KmsHttpSigner {
    /// `history_dir` keeps the public keys used so far, so that receipts signed before the key
    /// was changed in the KMS (or before the notary moved to one) still verify.
    pub fn new(
        notary_id: impl Into<String>,
        kms_key_id: impl Into<String>,
        endpoint: impl Into<String>,
        public_key_id: impl Into<String>,
        history_dir: Option<&Path>,
    ) -> Result<Self, ApiError> {
        let public_key_id = public_key_id.into();
        ed25519_pubkey_from_key_id(&public_key_id)
            .map_err(|e| ApiError::internal(format!("invalid NOTARY_KMS_PUBKEY: {e}")))?;
        let mut keys: Vec<NotaryPublicKeyInfo> = Vec::new();
        if let Some(dir) = history_dir {
            let path = dir.join(PUBLIC_KEYS_FILE);
            keys = match read_json(&path)? {
                Some(keys) => keys,
                None => read_json::<PersistedSignerFile>(&dir.join(KEY_FILE))?
                    .map(|f| f.keys)
                    .unwrap_or_default(),
            };
            activate_key(&mut keys, &public_key_id);
            write_private(&path, &keys)?;
        } else {
            activate_key(&mut keys, &public_key_id);
        }
        Ok(Self {
            notary_id: notary_id.into(),
            kms_key_id: kms_key_id.into(),
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            keys,
            active_key_id: public_key_id,
            kind: KmsKind::Proxy,
            token: None,
            vault_version: OnceCell::new(),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(10))
                .build()
                .map_err(|e| ApiError::internal(format!("failed to build HTTP client: {e}")))?,
        })
    }

    pub fn speaking(mut self, kind: KmsKind, token: Option<Secret>) -> Self {
        self.kind = kind;
        self.token = token;
        self
    }

    async fn call(&self, request: reqwest::RequestBuilder) -> Result<Value, ApiError> {
        let mut request = request;
        if let Some(token) = &self.token {
            let token = token.read().map_err(kms_unavailable)?;
            request = match self.kind {
                KmsKind::Proxy => request.bearer_auth(token),
                KmsKind::Vault => request.header("X-Vault-Token", token),
            };
        }
        let resp = request
            .send()
            .await
            .map_err(|e| kms_unavailable(format!("request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(kms_unavailable(format!("HTTP {}", resp.status())));
        }
        resp.json()
            .await
            .map_err(|e| kms_unavailable(format!("unreadable answer: {e}")))
    }

    /// `ed25519sig:` over `domain\0payload`, or over the payload alone without a domain.
    async fn sign_bytes(&self, domain: Option<&str>, payload: &str) -> Result<String, ApiError> {
        let key = &self.kms_key_id;
        if self.kind == KmsKind::Proxy {
            let url = format!("{}/v1/kms/{key}/sign", self.endpoint);
            let body = json!({ "domain": domain.unwrap_or("c2sp-note"), "message": payload });
            let answer = self.call(self.http.post(&url).json(&body)).await?;
            return answer["signature"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| kms_unavailable("no signature in the answer".into()));
        }
        let version = self
            .vault_version
            .get_or_try_init(|| self.find_vault_version())
            .await?;
        let message = match domain {
            Some(domain) => format!("{domain}\0{payload}"),
            None => payload.to_string(),
        };
        let url = format!("{}/v1/{}/sign/{}", self.endpoint, self.mount(), self.name());
        let body = json!({ "input": STANDARD.encode(message), "key_version": version });
        let answer = self.call(self.http.post(&url).json(&body)).await?;
        // `vault:v3:<base64>`
        answer["data"]["signature"]
            .as_str()
            .and_then(|s| STANDARD.decode(s.rsplit(':').next()?).ok())
            .map(|raw| format!("ed25519sig:{}", URL_SAFE_NO_PAD.encode(raw)))
            .ok_or_else(|| kms_unavailable("no signature in the answer".into()))
    }

    /// `NOTARY_KMS_KEY_ID` is `notary`, or `mount/notary` if the engine is not at `transit`.
    fn mount(&self) -> &str {
        self.kms_key_id
            .rsplit_once('/')
            .map_or("transit", |(m, _)| m)
    }

    fn name(&self) -> &str {
        self.kms_key_id
            .rsplit_once('/')
            .map_or(&self.kms_key_id, |(_, n)| n)
    }

    /// Rotating the key in Vault changes nothing here until NOTARY_KMS_PUBKEY names the new one:
    /// receipts must not come under a key that is not published yet.
    async fn find_vault_version(&self) -> Result<u64, ApiError> {
        let expected = ed25519_pubkey_from_key_id(&self.active_key_id)?;
        let url = format!("{}/v1/{}/keys/{}", self.endpoint, self.mount(), self.name());
        let answer = self.call(self.http.get(&url)).await?;
        answer["data"]["keys"]
            .as_object()
            .into_iter()
            .flatten()
            .find(|(_, key)| {
                key["public_key"]
                    .as_str()
                    .and_then(|k| STANDARD.decode(k).ok())
                    .is_some_and(|k| k == expected)
            })
            .and_then(|(version, _)| version.parse().ok())
            .ok_or_else(|| {
                kms_unavailable("no version of the key has the public key NOTARY_KMS_PUBKEY".into())
            })
    }
}

/// Nothing can be written without a signature; the caller may retry once the KMS is back.
fn kms_unavailable(error: String) -> ApiError {
    tracing::error!(error, "the KMS did not sign");
    ApiError::unavailable("the signing service is unavailable; retry later")
}

#[async_trait]
impl NotarySigner for KmsHttpSigner {
    fn notary_id(&self) -> &str {
        &self.notary_id
    }

    fn active_key_id(&self) -> String {
        self.active_key_id.clone()
    }

    fn public_keys(&self) -> Vec<NotaryPublicKeyInfo> {
        self.keys.clone()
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
            timestamp: Timestamp::now().trunc_micros(),
        };
        let jcs = canonicalize_struct(&payload)?;
        let signature = self.sign_bytes(Some("NOTARY-v1/checkpoint"), &jcs).await?;
        // A KMS that signs with another key would produce receipts nobody can verify.
        verify_checkpoint_signature(&self.active_key_id, &jcs, &signature).map_err(|_| {
            ApiError::internal("the KMS signature does not match NOTARY_KMS_PUBKEY")
        })?;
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
        self.sign_bytes(Some("NOTARY-v1/http"), &msg).await
    }

    async fn sign_federation_cosignature(
        &self,
        checkpoint_payload_jcs: &str,
    ) -> Result<String, ApiError> {
        self.sign_bytes(Some("NOTARY-v1/federation"), checkpoint_payload_jcs)
            .await
    }

    async fn sign_witness_checkpoint_at(
        &self,
        checkpoint_payload_jcs: &str,
        witness_timestamp: Timestamp,
    ) -> Result<String, ApiError> {
        let msg = format!(
            "{checkpoint_payload_jcs}\0{}",
            witness_timestamp_rfc3339(witness_timestamp)
        );
        self.sign_bytes(Some("NOTARY-v1/witness"), &msg).await
    }

    async fn sign_c2sp_note(&self, body: &str) -> Result<String, ApiError> {
        let sig_str = self.sign_bytes(None, body).await?;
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

    fn rotate_key(&self) -> Result<NotaryPublicKeyInfo, ApiError> {
        Err(ApiError::internal(
            "with a KMS, create the new key there, set NOTARY_KMS_KEY_ID and NOTARY_KMS_PUBKEY and restart; the old public key stays published",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::post};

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
            None,
        )
        .unwrap();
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

    #[test]
    fn the_key_file_can_be_encrypted() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join(KEY_FILE);
        let open = |seed: Option<&str>, passphrase: Option<&str>| {
            LocalDevSigner::with_persistence("n", seed, Some(&path), passphrase)
                .map(|s| (s.active_key_id(), s))
        };
        // A plain file is encrypted as soon as there is a passphrase, and stays so.
        let (id, _) = open(None, None).unwrap();
        let (same, signer) = open(None, Some("pass")).unwrap();
        assert_eq!(id, same);
        assert!(open(None, None).is_err() && open(None, Some("other")).is_err());
        let next = signer.rotate_key().unwrap().notary_key_id;
        assert_eq!(open(None, Some("pass")).unwrap().0, next);
        assert!(holds_secret(&path).unwrap());
        // A key given from outside is not written down, and is not replaced by a new one if it
        // goes missing.
        let seed = "ab".repeat(32);
        open(Some(&seed), None).unwrap();
        assert!(!fs::read_to_string(&path).unwrap().contains(&seed));
        assert!(!holds_secret(&path).unwrap());
        assert!(open(None, None).is_err());
    }

    #[test]
    fn retired_keys_stay_published() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("notary_keys.json");
        let open =
            |seed: Option<&str>| LocalDevSigner::with_persistence("n", seed, Some(&path), None);
        let first = open(None).unwrap();
        let k1 = first.active_key_id();
        let k2 = first.rotate_key().unwrap().notary_key_id;
        // A key from the environment replaces the stored one and does not erase the history.
        let seeded = open(Some(&"ab".repeat(32))).unwrap();
        let k3 = seeded.active_key_id();
        let keys = open(Some(&"ab".repeat(32))).unwrap().public_keys();
        let ids: Vec<_> = keys.iter().map(|k| k.notary_key_id.clone()).collect();
        assert_eq!(ids, [k1.clone(), k2.clone(), k3]);
        assert!(keys[0].rotated_at.is_some() && keys[1].rotated_at.is_some());
        assert_eq!(keys.iter().filter(|k| k.active).count(), 1);

        let kms = SigningKeyPair::generate().key_id();
        let signer = KmsHttpSigner::new("n", "k", "http://kms", &kms, Some(dir.path())).unwrap();
        let ids: Vec<_> = signer
            .public_keys()
            .into_iter()
            .map(|k| k.notary_key_id)
            .collect();
        assert_eq!(ids.len(), 4);
        assert!(ids.contains(&k1) && ids.contains(&k2) && ids.contains(&kms));
    }
}
