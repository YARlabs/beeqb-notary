use std::time::Duration;

use notary_core::Timestamp;
use notary_core::envelope::{Recipient, seal_evidence};
use notary_core::keys::{
    SigningKeyPair, sign_commitment, sign_event, sign_http_request, sign_key_revocation,
    sign_key_rotation, sign_key_rotation_acceptance, sign_mandate_acceptance,
    sign_mandate_revocation,
};
use notary_core::merkle::{DisclosureProof, EvidenceBundle};
use notary_core::types::{
    Checkpoint, CommitmentPayload, EventType, IdentityLevel, MoneyAmount, NotaryPublicKeyInfo,
    Receipt, SignedBy, SignedMandate, StorageMode, WellKnownNotary, WitnessCosignature,
};
use notary_core::{CoreError, VerificationReport, verify, verify_federated_receipt};
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub use notary_core;

#[derive(Debug, Error)]
pub enum SdkError {
    #[error("core error: {0}")]
    Core(#[from] CoreError),

    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error(
        "needs human approval for commitment {commitment_id} (mandate {mandate_id:?}): {message}"
    )]
    NeedsHuman {
        commitment_id: String,
        mandate_id: Option<String>,
        message: String,
    },

    #[error("api error ({status} {code}): {message}")]
    Api {
        status: u16,
        code: String,
        message: String,
        details: Option<Value>,
    },
}

/// High-level Rust client for Notary.
#[derive(Clone)]
pub struct NotaryClient {
    base_url: String,
    http: reqwest::Client,
}

impl NotaryClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(120))
                .build()
                .expect("an HTTP client"),
        }
    }

    pub fn keys(&self) -> KeysApi<'_> {
        KeysApi { client: self }
    }

    pub fn identity(&self) -> IdentityApi<'_> {
        IdentityApi { client: self }
    }

    pub fn mandates(&self) -> MandatesApi<'_> {
        MandatesApi { client: self }
    }

    pub fn approvals(&self) -> ApprovalsApi<'_> {
        ApprovalsApi { client: self }
    }

    pub fn commitments(&self) -> CommitmentsApi<'_> {
        CommitmentsApi { client: self }
    }

    pub fn receipts(&self) -> ReceiptsApi<'_> {
        ReceiptsApi { client: self }
    }

    pub fn evidence(&self) -> EvidenceApi<'_> {
        EvidenceApi { client: self }
    }

    pub fn log(&self) -> LogApi<'_> {
        LogApi { client: self }
    }

    pub fn federation(&self) -> FederationApi<'_> {
        FederationApi { client: self }
    }

    pub async fn healthz(&self) -> Result<Value, SdkError> {
        self.public_json(Method::GET, "/healthz", None, None).await
    }

    pub async fn readyz(&self) -> Result<Value, SdkError> {
        self.public_json(Method::GET, "/readyz", None, None).await
    }

    pub async fn well_known(&self) -> Result<WellKnownNotary, SdkError> {
        let v = self
            .public_json(Method::GET, "/.well-known/notary", None, None)
            .await?;
        Ok(serde_json::from_value(v)?)
    }

    /// Offline cryptographic verification of a receipt.
    pub fn verify(
        &self,
        receipt: &Receipt,
        commitment: &CommitmentPayload,
        notary_pubkeys: &[NotaryPublicKeyInfo],
        mandates: &[SignedMandate],
        disclosure: Option<&DisclosureProof>,
    ) -> Result<VerificationReport, SdkError> {
        Ok(verify(
            receipt,
            commitment,
            notary_pubkeys,
            mandates,
            disclosure,
        )?)
    }

    /// Offline cross-notary federated receipt verification.
    pub fn verify_federated(
        &self,
        receipt: &Receipt,
        commitment: &CommitmentPayload,
        peers: &[WellKnownNotary],
        mandates: &[SignedMandate],
        disclosure: Option<&DisclosureProof>,
    ) -> Result<VerificationReport, SdkError> {
        Ok(verify_federated_receipt(
            receipt, commitment, peers, mandates, disclosure,
        )?)
    }

    async fn public_json(
        &self,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
        extra_headers: Option<&[(&str, &str)]>,
    ) -> Result<Value, SdkError> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let mut req = self.http.request(method, &url);
        if let Some(hdrs) = extra_headers {
            for (k, v) in hdrs {
                req = req.header(*k, *v);
            }
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await?;
        Self::parse_response(resp).await
    }

    async fn signed_json(
        &self,
        key: &SigningKeyPair,
        method: Method,
        path_and_query: &str,
        body: Option<&Value>,
        extra_headers: Option<&[(&str, &str)]>,
    ) -> Result<Value, SdkError> {
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let ts = Timestamp::now().unix().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let body_hash = hex::encode(Sha256::digest(&body_bytes));
        let sig = sign_http_request(
            key,
            method.as_str(),
            path_and_query,
            &ts,
            &nonce,
            &body_hash,
        );

        let url = format!("{}{}", self.base_url, path_and_query);
        let mut req = self
            .http
            .request(method, &url)
            .header("content-type", "application/json")
            .header("x-notary-key", key.key_id())
            .header("x-notary-signature", sig)
            .header("x-notary-timestamp", ts)
            .header("x-notary-nonce", nonce);

        if let Some(hdrs) = extra_headers {
            for (k, v) in hdrs {
                req = req.header(*k, *v);
            }
        }
        if !body_bytes.is_empty() {
            req = req.body(body_bytes);
        }

        let resp = req.send().await?;
        Self::parse_response(resp).await
    }

    async fn parse_response(resp: reqwest::Response) -> Result<Value, SdkError> {
        let status = resp.status().as_u16();
        let text = resp.text().await?;
        let parsed = serde_json::from_str::<Value>(&text);
        if (200..300).contains(&status) {
            return Ok(parsed?);
        }
        // A proxy in front of the server may answer with something other than JSON.
        let val = parsed.unwrap_or_else(|_| json!({ "error": { "message": text } }));
        let code = val
            .pointer("/error/code")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown_error")
            .to_string();
        let message = val
            .pointer("/error/message")
            .and_then(|v| v.as_str())
            .unwrap_or("request failed")
            .to_string();
        let details = val.pointer("/error/details").cloned();
        if status == 422 && code == "needs_human" {
            let commitment_id = details
                .as_ref()
                .and_then(|d| d.get("commitment_id"))
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_string();
            let mandate_id = details
                .as_ref()
                .and_then(|d| d.get("mandate_id"))
                .and_then(|v| v.as_str())
                .map(|s| s.to_string());
            return Err(SdkError::NeedsHuman {
                commitment_id,
                mandate_id,
                message,
            });
        }
        Err(SdkError::Api {
            status,
            code,
            message,
            details,
        })
    }
}

pub struct KeysApi<'a> {
    client: &'a NotaryClient,
}

impl KeysApi<'_> {
    /// Register a key. The server records every new key as L0, whatever `identity_level` says;
    /// a higher level takes [`attest`](Self::attest) by an identity provider.
    pub async fn register(
        &self,
        key: &SigningKeyPair,
        enc_pubkey: Option<&str>,
        identity_level: IdentityLevel,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "key_id": key.key_id(),
            "pubkey": key.key_id(),
            "enc_pubkey": enc_pubkey,
            "identity_level": identity_level,
        });
        self.client
            .signed_json(key, Method::POST, "/v1/keys", Some(&body), None)
            .await
    }

    pub async fn rotate(
        &self,
        old_key: &SigningKeyPair,
        new_key: &SigningKeyPair,
        new_enc_pubkey: Option<&str>,
    ) -> Result<Value, SdkError> {
        let sig = sign_key_rotation(old_key, &old_key.key_id(), &new_key.key_id());
        let body = json!({
            "new_key_id": new_key.key_id(),
            "new_pubkey": new_key.key_id(),
            "new_enc_pubkey": new_enc_pubkey,
            "signature": sig,
            "new_key_signature": sign_key_rotation_acceptance(
                new_key,
                &old_key.key_id(),
                &new_key.key_id(),
            ),
        });
        let path = format!("/v1/keys/{}/rotate", old_key.key_id());
        self.client
            .signed_json(old_key, Method::POST, &path, Some(&body), None)
            .await
    }

    pub async fn revoke(&self, key: &SigningKeyPair) -> Result<Value, SdkError> {
        let sig = sign_key_revocation(key, &key.key_id());
        let body = json!({ "signature": sig });
        let path = format!("/v1/keys/{}/revoke", key.key_id());
        self.client
            .signed_json(key, Method::POST, &path, Some(&body), None)
            .await
    }

    pub async fn attest(
        &self,
        provider_key: &SigningKeyPair,
        subject_key_id: &str,
        provider_id: &str,
        identity_level: IdentityLevel,
        cert_fingerprint: &str,
        provider_signature: &str,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "provider_id": provider_id,
            "identity_level": identity_level,
            "cert_fingerprint": cert_fingerprint,
            "provider_signature": provider_signature,
        });
        let path = format!("/v1/keys/{subject_key_id}/attest");
        self.client
            .signed_json(provider_key, Method::POST, &path, Some(&body), None)
            .await
    }
}

pub struct IdentityApi<'a> {
    client: &'a NotaryClient,
}

impl IdentityApi<'_> {
    pub async fn register_provider(
        &self,
        provider_key: &SigningKeyPair,
        provider_id: &str,
        max_level: IdentityLevel,
        admin_token: Option<&str>,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "provider_id": provider_id,
            "pubkey": provider_key.key_id(),
            "max_level": max_level,
        });
        let hdrs = admin_token.map(|t| [("x-notary-admin-token", t)]);
        self.client
            .signed_json(
                provider_key,
                Method::POST,
                "/v1/identity/providers",
                Some(&body),
                hdrs.as_ref().map(|h| h.as_slice()),
            )
            .await
    }
}

pub struct MandatesApi<'a> {
    client: &'a NotaryClient,
}

impl MandatesApi<'_> {
    pub async fn create(
        &self,
        principal_key: &SigningKeyPair,
        mandate: &SignedMandate,
    ) -> Result<Value, SdkError> {
        let body = serde_json::to_value(mandate)?;
        self.client
            .signed_json(
                principal_key,
                Method::POST,
                "/v1/mandates",
                Some(&body),
                None,
            )
            .await
    }

    pub async fn list(&self, key: &SigningKeyPair) -> Result<Value, SdkError> {
        self.client
            .signed_json(key, Method::GET, "/v1/mandates", None, None)
            .await
    }

    /// Agree, as the agent, to act under a mandate. It has no effect before that.
    pub async fn accept(
        &self,
        agent_key: &SigningKeyPair,
        mandate_id: &str,
    ) -> Result<Value, SdkError> {
        let body = json!({ "signature": sign_mandate_acceptance(agent_key, mandate_id) });
        let path = format!("/v1/mandates/{mandate_id}/accept");
        self.client
            .signed_json(agent_key, Method::POST, &path, Some(&body), None)
            .await
    }

    pub async fn revoke(
        &self,
        principal_key: &SigningKeyPair,
        mandate_id: &str,
    ) -> Result<Value, SdkError> {
        let sig = sign_mandate_revocation(principal_key, mandate_id);
        let body = json!({ "signature": sig });
        let path = format!("/v1/mandates/{mandate_id}/revoke");
        self.client
            .signed_json(principal_key, Method::POST, &path, Some(&body), None)
            .await
    }
}

pub struct ApprovalsApi<'a> {
    client: &'a NotaryClient,
}

impl ApprovalsApi<'_> {
    pub async fn pending(&self, principal_key: &SigningKeyPair) -> Result<Value, SdkError> {
        self.client
            .signed_json(
                principal_key,
                Method::GET,
                "/v1/approvals/pending",
                None,
                None,
            )
            .await
    }
}

pub struct CommitmentsApi<'a> {
    client: &'a NotaryClient,
}

impl CommitmentsApi<'_> {
    /// Sign and record a commitment. The limits of a mandate apply to `meta.amount` of the
    /// commitment; `amount` is optional and must be equal to it.
    pub async fn create(
        &self,
        key: &SigningKeyPair,
        commitment: &CommitmentPayload,
        signed_by: SignedBy,
        mandate_id: Option<&str>,
        amount: Option<&MoneyAmount>,
        idempotency_key: Option<&str>,
    ) -> Result<Receipt, SdkError> {
        let cid = commitment.commitment_id()?;
        let phash = commitment.parties_hash()?;
        let sig = sign_commitment(key, &cid, &commitment.terms_hash, &phash);
        let body = json!({
            "commitment": commitment,
            "signature": sig,
            "signed_by": signed_by,
            "mandate_id": mandate_id,
            "amount": amount,
        });
        let hdrs = idempotency_key.map(|k| [("idempotency-key", k)]);
        let val = self
            .client
            .signed_json(
                key,
                Method::POST,
                "/v1/commitments",
                Some(&body),
                hdrs.as_ref().map(|h| h.as_slice()),
            )
            .await?;
        Ok(serde_json::from_value(val)?)
    }

    /// Commitments of this key, newest first. `next` in the answer is `before` of the next page.
    pub async fn list(
        &self,
        key: &SigningKeyPair,
        status: Option<&str>,
        before: Option<i64>,
        limit: Option<u32>,
    ) -> Result<Value, SdkError> {
        let query: Vec<String> = [
            status.map(|v| format!("status={v}")),
            before.map(|v| format!("before={v}")),
            limit.map(|v| format!("limit={v}")),
        ]
        .into_iter()
        .flatten()
        .collect();
        let path = match query.join("&") {
            q if q.is_empty() => "/v1/commitments".to_string(),
            q => format!("/v1/commitments?{q}"),
        };
        self.client
            .signed_json(key, Method::GET, &path, None, None)
            .await
    }

    pub async fn get(&self, key: &SigningKeyPair, commitment_id: &str) -> Result<Value, SdkError> {
        let path = format!("/v1/commitments/{commitment_id}");
        self.client
            .signed_json(key, Method::GET, &path, None, None)
            .await
    }

    pub async fn chain(
        &self,
        key: &SigningKeyPair,
        commitment_id: &str,
    ) -> Result<Value, SdkError> {
        let path = format!("/v1/commitments/{commitment_id}/chain");
        self.client
            .signed_json(key, Method::GET, &path, None, None)
            .await
    }

    pub async fn sign(
        &self,
        key: &SigningKeyPair,
        commitment: &CommitmentPayload,
        signed_by: SignedBy,
        mandate_id: Option<&str>,
        amount: Option<&MoneyAmount>,
    ) -> Result<Receipt, SdkError> {
        let cid = commitment.commitment_id()?;
        let phash = commitment.parties_hash()?;
        let sig = sign_commitment(key, &cid, &commitment.terms_hash, &phash);
        let body = json!({
            "signature": sig,
            "signed_by": signed_by,
            "mandate_id": mandate_id,
            "amount": amount,
        });
        let path = format!("/v1/commitments/{cid}/signatures");
        let val = self
            .client
            .signed_json(key, Method::POST, &path, Some(&body), None)
            .await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn event(
        &self,
        key: &SigningKeyPair,
        commitment_id: &str,
        event_type: EventType,
        payload_hash: Option<&str>,
    ) -> Result<Receipt, SdkError> {
        let sig = sign_event(
            key,
            commitment_id,
            event_type.as_str(),
            payload_hash.unwrap_or(""),
        );
        let body = json!({
            "event_type": event_type,
            "payload_hash": payload_hash,
            "signature": sig,
        });
        let path = format!("/v1/commitments/{commitment_id}/events");
        let val = self
            .client
            .signed_json(key, Method::POST, &path, Some(&body), None)
            .await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn verify_disclosure(
        &self,
        commitment_id: &str,
        proof: &DisclosureProof,
    ) -> Result<Value, SdkError> {
        let path = format!("/v1/commitments/{commitment_id}/verify-disclosure");
        let body = serde_json::to_value(proof)?;
        self.client
            .public_json(Method::POST, &path, Some(&body), None)
            .await
    }

    pub async fn register_webhook(
        &self,
        key: &SigningKeyPair,
        commitment_id: &str,
        url: &str,
    ) -> Result<Value, SdkError> {
        let path = format!("/v1/commitments/{commitment_id}/webhooks");
        self.client
            .signed_json(key, Method::POST, &path, Some(&json!({ "url": url })), None)
            .await
    }

    pub async fn list_webhooks(
        &self,
        key: &SigningKeyPair,
        commitment_id: &str,
    ) -> Result<Value, SdkError> {
        let path = format!("/v1/commitments/{commitment_id}/webhooks");
        self.client
            .signed_json(key, Method::GET, &path, None, None)
            .await
    }
}

pub struct ReceiptsApi<'a> {
    client: &'a NotaryClient,
}

impl ReceiptsApi<'_> {
    pub async fn get(
        &self,
        key: &SigningKeyPair,
        commitment_id: &str,
    ) -> Result<Receipt, SdkError> {
        let path = format!("/v1/commitments/{commitment_id}/receipt");
        let val = self
            .client
            .signed_json(key, Method::GET, &path, None, None)
            .await?;
        Ok(serde_json::from_value(val)?)
    }
}

pub struct EvidenceApi<'a> {
    client: &'a NotaryClient,
}

impl EvidenceApi<'_> {
    /// Compute `evidence_root`, HPKE-seal `bundle` for `recipients` (requiring `required_principal` if set),
    /// upload via `PUT /v1/evidence/{evidence_root}`, and return `evidence_root`.
    pub async fn seal_and_upload(
        &self,
        key: &SigningKeyPair,
        bundle: &EvidenceBundle,
        recipients: &[Recipient],
        required_principal_key_id: Option<&str>,
    ) -> Result<String, SdkError> {
        let (evidence_root, _, _) = bundle.build_evidence_tree()?;
        let envelope = seal_evidence(
            &serde_json::to_vec(bundle)?,
            &evidence_root,
            recipients,
            required_principal_key_id,
        )?;
        let body = json!({
            "storage_mode": StorageMode::Sealed,
            "envelope": envelope,
        });
        let path = format!("/v1/evidence/{evidence_root}");
        self.client
            .signed_json(key, Method::PUT, &path, Some(&body), None)
            .await?;
        Ok(evidence_root)
    }

    pub async fn get(&self, key: &SigningKeyPair, evidence_root: &str) -> Result<Value, SdkError> {
        let path = format!("/v1/evidence/{evidence_root}");
        self.client
            .signed_json(key, Method::GET, &path, None, None)
            .await
    }
}

pub struct LogApi<'a> {
    client: &'a NotaryClient,
}

impl LogApi<'_> {
    pub async fn checkpoint(&self) -> Result<Checkpoint, SdkError> {
        let val = self
            .client
            .public_json(Method::GET, "/v1/log/checkpoint", None, None)
            .await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn checkpoint_c2sp(&self) -> Result<String, SdkError> {
        let url = format!("{}/v1/log/checkpoint.txt", self.client.base_url);
        let resp = self.client.http.get(&url).send().await?;
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(SdkError::Api {
                status: status.as_u16(),
                code: "http_error".into(),
                message: text,
                details: None,
            });
        }
        Ok(text)
    }

    pub async fn list_witnesses(&self) -> Result<Value, SdkError> {
        self.client
            .public_json(Method::GET, "/v1/log/witnesses", None, None)
            .await
    }

    pub async fn register_witness(
        &self,
        witness_id: &str,
        pubkey: &str,
        endpoint_url: Option<&str>,
        admin_token: Option<&str>,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "witness_id": witness_id,
            "pubkey": pubkey,
            "endpoint_url": endpoint_url,
        });
        let hdrs = admin_token.map(|t| [("x-notary-admin-token", t)]);
        self.client
            .public_json(
                Method::POST,
                "/v1/log/witnesses",
                Some(&body),
                hdrs.as_ref().map(|h| h.as_slice()),
            )
            .await
    }

    pub async fn revoke_witness(
        &self,
        witness_id: &str,
        admin_token: Option<&str>,
    ) -> Result<Value, SdkError> {
        let path = format!("/v1/log/witnesses/{witness_id}");
        let hdrs = admin_token.map(|t| [("x-notary-admin-token", t)]);
        self.client
            .public_json(
                Method::DELETE,
                &path,
                None,
                hdrs.as_ref().map(|h| h.as_slice()),
            )
            .await
    }

    pub async fn inclusion_proof(
        &self,
        leaf: u64,
        tree_size: Option<u64>,
    ) -> Result<Value, SdkError> {
        let path = match tree_size {
            Some(ts) => format!("/v1/log/proof/inclusion?leaf={leaf}&tree_size={ts}"),
            None => format!("/v1/log/proof/inclusion?leaf={leaf}"),
        };
        self.client
            .public_json(Method::GET, &path, None, None)
            .await
    }

    pub async fn consistency_proof(&self, from: u64, to: u64) -> Result<Value, SdkError> {
        let path = format!("/v1/log/proof/consistency?from={from}&to={to}");
        self.client
            .public_json(Method::GET, &path, None, None)
            .await
    }

    /// One page of the log. `next` in the answer is where the following page starts; it is
    /// missing on the last one.
    pub async fn entries(&self, from: u64, to: Option<u64>) -> Result<Value, SdkError> {
        let path = match to {
            Some(t) => format!("/v1/log/entries?from={from}&to={t}"),
            None => format!("/v1/log/entries?from={from}"),
        };
        self.client
            .public_json(Method::GET, &path, None, None)
            .await
    }

    pub async fn witness(&self, payload: &Value) -> Result<Checkpoint, SdkError> {
        let val = self
            .client
            .public_json(Method::POST, "/v1/log/witness", Some(payload), None)
            .await?;
        Ok(serde_json::from_value(val)?)
    }
}

pub struct FederationApi<'a> {
    client: &'a NotaryClient,
}

impl FederationApi<'_> {
    pub async fn list_peers(&self) -> Result<Value, SdkError> {
        self.client
            .public_json(Method::GET, "/v1/federation/peers", None, None)
            .await
    }

    pub async fn register_peer(
        &self,
        well_known: &WellKnownNotary,
        endpoint_url: Option<&str>,
        admin_token: Option<&str>,
    ) -> Result<Value, SdkError> {
        let body = json!({
            "well_known": well_known,
            "endpoint_url": endpoint_url,
        });
        let hdrs = admin_token.map(|t| [("x-notary-admin-token", t)]);
        self.client
            .public_json(
                Method::POST,
                "/v1/federation/peers",
                Some(&body),
                hdrs.as_ref().map(|h| h.as_slice()),
            )
            .await
    }

    pub async fn cosign(
        &self,
        checkpoint: &Checkpoint,
        consistency_proof: Option<&[String]>,
    ) -> Result<WitnessCosignature, SdkError> {
        let body = json!({
            "checkpoint": checkpoint,
            "consistency_proof": consistency_proof,
        });
        let val = self
            .client
            .public_json(Method::POST, "/v1/federation/cosign", Some(&body), None)
            .await?;
        Ok(serde_json::from_value(val)?)
    }

    pub async fn verify_receipt(
        &self,
        receipt: &Receipt,
        commitment: &CommitmentPayload,
        mandates: &[SignedMandate],
    ) -> Result<VerificationReport, SdkError> {
        let body = json!({
            "receipt": receipt,
            "commitment": commitment,
            "mandates": mandates,
        });
        let val = self
            .client
            .public_json(
                Method::POST,
                "/v1/federation/verify-receipt",
                Some(&body),
                None,
            )
            .await?;
        Ok(serde_json::from_value(val)?)
    }
}
