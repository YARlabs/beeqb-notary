use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use notary_core::envelope::{Recipient, seal_evidence};
use notary_core::jcs::compute_terms_hash;
use notary_core::keys::{SigningKeyPair, sign_commitment, sign_event, sign_http_request};
use notary_core::merkle::{DisclosureProof, EvidenceAttachment, EvidenceBundle};
use notary_core::types::{
    CommitmentKind, CommitmentPayload, EventType, MoneyAmount, NotaryPublicKeyInfo,
    PROTOCOL_VERSION, Party, Receipt, SignedBy, SignedMandate, StorageMode, TrustedWitness,
    WellKnownNotary,
};
use notary_core::{WitnessPolicy, verify_with_witnesses};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct McpConfig {
    pub server_url: String,
    pub agent_signing_key: SigningKeyPair,
    pub agent_enc_pubkey: String,
    pub principal_key_id: Option<String>,
    pub principal_enc_pubkey: Option<String>,
    pub mandate_id: Option<String>,
}

#[derive(Deserialize)]
struct KeyFileJson {
    enc_pubkey: String,
    signing_secret_hex: String,
}

impl McpConfig {
    pub fn from_key_file(
        key_file: &Path,
        server_url: impl Into<String>,
        principal_key_id: Option<String>,
        principal_enc_pubkey: Option<String>,
        mandate_id: Option<String>,
    ) -> Result<Self> {
        let raw = fs::read_to_string(key_file)
            .with_context(|| format!("read agent key file {}", key_file.display()))?;
        let kf: KeyFileJson = serde_json::from_str(&raw)?;
        let bytes = hex::decode(&kf.signing_secret_hex)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing secret must be 32 bytes"))?;
        Ok(Self {
            server_url: server_url.into().trim_end_matches('/').to_string(),
            agent_signing_key: SigningKeyPair::from_bytes(&arr),
            agent_enc_pubkey: kf.enc_pubkey,
            principal_key_id,
            principal_enc_pubkey,
            mandate_id,
        })
    }
}

pub struct McpServer {
    pub config: McpConfig,
    http: reqwest::Client,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<Value>,
}

impl McpServer {
    pub fn new(config: McpConfig) -> Self {
        Self {
            config,
            http: reqwest::Client::new(),
        }
    }

    pub async fn handle_request(&self, req: JsonRpcRequest) -> JsonRpcResponse {
        let id = req.id.unwrap_or(Value::Null);
        let res = match req.method.as_str() {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "notary-mcp", "version": "0.1.0" }
            })),
            "tools/list" => Ok(json!({ "tools": tool_definitions() })),
            "tools/call" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match self.call_tool(name, args).await {
                    Ok(val) => Ok(json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                        }],
                        "structuredContent": val
                    })),
                    Err(e) => Ok(json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": e.to_string() }]
                    })),
                }
            }
            other => Err(anyhow::anyhow!("unknown method '{other}'")),
        };

        match res {
            Ok(result) => JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id,
                result: Some(result),
                error: None,
            },
            Err(e) => JsonRpcResponse {
                jsonrpc: "2.0".into(),
                id,
                result: None,
                error: Some(json!({ "code": -32601, "message": e.to_string() })),
            },
        }
    }

    async fn signed_http(
        &self,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let ts = Utc::now().timestamp().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let body_hash = hex::encode(Sha256::digest(&body_bytes));
        let sig = sign_http_request(
            &self.config.agent_signing_key,
            method,
            path_and_query,
            &ts,
            &nonce,
            &body_hash,
        );

        let url = format!("{}{}", self.config.server_url, path_and_query);
        let req_method = reqwest::Method::from_bytes(method.as_bytes())?;
        let mut req = self
            .http
            .request(req_method, &url)
            .header("content-type", "application/json")
            .header("x-notary-key", self.config.agent_signing_key.key_id())
            .header("x-notary-signature", sig)
            .header("x-notary-timestamp", ts)
            .header("x-notary-nonce", nonce);
        if !body_bytes.is_empty() {
            req = req.body(body_bytes);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        Ok((status, val))
    }

    async fn call_tool(&self, name: &str, args: Value) -> Result<Value> {
        match name {
            "notary_prepare_commitment" => self.tool_prepare_commitment(args).await,
            "notary_sign_or_propose" => self.tool_sign_or_propose(args).await,
            "notary_status" => self.tool_status(args).await,
            "notary_receipt" => self.tool_receipt(args).await,
            "notary_chain" => self.tool_chain(args).await,
            "notary_record_event" => self.tool_record_event(args).await,
            "notary_verify" => self.tool_verify(args).await,
            _ => bail!("unknown tool '{name}'"),
        }
    }

    async fn tool_prepare_commitment(&self, args: Value) -> Result<Value> {
        let kind: CommitmentKind =
            serde_json::from_value(args.get("kind").cloned().unwrap_or(json!("bilateral")))?;
        let terms = args
            .get("terms")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("missing 'terms'"))?;
        let parties: Vec<Party> = serde_json::from_value(
            args.get("parties")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing 'parties'"))?,
        )?;
        let storage_mode: StorageMode =
            serde_json::from_value(args.get("storage_mode").cloned().unwrap_or(json!("sealed")))?;
        let transcript_turns: Vec<Value> =
            serde_json::from_value(args.get("transcript_turns").cloned().unwrap_or(json!([])))?;
        let attachments: Vec<EvidenceAttachment> =
            serde_json::from_value(args.get("attachments").cloned().unwrap_or(json!([])))?;
        let page_snapshots: Vec<EvidenceAttachment> =
            serde_json::from_value(args.get("page_snapshots").cloned().unwrap_or(json!([])))?;
        let meta = args.get("meta").cloned();
        let prev = args
            .get("prev")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let terms_hash = compute_terms_hash(&salt, &terms)?;

        let bundle = EvidenceBundle {
            terms,
            transcript_turns,
            attachments,
            page_snapshots,
            salt: Some(hex::encode(salt)),
        };
        let (evidence_root, _, _) = bundle.build_evidence_tree()?;

        // Mandatory seal-before-sign rule: upload evidence before returning commitment
        match storage_mode {
            StorageMode::Sealed | StorageMode::Escrowed => {
                let mut recipients: Vec<Recipient> =
                    serde_json::from_value(args.get("recipients").cloned().unwrap_or(json!([])))?;
                // Always include agent's own encryption key if not present
                let agent_kid = self.config.agent_signing_key.key_id();
                if !recipients.iter().any(|r| r.key_id == agent_kid) {
                    recipients.push(Recipient {
                        key_id: agent_kid,
                        enc_pubkey: self.config.agent_enc_pubkey.clone(),
                    });
                }
                // Always include principal in recipients if configured!
                if let (Some(pkid), Some(penc)) = (
                    &self.config.principal_key_id,
                    &self.config.principal_enc_pubkey,
                ) && !recipients.iter().any(|r| &r.key_id == pkid)
                {
                    recipients.push(Recipient {
                        key_id: pkid.clone(),
                        enc_pubkey: penc.clone(),
                    });
                }
                let env = seal_evidence(
                    &serde_json::to_vec(&bundle)?,
                    &evidence_root,
                    &recipients,
                    self.config.principal_key_id.as_deref(),
                )?;
                let put_body = json!({
                    "storage_mode": storage_mode,
                    "envelope": env,
                });
                let (st, val) = self
                    .signed_http(
                        "PUT",
                        &format!("/v1/evidence/{evidence_root}"),
                        Some(&put_body),
                    )
                    .await?;
                if !(200..300).contains(&st) {
                    bail!("evidence upload failed ({st}): {val}");
                }
            }
            StorageMode::Public => {
                let put_body = json!({
                    "storage_mode": "public",
                    "public_bundle": bundle,
                });
                let (st, val) = self
                    .signed_http(
                        "PUT",
                        &format!("/v1/evidence/{evidence_root}"),
                        Some(&put_body),
                    )
                    .await?;
                if !(200..300).contains(&st) {
                    bail!("evidence upload failed ({st}): {val}");
                }
            }
            StorageMode::SelfOnly => {}
        }

        let commitment = CommitmentPayload {
            version: PROTOCOL_VERSION,
            kind,
            terms_hash,
            evidence_root: Some(evidence_root.clone()),
            storage_mode,
            parties,
            quorum: None,
            prev,
            valid_until: None,
            meta,
        };
        let commitment_id = commitment.commitment_id()?;
        Ok(json!({
            "commitment_id": commitment_id,
            "evidence_root": evidence_root,
            "evidence_uploaded": storage_mode != StorageMode::SelfOnly,
            "commitment": commitment,
            // The salt is the only way to prove the terms against terms_hash later.
            // Store it with the terms on the principal's side; never publish it.
            "terms_proof": {
                "terms_hash": commitment.terms_hash,
                "salt": hex::encode(salt),
            },
        }))
    }

    async fn tool_sign_or_propose(&self, args: Value) -> Result<Value> {
        let commitment: CommitmentPayload = serde_json::from_value(
            args.get("commitment")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing 'commitment'"))?,
        )?;
        let cid = commitment.commitment_id()?;
        let phash = commitment.parties_hash()?;
        let sig = sign_commitment(
            &self.config.agent_signing_key,
            &cid,
            &commitment.terms_hash,
            &phash,
        );
        let mandate_id = args
            .get("mandate_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| self.config.mandate_id.clone());
        let signed_by = if mandate_id.is_some() {
            SignedBy::Agent
        } else {
            SignedBy::Human
        };
        let amount: Option<MoneyAmount> = args
            .get("amount")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()?;

        let is_existing = args
            .get("existing")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let (path, body) = if is_existing {
            (
                format!("/v1/commitments/{cid}/signatures"),
                json!({
                    "signature": sig,
                    "signed_by": signed_by,
                    "mandate_id": mandate_id,
                    "amount": amount,
                }),
            )
        } else {
            (
                "/v1/commitments".to_string(),
                json!({
                    "commitment": commitment,
                    "signature": sig,
                    "signed_by": signed_by,
                    "mandate_id": mandate_id,
                    "amount": amount,
                }),
            )
        };

        let (st, val) = self.signed_http("POST", &path, Some(&body)).await?;
        if st == 422 {
            let code = val
                .pointer("/error/code")
                .and_then(|v| v.as_str())
                .unwrap_or("needs_human");
            return Ok(json!({
                "status": "pending_human_approval",
                "action_required": "needs_human",
                "code": code,
                "commitment_id": cid,
                "mandate_id": mandate_id,
                "details": val.pointer("/error/details").cloned().unwrap_or(json!({})),
                "message": val.pointer("/error/message").and_then(|v| v.as_str()).unwrap_or("Human principal confirmation required"),
            }));
        }
        if !(200..300).contains(&st) {
            bail!("notary server error ({st}): {val}");
        }
        Ok(val)
    }

    async fn tool_status(&self, args: Value) -> Result<Value> {
        let cid = args
            .get("commitment_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing 'commitment_id'"))?;
        let (st, val) = self
            .signed_http("GET", &format!("/v1/commitments/{cid}"), None)
            .await?;
        if !(200..300).contains(&st) {
            bail!("status failed ({st}): {val}");
        }
        Ok(val)
    }

    async fn tool_receipt(&self, args: Value) -> Result<Value> {
        let cid = args
            .get("commitment_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing 'commitment_id'"))?;
        let (st, val) = self
            .signed_http("GET", &format!("/v1/commitments/{cid}/receipt"), None)
            .await?;
        if !(200..300).contains(&st) {
            bail!("receipt failed ({st}): {val}");
        }
        Ok(val)
    }

    async fn tool_chain(&self, args: Value) -> Result<Value> {
        let cid = args
            .get("commitment_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing 'commitment_id'"))?;
        let (st, val) = self
            .signed_http("GET", &format!("/v1/commitments/{cid}/chain"), None)
            .await?;
        if !(200..300).contains(&st) {
            bail!("chain failed ({st}): {val}");
        }
        Ok(val)
    }

    async fn tool_record_event(&self, args: Value) -> Result<Value> {
        let cid = args
            .get("commitment_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing 'commitment_id'"))?;
        let event_type: EventType = serde_json::from_value(
            args.get("event_type")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing 'event_type'"))?,
        )?;
        let payload_hash = args
            .get("payload_hash")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let sig = sign_event(
            &self.config.agent_signing_key,
            cid,
            event_type.as_str(),
            payload_hash.as_deref().unwrap_or(""),
        );
        let body = json!({
            "event_type": event_type,
            "payload_hash": payload_hash,
            "signature": sig,
        });
        let (st, val) = self
            .signed_http(
                "POST",
                &format!("/v1/commitments/{cid}/events"),
                Some(&body),
            )
            .await?;
        if !(200..300).contains(&st) {
            bail!("record_event failed ({st}): {val}");
        }
        Ok(val)
    }

    async fn tool_verify(&self, args: Value) -> Result<Value> {
        let receipt: Receipt = serde_json::from_value(
            args.get("receipt")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing 'receipt'"))?,
        )?;
        let commitment: CommitmentPayload = serde_json::from_value(
            args.get("commitment")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("missing 'commitment'"))?,
        )?;
        let mandates: Vec<SignedMandate> =
            serde_json::from_value(args.get("mandates").cloned().unwrap_or(json!([])))?;
        let disclosure: Option<DisclosureProof> = args
            .get("disclosure")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()?;

        // Never trust the key named inside the receipt: take the notary's published keys,
        // either passed in or fetched from the configured server.
        let (notary_keys, key_source): (Vec<NotaryPublicKeyInfo>, &str) =
            if let Some(wk_val) = args.get("well_known").filter(|v| !v.is_null()) {
                let wk: WellKnownNotary = serde_json::from_value(wk_val.clone())?;
                (wk.public_keys, "well_known")
            } else {
                let url = format!(
                    "{}/.well-known/notary",
                    self.config.server_url.trim_end_matches('/')
                );
                let wk: WellKnownNotary = self.http.get(&url).send().await?.json().await?;
                (wk.public_keys, "server")
            };

        let trusted_witnesses: Vec<TrustedWitness> =
            serde_json::from_value(args.get("witnesses").cloned().unwrap_or(json!([])))?;
        let min_witnesses = args
            .get("min_witnesses")
            .and_then(Value::as_u64)
            .map(|v| v as usize)
            .unwrap_or(if trusted_witnesses.is_empty() { 0 } else { 1 });
        let witness_policy =
            (!trusted_witnesses.is_empty() || min_witnesses > 0).then_some(WitnessPolicy {
                trusted_witnesses: &trusted_witnesses,
                min_witnesses,
            });

        let report = verify_with_witnesses(
            &receipt,
            &commitment,
            &notary_keys,
            &mandates,
            disclosure.as_ref(),
            witness_policy.as_ref(),
        )?;
        let mut out = serde_json::to_value(report)?;
        out["notary_key_source"] = json!(key_source);
        if let Some(tp) = args.get("terms_proof").filter(|v| !v.is_null()) {
            let salt_hex = tp
                .get("salt")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("terms_proof.salt missing"))?;
            let salt: [u8; 16] = hex::decode(salt_hex)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("terms_proof.salt must be 16 bytes"))?;
            let terms = tp
                .get("terms")
                .ok_or_else(|| anyhow::anyhow!("terms_proof.terms missing"))?;
            if compute_terms_hash(&salt, terms)? != commitment.terms_hash {
                bail!("terms_proof does not match commitment terms_hash");
            }
            out["terms_verified"] = json!(true);
        }
        Ok(out)
    }
}

pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "notary_prepare_commitment",
            "description": "Canonicalize terms, compute terms_hash and evidence_root, seal evidence via HPKE (including principal), upload to Notary before signing, and return prepared commitment plus terms_proof (salt) that the principal must keep.",
            "inputSchema": {
                "type": "object",
                "required": ["kind", "terms", "parties"],
                "properties": {
                    "kind": { "type": "string", "enum": ["unilateral", "bilateral", "multilateral", "purchase"] },
                    "terms": { "type": "object" },
                    "parties": { "type": "array" },
                    "storage_mode": { "type": "string", "enum": ["sealed", "self", "escrowed", "public"] },
                    "transcript_turns": { "type": "array" },
                    "attachments": { "type": "array" },
                    "page_snapshots": { "type": "array" },
                    "recipients": { "type": "array" },
                    "prev": { "type": "string", "description": "Optional commitment_id of the active commitment being amended" },
                    "meta": { "type": "object" }
                }
            }
        }),
        json!({
            "name": "notary_sign_or_propose",
            "description": "Sign commitment with local agent key under mandate; returns needs_human escalation payload if confirm.above is exceeded.",
            "inputSchema": {
                "type": "object",
                "required": ["commitment"],
                "properties": {
                    "commitment": { "type": "object" },
                    "mandate_id": { "type": "string" },
                    "amount": { "type": "object" },
                    "existing": { "type": "boolean" }
                }
            }
        }),
        json!({
            "name": "notary_status",
            "description": "Fetch current status, parties, and events for a commitment.",
            "inputSchema": {
                "type": "object",
                "required": ["commitment_id"],
                "properties": { "commitment_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "notary_receipt",
            "description": "Fetch the latest cryptographic receipt for a commitment.",
            "inputSchema": {
                "type": "object",
                "required": ["commitment_id"],
                "properties": { "commitment_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "notary_chain",
            "description": "Fetch the full amendment chain (root -> head -> pending_amendments) for a commitment.",
            "inputSchema": {
                "type": "object",
                "required": ["commitment_id"],
                "properties": { "commitment_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "notary_record_event",
            "description": "Sign and record a lifecycle event (fulfilled, disputed, settled, revoke).",
            "inputSchema": {
                "type": "object",
                "required": ["commitment_id", "event_type"],
                "properties": {
                    "commitment_id": { "type": "string" },
                    "event_type": { "type": "string", "enum": ["fulfilled", "disputed", "settled", "revoke"] },
                    "payload_hash": { "type": "string" }
                }
            }
        }),
        json!({
            "name": "notary_verify",
            "description": "Offline cryptographic verification of a Notary receipt against commitment and optional mandates/disclosure proof.",
            "inputSchema": {
                "type": "object",
                "required": ["receipt", "commitment"],
                "properties": {
                    "receipt": { "type": "object" },
                    "commitment": { "type": "object" },
                    "well_known": { "type": "object", "description": "Notary discovery document; fetched from the configured server when omitted" },
                    "mandates": { "type": "array" },
                    "disclosure": { "type": "object" },
                    "witnesses": { "type": "array", "description": "Optional trusted witness allowlist entries ({ witness_id, pubkey, active? })" },
                    "min_witnesses": { "type": "integer", "description": "Minimum number of valid trusted witness cosignatures required" },
                    "terms_proof": { "type": "object", "description": "{ terms, salt } to check against terms_hash" }
                }
            }
        }),
    ]
}
