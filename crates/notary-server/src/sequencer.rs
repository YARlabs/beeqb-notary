use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use notary_core::keys::{
    ed25519_pubkey_from_key_id, verify_commitment_signature, verify_event_signature,
    verify_key_revocation, verify_key_rotation, verify_mandate_revocation,
    verify_mandate_signature,
};
use notary_core::merkle::{MerkleTree, hash_leaf};
use notary_core::types::{
    Checkpoint, CommitmentPayload, CommitmentStatus, EventType, IdentityLevel, LogEntryPayload,
    MoneyAmount, PROTOCOL_VERSION, PartySignatureRecord, Receipt, SignedBy, SignedMandate,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::{broadcast, mpsc, oneshot};

use crate::error::ApiError;
use crate::log_store::LogStore;
use crate::policy::{MandateDecision, derive_status, evaluate_mandate};
use crate::signer::NotarySigner;

#[derive(Debug, Clone)]
pub struct SseCommitmentEvent {
    pub commitment_id: String,
    pub event_type: String,
    pub status: CommitmentStatus,
    pub leaf_index: u64,
    pub timestamp: DateTime<Utc>,
}

pub enum SequencerCommand {
    RegisterKey {
        key_id: String,
        pubkey: String,
        enc_pubkey: Option<String>,
        identity_level: IdentityLevel,
        attested_by: Option<String>,
        reply: oneshot::Sender<Result<Value, ApiError>>,
    },
    RotateKey {
        old_key_id: String,
        new_key_id: String,
        new_pubkey: String,
        new_enc_pubkey: Option<String>,
        signature: String,
        reply: oneshot::Sender<Result<Value, ApiError>>,
    },
    RevokeKey {
        key_id: String,
        signature: String,
        reply: oneshot::Sender<Result<Value, ApiError>>,
    },
    RegisterMandate {
        mandate: SignedMandate,
        reply: oneshot::Sender<Result<Value, ApiError>>,
    },
    RevokeMandate {
        mandate_id: String,
        actor_key_id: String,
        signature: String,
        reply: oneshot::Sender<Result<Value, ApiError>>,
    },
    CreateCommitment {
        actor_key_id: String,
        commitment: CommitmentPayload,
        signature: String,
        signed_by: SignedBy,
        mandate_id: Option<String>,
        amount: Option<MoneyAmount>,
        idempotency_key: Option<String>,
        request_hash: String,
        reply: oneshot::Sender<Result<Receipt, ApiError>>,
    },
    AddSignature {
        commitment_id: String,
        actor_key_id: String,
        signature: String,
        signed_by: SignedBy,
        mandate_id: Option<String>,
        amount: Option<MoneyAmount>,
        reply: oneshot::Sender<Result<Receipt, ApiError>>,
    },
    RecordEvent {
        commitment_id: String,
        actor_key_id: String,
        event_type: EventType,
        payload_hash: Option<String>,
        signature: String,
        reply: oneshot::Sender<Result<Receipt, ApiError>>,
    },
    AttestKey {
        key_id: String,
        identity_level: IdentityLevel,
        attested_by: String,
        cert_fingerprint: String,
        provider_signature: String,
        reply: oneshot::Sender<Result<Value, ApiError>>,
    },
    AnchorPeerCheckpoint {
        peer_notary_id: String,
        peer_tree_size: u64,
        peer_root_hash: String,
        cosignature: String,
        reply: oneshot::Sender<Result<u64, ApiError>>,
    },
}

/// `actor_key_id` of an `amended` event: recorded by the notary when an amendment activates.
pub const AMENDMENT_ACTOR: &str = "notary:amendment";

pub struct SequencerHandle {
    tx: mpsc::Sender<SequencerCommand>,
    pub tree: Arc<RwLock<MerkleTree>>,
    pub sse_tx: broadcast::Sender<SseCommitmentEvent>,
}

impl SequencerHandle {
    pub fn spawn(
        pool: PgPool,
        log_store: LogStore,
        signer: Arc<dyn NotarySigner>,
    ) -> Result<Self, ApiError> {
        let mut tree = MerkleTree::new();
        for (idx, bytes) in log_store.load_all()? {
            debug_assert_eq!(idx, tree.len());
            tree.push_leaf(&bytes);
        }
        let shared_tree = Arc::new(RwLock::new(tree));
        let (tx, rx) = mpsc::channel(256);
        let (sse_tx, _) = broadcast::channel(256);

        let worker = SequencerWorker {
            pool,
            log_store,
            tree: Arc::clone(&shared_tree),
            signer,
            sse_tx: sse_tx.clone(),
        };
        tokio::spawn(worker.run(rx));

        Ok(Self {
            tx,
            tree: shared_tree,
            sse_tx,
        })
    }

    pub async fn send<T>(
        &self,
        make_cmd: impl FnOnce(oneshot::Sender<Result<T, ApiError>>) -> SequencerCommand,
    ) -> Result<T, ApiError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let cmd = make_cmd(reply_tx);
        self.tx
            .send(cmd)
            .await
            .map_err(|_| ApiError::internal("sequencer channel closed"))?;
        reply_rx
            .await
            .map_err(|_| ApiError::internal("sequencer reply dropped"))?
    }
}

struct SequencerWorker {
    pool: PgPool,
    log_store: LogStore,
    tree: Arc<RwLock<MerkleTree>>,
    signer: Arc<dyn NotarySigner>,
    sse_tx: broadcast::Sender<SseCommitmentEvent>,
}

impl SequencerWorker {
    async fn run(mut self, mut rx: mpsc::Receiver<SequencerCommand>) {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                SequencerCommand::RegisterKey {
                    key_id,
                    pubkey,
                    enc_pubkey,
                    identity_level,
                    attested_by,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_register_key(
                            key_id,
                            pubkey,
                            enc_pubkey,
                            identity_level,
                            attested_by,
                        )
                        .await,
                    );
                }
                SequencerCommand::RotateKey {
                    old_key_id,
                    new_key_id,
                    new_pubkey,
                    new_enc_pubkey,
                    signature,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_rotate_key(
                            old_key_id,
                            new_key_id,
                            new_pubkey,
                            new_enc_pubkey,
                            signature,
                        )
                        .await,
                    );
                }
                SequencerCommand::RevokeKey {
                    key_id,
                    signature,
                    reply,
                } => {
                    let _ = reply.send(self.handle_revoke_key(key_id, signature).await);
                }
                SequencerCommand::RegisterMandate { mandate, reply } => {
                    let _ = reply.send(self.handle_register_mandate(mandate).await);
                }
                SequencerCommand::RevokeMandate {
                    mandate_id,
                    actor_key_id,
                    signature,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_revoke_mandate(mandate_id, actor_key_id, signature)
                            .await,
                    );
                }
                SequencerCommand::CreateCommitment {
                    actor_key_id,
                    commitment,
                    signature,
                    signed_by,
                    mandate_id,
                    amount,
                    idempotency_key,
                    request_hash,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_create_commitment(
                            actor_key_id,
                            commitment,
                            signature,
                            signed_by,
                            mandate_id,
                            amount,
                            idempotency_key,
                            request_hash,
                        )
                        .await,
                    );
                }
                SequencerCommand::AddSignature {
                    commitment_id,
                    actor_key_id,
                    signature,
                    signed_by,
                    mandate_id,
                    amount,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_add_signature(
                            commitment_id,
                            actor_key_id,
                            signature,
                            signed_by,
                            mandate_id,
                            amount,
                        )
                        .await,
                    );
                }
                SequencerCommand::RecordEvent {
                    commitment_id,
                    actor_key_id,
                    event_type,
                    payload_hash,
                    signature,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_record_event(
                            commitment_id,
                            actor_key_id,
                            event_type,
                            payload_hash,
                            signature,
                        )
                        .await,
                    );
                }
                SequencerCommand::AttestKey {
                    key_id,
                    identity_level,
                    attested_by,
                    cert_fingerprint,
                    provider_signature,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_attest_key(
                            key_id,
                            identity_level,
                            attested_by,
                            cert_fingerprint,
                            provider_signature,
                        )
                        .await,
                    );
                }
                SequencerCommand::AnchorPeerCheckpoint {
                    peer_notary_id,
                    peer_tree_size,
                    peer_root_hash,
                    cosignature,
                    reply,
                } => {
                    let _ = reply.send(
                        self.handle_anchor_peer_checkpoint(
                            peer_notary_id,
                            peer_tree_size,
                            peer_root_hash,
                            cosignature,
                        )
                        .await,
                    );
                }
            }
        }
    }

    fn append_entry(&mut self, payload: &LogEntryPayload) -> Result<(u64, [u8; 32]), ApiError> {
        let (idx, leaf_hash, raw) = self.log_store.append(payload)?;
        let mut guard = self.tree.write().unwrap();
        let tree_idx = guard.push_leaf(&raw);
        debug_assert_eq!(idx, tree_idx);
        Ok((idx, leaf_hash))
    }

    async fn issue_checkpoint(&mut self) -> Result<Checkpoint, ApiError> {
        let (tree_size, root_hex) = {
            let guard = self.tree.read().unwrap();
            (guard.len(), format!("sha256:{}", hex::encode(guard.root())))
        };
        let cp = self.signer.sign_checkpoint(tree_size, root_hex).await?;
        sqlx::query(
            "INSERT INTO checkpoints (tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (tree_size) DO NOTHING",
        )
        .bind(cp.payload.tree_size as i64)
        .bind(&cp.payload.notary_id)
        .bind(&cp.payload.root_hash)
        .bind(cp.payload.timestamp)
        .bind(&cp.payload.notary_key_id)
        .bind(&cp.signature)
        .bind(serde_json::to_value(&cp.witness_cosignatures).unwrap_or(json!([])))
        .bind(serde_json::to_value(&cp.timestamp_anchors).unwrap_or(json!([])))
        .execute(&self.pool)
        .await?;
        Ok(cp)
    }

    #[allow(clippy::too_many_arguments)]
    fn build_receipt(
        &self,
        commitment_id: String,
        event: String,
        leaf_index: u64,
        leaf_hash: [u8; 32],
        leaf_payload: LogEntryPayload,
        checkpoint: Checkpoint,
        signatures: Vec<PartySignatureRecord>,
    ) -> Result<Receipt, ApiError> {
        let proof = {
            let guard = self.tree.read().unwrap();
            guard
                .inclusion_proof(leaf_index, checkpoint.payload.tree_size)?
                .into_iter()
                .map(|h| format!("sha256:{}", hex::encode(h)))
                .collect()
        };
        Ok(Receipt {
            version: PROTOCOL_VERSION,
            notary_id: self.signer.notary_id().to_string(),
            notary_key_id: checkpoint.payload.notary_key_id.clone(),
            commitment_id,
            event,
            leaf_index,
            leaf_hash: format!("sha256:{}", hex::encode(leaf_hash)),
            leaf_payload,
            inclusion_proof: proof,
            checkpoint,
            signatures,
            witness_cosignatures: Vec::new(),
            timestamp_anchors: Vec::new(),
        })
    }

    async fn handle_register_key(
        &mut self,
        key_id: String,
        pubkey: String,
        enc_pubkey: Option<String>,
        identity_level: IdentityLevel,
        attested_by: Option<String>,
    ) -> Result<Value, ApiError> {
        // Validate key_id format and match with pubkey
        ed25519_pubkey_from_key_id(&key_id)?;
        if key_id != pubkey {
            return Err(ApiError::bad_request(
                "invalid_hash",
                "key_id must equal pubkey ('ed25519:...')",
            ));
        }

        let existing: Option<(String,)> =
            sqlx::query_as("SELECT key_id FROM keys WHERE key_id = $1")
                .bind(&key_id)
                .fetch_optional(&self.pool)
                .await?;
        if existing.is_some() {
            return Ok(json!({ "key_id": key_id, "status": "already_registered" }));
        }

        let now = Utc::now();
        let entry = LogEntryPayload::KeyRegistered {
            version: PROTOCOL_VERSION,
            key_id: key_id.clone(),
            pubkey: pubkey.clone(),
            enc_pubkey: enc_pubkey.clone(),
            identity_level,
            attested_by: attested_by.clone(),
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;

        sqlx::query(
            "INSERT INTO keys (key_id, pubkey, enc_pubkey, identity_level, attested_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&key_id)
        .bind(&pubkey)
        .bind(&enc_pubkey)
        .bind(format!("{identity_level:?}"))
        .bind(&attested_by)
        .bind(now)
        .execute(&self.pool)
        .await?;

        self.issue_checkpoint().await?;
        Ok(json!({ "key_id": key_id, "leaf_index": leaf_index }))
    }

    async fn handle_rotate_key(
        &mut self,
        old_key_id: String,
        new_key_id: String,
        new_pubkey: String,
        new_enc_pubkey: Option<String>,
        signature: String,
    ) -> Result<Value, ApiError> {
        ed25519_pubkey_from_key_id(&new_key_id)?;
        if new_key_id != new_pubkey {
            return Err(ApiError::bad_request(
                "invalid_hash",
                "new_key_id must equal new_pubkey",
            ));
        }
        verify_key_rotation(&old_key_id, &new_key_id, &signature)?;

        let row: Option<(Option<DateTime<Utc>>, String, Option<String>)> = sqlx::query_as(
            "SELECT revoked_at, identity_level, attested_by FROM keys WHERE key_id = $1",
        )
        .bind(&old_key_id)
        .fetch_optional(&self.pool)
        .await?;
        let (revoked_at, level, attested_by) = row.ok_or_else(|| {
            ApiError::not_found("unknown_key", format!("Key {old_key_id} not found"))
        })?;
        if revoked_at.is_some() {
            return Err(ApiError::forbidden(
                "key_revoked",
                "Old key is already revoked",
            ));
        }

        let now = Utc::now();
        let entry = LogEntryPayload::KeyRotated {
            version: PROTOCOL_VERSION,
            old_key_id: old_key_id.clone(),
            new_key_id: new_key_id.clone(),
            new_pubkey: new_pubkey.clone(),
            new_enc_pubkey: new_enc_pubkey.clone(),
            signature,
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;

        sqlx::query(
            "INSERT INTO keys (key_id, pubkey, enc_pubkey, identity_level, attested_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (key_id) DO NOTHING",
        )
        .bind(&new_key_id)
        .bind(&new_pubkey)
        .bind(&new_enc_pubkey)
        .bind(&level)
        .bind(&attested_by)
        .bind(now)
        .execute(&self.pool)
        .await?;

        sqlx::query("UPDATE keys SET rotated_to = $1 WHERE key_id = $2")
            .bind(&new_key_id)
            .bind(&old_key_id)
            .execute(&self.pool)
            .await?;

        self.issue_checkpoint().await?;
        Ok(json!({ "old_key_id": old_key_id, "new_key_id": new_key_id, "leaf_index": leaf_index }))
    }

    async fn handle_revoke_key(
        &mut self,
        key_id: String,
        signature: String,
    ) -> Result<Value, ApiError> {
        verify_key_revocation(&key_id, &signature)?;
        let now = Utc::now();
        let entry = LogEntryPayload::KeyRevoked {
            version: PROTOCOL_VERSION,
            key_id: key_id.clone(),
            signature,
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;

        sqlx::query("UPDATE keys SET revoked_at = $1 WHERE key_id = $2")
            .bind(now)
            .bind(&key_id)
            .execute(&self.pool)
            .await?;

        self.issue_checkpoint().await?;
        Ok(json!({ "key_id": key_id, "revoked_at": now, "leaf_index": leaf_index }))
    }

    async fn handle_register_mandate(&mut self, mandate: SignedMandate) -> Result<Value, ApiError> {
        let computed_id = mandate.payload.mandate_id()?;
        if computed_id != mandate.mandate_id {
            return Err(ApiError::bad_request(
                "invalid_hash",
                format!(
                    "mandate_id {} does not match canonical payload hash {computed_id}",
                    mandate.mandate_id
                ),
            ));
        }
        verify_mandate_signature(
            &mandate.payload.principal,
            &mandate.mandate_id,
            &mandate.signature,
        )?;

        let existing: Option<(String,)> =
            sqlx::query_as("SELECT mandate_id FROM mandates WHERE mandate_id = $1")
                .bind(&mandate.mandate_id)
                .fetch_optional(&self.pool)
                .await?;
        if existing.is_some() {
            return Ok(json!({ "mandate_id": mandate.mandate_id, "status": "already_registered" }));
        }

        let now = Utc::now();
        let entry = LogEntryPayload::MandateRegistered {
            version: PROTOCOL_VERSION,
            mandate: mandate.clone(),
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;

        sqlx::query(
            "INSERT INTO mandates (mandate_id, principal_key_id, agent_key_id, scope_json, limits_json, confirm_above, valid_from, valid_until, signature, payload_json, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&mandate.mandate_id)
        .bind(&mandate.payload.principal)
        .bind(&mandate.payload.agent)
        .bind(serde_json::to_value(&mandate.payload.scope).unwrap())
        .bind(serde_json::to_value(&mandate.payload.limits).unwrap())
        .bind(serde_json::to_value(&mandate.payload.confirm).unwrap())
        .bind(mandate.payload.valid_from)
        .bind(mandate.payload.valid_until)
        .bind(&mandate.signature)
        .bind(serde_json::to_value(&mandate).unwrap())
        .bind(now)
        .execute(&self.pool)
        .await?;

        self.issue_checkpoint().await?;
        Ok(json!({ "mandate_id": mandate.mandate_id, "leaf_index": leaf_index }))
    }

    async fn handle_revoke_mandate(
        &mut self,
        mandate_id: String,
        actor_key_id: String,
        signature: String,
    ) -> Result<Value, ApiError> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT principal_key_id FROM mandates WHERE mandate_id = $1")
                .bind(&mandate_id)
                .fetch_optional(&self.pool)
                .await?;
        let (principal,) = row.ok_or_else(|| {
            ApiError::not_found(
                "mandate_not_found",
                format!("Mandate {mandate_id} not found"),
            )
        })?;
        if principal != actor_key_id {
            return Err(ApiError::forbidden(
                "scope_denied",
                "Only the mandate principal can revoke a mandate",
            ));
        }
        verify_mandate_revocation(&principal, &mandate_id, &signature)?;

        let now = Utc::now();
        let entry = LogEntryPayload::MandateRevoked {
            version: PROTOCOL_VERSION,
            mandate_id: mandate_id.clone(),
            principal,
            signature,
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;

        sqlx::query("UPDATE mandates SET revoked_at = $1 WHERE mandate_id = $2")
            .bind(now)
            .bind(&mandate_id)
            .execute(&self.pool)
            .await?;

        self.issue_checkpoint().await?;
        Ok(json!({ "mandate_id": mandate_id, "revoked_at": now, "leaf_index": leaf_index }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_create_commitment(
        &mut self,
        actor_key_id: String,
        commitment: CommitmentPayload,
        signature: String,
        signed_by: SignedBy,
        mandate_id: Option<String>,
        amount: Option<MoneyAmount>,
        idempotency_key: Option<String>,
        request_hash: String,
    ) -> Result<Receipt, ApiError> {
        if let Some(ref ikey) = idempotency_key {
            let row: Option<(String, Value)> = sqlx::query_as(
                "SELECT request_hash, response_json FROM idempotency_keys WHERE key = $1 AND expires_at > NOW()",
            )
            .bind(ikey)
            .fetch_optional(&self.pool)
            .await?;
            if let Some((stored_hash, resp_json)) = row {
                if stored_hash != request_hash {
                    return Err(ApiError::conflict(
                        "commitment_conflict",
                        "Idempotency-Key reused with different request body",
                    ));
                }
                if let Ok(receipt) = serde_json::from_value::<Receipt>(resp_json) {
                    return Ok(receipt);
                }
            }
        }

        let cid = commitment.commitment_id()?;
        let phash = commitment.parties_hash()?;

        // Check natural idempotency by commitment_id
        let existing: Option<(Value,)> =
            sqlx::query_as("SELECT payload_json FROM commitments WHERE commitment_id = $1")
                .bind(&cid)
                .fetch_optional(&self.pool)
                .await?;
        if let Some((existing_payload,)) = existing {
            let existing_c: CommitmentPayload = serde_json::from_value(existing_payload)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            if existing_c != commitment {
                return Err(ApiError::conflict(
                    "commitment_conflict",
                    "Commitment ID conflict with different payload",
                ));
            }
            return self.fetch_latest_receipt(&cid).await;
        }

        if !commitment.parties.iter().any(|p| p.key_id == actor_key_id) {
            return Err(ApiError::forbidden(
                "scope_denied",
                "Creator key is not listed in commitment parties",
            ));
        }
        verify_commitment_signature(
            &actor_key_id,
            &cid,
            &commitment.terms_hash,
            &phash,
            &signature,
        )?;
        self.check_amendment(&commitment).await?;

        let now = Utc::now();
        let mut principal_opt: Option<String> = None;
        let mut needs_human = false;

        if signed_by == SignedBy::Agent {
            let mid = mandate_id.as_deref().ok_or_else(|| {
                ApiError::forbidden("scope_denied", "Agent signature requires mandate_id")
            })?;
            let row: Option<(Value, Option<DateTime<Utc>>)> = sqlx::query_as(
                "SELECT payload_json, revoked_at FROM mandates WHERE mandate_id = $1",
            )
            .bind(mid)
            .fetch_optional(&self.pool)
            .await?;
            let (m_json, revoked_at) = row.ok_or_else(|| {
                ApiError::forbidden("scope_denied", format!("Mandate {mid} not found"))
            })?;
            let signed_mandate: SignedMandate =
                serde_json::from_value(m_json).map_err(|e| ApiError::internal(e.to_string()))?;
            if signed_mandate.payload.agent != actor_key_id {
                return Err(ApiError::forbidden(
                    "scope_denied",
                    "Mandate agent does not match signing key",
                ));
            }
            principal_opt = Some(signed_mandate.payload.principal.clone());
            let decision = evaluate_mandate(
                mid,
                &signed_mandate.payload,
                &signed_mandate.signature,
                revoked_at,
                &commitment,
                &cid,
                amount.as_ref(),
                now,
            )?;
            if decision == MandateDecision::NeedsHuman {
                needs_human = true;
            }
        }

        // Append CommitmentCreated
        let created_entry = LogEntryPayload::CommitmentCreated {
            version: PROTOCOL_VERSION,
            commitment_id: cid.clone(),
            commitment: commitment.clone(),
            parties_hash: phash.clone(),
            timestamp: now,
        };
        let (created_leaf_index, created_leaf_hash) = self.append_entry(&created_entry)?;

        sqlx::query(
            "INSERT INTO commitments (commitment_id, version, kind, terms_hash, evidence_root, storage_mode, parties_json, quorum, prev_id, valid_until, status, meta_json, payload_json, created_leaf_index, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(&cid)
        .bind(commitment.version as i32)
        .bind(serde_json::to_value(commitment.kind).unwrap().as_str().unwrap())
        .bind(&commitment.terms_hash)
        .bind(&commitment.evidence_root)
        .bind(serde_json::to_value(commitment.storage_mode).unwrap().as_str().unwrap())
        .bind(serde_json::to_value(&commitment.parties).unwrap())
        .bind(commitment.quorum.map(|q| q as i32))
        .bind(&commitment.prev)
        .bind(commitment.valid_until)
        .bind("pending")
        .bind(&commitment.meta)
        .bind(serde_json::to_value(&commitment).unwrap())
        .bind(created_leaf_index as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;

        if needs_human {
            self.issue_checkpoint().await?;
            let mid = mandate_id.unwrap_or_default();
            return Err(ApiError::needs_human(
                "Amount exceeds confirm.above limit; principal signature required",
                json!({
                    "commitment_id": cid,
                    "mandate_id": mid,
                    "status": "pending"
                }),
            ));
        }

        // Record signature
        let sig_entry = LogEntryPayload::SignatureAdded {
            version: PROTOCOL_VERSION,
            commitment_id: cid.clone(),
            party_key_id: actor_key_id.clone(),
            signed_by,
            mandate_id: mandate_id.clone(),
            principal: principal_opt.clone(),
            signature: signature.clone(),
            timestamp: now,
        };
        let (sig_leaf_index, sig_leaf_hash) = self.append_entry(&sig_entry)?;

        let sig_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO signatures (id, commitment_id, party_key_id, signed_by_role, mandate_id, principal_key_id, signature, leaf_index, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&sig_id)
        .bind(&cid)
        .bind(&actor_key_id)
        .bind(match signed_by {
            SignedBy::Human => "human",
            SignedBy::Agent => "agent",
        })
        .bind(&mandate_id)
        .bind(&principal_opt)
        .bind(&signature)
        .bind(sig_leaf_index as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;

        let signed_keys = vec![actor_key_id.clone()];
        let status = derive_status(&commitment, &signed_keys, &[], now);

        let (final_event, final_leaf_index, final_leaf_hash, final_payload) =
            if status == CommitmentStatus::Active {
                let act_entry = LogEntryPayload::CommitmentActivated {
                    version: PROTOCOL_VERSION,
                    commitment_id: cid.clone(),
                    timestamp: now,
                };
                let (act_idx, act_hash) = self.append_entry(&act_entry)?;
                sqlx::query("UPDATE commitments SET status = 'active' WHERE commitment_id = $1")
                    .bind(&cid)
                    .execute(&self.pool)
                    .await?;
                self.amend_prev(&commitment, &cid, now).await?;
                ("activated".to_string(), act_idx, act_hash, act_entry)
            } else {
                let _ = (created_leaf_index, created_leaf_hash);
                (
                    "signed".to_string(),
                    sig_leaf_index,
                    sig_leaf_hash,
                    sig_entry,
                )
            };

        let checkpoint = self.issue_checkpoint().await?;
        let sig_records = self.load_signature_records(&cid).await?;
        let receipt = self.build_receipt(
            cid.clone(),
            final_event.clone(),
            final_leaf_index,
            final_leaf_hash,
            final_payload,
            checkpoint,
            sig_records,
        )?;

        if let Some(ref ikey) = idempotency_key {
            let expires = now + chrono::Duration::hours(24);
            sqlx::query(
                "INSERT INTO idempotency_keys (key, request_hash, status_code, response_json, expires_at)
                 VALUES ($1, $2, $3, $4, $5) ON CONFLICT (key) DO NOTHING",
            )
            .bind(ikey)
            .bind(&request_hash)
            .bind(201)
            .bind(serde_json::to_value(&receipt).unwrap())
            .bind(expires)
            .execute(&self.pool)
            .await?;
        }

        let _ = self.sse_tx.send(SseCommitmentEvent {
            commitment_id: cid,
            event_type: final_event,
            status,
            leaf_index: final_leaf_index,
            timestamp: now,
        });

        Ok(receipt)
    }

    async fn handle_add_signature(
        &mut self,
        commitment_id: String,
        actor_key_id: String,
        signature: String,
        signed_by: SignedBy,
        mandate_id: Option<String>,
        amount: Option<MoneyAmount>,
    ) -> Result<Receipt, ApiError> {
        let row: Option<(Value, String)> =
            sqlx::query_as("SELECT payload_json, status FROM commitments WHERE commitment_id = $1")
                .bind(&commitment_id)
                .fetch_optional(&self.pool)
                .await?;
        let (payload_val, status_str) = row.ok_or_else(|| {
            ApiError::not_found(
                "commitment_not_found",
                format!("Commitment {commitment_id} not found"),
            )
        })?;
        if status_str == "revoked" || status_str == "withdrawn" || status_str == "expired" {
            return Err(ApiError::conflict(
                "invalid_state_transition",
                format!("Cannot sign commitment in status '{status_str}'"),
            ));
        }

        let commitment: CommitmentPayload =
            serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;
        let phash = commitment.parties_hash()?;
        if status_str == "pending" {
            self.check_amendment(&commitment).await?;
        }

        // Allow either a listed party OR the principal of a listed agent party (for human confirmation)
        let is_direct_party = commitment.parties.iter().any(|p| p.key_id == actor_key_id);
        let target_party_key_id = if is_direct_party {
            actor_key_id.clone()
        } else {
            // Check if actor_key_id is principal of an agent in commitment.parties
            let mut matched_agent: Option<String> = None;
            for p in &commitment.parties {
                let exists: Option<(String,)> = sqlx::query_as(
                    "SELECT mandate_id FROM mandates WHERE principal_key_id = $1 AND agent_key_id = $2 AND revoked_at IS NULL LIMIT 1",
                )
                .bind(&actor_key_id)
                .bind(&p.key_id)
                .fetch_optional(&self.pool)
                .await?;
                if exists.is_some() {
                    matched_agent = Some(p.key_id.clone());
                    break;
                }
            }
            matched_agent.ok_or_else(|| {
                ApiError::forbidden(
                    "scope_denied",
                    "Signer is not a party or principal of a party",
                )
            })?
        };

        verify_commitment_signature(
            &actor_key_id,
            &commitment_id,
            &commitment.terms_hash,
            &phash,
            &signature,
        )?;

        // Idempotent if this party already signed
        let existing_sig: Option<(String,)> = sqlx::query_as(
            "SELECT id FROM signatures WHERE commitment_id = $1 AND party_key_id = $2",
        )
        .bind(&commitment_id)
        .bind(&target_party_key_id)
        .fetch_optional(&self.pool)
        .await?;
        if existing_sig.is_some() {
            return self.fetch_latest_receipt(&commitment_id).await;
        }

        let now = Utc::now();
        let mut principal_opt: Option<String> = if is_direct_party {
            None
        } else {
            Some(actor_key_id.clone())
        };

        if signed_by == SignedBy::Agent {
            let mid = mandate_id.as_deref().ok_or_else(|| {
                ApiError::forbidden("scope_denied", "Agent signature requires mandate_id")
            })?;
            let row: Option<(Value, Option<DateTime<Utc>>)> = sqlx::query_as(
                "SELECT payload_json, revoked_at FROM mandates WHERE mandate_id = $1",
            )
            .bind(mid)
            .fetch_optional(&self.pool)
            .await?;
            let (m_json, revoked_at) = row.ok_or_else(|| {
                ApiError::forbidden("scope_denied", format!("Mandate {mid} not found"))
            })?;
            let signed_mandate: SignedMandate =
                serde_json::from_value(m_json).map_err(|e| ApiError::internal(e.to_string()))?;
            if signed_mandate.payload.agent != actor_key_id {
                return Err(ApiError::forbidden(
                    "scope_denied",
                    "Mandate agent does not match signing key",
                ));
            }
            principal_opt = Some(signed_mandate.payload.principal.clone());
            let decision = evaluate_mandate(
                mid,
                &signed_mandate.payload,
                &signed_mandate.signature,
                revoked_at,
                &commitment,
                &commitment_id,
                amount.as_ref(),
                now,
            )?;
            if decision == MandateDecision::NeedsHuman {
                return Err(ApiError::needs_human(
                    "Amount exceeds confirm.above limit; principal signature required",
                    json!({ "commitment_id": commitment_id, "mandate_id": mid }),
                ));
            }
        }

        let sig_entry = LogEntryPayload::SignatureAdded {
            version: PROTOCOL_VERSION,
            commitment_id: commitment_id.clone(),
            party_key_id: target_party_key_id.clone(),
            signed_by,
            mandate_id: mandate_id.clone(),
            principal: principal_opt.clone(),
            signature: signature.clone(),
            timestamp: now,
        };
        let (sig_leaf_index, sig_leaf_hash) = self.append_entry(&sig_entry)?;

        sqlx::query(
            "INSERT INTO signatures (id, commitment_id, party_key_id, signed_by_role, mandate_id, principal_key_id, signature, leaf_index, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (commitment_id, party_key_id) DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&commitment_id)
        .bind(&target_party_key_id)
        .bind(match signed_by {
            SignedBy::Human => "human",
            SignedBy::Agent => "agent",
        })
        .bind(&mandate_id)
        .bind(&principal_opt)
        .bind(&signature)
        .bind(sig_leaf_index as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;

        let signed_keys: Vec<String> =
            sqlx::query_scalar("SELECT party_key_id FROM signatures WHERE commitment_id = $1")
                .bind(&commitment_id)
                .fetch_all(&self.pool)
                .await?;

        let status = derive_status(&commitment, &signed_keys, &[], now);
        let (final_event, final_leaf_index, final_leaf_hash, final_payload) =
            if status == CommitmentStatus::Active {
                let act_entry = LogEntryPayload::CommitmentActivated {
                    version: PROTOCOL_VERSION,
                    commitment_id: commitment_id.clone(),
                    timestamp: now,
                };
                let (act_idx, act_hash) = self.append_entry(&act_entry)?;
                sqlx::query("UPDATE commitments SET status = 'active' WHERE commitment_id = $1")
                    .bind(&commitment_id)
                    .execute(&self.pool)
                    .await?;
                self.amend_prev(&commitment, &commitment_id, now).await?;
                ("activated".to_string(), act_idx, act_hash, act_entry)
            } else {
                (
                    "signed".to_string(),
                    sig_leaf_index,
                    sig_leaf_hash,
                    sig_entry,
                )
            };

        let checkpoint = self.issue_checkpoint().await?;
        let sig_records = self.load_signature_records(&commitment_id).await?;
        let receipt = self.build_receipt(
            commitment_id.clone(),
            final_event.clone(),
            final_leaf_index,
            final_leaf_hash,
            final_payload,
            checkpoint,
            sig_records,
        )?;

        let _ = self.sse_tx.send(SseCommitmentEvent {
            commitment_id,
            event_type: final_event,
            status,
            leaf_index: final_leaf_index,
            timestamp: now,
        });

        Ok(receipt)
    }

    /// An amendment (`prev` set) may be created or signed only while the commitment it amends is
    /// in force (`active`), and only with every party bound by that commitment among its own
    /// required signers: nobody amends an agreement without the other side.
    async fn check_amendment(&self, commitment: &CommitmentPayload) -> Result<(), ApiError> {
        let Some(prev) = commitment.prev.as_deref() else {
            return Ok(());
        };
        let row: Option<(Value, String)> =
            sqlx::query_as("SELECT payload_json, status FROM commitments WHERE commitment_id = $1")
                .bind(prev)
                .fetch_optional(&self.pool)
                .await?;
        let (base_val, base_status) = row.ok_or_else(|| {
            ApiError::bad_request(
                "prev_not_found",
                format!("prev {prev} is not a commitment of this notary"),
            )
        })?;
        if base_status != "active" {
            let head = if base_status == "amended" {
                sqlx::query_scalar::<_, String>(
                    "SELECT payload_hash FROM events WHERE commitment_id = $1 AND event_type = 'amended' ORDER BY leaf_index DESC LIMIT 1",
                )
                .bind(prev)
                .fetch_optional(&self.pool)
                .await?
            } else {
                None
            };
            let mut err = ApiError::conflict(
                "prev_not_active",
                format!(
                    "prev {prev} is '{base_status}': only a commitment in force can be amended"
                ),
            );
            if let Some(h) = head {
                err = err.with_details(json!({"amended_by": h}));
            }
            return Err(err);
        }
        let base: CommitmentPayload =
            serde_json::from_value(base_val).map_err(|e| ApiError::internal(e.to_string()))?;
        let bound: Vec<&str> = if base.parties.iter().any(|p| p.must_sign) {
            base.parties
                .iter()
                .filter(|p| p.must_sign)
                .map(|p| p.key_id.as_str())
                .collect()
        } else {
            base.parties.iter().map(|p| p.key_id.as_str()).collect()
        };
        let missing: Vec<&str> = bound
            .into_iter()
            .filter(|k| {
                !commitment
                    .parties
                    .iter()
                    .any(|p| p.must_sign && p.key_id == *k)
            })
            .collect();
        if !missing.is_empty() {
            return Err(ApiError::forbidden(
                "amendment_parties",
                "Every party bound by the amended commitment must be a required signer of the amendment",
            )
            .with_details(json!({"missing": missing})));
        }
        if commitment.kind == notary_core::types::CommitmentKind::Multilateral
            && commitment.quorum.is_some()
        {
            return Err(ApiError::bad_request(
                "amendment_quorum",
                "An amendment needs every bound party, not a quorum",
            ));
        }
        Ok(())
    }

    /// The amendment `cid` just became active: its `prev` is now amended by it.
    async fn amend_prev(
        &mut self,
        commitment: &CommitmentPayload,
        cid: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let Some(prev) = commitment.prev.clone() else {
            return Ok(());
        };
        let entry = LogEntryPayload::CommitmentAmended {
            version: PROTOCOL_VERSION,
            commitment_id: prev.clone(),
            amended_by: cid.to_string(),
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;
        sqlx::query(
            "INSERT INTO events (id, commitment_id, event_type, actor_key_id, payload_hash, signature, leaf_index, created_at)
             VALUES ($1, $2, 'amended', $3, $4, '', $5, $6)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&prev)
        .bind(AMENDMENT_ACTOR)
        .bind(cid)
        .bind(leaf_index as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;
        sqlx::query("UPDATE commitments SET status = 'amended' WHERE commitment_id = $1")
            .bind(&prev)
            .execute(&self.pool)
            .await?;
        let _ = self.sse_tx.send(SseCommitmentEvent {
            commitment_id: prev,
            event_type: "amended".to_string(),
            status: CommitmentStatus::Amended,
            leaf_index,
            timestamp: now,
        });
        Ok(())
    }

    async fn handle_record_event(
        &mut self,
        commitment_id: String,
        actor_key_id: String,
        event_type: EventType,
        payload_hash: Option<String>,
        signature: String,
    ) -> Result<Receipt, ApiError> {
        let row: Option<(Value, String)> =
            sqlx::query_as("SELECT payload_json, status FROM commitments WHERE commitment_id = $1")
                .bind(&commitment_id)
                .fetch_optional(&self.pool)
                .await?;
        let (payload_val, cur_status_str) = row.ok_or_else(|| {
            ApiError::not_found(
                "commitment_not_found",
                format!("Commitment {commitment_id} not found"),
            )
        })?;
        let commitment: CommitmentPayload =
            serde_json::from_value(payload_val).map_err(|e| ApiError::internal(e.to_string()))?;

        if !commitment.parties.iter().any(|p| p.key_id == actor_key_id) {
            return Err(ApiError::forbidden(
                "scope_denied",
                "Actor is not a party to this commitment",
            ));
        }

        verify_event_signature(
            &actor_key_id,
            &commitment_id,
            event_type.as_str(),
            payload_hash.as_deref().unwrap_or(""),
            &signature,
        )?;

        if event_type == EventType::Amended {
            // One party cannot declare a commitment amended: that takes an amendment every
            // party signed. It is recorded on its own when that amendment becomes active.
            return Err(ApiError::conflict(
                "amend_via_commitment",
                "A commitment is amended by notarizing a new commitment with prev = this one, signed by all its parties",
            ));
        }

        // "Fulfilled" marked by one side does not silence the other: a party that did not mark
        // it may still dispute.
        let fulfilled_by_actor = if cur_status_str == "fulfilled"
            && event_type == EventType::Disputed
        {
            let n: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM events WHERE commitment_id = $1 AND event_type = 'fulfilled' AND actor_key_id = $2",
            )
            .bind(&commitment_id)
            .bind(&actor_key_id)
            .fetch_one(&self.pool)
            .await?;
            n > 0
        } else {
            false
        };

        // Validate transition
        match (cur_status_str.as_str(), event_type) {
            ("pending", EventType::Withdraw) => {}
            ("fulfilled", EventType::Disputed) if !fulfilled_by_actor => {}
            (
                "active",
                EventType::Fulfilled | EventType::Disputed | EventType::Revoke | EventType::Amended,
            ) => {}
            ("disputed", EventType::Settled | EventType::Revoke) => {}
            _ => {
                return Err(ApiError::conflict(
                    "invalid_state_transition",
                    format!(
                        "Cannot record '{}' on commitment in status '{}'",
                        event_type.as_str(),
                        cur_status_str
                    ),
                ));
            }
        }

        let now = Utc::now();
        let entry = LogEntryPayload::EventRecorded {
            version: PROTOCOL_VERSION,
            commitment_id: commitment_id.clone(),
            event_type,
            actor_key_id: actor_key_id.clone(),
            payload_hash: payload_hash.clone(),
            signature: signature.clone(),
            timestamp: now,
        };
        let (leaf_index, leaf_hash) = self.append_entry(&entry)?;

        sqlx::query(
            "INSERT INTO events (id, commitment_id, event_type, actor_key_id, payload_hash, signature, leaf_index, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&commitment_id)
        .bind(event_type.as_str())
        .bind(&actor_key_id)
        .bind(&payload_hash)
        .bind(&signature)
        .bind(leaf_index as i64)
        .bind(now)
        .execute(&self.pool)
        .await?;

        let signed_keys: Vec<String> =
            sqlx::query_scalar("SELECT party_key_id FROM signatures WHERE commitment_id = $1")
                .bind(&commitment_id)
                .fetch_all(&self.pool)
                .await?;

        let ev_rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT event_type, actor_key_id FROM events WHERE commitment_id = $1 ORDER BY leaf_index ASC",
        )
        .bind(&commitment_id)
        .fetch_all(&self.pool)
        .await?;
        let parsed_events: Vec<(EventType, String)> = ev_rows
            .into_iter()
            .filter_map(|(et, actor)| {
                serde_json::from_value::<EventType>(json!(et))
                    .ok()
                    .map(|e| (e, actor))
            })
            .collect();

        let new_status = derive_status(&commitment, &signed_keys, &parsed_events, now);
        let new_status_str = serde_json::to_value(new_status)
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        sqlx::query("UPDATE commitments SET status = $1 WHERE commitment_id = $2")
            .bind(&new_status_str)
            .bind(&commitment_id)
            .execute(&self.pool)
            .await?;

        let checkpoint = self.issue_checkpoint().await?;
        let sig_records = self.load_signature_records(&commitment_id).await?;
        let receipt = self.build_receipt(
            commitment_id.clone(),
            event_type.as_str().to_string(),
            leaf_index,
            leaf_hash,
            entry,
            checkpoint,
            sig_records,
        )?;

        let _ = self.sse_tx.send(SseCommitmentEvent {
            commitment_id,
            event_type: event_type.as_str().to_string(),
            status: new_status,
            leaf_index,
            timestamp: now,
        });

        Ok(receipt)
    }

    async fn handle_attest_key(
        &mut self,
        key_id: String,
        identity_level: IdentityLevel,
        attested_by: String,
        cert_fingerprint: String,
        provider_signature: String,
    ) -> Result<Value, ApiError> {
        let now = Utc::now();
        let entry = LogEntryPayload::KeyAttested {
            version: PROTOCOL_VERSION,
            key_id: key_id.clone(),
            identity_level,
            attested_by: attested_by.clone(),
            cert_fingerprint,
            provider_signature,
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;
        let level_str = format!("{identity_level:?}");
        sqlx::query("UPDATE keys SET identity_level = $1, attested_by = $2 WHERE key_id = $3")
            .bind(&level_str)
            .bind(&attested_by)
            .bind(&key_id)
            .execute(&self.pool)
            .await?;
        self.issue_checkpoint().await?;
        Ok(json!({
            "key_id": key_id,
            "identity_level": level_str,
            "attested_by": attested_by,
            "leaf_index": leaf_index
        }))
    }

    async fn handle_anchor_peer_checkpoint(
        &mut self,
        peer_notary_id: String,
        peer_tree_size: u64,
        peer_root_hash: String,
        cosignature: String,
    ) -> Result<u64, ApiError> {
        let now = Utc::now();
        let entry = LogEntryPayload::PeerCheckpointAnchored {
            version: PROTOCOL_VERSION,
            peer_notary_id: peer_notary_id.clone(),
            peer_tree_size,
            peer_root_hash: peer_root_hash.clone(),
            cosignature: cosignature.clone(),
            timestamp: now,
        };
        let (leaf_index, _) = self.append_entry(&entry)?;

        sqlx::query(
            "INSERT INTO federation_cosignatures (peer_notary_id, tree_size, root_hash, cosignature, created_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (peer_notary_id, tree_size) DO NOTHING",
        )
        .bind(&peer_notary_id)
        .bind(peer_tree_size as i64)
        .bind(&peer_root_hash)
        .bind(&cosignature)
        .bind(now)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "UPDATE federation_peers SET last_tree_size = $1, last_root_hash = $2 WHERE notary_id = $3",
        )
        .bind(peer_tree_size as i64)
        .bind(&peer_root_hash)
        .bind(&peer_notary_id)
        .execute(&self.pool)
        .await?;

        self.issue_checkpoint().await?;
        Ok(leaf_index)
    }

    async fn load_signature_records(
        &self,
        commitment_id: &str,
    ) -> Result<Vec<PartySignatureRecord>, ApiError> {
        type SigJoinRow = (
            String,
            String,
            Option<String>,
            Option<String>,
            String,
            DateTime<Utc>,
            Option<String>,
            Option<String>,
        );
        let rows: Vec<SigJoinRow> = sqlx::query_as(
            "SELECT s.party_key_id, s.signed_by_role, s.mandate_id, s.principal_key_id, s.signature, s.created_at, k.identity_level, k.attested_by
             FROM signatures s
             LEFT JOIN keys k ON k.key_id = s.party_key_id
             WHERE s.commitment_id = $1
             ORDER BY s.leaf_index ASC",
        )
        .bind(commitment_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for (
            party_key_id,
            role,
            mandate_id,
            principal,
            signature,
            signed_at,
            level_str,
            attested_by,
        ) in rows
        {
            let signed_by = if role == "agent" {
                SignedBy::Agent
            } else {
                SignedBy::Human
            };
            let identity_level = match level_str.as_deref() {
                Some("L1") => IdentityLevel::L1,
                Some("L2") => IdentityLevel::L2,
                Some("L3") => IdentityLevel::L3,
                _ => IdentityLevel::L0,
            };
            out.push(PartySignatureRecord {
                party_key_id,
                signed_by,
                mandate_id,
                principal,
                signature,
                attested_by,
                identity_level,
                signed_at,
            });
        }
        Ok(out)
    }

    async fn fetch_latest_receipt(&self, commitment_id: &str) -> Result<Receipt, ApiError> {
        fetch_receipt_for_commitment(
            &self.pool,
            &self.log_store,
            &self.tree,
            self.signer.as_ref(),
            commitment_id,
        )
        .await
    }
}

/// Fetch the latest receipt for a commitment using the log entries + latest checkpoint.
pub async fn fetch_receipt_for_commitment(
    pool: &PgPool,
    log_store: &LogStore,
    tree: &Arc<RwLock<MerkleTree>>,
    signer: &dyn NotarySigner,
    commitment_id: &str,
) -> Result<Receipt, ApiError> {
    type SigJoinLeafRow = (
        String,
        String,
        Option<String>,
        Option<String>,
        String,
        i64,
        DateTime<Utc>,
        Option<String>,
        Option<String>,
    );
    let sig_rows: Vec<SigJoinLeafRow> = sqlx::query_as(
        "SELECT s.party_key_id, s.signed_by_role, s.mandate_id, s.principal_key_id, s.signature, s.leaf_index, s.created_at, k.identity_level, k.attested_by
         FROM signatures s
         LEFT JOIN keys k ON k.key_id = s.party_key_id
         WHERE s.commitment_id = $1
         ORDER BY s.leaf_index ASC",
    )
    .bind(commitment_id)
    .fetch_all(pool)
    .await?;

    let created_leaf: Option<(i64, String)> = sqlx::query_as(
        "SELECT created_leaf_index, status FROM commitments WHERE commitment_id = $1",
    )
    .bind(commitment_id)
    .fetch_optional(pool)
    .await?;
    let (created_idx, status_str) = created_leaf.ok_or_else(|| {
        ApiError::not_found(
            "commitment_not_found",
            format!("Commitment {commitment_id} not found"),
        )
    })?;

    let last_event_idx: Option<(i64, String)> = sqlx::query_as(
        "SELECT leaf_index, event_type FROM events WHERE commitment_id = $1 ORDER BY leaf_index DESC LIMIT 1",
    )
    .bind(commitment_id)
    .fetch_optional(pool)
    .await?;

    let (target_leaf_index, event_name) = if let Some((e_idx, e_type)) = last_event_idx {
        (e_idx as u64, e_type)
    } else if status_str == "active" {
        let last_sig = sig_rows
            .last()
            .map(|r| r.5 as u64)
            .unwrap_or(created_idx as u64);
        // Activation leaf is immediately after the last signature when activated
        let candidate = last_sig + 1;
        let entries = log_store.read_range(candidate, candidate + 1)?;
        if let Some((_, raw)) = entries.first() {
            if let Ok(LogEntryPayload::CommitmentActivated {
                commitment_id: ref cid,
                ..
            }) = serde_json::from_slice::<LogEntryPayload>(raw)
            {
                if cid == commitment_id {
                    (candidate, "activated".to_string())
                } else {
                    (last_sig, "signed".to_string())
                }
            } else {
                (last_sig, "signed".to_string())
            }
        } else {
            (last_sig, "signed".to_string())
        }
    } else if let Some(last_sig) = sig_rows.last() {
        (last_sig.5 as u64, "signed".to_string())
    } else {
        (created_idx as u64, "created".to_string())
    };

    let entries = log_store.read_range(target_leaf_index, target_leaf_index + 1)?;
    let (_, raw_bytes) = entries
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::internal("log entry missing for receipt"))?;
    let leaf_payload: LogEntryPayload =
        serde_json::from_slice(&raw_bytes).map_err(|e| ApiError::internal(e.to_string()))?;
    let leaf_hash = format!("sha256:{}", hex::encode(hash_leaf(&raw_bytes)));

    type CheckpointRow = (
        i64,
        String,
        String,
        DateTime<Utc>,
        String,
        String,
        Value,
        Value,
    );
    let cp_row: Option<CheckpointRow> =
        sqlx::query_as(
            "SELECT tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json
             FROM checkpoints
             WHERE tree_size > $1
             ORDER BY (jsonb_array_length(witness_cosignatures_json) > 0) DESC,
                      (jsonb_array_length(anchors_json) > 0) DESC,
                      tree_size DESC
             LIMIT 1",
        )
        .bind(target_leaf_index as i64)
        .fetch_optional(pool)
        .await?;
    let cp = match cp_row {
        Some((ts, nid, rhash, t, nkid, sig, w_json, a_json)) => Checkpoint {
            payload: notary_core::types::CheckpointPayload {
                version: PROTOCOL_VERSION,
                notary_id: nid,
                notary_key_id: nkid,
                tree_size: ts as u64,
                root_hash: rhash,
                timestamp: t,
            },
            signature: sig,
            witness_cosignatures: serde_json::from_value(w_json).unwrap_or_default(),
            timestamp_anchors: serde_json::from_value(a_json).unwrap_or_default(),
        },
        None => {
            let (ts, rhash) = {
                let g = tree.read().unwrap();
                (g.len(), format!("sha256:{}", hex::encode(g.root())))
            };
            signer.sign_checkpoint(ts, rhash).await?
        }
    };

    let inclusion_proof: Vec<String> = {
        let g = tree.read().unwrap();
        g.inclusion_proof(target_leaf_index, cp.payload.tree_size)?
            .into_iter()
            .map(|h| format!("sha256:{}", hex::encode(h)))
            .collect()
    };

    let signatures = sig_rows
        .into_iter()
        .map(
            |(
                party_key_id,
                role,
                mandate_id,
                principal,
                signature,
                _,
                signed_at,
                level_str,
                attested_by,
            )| {
                PartySignatureRecord {
                    party_key_id,
                    signed_by: if role == "agent" {
                        SignedBy::Agent
                    } else {
                        SignedBy::Human
                    },
                    mandate_id,
                    principal,
                    signature,
                    attested_by,
                    identity_level: match level_str.as_deref() {
                        Some("L1") => IdentityLevel::L1,
                        Some("L2") => IdentityLevel::L2,
                        Some("L3") => IdentityLevel::L3,
                        _ => IdentityLevel::L0,
                    },
                    signed_at,
                }
            },
        )
        .collect();

    let witness_cosignatures = cp.witness_cosignatures.clone();
    let timestamp_anchors = cp.timestamp_anchors.clone();

    Ok(Receipt {
        version: PROTOCOL_VERSION,
        notary_id: signer.notary_id().to_string(),
        notary_key_id: cp.payload.notary_key_id.clone(),
        commitment_id: commitment_id.to_string(),
        event: event_name,
        leaf_index: target_leaf_index,
        leaf_hash,
        leaf_payload,
        inclusion_proof,
        checkpoint: cp,
        signatures,
        witness_cosignatures,
        timestamp_anchors,
    })
}

/// Rebuild all PostgreSQL projection tables from scratch using only the append-only Merkle log segments.
pub async fn rebuild_db_from_log(
    pool: &PgPool,
    log_store: &LogStore,
    signer: &dyn NotarySigner,
) -> Result<(u64, String), ApiError> {
    sqlx::query(
        "TRUNCATE TABLE signatures, events, commitments, mandates, keys, checkpoints CASCADE",
    )
    .execute(pool)
    .await?;

    let entries = log_store.load_all()?;
    let mut tree = MerkleTree::new();
    let mut commitments_map: HashMap<String, CommitmentPayload> = HashMap::new();
    let mut sigs_map: HashMap<String, Vec<String>> = HashMap::new();
    let mut events_map: HashMap<String, Vec<(EventType, String)>> = HashMap::new();

    for (idx, raw) in entries {
        let pushed_idx = tree.push_leaf(&raw);
        if idx != pushed_idx {
            return Err(ApiError::internal(
                "non-contiguous leaf_index during rebuild",
            ));
        }
        let payload: LogEntryPayload =
            serde_json::from_slice(&raw).map_err(|e| ApiError::internal(e.to_string()))?;

        match payload {
            LogEntryPayload::KeyRegistered {
                key_id,
                pubkey,
                enc_pubkey,
                identity_level,
                attested_by,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO keys (key_id, pubkey, enc_pubkey, identity_level, attested_by, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(&key_id)
                .bind(&pubkey)
                .bind(&enc_pubkey)
                .bind(format!("{identity_level:?}"))
                .bind(&attested_by)
                .bind(timestamp)
                .execute(pool)
                .await?;
            }
            LogEntryPayload::KeyRotated {
                old_key_id,
                new_key_id,
                new_pubkey,
                new_enc_pubkey,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO keys (key_id, pubkey, enc_pubkey, identity_level, created_at)
                     VALUES ($1, $2, $3, 'L0', $4) ON CONFLICT (key_id) DO NOTHING",
                )
                .bind(&new_key_id)
                .bind(&new_pubkey)
                .bind(&new_enc_pubkey)
                .bind(timestamp)
                .execute(pool)
                .await?;
                sqlx::query("UPDATE keys SET rotated_to = $1 WHERE key_id = $2")
                    .bind(&new_key_id)
                    .bind(&old_key_id)
                    .execute(pool)
                    .await?;
            }
            LogEntryPayload::KeyRevoked {
                key_id, timestamp, ..
            } => {
                sqlx::query("UPDATE keys SET revoked_at = $1 WHERE key_id = $2")
                    .bind(timestamp)
                    .bind(&key_id)
                    .execute(pool)
                    .await?;
            }
            LogEntryPayload::MandateRegistered {
                mandate, timestamp, ..
            } => {
                sqlx::query(
                    "INSERT INTO mandates (mandate_id, principal_key_id, agent_key_id, scope_json, limits_json, confirm_above, valid_from, valid_until, signature, payload_json, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                )
                .bind(&mandate.mandate_id)
                .bind(&mandate.payload.principal)
                .bind(&mandate.payload.agent)
                .bind(serde_json::to_value(&mandate.payload.scope).unwrap())
                .bind(serde_json::to_value(&mandate.payload.limits).unwrap())
                .bind(serde_json::to_value(&mandate.payload.confirm).unwrap())
                .bind(mandate.payload.valid_from)
                .bind(mandate.payload.valid_until)
                .bind(&mandate.signature)
                .bind(serde_json::to_value(&mandate).unwrap())
                .bind(timestamp)
                .execute(pool)
                .await?;
            }
            LogEntryPayload::MandateRevoked {
                mandate_id,
                timestamp,
                ..
            } => {
                sqlx::query("UPDATE mandates SET revoked_at = $1 WHERE mandate_id = $2")
                    .bind(timestamp)
                    .bind(&mandate_id)
                    .execute(pool)
                    .await?;
            }
            LogEntryPayload::CommitmentCreated {
                commitment_id,
                commitment,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO commitments (commitment_id, version, kind, terms_hash, evidence_root, storage_mode, parties_json, quorum, prev_id, valid_until, status, meta_json, payload_json, created_leaf_index, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', $11, $12, $13, $14)",
                )
                .bind(&commitment_id)
                .bind(commitment.version as i32)
                .bind(serde_json::to_value(commitment.kind).unwrap().as_str().unwrap())
                .bind(&commitment.terms_hash)
                .bind(&commitment.evidence_root)
                .bind(serde_json::to_value(commitment.storage_mode).unwrap().as_str().unwrap())
                .bind(serde_json::to_value(&commitment.parties).unwrap())
                .bind(commitment.quorum.map(|q| q as i32))
                .bind(&commitment.prev)
                .bind(commitment.valid_until)
                .bind(&commitment.meta)
                .bind(serde_json::to_value(&commitment).unwrap())
                .bind(idx as i64)
                .bind(timestamp)
                .execute(pool)
                .await?;
                commitments_map.insert(commitment_id, commitment);
            }
            LogEntryPayload::SignatureAdded {
                commitment_id,
                party_key_id,
                signed_by,
                mandate_id,
                principal,
                signature,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO signatures (id, commitment_id, party_key_id, signed_by_role, mandate_id, principal_key_id, signature, leaf_index, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&commitment_id)
                .bind(&party_key_id)
                .bind(match signed_by {
                    SignedBy::Human => "human",
                    SignedBy::Agent => "agent",
                })
                .bind(&mandate_id)
                .bind(&principal)
                .bind(&signature)
                .bind(idx as i64)
                .bind(timestamp)
                .execute(pool)
                .await?;
                sigs_map
                    .entry(commitment_id)
                    .or_default()
                    .push(party_key_id);
            }
            LogEntryPayload::CommitmentActivated { commitment_id, .. } => {
                sqlx::query("UPDATE commitments SET status = 'active' WHERE commitment_id = $1")
                    .bind(&commitment_id)
                    .execute(pool)
                    .await?;
            }
            LogEntryPayload::EventRecorded {
                commitment_id,
                event_type,
                actor_key_id,
                payload_hash,
                signature,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO events (id, commitment_id, event_type, actor_key_id, payload_hash, signature, leaf_index, created_at)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&commitment_id)
                .bind(event_type.as_str())
                .bind(&actor_key_id)
                .bind(&payload_hash)
                .bind(&signature)
                .bind(idx as i64)
                .bind(timestamp)
                .execute(pool)
                .await?;
                events_map
                    .entry(commitment_id.clone())
                    .or_default()
                    .push((event_type, actor_key_id));

                if let Some(c) = commitments_map.get(&commitment_id) {
                    let s = sigs_map
                        .get(&commitment_id)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[]);
                    let e = events_map
                        .get(&commitment_id)
                        .map(|v| v.as_slice())
                        .unwrap_or(&[]);
                    let status = derive_status(c, s, e, timestamp);
                    let status_str = serde_json::to_value(status)
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_string();
                    sqlx::query("UPDATE commitments SET status = $1 WHERE commitment_id = $2")
                        .bind(&status_str)
                        .bind(&commitment_id)
                        .execute(pool)
                        .await?;
                }
            }
            LogEntryPayload::CommitmentAmended {
                commitment_id,
                amended_by,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO events (id, commitment_id, event_type, actor_key_id, payload_hash, signature, leaf_index, created_at)
                     VALUES ($1, $2, 'amended', $3, $4, '', $5, $6)",
                )
                .bind(uuid::Uuid::new_v4().to_string())
                .bind(&commitment_id)
                .bind(AMENDMENT_ACTOR)
                .bind(&amended_by)
                .bind(idx as i64)
                .bind(timestamp)
                .execute(pool)
                .await?;
                events_map
                    .entry(commitment_id.clone())
                    .or_default()
                    .push((EventType::Amended, AMENDMENT_ACTOR.to_string()));
                sqlx::query("UPDATE commitments SET status = 'amended' WHERE commitment_id = $1")
                    .bind(&commitment_id)
                    .execute(pool)
                    .await?;
            }
            LogEntryPayload::KeyAttested {
                key_id,
                identity_level,
                attested_by,
                ..
            } => {
                sqlx::query(
                    "UPDATE keys SET identity_level = $1, attested_by = $2 WHERE key_id = $3",
                )
                .bind(format!("{identity_level:?}"))
                .bind(&attested_by)
                .bind(&key_id)
                .execute(pool)
                .await?;
            }
            LogEntryPayload::PeerCheckpointAnchored {
                peer_notary_id,
                peer_tree_size,
                peer_root_hash,
                cosignature,
                timestamp,
                ..
            } => {
                sqlx::query(
                    "INSERT INTO federation_cosignatures (peer_notary_id, tree_size, root_hash, cosignature, created_at)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (peer_notary_id, tree_size) DO NOTHING",
                )
                .bind(&peer_notary_id)
                .bind(peer_tree_size as i64)
                .bind(&peer_root_hash)
                .bind(&cosignature)
                .bind(timestamp)
                .execute(pool)
                .await?;
            }
        }
    }

    let tree_size = tree.len();
    let root_hash = format!("sha256:{}", hex::encode(tree.root()));
    let cp = signer.sign_checkpoint(tree_size, root_hash.clone()).await?;
    sqlx::query(
        "INSERT INTO checkpoints (tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json)
         VALUES ($1, $2, $3, $4, $5, $6, '[]'::jsonb, '[]'::jsonb)",
    )
    .bind(cp.payload.tree_size as i64)
    .bind(&cp.payload.notary_id)
    .bind(&cp.payload.root_hash)
    .bind(cp.payload.timestamp)
    .bind(&cp.payload.notary_key_id)
    .bind(&cp.signature)
    .execute(pool)
    .await?;

    Ok((tree_size, root_hash))
}
