//! PostgreSQL as a projection of the log.
//!
//! One function, [`project`], turns log entries into rows. The sequencer runs it when it writes
//! new entries, on start to catch up after a crash, and for a full rebuild, so all three give
//! the same database.

use std::collections::{BTreeSet, HashMap, HashSet};

use notary_core::Timestamp;
use notary_core::merkle::MerkleTree;
use notary_core::types::{
    Checkpoint, CommitmentPayload, CommitmentStatus, EventType, LogEntryPayload, SignedMandate,
};
use serde::Serialize;
use serde_json::{Value, json};
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool};

use crate::error::ApiError;
use crate::log_store::LogReader;
use crate::policy::{derive_status, status_str};
use crate::signer::NotarySigner;

/// Raise it when [`project`] changes what it writes: existing databases are then rebuilt from
/// the log on the next start.
pub const PROJECTION_VERSION: i32 = 1;

/// `actor_key_id` of an `amended` event: recorded by the notary when an amendment activates.
pub const AMENDMENT_ACTOR: &str = "notary:amendment";

const CHUNK_ENTRIES: u64 = 2000;
const CHUNK_BYTES: usize = 16 * 1024 * 1024;

/// A change of a commitment, reported to SSE subscribers and webhooks.
#[derive(Debug, Clone)]
pub struct CommitmentEvent {
    pub commitment_id: String,
    pub event_type: String,
    pub status: CommitmentStatus,
    pub leaf_index: u64,
    pub timestamp: Timestamp,
}

impl CommitmentEvent {
    pub fn to_json(&self) -> Value {
        json!({
            "commitment_id": self.commitment_id,
            "event_type": self.event_type,
            "status": self.status,
            "leaf_index": self.leaf_index,
            "timestamp": self.timestamp,
        })
    }
}

fn json_of<T: serde::Serialize>(value: &T) -> Result<Value, ApiError> {
    serde_json::to_value(value).map_err(|e| ApiError::internal(e.to_string()))
}

fn enum_name<T: serde::Serialize>(value: &T) -> Result<String, ApiError> {
    match json_of(value)? {
        Value::String(s) => Ok(s),
        other => Err(ApiError::internal(format!("not a string enum: {other}"))),
    }
}

/// A row of `keys`.
#[derive(Serialize, sqlx::FromRow)]
struct KeyRow {
    key_id: String,
    pubkey: String,
    enc_pubkey: Option<String>,
    identity_level: String,
    attested_by: Option<String>,
    rotated_to: Option<String>,
    revoked_at: Option<Timestamp>,
    created_at: Timestamp,
}

/// What an entry can change about a mandate; `row` is set for a new one.
struct MandateState {
    accepted: Option<(Timestamp, Option<String>)>,
    revoked_at: Option<Timestamp>,
    row: Option<Value>,
}

/// What the status of a commitment follows from; `row` is set for a new one.
struct CommitmentState {
    payload: CommitmentPayload,
    status: CommitmentStatus,
    activated_leaf_index: Option<i64>,
    signed: Vec<String>,
    events: Vec<(EventType, String)>,
    row: Option<Value>,
}

/// Consecutive entries applied in memory: first the rows they touch are read, then the entries
/// change them in log order, then the changes are written. Each step is a few statements however
/// many entries there are, which makes a group of requests, and a whole log, cheap.
#[derive(Default)]
struct Batch {
    keys: HashMap<String, KeyRow>,
    changed_keys: BTreeSet<String>,
    mandates: HashMap<String, MandateState>,
    changed_mandates: BTreeSet<String>,
    commitments: HashMap<String, CommitmentState>,
    changed_commitments: BTreeSet<String>,
    signatures: Vec<Value>,
    events: Vec<Value>,
}

/// Write consecutive log entries into the projection tables.
pub async fn project(
    db: &mut PgConnection,
    first: u64,
    entries: &[LogEntryPayload],
) -> Result<Vec<CommitmentEvent>, ApiError> {
    let mut batch = Batch::load(db, entries).await?;
    let mut changes = Vec::new();
    for (i, entry) in entries.iter().enumerate() {
        let index = first + i as u64;
        let change = match entry {
            LogEntryPayload::PeerCheckpointAnchored { .. } => {
                anchor_peer(db, entry).await?;
                None
            }
            _ => batch.apply(index, entry).map_err(|mut e| {
                // Without the number nobody finds one bad entry among a million.
                e.message = format!("log entry {index}: {}", e.message);
                e
            })?,
        };
        changes.extend(change);
    }
    batch.save(db).await?;
    Ok(changes)
}

impl Batch {
    async fn load(db: &mut PgConnection, entries: &[LogEntryPayload]) -> Result<Self, ApiError> {
        let (mut keys, mut mandates, mut commitments) = (Vec::new(), Vec::new(), Vec::new());
        for entry in entries {
            match entry {
                LogEntryPayload::KeyRegistered { key_id, .. }
                | LogEntryPayload::KeyRevoked { key_id, .. }
                | LogEntryPayload::KeyAttested { key_id, .. } => keys.push(key_id.as_str()),
                LogEntryPayload::KeyRotated {
                    old_key_id,
                    new_key_id,
                    ..
                } => keys.extend([old_key_id.as_str(), new_key_id]),
                LogEntryPayload::MandateRegistered { mandate, .. } => {
                    mandates.push(mandate.mandate_id.as_str())
                }
                LogEntryPayload::MandateAccepted { mandate_id, .. }
                | LogEntryPayload::MandateRevoked { mandate_id, .. } => mandates.push(mandate_id),
                LogEntryPayload::CommitmentCreated { commitment_id, .. }
                | LogEntryPayload::SignatureAdded { commitment_id, .. }
                | LogEntryPayload::CommitmentActivated { commitment_id, .. }
                | LogEntryPayload::EventRecorded { commitment_id, .. }
                | LogEntryPayload::CommitmentAmended { commitment_id, .. } => {
                    commitments.push(commitment_id.as_str())
                }
                LogEntryPayload::PeerCheckpointAnchored { .. } => {}
            }
        }
        let mut batch = Self::default();
        if !keys.is_empty() {
            let rows: Vec<KeyRow> = sqlx::query_as(
                "SELECT key_id, pubkey, enc_pubkey, identity_level, attested_by, rotated_to, revoked_at, created_at
                 FROM keys WHERE key_id = ANY($1)",
            )
            .bind(keys)
            .fetch_all(&mut *db)
            .await?;
            batch.keys = rows.into_iter().map(|r| (r.key_id.clone(), r)).collect();
        }
        if !mandates.is_empty() {
            type Row = (String, Option<Timestamp>, Option<Timestamp>);
            let rows: Vec<Row> = sqlx::query_as(
                "SELECT mandate_id, accepted_at, revoked_at FROM mandates WHERE mandate_id = ANY($1)",
            )
            .bind(mandates)
            .fetch_all(&mut *db)
            .await?;
            for (id, accepted_at, revoked_at) in rows {
                let state = MandateState {
                    accepted: accepted_at.map(|at| (at, None)),
                    revoked_at,
                    row: None,
                };
                batch.mandates.insert(id, state);
            }
        }
        if !commitments.is_empty() {
            batch.load_commitments(db, &commitments).await?;
        }
        Ok(batch)
    }

    async fn load_commitments(
        &mut self,
        db: &mut PgConnection,
        ids: &[&str],
    ) -> Result<(), ApiError> {
        type Row = (String, Json<CommitmentPayload>, String, Option<i64>);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT commitment_id, payload_json, status, activated_leaf_index
             FROM commitments WHERE commitment_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&mut *db)
        .await?;
        if rows.is_empty() {
            return Ok(());
        }
        for (id, Json(payload), status, activated_leaf_index) in rows {
            let state = CommitmentState {
                payload,
                status: from_name(&status)?,
                activated_leaf_index,
                signed: Vec::new(),
                events: Vec::new(),
                row: None,
            };
            self.commitments.insert(id, state);
        }
        let signed: Vec<(String, String)> = sqlx::query_as(
            "SELECT commitment_id, party_key_id FROM signatures WHERE commitment_id = ANY($1)",
        )
        .bind(ids)
        .fetch_all(&mut *db)
        .await?;
        for (id, party) in signed {
            self.commitment(&id)?.signed.push(party);
        }
        let events: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT commitment_id, event_type, actor_key_id FROM events
             WHERE commitment_id = ANY($1) ORDER BY leaf_index",
        )
        .bind(ids)
        .fetch_all(&mut *db)
        .await?;
        for (id, kind, actor) in events {
            let kind = from_name(&kind)?;
            self.commitment(&id)?.events.push((kind, actor));
        }
        Ok(())
    }

    fn commitment(&mut self, id: &str) -> Result<&mut CommitmentState, ApiError> {
        self.commitments
            .get_mut(id)
            .ok_or_else(|| ApiError::internal(format!("commitment {id} is not known")))
    }

    /// The commitment, about to be changed.
    fn change(&mut self, id: &str) -> Result<&mut CommitmentState, ApiError> {
        self.changed_commitments.insert(id.to_string());
        self.commitment(id)
    }

    fn change_key(&mut self, id: &str) -> Option<&mut KeyRow> {
        let row = self.keys.get_mut(id)?;
        self.changed_keys.insert(id.to_string());
        Some(row)
    }

    fn apply(
        &mut self,
        index: u64,
        entry: &LogEntryPayload,
    ) -> Result<Option<CommitmentEvent>, ApiError> {
        let leaf = index as i64;
        let report = |cid: &str, event_type: &str, status, timestamp: &Timestamp| {
            Ok(Some(CommitmentEvent {
                commitment_id: cid.to_string(),
                event_type: event_type.to_string(),
                status,
                leaf_index: index,
                timestamp: *timestamp,
            }))
        };
        match entry {
            LogEntryPayload::KeyRegistered {
                key_id,
                pubkey,
                enc_pubkey,
                timestamp,
                ..
            } => {
                // A level the key claimed for itself counts for nothing: only `KeyAttested`
                // sets one.
                self.add_key(KeyRow {
                    key_id: key_id.clone(),
                    pubkey: pubkey.clone(),
                    enc_pubkey: enc_pubkey.clone(),
                    identity_level: "L0".into(),
                    attested_by: None,
                    rotated_to: None,
                    revoked_at: None,
                    created_at: timestamp.trunc_micros(),
                });
            }
            LogEntryPayload::KeyRotated {
                old_key_id,
                new_key_id,
                new_pubkey,
                new_enc_pubkey,
                timestamp,
                ..
            } => {
                if let Some(old) = self.change_key(old_key_id) {
                    old.rotated_to = Some(new_key_id.clone());
                    let new = KeyRow {
                        key_id: new_key_id.clone(),
                        pubkey: new_pubkey.clone(),
                        enc_pubkey: new_enc_pubkey.clone(),
                        identity_level: old.identity_level.clone(),
                        attested_by: old.attested_by.clone(),
                        rotated_to: None,
                        revoked_at: None,
                        created_at: timestamp.trunc_micros(),
                    };
                    self.add_key(new);
                }
            }
            LogEntryPayload::KeyRevoked {
                key_id, timestamp, ..
            } => {
                if let Some(key) = self.change_key(key_id) {
                    key.revoked_at.get_or_insert(timestamp.trunc_micros());
                }
            }
            LogEntryPayload::KeyAttested {
                key_id,
                identity_level,
                attested_by,
                ..
            } => {
                let level = enum_name(identity_level)?;
                if let Some(key) = self.change_key(key_id) {
                    key.identity_level = level;
                    key.attested_by = Some(attested_by.clone());
                }
            }
            LogEntryPayload::MandateRegistered {
                mandate, timestamp, ..
            } => {
                if !self.mandates.contains_key(&mandate.mandate_id) {
                    let state = MandateState {
                        accepted: mandate
                            .agent_signature
                            .as_ref()
                            .map(|_| (timestamp.trunc_micros(), None)),
                        revoked_at: None,
                        row: Some(mandate_row(mandate, timestamp)?),
                    };
                    self.mandates.insert(mandate.mandate_id.clone(), state);
                    self.changed_mandates.insert(mandate.mandate_id.clone());
                }
            }
            LogEntryPayload::MandateAccepted {
                mandate_id,
                agent_signature,
                timestamp,
                ..
            } => {
                if let Some(m) = self.mandates.get_mut(mandate_id)
                    && m.accepted.is_none()
                {
                    m.accepted = Some((timestamp.trunc_micros(), Some(agent_signature.clone())));
                    self.changed_mandates.insert(mandate_id.clone());
                }
            }
            LogEntryPayload::MandateRevoked {
                mandate_id,
                timestamp,
                ..
            } => {
                if let Some(m) = self.mandates.get_mut(mandate_id) {
                    m.revoked_at.get_or_insert(timestamp.trunc_micros());
                    self.changed_mandates.insert(mandate_id.clone());
                }
            }
            LogEntryPayload::CommitmentCreated {
                commitment_id,
                commitment,
                timestamp,
                ..
            } => {
                if !self.commitments.contains_key(commitment_id) {
                    let state = CommitmentState {
                        payload: commitment.clone(),
                        status: CommitmentStatus::Pending,
                        activated_leaf_index: None,
                        signed: Vec::new(),
                        events: Vec::new(),
                        row: Some(commitment_row(commitment_id, commitment, leaf, timestamp)?),
                    };
                    self.commitments.insert(commitment_id.clone(), state);
                    self.changed_commitments.insert(commitment_id.clone());
                }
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
                let c = self.commitment(commitment_id)?;
                let status = c.status;
                if !c.signed.contains(party_key_id) {
                    c.signed.push(party_key_id.clone());
                    self.signatures.push(json!({
                        "id": uuid::Uuid::new_v4().to_string(),
                        "commitment_id": commitment_id,
                        "party_key_id": party_key_id,
                        "signed_by_role": signed_by,
                        "mandate_id": mandate_id,
                        "principal_key_id": principal,
                        "signature": signature,
                        "leaf_index": leaf,
                        "created_at": timestamp.trunc_micros(),
                    }));
                }
                return report(commitment_id, "signed", status, timestamp);
            }
            LogEntryPayload::CommitmentActivated {
                commitment_id,
                timestamp,
                ..
            } => {
                let c = self.change(commitment_id)?;
                c.activated_leaf_index.get_or_insert(leaf);
                // Only a pending commitment can come into force: an entry written after a
                // dispute (older servers did that for a late optional signature) does not undo
                // it.
                if c.status == CommitmentStatus::Pending {
                    c.status = CommitmentStatus::Active;
                }
                let status = c.status;
                return report(commitment_id, "activated", status, timestamp);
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
                let c = self.change(commitment_id)?;
                c.events.push((*event_type, actor_key_id.clone()));
                c.status = derive_status(&c.payload, &c.signed, &c.events, *timestamp);
                let status = c.status;
                let name = event_type.as_str();
                self.add_event(
                    leaf,
                    commitment_id,
                    name,
                    actor_key_id,
                    payload_hash.as_deref(),
                    signature,
                    timestamp,
                );
                return report(commitment_id, name, status, timestamp);
            }
            LogEntryPayload::CommitmentAmended {
                commitment_id,
                amended_by,
                timestamp,
                ..
            } => {
                let c = self.change(commitment_id)?;
                c.events.push((EventType::Amended, AMENDMENT_ACTOR.into()));
                c.status = CommitmentStatus::Amended;
                let name = EventType::Amended.as_str();
                self.add_event(
                    leaf,
                    commitment_id,
                    name,
                    AMENDMENT_ACTOR,
                    Some(amended_by),
                    "",
                    timestamp,
                );
                return report(commitment_id, name, CommitmentStatus::Amended, timestamp);
            }
            LogEntryPayload::PeerCheckpointAnchored { .. } => {}
        }
        Ok(None)
    }

    fn add_key(&mut self, row: KeyRow) {
        if !self.keys.contains_key(&row.key_id) {
            self.changed_keys.insert(row.key_id.clone());
            self.keys.insert(row.key_id.clone(), row);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn add_event(
        &mut self,
        leaf: i64,
        commitment_id: &str,
        event_type: &str,
        actor: &str,
        payload_hash: Option<&str>,
        signature: &str,
        timestamp: &Timestamp,
    ) {
        self.events.push(json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "commitment_id": commitment_id,
            "event_type": event_type,
            "actor_key_id": actor,
            "payload_hash": payload_hash,
            "signature": signature,
            "leaf_index": leaf,
            "created_at": timestamp.trunc_micros(),
        }));
    }

    async fn save(self, db: &mut PgConnection) -> Result<(), ApiError> {
        let keys: Vec<&KeyRow> = self.changed_keys.iter().map(|k| &self.keys[k]).collect();
        if !keys.is_empty() {
            sqlx::query(
                "INSERT INTO keys SELECT * FROM jsonb_populate_recordset(NULL::keys, $1)
                 ON CONFLICT (key_id) DO UPDATE SET identity_level = EXCLUDED.identity_level,
                    attested_by = EXCLUDED.attested_by, rotated_to = EXCLUDED.rotated_to,
                    revoked_at = EXCLUDED.revoked_at",
            )
            .bind(Json(keys))
            .execute(&mut *db)
            .await?;
        }

        let (mut new, mut changed) = (Vec::new(), Vec::new());
        for id in &self.changed_mandates {
            let m = &self.mandates[id];
            new.extend(&m.row);
            let (accepted_at, signature) = match &m.accepted {
                Some((at, signature)) => (Some(at), signature.as_ref()),
                None => (None, None),
            };
            changed.push(json!({
                "mandate_id": id,
                "accepted_at": accepted_at,
                "revoked_at": m.revoked_at,
                "payload_json": signature.map_or(json!({}), |s| json!({ "agent_signature": s })),
            }));
        }
        insert_rows(db, "mandates", &new).await?;
        if !changed.is_empty() {
            sqlx::query(
                "UPDATE mandates m SET accepted_at = u.accepted_at, revoked_at = u.revoked_at,
                        payload_json = m.payload_json || u.payload_json
                 FROM jsonb_populate_recordset(NULL::mandates, $1) u WHERE m.mandate_id = u.mandate_id",
            )
            .bind(Json(changed))
            .execute(&mut *db)
            .await?;
        }

        // A commitment that is new in this batch is inserted in its final state.
        let (mut new, mut changed) = (Vec::new(), Vec::new());
        for (id, mut c) in self.commitments {
            if !self.changed_commitments.contains(&id) {
                continue;
            }
            let state = json!({
                "commitment_id": id,
                "status": status_str(c.status),
                "activated_leaf_index": c.activated_leaf_index,
            });
            match c.row.take() {
                Some(mut row) => {
                    row["status"] = state["status"].clone();
                    row["activated_leaf_index"] = state["activated_leaf_index"].clone();
                    new.push(row);
                }
                None => changed.push(state),
            }
        }
        insert_rows(db, "commitments", &new.iter().collect::<Vec<_>>()).await?;
        if !changed.is_empty() {
            sqlx::query(
                "UPDATE commitments c SET status = u.status, activated_leaf_index = u.activated_leaf_index
                 FROM jsonb_populate_recordset(NULL::commitments, $1) u WHERE c.commitment_id = u.commitment_id",
            )
            .bind(Json(changed))
            .execute(&mut *db)
            .await?;
        }
        insert_rows(
            db,
            "signatures",
            &self.signatures.iter().collect::<Vec<_>>(),
        )
        .await?;
        insert_rows(db, "events", &self.events.iter().collect::<Vec<_>>()).await
    }
}

async fn insert_rows(
    db: &mut PgConnection,
    table: &'static str,
    rows: &[&Value],
) -> Result<(), ApiError> {
    if rows.is_empty() {
        return Ok(());
    }
    sqlx::query(&format!(
        "INSERT INTO {table} SELECT * FROM jsonb_populate_recordset(NULL::{table}, $1)"
    ))
    .bind(Json(rows))
    .execute(db)
    .await?;
    Ok(())
}

fn mandate_row(mandate: &SignedMandate, timestamp: &Timestamp) -> Result<Value, ApiError> {
    let p = &mandate.payload;
    Ok(json!({
        "mandate_id": mandate.mandate_id,
        "principal_key_id": p.principal,
        "agent_key_id": p.agent,
        "scope_json": json_of(&p.scope)?,
        "limits_json": json_of(&p.limits)?,
        "confirm_above": json_of(&p.confirm)?,
        "valid_from": p.valid_from.trunc_micros(),
        "valid_until": p.valid_until.trunc_micros(),
        "signature": mandate.signature,
        "payload_json": json_of(mandate)?,
        "created_at": timestamp.trunc_micros(),
    }))
}

fn commitment_row(
    id: &str,
    c: &CommitmentPayload,
    leaf: i64,
    timestamp: &Timestamp,
) -> Result<Value, ApiError> {
    Ok(json!({
        "commitment_id": id,
        "version": c.version,
        "kind": c.kind,
        "terms_hash": c.terms_hash,
        "evidence_root": c.evidence_root,
        "storage_mode": c.storage_mode,
        "parties_json": json_of(&c.parties)?,
        "quorum": c.quorum,
        "prev_id": c.prev,
        "valid_until": c.valid_until.map(Timestamp::trunc_micros),
        "meta_json": c.meta,
        "payload_json": json_of(c)?,
        "created_leaf_index": leaf,
        "created_at": timestamp.trunc_micros(),
    }))
}

async fn anchor_peer(db: &mut PgConnection, entry: &LogEntryPayload) -> Result<(), ApiError> {
    let LogEntryPayload::PeerCheckpointAnchored {
        peer_notary_id,
        peer_tree_size,
        peer_root_hash,
        cosignature,
        timestamp,
        ..
    } = entry
    else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO federation_cosignatures (peer_notary_id, tree_size, root_hash, cosignature, created_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (peer_notary_id, tree_size) DO NOTHING",
    )
    .bind(peer_notary_id)
    .bind(*peer_tree_size as i64)
    .bind(peer_root_hash)
    .bind(cosignature)
    .bind(timestamp)
    .execute(&mut *db)
    .await?;
    sqlx::query(
        "UPDATE federation_peers SET last_tree_size = $1, last_root_hash = $2
         WHERE notary_id = $3 AND last_tree_size < $1",
    )
    .bind(*peer_tree_size as i64)
    .bind(peer_root_hash)
    .bind(peer_notary_id)
    .execute(&mut *db)
    .await?;
    Ok(())
}

/// Queue webhook deliveries for what changed.
pub async fn queue_webhooks(
    db: &mut PgConnection,
    changes: &[CommitmentEvent],
    notary_id: &str,
) -> Result<(), ApiError> {
    if changes.is_empty() {
        return Ok(());
    }
    let payloads: Vec<Value> = changes
        .iter()
        .map(|change| {
            let mut payload = change.to_json();
            payload["notary_id"] = json!(notary_id);
            payload
        })
        .collect();
    sqlx::query(
        "INSERT INTO webhook_deliveries (webhook_id, url, payload_json)
         SELECT w.id, w.url, c.payload FROM UNNEST($1::jsonb[]) WITH ORDINALITY c(payload, n)
         JOIN webhooks w ON w.commitment_id = c.payload->>'commitment_id' ORDER BY c.n",
    )
    .bind(payloads)
    .execute(db)
    .await?;
    Ok(())
}

/// A signature that activates its commitment is reported once, as the activation.
pub fn merge_changes(changes: &mut Vec<CommitmentEvent>) {
    let activated: HashSet<String> = changes
        .iter()
        .filter(|e| e.event_type == "activated")
        .map(|e| e.commitment_id.clone())
        .collect();
    changes.retain(|e| e.event_type != "signed" || !activated.contains(&e.commitment_id));
}

pub async fn insert_checkpoint(db: &mut PgConnection, cp: &Checkpoint) -> Result<(), ApiError> {
    sqlx::query(
        "INSERT INTO checkpoints (tree_size, notary_id, root_hash, timestamp, notary_key_id, signature)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (tree_size) DO NOTHING",
    )
    .bind(cp.payload.tree_size as i64)
    .bind(&cp.payload.notary_id)
    .bind(&cp.payload.root_hash)
    .bind(cp.payload.timestamp)
    .bind(&cp.payload.notary_key_id)
    .bind(&cp.signature)
    .execute(db)
    .await?;
    Ok(())
}

fn from_name<T: serde::de::DeserializeOwned>(name: &str) -> Result<T, ApiError> {
    serde_json::from_value(json!(name)).map_err(|e| ApiError::internal(e.to_string()))
}

/// Move the projection from `before` to `after` entries. Fails if someone else moved it.
pub async fn advance(db: &mut PgConnection, before: u64, after: u64) -> Result<(), ApiError> {
    let moved =
        sqlx::query("UPDATE projection_state SET leaf_count = $1 WHERE id = 1 AND leaf_count = $2")
            .bind(after as i64)
            .bind(before as i64)
            .execute(db)
            .await?
            .rows_affected();
    if moved != 1 {
        return Err(ApiError::internal(
            "the database was changed by another writer: only one notary-server may use it",
        ));
    }
    Ok(())
}

fn parse(raw: &[u8]) -> Result<LogEntryPayload, ApiError> {
    serde_json::from_slice(raw)
        .map_err(|e| ApiError::internal(format!("unreadable log entry: {e}")))
}

fn root_hex(root: [u8; 32]) -> String {
    format!("sha256:{}", hex::encode(root))
}

/// Bring a projection that is behind the log up to date (a crash between the log write and the
/// database commit). Returns what changed.
pub async fn catch_up(
    pool: &PgPool,
    log: &LogReader,
    tree: &std::sync::RwLock<MerkleTree>,
    signer: &dyn NotarySigner,
) -> Result<Vec<CommitmentEvent>, ApiError> {
    let mut changed = Vec::new();
    loop {
        let done: i64 = sqlx::query_scalar("SELECT leaf_count FROM projection_state WHERE id = 1")
            .fetch_one(pool)
            .await?;
        let done = done as u64;
        if done >= log.len() {
            return Ok(changed);
        }
        let rows = log.read_limited(done, done + CHUNK_ENTRIES, CHUNK_BYTES)?;
        let after = done + rows.len() as u64;
        let entries = rows
            .iter()
            .map(|(_, raw)| parse(raw))
            .collect::<Result<Vec<_>, _>>()?;
        let root = root_hex(tree.read().unwrap().root_at(after)?);
        let checkpoint = signer.sign_checkpoint(after, root).await?;
        let mut tx = pool.begin().await?;
        let mut events = project(&mut tx, done, &entries).await?;
        merge_changes(&mut events);
        queue_webhooks(&mut tx, &events, signer.notary_id()).await?;
        insert_checkpoint(&mut tx, &checkpoint).await?;
        advance(&mut tx, done, after).await?;
        tx.commit().await?;
        tracing::warn!(
            from = done,
            to = after,
            "caught the database up with the log"
        );
        changed.extend(events);
    }
}

/// Rebuild the projection tables from the log, in one transaction: a failure leaves the
/// database as it was. Checkpoints that agree with the log are kept, since witness
/// cosignatures and timestamp anchors exist nowhere else.
pub async fn rebuild_db_from_log(
    pool: &PgPool,
    log: &LogReader,
    signer: &dyn NotarySigner,
) -> Result<(u64, String), ApiError> {
    let mut tx = pool.begin().await?;
    sqlx::query("TRUNCATE TABLE signatures, events, commitments, mandates, keys")
        .execute(&mut *tx)
        .await?;

    let len = log.len();
    let mut tree = MerkleTree::new();
    let mut reported = std::time::Instant::now();
    while tree.len() < len {
        let from = tree.len();
        // Minutes on a large log, and the server does not listen meanwhile.
        if reported.elapsed().as_secs() >= 10 {
            tracing::info!(
                done = from,
                total = len,
                "rebuilding the database from the log"
            );
            reported = std::time::Instant::now();
        }
        let mut entries = Vec::new();
        for (index, raw) in log.read_limited(from, from + CHUNK_ENTRIES, CHUNK_BYTES)? {
            tree.push_leaf(&raw);
            entries.push(parse(&raw).map_err(|mut e| {
                e.message = format!("log entry {index}: {}", e.message);
                e
            })?);
        }
        project(&mut tx, from, &entries).await?;
    }

    let known: Vec<(i64, String)> = sqlx::query_as("SELECT tree_size, root_hash FROM checkpoints")
        .fetch_all(&mut *tx)
        .await?;
    let foreign: Vec<i64> = known
        .into_iter()
        .filter(|(size, root)| {
            !tree
                .root_at(*size as u64)
                .is_ok_and(|r| root_hex(r) == *root)
        })
        .map(|(size, _)| size)
        .collect();
    sqlx::query("DELETE FROM checkpoints WHERE tree_size = ANY($1)")
        .bind(foreign)
        .execute(&mut *tx)
        .await?;

    let root_hash = root_hex(tree.root());
    let checkpoint = signer.sign_checkpoint(len, root_hash.clone()).await?;
    insert_checkpoint(&mut tx, &checkpoint).await?;
    sqlx::query("UPDATE projection_state SET version = $1, leaf_count = $2 WHERE id = 1")
        .bind(PROJECTION_VERSION)
        .bind(len as i64)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((len, root_hash))
}
