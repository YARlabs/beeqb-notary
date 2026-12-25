//! What a request about a commitment may change.

use std::time::Duration;

use notary_core::Timestamp;
use notary_core::keys::{verify_commitment_signature, verify_event_signature};
use notary_core::types::{
    CommitmentKind, CommitmentPayload, EventType, LogEntryPayload, PROTOCOL_VERSION, SignedBy,
    SignedMandate,
};
use serde_json::{Value, json};
use sqlx::PgConnection;

use super::keys::require_signing_key;
use super::{Answer, Decision, SignatureRequest};
use crate::access::{agent_mandates, is_agent_key, key_state};
use crate::error::ApiError;
use crate::policy::{MandateDecision, evaluate_mandate, validate_commitment};
use crate::receipts::load_commitment;

pub(super) async fn create_commitment(
    db: &mut PgConnection,
    commitment: CommitmentPayload,
    request: SignatureRequest,
    idempotency_key: Option<String>,
    request_hash: String,
) -> Result<Decision, ApiError> {
    let actor = request.actor_key_id.clone();
    // Two parties may pick the same key; it only means something for the one who sent it.
    let idempotency_key = idempotency_key.map(|k| format!("{actor}|{k}"));
    if let Some(key) = &idempotency_key {
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT request_hash FROM idempotency_keys WHERE key = $1 AND expires_at > NOW()",
        )
        .bind(key)
        .fetch_optional(&mut *db)
        .await?;
        // The same request again gets its receipt below, by commitment ID.
        if stored.is_some_and(|hash| hash != request_hash) {
            return Err(ApiError::conflict(
                "commitment_conflict",
                "Idempotency-Key reused with different request body",
            ));
        }
    }

    let cid = commitment.commitment_id()?;
    if !commitment.parties.iter().any(|p| p.key_id == actor) {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Creator key is not listed in commitment parties",
        ));
    }
    verify_commitment_signature(
        &actor,
        &cid,
        &commitment.terms_hash,
        &commitment.parties_hash()?,
        &request.signature,
    )?;

    let now = Timestamp::now();
    let status: Option<String> =
        sqlx::query_scalar("SELECT status FROM commitments WHERE commitment_id = $1")
            .bind(&cid)
            .fetch_optional(&mut *db)
            .await?;
    if let Some(status) = status {
        // The ID is a hash of the content, so this is the same commitment sent again. An
        // agent that still waits for its principal has to be told so again.
        let waiting = status == "pending"
            && request.signed_by == SignedBy::Agent
            && !signed_parties(db, &cid).await?.contains(&actor);
        if waiting {
            authorize_agent(db, &request, &commitment, now).await?;
        }
        return Ok(Decision::latest_receipt(cid));
    }

    validate_commitment(&commitment, now)?;
    require_signing_key(db, &actor).await?;
    check_amendment(db, &commitment).await?;

    let created = LogEntryPayload::CommitmentCreated {
        version: PROTOCOL_VERSION,
        commitment_id: cid.clone(),
        parties_hash: commitment.parties_hash()?,
        commitment: commitment.clone(),
        timestamp: now,
    };
    let principal = match authorize(db, &request, &commitment, now).await {
        Ok(principal) => principal,
        Err(e) if e.code == "needs_human" => {
            // Recorded as pending, so the principal finds it and can sign it.
            return Ok(Decision {
                entries: vec![created],
                answer: Answer::Refusal(e),
            });
        }
        Err(e) => return Err(e),
    };
    let signature = LogEntryPayload::SignatureAdded {
        version: PROTOCOL_VERSION,
        commitment_id: cid.clone(),
        party_key_id: actor.clone(),
        signed_by: request.signed_by,
        mandate_id: request.mandate_id,
        principal,
        signature: request.signature,
        timestamp: now,
    };
    let mut entries = vec![created, signature];
    if commitment.missing_signatures(&[&actor]).is_empty() {
        entries.extend(activation(&commitment, &cid, now));
    }
    if let Some(key) = idempotency_key {
        sqlx::query(
            "INSERT INTO idempotency_keys (key, request_hash, status_code, response_json, expires_at)
             VALUES ($1, $2, 201, $3, $4) ON CONFLICT (key) DO UPDATE SET
               request_hash = EXCLUDED.request_hash, response_json = EXCLUDED.response_json, expires_at = EXCLUDED.expires_at",
        )
        .bind(key)
        .bind(request_hash)
        .bind(json!({ "commitment_id": cid }))
        .bind(now + Duration::from_hours(24))
        .execute(&mut *db)
        .await?;
    }
    Ok(Decision::receipt(cid, entries))
}

pub(super) async fn add_signature(
    db: &mut PgConnection,
    commitment_id: String,
    request: SignatureRequest,
) -> Result<Decision, ApiError> {
    let actor = request.actor_key_id.clone();
    let (commitment, status) = load_commitment(&mut *db, &commitment_id).await?;
    let now = Timestamp::now();
    require_signing_key(db, &actor).await?;
    verify_commitment_signature(
        &actor,
        &commitment_id,
        &commitment.terms_hash,
        &commitment.parties_hash()?,
        &request.signature,
    )?;

    let signed = signed_parties(db, &commitment_id).await?;
    let is_party = commitment.parties.iter().any(|p| p.key_id == actor);
    // Who the signature is for: the signer, or an agent that waits for this principal.
    let on_behalf = if is_party && !signed.contains(&actor) {
        None
    } else {
        let mandate = agent_mandates(&mut *db, &actor, &commitment)
            .await?
            .into_iter()
            .find(|m| {
                !signed.contains(&m.payload.agent)
                    && m.payload.is_valid_at(now)
                    && request
                        .mandate_id
                        .as_ref()
                        .is_none_or(|id| *id == m.mandate_id)
            });
        match mandate {
            Some(m) => Some(m),
            None if is_party || signed_for_agent(db, &commitment_id, &actor).await? => {
                return Ok(Decision::latest_receipt(commitment_id));
            }
            None => {
                return Err(ApiError::forbidden(
                    "scope_denied",
                    "Signer is neither a party nor the principal of an agent that is a party",
                ));
            }
        }
    };

    let expired = commitment.valid_until.is_some_and(|t| t <= now) && status == "pending";
    if expired
        || !matches!(
            status.as_str(),
            "pending" | "active" | "disputed" | "fulfilled"
        )
    {
        return Err(ApiError::conflict(
            "invalid_state_transition",
            format!(
                "Cannot sign commitment in status '{}'",
                if expired { "expired" } else { &status }
            ),
        ));
    }
    if status == "pending" {
        check_amendment(db, &commitment).await?;
    }

    let (party, mandate_id, principal) = match on_behalf {
        Some(m) => {
            if request.signed_by == SignedBy::Agent {
                return Err(ApiError::forbidden(
                    "scope_denied",
                    "A principal confirms with signed_by = human",
                ));
            }
            (m.payload.agent, Some(m.mandate_id), Some(actor))
        }
        None => {
            let principal = authorize(db, &request, &commitment, now).await?;
            (actor, request.mandate_id, principal)
        }
    };
    let mut entries = vec![LogEntryPayload::SignatureAdded {
        version: PROTOCOL_VERSION,
        commitment_id: commitment_id.clone(),
        party_key_id: party.clone(),
        signed_by: request.signed_by,
        mandate_id,
        principal,
        signature: request.signature,
        timestamp: now,
    }];
    // Only a pending commitment comes into force; a late optional signature changes nothing
    // about one that is disputed or fulfilled.
    let mut signed = signed;
    signed.push(party);
    if status == "pending" && commitment.missing_signatures(&signed).is_empty() {
        entries.extend(activation(&commitment, &commitment_id, now));
    }
    Ok(Decision::receipt(commitment_id, entries))
}

pub(super) async fn signed_parties(
    db: &mut PgConnection,
    commitment_id: &str,
) -> Result<Vec<String>, ApiError> {
    Ok(
        sqlx::query_scalar("SELECT party_key_id FROM signatures WHERE commitment_id = $1")
            .bind(commitment_id)
            .fetch_all(&mut *db)
            .await?,
    )
}

async fn signed_for_agent(
    db: &mut PgConnection,
    commitment_id: &str,
    principal: &str,
) -> Result<bool, ApiError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM signatures WHERE commitment_id = $1 AND principal_key_id = $2)",
    )
    .bind(commitment_id)
    .bind(principal)
    .fetch_one(&mut *db)
    .await?)
}

/// Whether the actor may sign for itself. Returns the principal an agent signs for.
async fn authorize(
    db: &mut PgConnection,
    request: &SignatureRequest,
    commitment: &CommitmentPayload,
    now: Timestamp,
) -> Result<Option<String>, ApiError> {
    if request.signed_by == SignedBy::Agent {
        return authorize_agent(db, request, commitment, now)
            .await
            .map(Some);
    }
    // The limits of a mandate would mean nothing if its agent could sign as a human.
    if is_agent_key(&mut *db, &request.actor_key_id).await? {
        return Err(ApiError::forbidden(
            "agent_key",
            "This key accepted a mandate: it signs only with signed_by = agent and mandate_id",
        ));
    }
    Ok(None)
}

async fn authorize_agent(
    db: &mut PgConnection,
    request: &SignatureRequest,
    commitment: &CommitmentPayload,
    now: Timestamp,
) -> Result<String, ApiError> {
    let mandate_id = request.mandate_id.as_deref().ok_or_else(|| {
        ApiError::forbidden("scope_denied", "Agent signature requires mandate_id")
    })?;
    let row: Option<(Value, Option<Timestamp>)> =
        sqlx::query_as("SELECT payload_json, revoked_at FROM mandates WHERE mandate_id = $1")
            .bind(mandate_id)
            .fetch_optional(&mut *db)
            .await?;
    let (payload, revoked_at) = row.ok_or_else(|| {
        ApiError::forbidden("scope_denied", format!("Mandate {mandate_id} not found"))
    })?;
    let mandate: SignedMandate =
        serde_json::from_value(payload).map_err(|e| ApiError::internal(e.to_string()))?;
    if mandate.payload.agent != request.actor_key_id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Mandate agent does not match signing key",
        ));
    }
    match evaluate_mandate(
        &mandate,
        revoked_at,
        commitment,
        request.amount.as_ref(),
        now,
    )? {
        MandateDecision::Allowed => Ok(mandate.payload.principal),
        MandateDecision::NeedsHuman(why) => Err(ApiError::needs_human(
            why,
            json!({
                "commitment_id": commitment.commitment_id()?,
                "mandate_id": mandate_id,
                "principal": mandate.payload.principal,
                "status": "pending"
            }),
        )),
    }
}

/// An amendment (`prev` set) may be created or signed only while the commitment it amends is
/// in force (`active`), and only with every party bound by that commitment among its own
/// required signers: nobody amends an agreement without the other side.
async fn check_amendment(
    db: &mut PgConnection,
    commitment: &CommitmentPayload,
) -> Result<(), ApiError> {
    let Some(prev) = commitment.prev.as_deref() else {
        return Ok(());
    };
    let (base, base_status) = load_commitment(&mut *db, prev).await.map_err(|e| {
        if e.code == "commitment_not_found" {
            ApiError::bad_request(
                "prev_not_found",
                format!("prev {prev} is not a commitment of this notary"),
            )
        } else {
            e
        }
    })?;
    if base_status != "active" {
        let mut err = ApiError::conflict(
            "prev_not_active",
            format!("prev {prev} is '{base_status}': only a commitment in force can be amended"),
        );
        if base_status == "amended" {
            let head: Option<String> = sqlx::query_scalar(
                "SELECT payload_hash FROM events WHERE commitment_id = $1 AND event_type = 'amended' ORDER BY leaf_index DESC LIMIT 1",
            )
            .bind(prev)
            .fetch_optional(&mut *db)
            .await?
            .flatten();
            err = err.with_details(json!({ "amended_by": head }));
        }
        return Err(err);
    }
    let any_required = base.parties.iter().any(|p| p.must_sign);
    let missing: Vec<&str> = base
        .parties
        .iter()
        .filter(|p| p.must_sign || !any_required)
        .map(|p| p.key_id.as_str())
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
    if commitment.kind == CommitmentKind::Multilateral && commitment.quorum.is_some() {
        return Err(ApiError::bad_request(
            "amendment_quorum",
            "An amendment needs every bound party, not a quorum",
        ));
    }
    Ok(())
}

pub(super) async fn record_event(
    db: &mut PgConnection,
    commitment_id: String,
    actor_key_id: String,
    event_type: EventType,
    payload_hash: Option<String>,
    signature: String,
) -> Result<Decision, ApiError> {
    let (commitment, status) = load_commitment(&mut *db, &commitment_id).await?;
    if !commitment.parties.iter().any(|p| p.key_id == actor_key_id) {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Actor is not a party to this commitment",
        ));
    }
    let key = key_state(&mut *db, &actor_key_id).await?.ok_or_else(|| {
        ApiError::unauthorized(
            "unknown_key",
            format!("Key {actor_key_id} is not registered"),
        )
    })?;
    key.require_not_revoked(&actor_key_id)?;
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

    let allowed = match (status.as_str(), event_type) {
        ("pending", EventType::Withdraw)
        | ("active", EventType::Fulfilled | EventType::Disputed | EventType::Revoke)
        | ("disputed", EventType::Settled | EventType::Revoke) => true,
        // "Fulfilled" marked by one side does not silence the other: a party that did not
        // mark it may still dispute.
        ("fulfilled", EventType::Disputed) => {
            let marked_it: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM events WHERE commitment_id = $1 AND event_type = 'fulfilled' AND actor_key_id = $2)",
            )
            .bind(&commitment_id)
            .bind(&actor_key_id)
            .fetch_one(&mut *db)
            .await?;
            !marked_it
        }
        _ => false,
    };
    if !allowed {
        return Err(ApiError::conflict(
            "invalid_state_transition",
            format!(
                "Cannot record '{}' on commitment in status '{status}'",
                event_type.as_str()
            ),
        ));
    }
    let entry = LogEntryPayload::EventRecorded {
        version: PROTOCOL_VERSION,
        commitment_id: commitment_id.clone(),
        event_type,
        actor_key_id,
        payload_hash,
        signature,
        timestamp: Timestamp::now(),
    };
    Ok(Decision::receipt(commitment_id, vec![entry]))
}

/// The commitment comes into force and, if it is an amendment, replaces the previous one.
pub(super) fn activation(
    commitment: &CommitmentPayload,
    commitment_id: &str,
    now: Timestamp,
) -> Vec<LogEntryPayload> {
    let mut entries = vec![LogEntryPayload::CommitmentActivated {
        version: PROTOCOL_VERSION,
        commitment_id: commitment_id.to_string(),
        timestamp: now,
    }];
    if let Some(prev) = &commitment.prev {
        entries.push(LogEntryPayload::CommitmentAmended {
            version: PROTOCOL_VERSION,
            commitment_id: prev.clone(),
            amended_by: commitment_id.to_string(),
            timestamp: now,
        });
    }
    entries
}
