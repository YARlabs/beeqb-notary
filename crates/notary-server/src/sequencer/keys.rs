//! What a request about keys and mandates may change.

use notary_core::Timestamp;
use notary_core::keys::{
    ed25519_pubkey_from_key_id, verify_key_revocation, verify_key_rotation,
    verify_key_rotation_acceptance, verify_mandate_acceptance, verify_mandate_revocation,
};
use notary_core::types::{IdentityLevel, LogEntryPayload, PROTOCOL_VERSION, SignedMandate};
use serde_json::json;
use sqlx::PgConnection;

use super::Decision;
use crate::access::{is_agent_key, key_state};
use crate::error::ApiError;

pub(super) async fn register_key(
    db: &mut PgConnection,
    key_id: String,
    pubkey: String,
    enc_pubkey: Option<String>,
) -> Result<Decision, ApiError> {
    ed25519_pubkey_from_key_id(&key_id)?;
    if key_id != pubkey {
        return Err(ApiError::bad_request(
            "invalid_hash",
            "key_id must equal pubkey ('ed25519:...')",
        ));
    }
    if key_state(&mut *db, &key_id).await?.is_some() {
        return Ok(Decision::unchanged(
            json!({ "key_id": key_id, "status": "already_registered" }),
        ));
    }
    let entry = LogEntryPayload::KeyRegistered {
        version: PROTOCOL_VERSION,
        key_id: key_id.clone(),
        pubkey,
        enc_pubkey,
        identity_level: IdentityLevel::L0,
        attested_by: None,
        timestamp: Timestamp::now(),
    };
    Ok(Decision::write(
        entry,
        json!({ "key_id": key_id, "identity_level": "L0" }),
    ))
}

pub(super) async fn rotate_key(
    db: &mut PgConnection,
    old_key_id: String,
    new_key_id: String,
    new_pubkey: String,
    new_enc_pubkey: Option<String>,
    signature: String,
    new_key_signature: String,
) -> Result<Decision, ApiError> {
    ed25519_pubkey_from_key_id(&new_key_id)?;
    if new_key_id != new_pubkey || new_key_id == old_key_id {
        return Err(ApiError::bad_request(
            "invalid_hash",
            "new_key_id must equal new_pubkey and differ from the old key",
        ));
    }
    verify_key_rotation(&old_key_id, &new_key_id, &signature)?;
    verify_key_rotation_acceptance(&old_key_id, &new_key_id, &new_key_signature)?;
    require_signing_key(db, &old_key_id).await?;
    // Mandates name a key: moving an agent to a new key would leave them behind.
    if is_agent_key(&mut *db, &old_key_id).await? {
        return Err(ApiError::conflict(
            "agent_key",
            "An agent key is replaced by revoking it and issuing a mandate to the new key",
        ));
    }
    if key_state(&mut *db, &new_key_id).await?.is_some() {
        return Err(ApiError::conflict(
            "key_already_registered",
            "The new key is registered already",
        ));
    }
    let entry = LogEntryPayload::KeyRotated {
        version: PROTOCOL_VERSION,
        old_key_id: old_key_id.clone(),
        new_key_id: new_key_id.clone(),
        new_pubkey,
        new_enc_pubkey,
        signature,
        new_key_signature: Some(new_key_signature),
        timestamp: Timestamp::now(),
    };
    Ok(Decision::write(
        entry,
        json!({ "old_key_id": old_key_id, "new_key_id": new_key_id }),
    ))
}

pub(super) async fn revoke_key(
    db: &mut PgConnection,
    key_id: String,
    signature: String,
) -> Result<Decision, ApiError> {
    verify_key_revocation(&key_id, &signature)?;
    let state = key_state(&mut *db, &key_id)
        .await?
        .ok_or_else(|| unknown_key(&key_id))?;
    if let Some(at) = state.revoked_at {
        return Ok(Decision::unchanged(
            json!({ "key_id": key_id, "revoked_at": at, "status": "already_revoked" }),
        ));
    }
    let now = Timestamp::now();
    let entry = LogEntryPayload::KeyRevoked {
        version: PROTOCOL_VERSION,
        key_id: key_id.clone(),
        signature,
        timestamp: now,
    };
    Ok(Decision::write(
        entry,
        json!({ "key_id": key_id, "revoked_at": now }),
    ))
}

pub(super) async fn attest_key(
    db: &mut PgConnection,
    key_id: String,
    identity_level: IdentityLevel,
    attested_by: String,
    cert_fingerprint: String,
    provider_signature: String,
) -> Result<Decision, ApiError> {
    let state = key_state(&mut *db, &key_id)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown_key", format!("Key {key_id} not found")))?;
    if state.revoked_at.is_some() {
        return Err(ApiError::forbidden("key_revoked", "The key is revoked"));
    }
    let entry = LogEntryPayload::KeyAttested {
        version: PROTOCOL_VERSION,
        key_id: key_id.clone(),
        identity_level,
        attested_by: attested_by.clone(),
        cert_fingerprint,
        provider_signature,
        timestamp: Timestamp::now(),
    };
    Ok(Decision::write(
        entry,
        json!({
            "key_id": key_id,
            "identity_level": identity_level,
            "attested_by": attested_by
        }),
    ))
}

/// The key may take on new obligations: registered, not revoked and not rotated out. The
/// request was authenticated earlier; the key may have changed while it waited in the queue.
pub(super) async fn require_signing_key(
    db: &mut PgConnection,
    key_id: &str,
) -> Result<(), ApiError> {
    key_state(&mut *db, key_id)
        .await?
        .ok_or_else(|| unknown_key(key_id))?
        .require_current(key_id)
}

pub(super) async fn register_mandate(
    db: &mut PgConnection,
    mandate: SignedMandate,
) -> Result<Decision, ApiError> {
    if mandate.payload.mandate_id()? != mandate.mandate_id {
        return Err(ApiError::bad_request(
            "invalid_hash",
            format!(
                "mandate_id {} does not match canonical payload hash",
                mandate.mandate_id
            ),
        ));
    }
    mandate.verify_principal()?;
    mandate
        .payload
        .validate()
        .map_err(|e| ApiError::bad_request("invalid_mandate", e.to_string()))?;
    if mandate.agent_signature.is_some() {
        mandate.verify_acceptance()?;
    }
    let principal = &mandate.payload.principal;
    require_signing_key(db, principal).await?;

    let existing: Option<(Option<Timestamp>,)> =
        sqlx::query_as("SELECT accepted_at FROM mandates WHERE mandate_id = $1")
            .bind(&mandate.mandate_id)
            .fetch_optional(&mut *db)
            .await?;
    if let Some((accepted_at,)) = existing {
        if let (None, Some(signature)) = (accepted_at, &mandate.agent_signature) {
            return accept_mandate(
                db,
                mandate.mandate_id.clone(),
                mandate.payload.agent.clone(),
                signature.clone(),
            )
            .await;
        }
        return Ok(Decision::unchanged(json!({
            "mandate_id": mandate.mandate_id,
            "status": "already_registered",
            "accepted": accepted_at.is_some(),
        })));
    }
    if is_agent_key(&mut *db, principal).await? {
        return Err(ApiError::forbidden(
            "agent_key",
            "An agent key cannot issue mandates",
        ));
    }
    let accepted = mandate.agent_signature.is_some();
    if accepted {
        require_can_be_agent(db, &mandate.payload.agent).await?;
    }
    let mandate_id = mandate.mandate_id.clone();
    let entry = LogEntryPayload::MandateRegistered {
        version: PROTOCOL_VERSION,
        mandate,
        timestamp: Timestamp::now(),
    };
    Ok(Decision::write(
        entry,
        json!({
            "mandate_id": mandate_id,
            "accepted": accepted,
        }),
    ))
}

/// An agent key only ever acts for others, so a key that issued mandates cannot become one.
pub(super) async fn require_can_be_agent(
    db: &mut PgConnection,
    key_id: &str,
) -> Result<(), ApiError> {
    require_signing_key(db, key_id).await?;
    let is_principal: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mandates WHERE principal_key_id = $1 AND accepted_at IS NOT NULL)",
    )
    .bind(key_id)
    .fetch_one(&mut *db)
    .await?;
    if is_principal {
        return Err(ApiError::conflict(
            "principal_key",
            "This key is the principal of other agents; an agent needs a key of its own",
        ));
    }
    Ok(())
}

pub(super) async fn accept_mandate(
    db: &mut PgConnection,
    mandate_id: String,
    actor_key_id: String,
    signature: String,
) -> Result<Decision, ApiError> {
    type Row = (String, Option<Timestamp>, Option<Timestamp>);
    let row: Option<Row> = sqlx::query_as(
        "SELECT agent_key_id, accepted_at, revoked_at FROM mandates WHERE mandate_id = $1",
    )
    .bind(&mandate_id)
    .fetch_optional(&mut *db)
    .await?;
    let (agent, accepted_at, revoked_at) = row.ok_or_else(|| mandate_not_found(&mandate_id))?;
    if agent != actor_key_id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only the agent named by a mandate can accept it",
        ));
    }
    verify_mandate_acceptance(&agent, &mandate_id, &signature)?;
    if revoked_at.is_some() {
        return Err(ApiError::forbidden(
            "mandate_revoked",
            format!("Mandate {mandate_id} has been revoked"),
        ));
    }
    if let Some(at) = accepted_at {
        return Ok(Decision::unchanged(
            json!({ "mandate_id": mandate_id, "accepted_at": at }),
        ));
    }
    require_can_be_agent(db, &agent).await?;
    let now = Timestamp::now();
    let entry = LogEntryPayload::MandateAccepted {
        version: PROTOCOL_VERSION,
        mandate_id: mandate_id.clone(),
        agent,
        agent_signature: signature,
        timestamp: now,
    };
    Ok(Decision::write(
        entry,
        json!({ "mandate_id": mandate_id, "accepted_at": now }),
    ))
}

pub(super) async fn revoke_mandate(
    db: &mut PgConnection,
    mandate_id: String,
    actor_key_id: String,
    signature: String,
) -> Result<Decision, ApiError> {
    let row: Option<(String, Option<Timestamp>)> =
        sqlx::query_as("SELECT principal_key_id, revoked_at FROM mandates WHERE mandate_id = $1")
            .bind(&mandate_id)
            .fetch_optional(&mut *db)
            .await?;
    let (principal, revoked_at) = row.ok_or_else(|| mandate_not_found(&mandate_id))?;
    if principal != actor_key_id {
        return Err(ApiError::forbidden(
            "scope_denied",
            "Only the mandate principal can revoke a mandate",
        ));
    }
    verify_mandate_revocation(&principal, &mandate_id, &signature)?;
    if let Some(at) = revoked_at {
        return Ok(Decision::unchanged(
            json!({ "mandate_id": mandate_id, "revoked_at": at }),
        ));
    }
    let now = Timestamp::now();
    let entry = LogEntryPayload::MandateRevoked {
        version: PROTOCOL_VERSION,
        mandate_id: mandate_id.clone(),
        principal,
        signature,
        timestamp: now,
    };
    Ok(Decision::write(
        entry,
        json!({ "mandate_id": mandate_id, "revoked_at": now }),
    ))
}

fn unknown_key(key_id: &str) -> ApiError {
    ApiError::unauthorized("unknown_key", format!("Key {key_id} is not registered"))
}

fn mandate_not_found(id: &str) -> ApiError {
    ApiError::not_found("mandate_not_found", format!("Mandate {id} not found"))
}
