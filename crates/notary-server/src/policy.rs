use chrono::{DateTime, Utc};
use notary_core::keys::verify_mandate_signature;
use notary_core::types::{
    CommitmentKind, CommitmentPayload, CommitmentStatus, CounterpartyPolicy, EventType,
    MandatePayload, MoneyAmount,
};
use serde_json::json;

use crate::error::ApiError;

/// Result of evaluating an agent's mandate against a commitment and optional amount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MandateDecision {
    Allowed,
    NeedsHuman,
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_mandate(
    mandate_id: &str,
    payload: &MandatePayload,
    mandate_signature: &str,
    revoked_at: Option<DateTime<Utc>>,
    commitment: &CommitmentPayload,
    commitment_id: &str,
    amount: Option<&MoneyAmount>,
    now: DateTime<Utc>,
) -> Result<MandateDecision, ApiError> {
    if revoked_at.is_some() {
        return Err(ApiError::forbidden(
            "mandate_revoked",
            format!("Mandate {mandate_id} has been revoked"),
        ));
    }
    if now < payload.valid_from || now > payload.valid_until {
        return Err(ApiError::forbidden(
            "mandate_expired",
            format!("Mandate {mandate_id} is outside its validity window"),
        ));
    }

    verify_mandate_signature(&payload.principal, mandate_id, mandate_signature)?;

    if !payload.scope.kinds.contains(&commitment.kind) {
        return Err(ApiError::forbidden(
            "scope_denied",
            format!(
                "Commitment kind {:?} is not in mandate scope",
                commitment.kind
            ),
        ));
    }

    if let Some(ref allowed_schemas) = payload.scope.schemas {
        let req_schema = commitment
            .meta
            .as_ref()
            .and_then(|m| m.get("schema"))
            .and_then(|s| s.as_str());
        match req_schema {
            Some(s) if allowed_schemas.iter().any(|a| a == s) => {}
            _ => {
                return Err(ApiError::forbidden(
                    "scope_denied",
                    "Commitment meta.schema is not permitted by mandate scope",
                ));
            }
        }
    }

    if let Some(CounterpartyPolicy::List(ref allowed)) = payload.limits.counterparties {
        for p in &commitment.parties {
            if p.key_id != payload.agent
                && p.key_id != payload.principal
                && !allowed.iter().any(|a| a == &p.key_id)
            {
                return Err(ApiError::forbidden(
                    "scope_denied",
                    format!("Counterparty {} is not allowed by mandate", p.key_id),
                ));
            }
        }
    }

    if let Some(amt) = amount {
        if let Some(ref max_amt) = payload.limits.max_amount {
            if amt.currency != max_amt.currency {
                return Err(ApiError::mandate_exceeded(
                    format!(
                        "Currency {} does not match mandate limit currency {}",
                        amt.currency, max_amt.currency
                    ),
                    json!({ "commitment_id": commitment_id, "mandate_id": mandate_id }),
                ));
            }
            if amt.value > max_amt.value {
                return Err(ApiError::mandate_exceeded(
                    format!(
                        "Amount {} {} exceeds mandate max_amount ({} {})",
                        amt.value, amt.currency, max_amt.value, max_amt.currency
                    ),
                    json!({ "commitment_id": commitment_id, "mandate_id": mandate_id }),
                ));
            }
        }

        // A threshold in another currency cannot be compared: the principal decides.
        if let Some(ref above) = payload.confirm.above
            && (amt.currency != above.currency || amt.value > above.value)
        {
            return Ok(MandateDecision::NeedsHuman);
        }
    } else if payload.limits.max_amount.is_some() || payload.confirm.above.is_some() {
        // The mandate has money limits but the agent declared no amount: the limits cannot be
        // checked, so the commitment waits for the principal instead of passing silently.
        return Ok(MandateDecision::NeedsHuman);
    }

    Ok(MandateDecision::Allowed)
}

/// Derive the authoritative `CommitmentStatus` from its signatures and lifecycle events.
pub fn derive_status(
    commitment: &CommitmentPayload,
    signed_party_keys: &[String],
    events: &[(EventType, String)],
    now: DateTime<Utc>,
) -> CommitmentStatus {
    // Check terminal/override events in order
    let mut is_disputed = false;
    let mut is_fulfilled = false;
    let mut is_amended = false;
    let mut is_withdrawn = false;
    let mut revoke_actors: Vec<&str> = Vec::new();

    for (ev, actor) in events {
        match ev {
            EventType::Withdraw => is_withdrawn = true,
            EventType::Amended => is_amended = true,
            EventType::Disputed => {
                is_disputed = true;
                is_fulfilled = false;
            }
            EventType::Settled | EventType::Fulfilled => {
                is_fulfilled = true;
                is_disputed = false;
            }
            EventType::Revoke => {
                if !revoke_actors.contains(&actor.as_str()) {
                    revoke_actors.push(actor.as_str());
                }
            }
        }
    }

    let required_parties: Vec<&str> = commitment
        .parties
        .iter()
        .filter(|p| p.must_sign)
        .map(|p| p.key_id.as_str())
        .collect();

    let all_required_revoked = if required_parties.is_empty() {
        commitment
            .parties
            .iter()
            .all(|p| revoke_actors.contains(&p.key_id.as_str()))
    } else {
        required_parties.iter().all(|k| revoke_actors.contains(k))
    };

    if all_required_revoked && !revoke_actors.is_empty() {
        return CommitmentStatus::Revoked;
    }

    // Check quorum / activation
    let has_quorum = match (commitment.kind, commitment.quorum) {
        (CommitmentKind::Multilateral, Some(q)) => signed_party_keys.len() >= q as usize,
        _ => {
            if required_parties.is_empty() {
                !signed_party_keys.is_empty()
            } else {
                required_parties
                    .iter()
                    .all(|req| signed_party_keys.iter().any(|s| s == req))
            }
        }
    };

    if is_withdrawn && !has_quorum {
        return CommitmentStatus::Withdrawn;
    }
    if is_amended {
        return CommitmentStatus::Amended;
    }
    if is_fulfilled {
        return CommitmentStatus::Fulfilled;
    }
    if is_disputed {
        return CommitmentStatus::Disputed;
    }

    if let Some(vu) = commitment.valid_until
        && now > vu
    {
        return CommitmentStatus::Expired;
    }

    if has_quorum {
        CommitmentStatus::Active
    } else {
        CommitmentStatus::Pending
    }
}
