use notary_core::Timestamp;
use notary_core::mandate::AmountCheck;
use notary_core::types::{
    CommitmentPayload, CommitmentStatus, EventType, MoneyAmount, SignedMandate,
};
use serde_json::json;

use crate::error::ApiError;

/// Result of evaluating an agent's mandate against a commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MandateDecision {
    Allowed,
    /// The principal has to sign; the text says why.
    NeedsHuman(&'static str),
}

/// The amount a signature is about. It is the one inside the commitment (`meta.amount`): an
/// amount given only next to the signature is covered by nobody's signature, so it is refused.
pub fn bound_amount(
    commitment: &CommitmentPayload,
    requested: Option<&MoneyAmount>,
) -> Result<Option<MoneyAmount>, ApiError> {
    let declared = commitment.declared_amount()?;
    match (requested, &declared) {
        (Some(_), None) => Err(ApiError::bad_request(
            "amount_not_in_commitment",
            "The amount must be part of the signed commitment: set commitment.meta.amount = {\"currency\", \"value\"}",
        )),
        (Some(r), Some(d)) if r != d => Err(ApiError::bad_request(
            "amount_mismatch",
            format!(
                "The amount {} {} differs from commitment.meta.amount ({} {})",
                r.value, r.currency, d.value, d.currency
            ),
        )),
        _ => Ok(declared),
    }
}

pub fn evaluate_mandate(
    mandate: &SignedMandate,
    revoked_at: Option<Timestamp>,
    commitment: &CommitmentPayload,
    amount: Option<&MoneyAmount>,
    now: Timestamp,
) -> Result<MandateDecision, ApiError> {
    let id = &mandate.mandate_id;
    if revoked_at.is_some() {
        return Err(ApiError::forbidden(
            "mandate_revoked",
            format!("Mandate {id} has been revoked"),
        ));
    }
    if !mandate.payload.is_valid_at(now) {
        return Err(ApiError::forbidden(
            "mandate_expired",
            format!("Mandate {id} is outside its validity window"),
        ));
    }
    mandate.verify_principal()?;
    if mandate.verify_acceptance().is_err() {
        return Err(ApiError::forbidden(
            "mandate_not_accepted",
            format!("Mandate {id} was not accepted by its agent (POST /v1/mandates/{id}/accept)"),
        ));
    }
    mandate.payload.check_scope(commitment)?;

    let amount = bound_amount(commitment, amount)?;
    match mandate.payload.check_amount(amount.as_ref()) {
        AmountCheck::Allowed => Ok(MandateDecision::Allowed),
        AmountCheck::NeedsHuman => Ok(MandateDecision::NeedsHuman(
            "Amount exceeds confirm.above limit; principal signature required",
        )),
        AmountCheck::Undeclared => Ok(MandateDecision::NeedsHuman(
            "The mandate has money limits but the commitment declares no meta.amount; principal signature required",
        )),
        AmountCheck::Exceeded(msg) => Err(ApiError::mandate_exceeded(
            msg,
            json!({ "commitment_id": commitment.commitment_id()?, "mandate_id": id }),
        )),
    }
}

/// Structural checks of a new commitment, before it is written to the log for good.
pub fn validate_commitment(c: &CommitmentPayload, now: Timestamp) -> Result<(), ApiError> {
    use notary_core::jcs::parse_sha256_prefixed;
    use notary_core::keys::ed25519_pubkey_from_key_id;
    use notary_core::types::{CommitmentKind, PROTOCOL_VERSION};

    const MAX_PARTIES: usize = 100;
    const MAX_META_BYTES: usize = 64 * 1024;
    let bad = |m: String| Err(ApiError::bad_request("invalid_commitment", m));

    if c.version != PROTOCOL_VERSION {
        return bad(format!("unsupported version {}", c.version));
    }
    parse_sha256_prefixed(&c.terms_hash)?;
    if let Some(root) = &c.evidence_root {
        parse_sha256_prefixed(root)?;
    }
    if c.parties.is_empty() || c.parties.len() > MAX_PARTIES {
        return bad(format!("a commitment has 1 to {MAX_PARTIES} parties"));
    }
    for (i, p) in c.parties.iter().enumerate() {
        ed25519_pubkey_from_key_id(&p.key_id)?;
        if c.parties[..i].iter().any(|q| q.key_id == p.key_id) {
            return bad(format!("party {} is listed twice", p.key_id));
        }
    }
    if let Some(q) = c.quorum {
        if c.kind != CommitmentKind::Multilateral {
            return bad("quorum applies to multilateral commitments only".into());
        }
        if q == 0 || q as usize > c.parties.len() {
            return bad(format!(
                "quorum must be between 1 and the number of parties ({})",
                c.parties.len()
            ));
        }
    }
    if c.valid_until.is_some_and(|t| t <= now) {
        return bad("valid_until is in the past".into());
    }
    if let Some(meta) = &c.meta
        && meta.to_string().len() > MAX_META_BYTES
    {
        return bad(format!("meta is larger than {MAX_META_BYTES} bytes"));
    }
    c.declared_amount()?;
    Ok(())
}

/// Derive the authoritative `CommitmentStatus` from its signatures and lifecycle events.
pub fn derive_status(
    commitment: &CommitmentPayload,
    signed_party_keys: &[String],
    events: &[(EventType, String)],
    now: Timestamp,
) -> CommitmentStatus {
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
            EventType::Revoke => revoke_actors.push(actor),
        }
    }

    // Everyone bound by the commitment has to revoke it.
    let any_required = commitment.parties.iter().any(|p| p.must_sign);
    let all_revoked = commitment
        .parties
        .iter()
        .filter(|p| p.must_sign || !any_required)
        .all(|p| revoke_actors.contains(&p.key_id.as_str()));
    if all_revoked && !revoke_actors.is_empty() {
        return CommitmentStatus::Revoked;
    }

    let fully_signed = commitment.missing_signatures(signed_party_keys).is_empty();
    if is_withdrawn && !fully_signed {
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
    if commitment.valid_until.is_some_and(|t| now > t) {
        return CommitmentStatus::Expired;
    }
    if fully_signed {
        CommitmentStatus::Active
    } else {
        CommitmentStatus::Pending
    }
}

/// The wire and database name of a status.
pub fn status_str(status: CommitmentStatus) -> &'static str {
    match status {
        CommitmentStatus::Pending => "pending",
        CommitmentStatus::Active => "active",
        CommitmentStatus::Fulfilled => "fulfilled",
        CommitmentStatus::Disputed => "disputed",
        CommitmentStatus::Amended => "amended",
        CommitmentStatus::Revoked => "revoked",
        CommitmentStatus::Withdrawn => "withdrawn",
        CommitmentStatus::Expired => "expired",
    }
}
