//! Mandate rules shared by the server (before it accepts a signature) and by the offline
//! verifier (when it checks a receipt), so both sides reach the same conclusion.

use crate::timestamp::Timestamp;

use crate::error::CoreError;
use crate::keys::{verify_mandate_acceptance, verify_mandate_signature};
use crate::types::{
    CommitmentPayload, CounterpartyPolicy, MandatePayload, MoneyAmount, SignedMandate,
};

/// What the money limits of a mandate say about an amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AmountCheck {
    /// Within the limits (or the mandate has none).
    Allowed,
    /// Above `confirm.above`: the principal has to sign.
    NeedsHuman,
    /// The mandate has limits but the commitment carries no amount to check them against.
    Undeclared,
    /// Above `limits.max_amount`, or in another currency.
    Exceeded(String),
}

impl SignedMandate {
    /// The mandate is what its principal signed: the ID matches the payload and the signature.
    pub fn verify_principal(&self) -> Result<(), CoreError> {
        if self.payload.mandate_id()? != self.mandate_id {
            return Err(CoreError::InvalidMandate(
                "mandate_id does not match mandate payload".into(),
            ));
        }
        verify_mandate_signature(&self.payload.principal, &self.mandate_id, &self.signature)
    }

    /// The agent agreed to act under this mandate.
    pub fn verify_acceptance(&self) -> Result<(), CoreError> {
        let signature = self.agent_signature.as_deref().ok_or_else(|| {
            CoreError::InvalidMandate(format!(
                "mandate {} was not accepted by its agent",
                self.mandate_id
            ))
        })?;
        verify_mandate_acceptance(&self.payload.agent, &self.mandate_id, signature)
    }
}

impl MandatePayload {
    /// Structural checks before a mandate is registered.
    pub fn validate(&self) -> Result<(), CoreError> {
        let bad = |m: &str| Err(CoreError::InvalidMandate(m.into()));
        if self.principal == self.agent {
            return bad("principal and agent must be different keys");
        }
        if self.valid_from >= self.valid_until {
            return bad("valid_from must be before valid_until");
        }
        if let Some(CounterpartyPolicy::Keyword(k)) = &self.limits.counterparties
            && k != "any"
        {
            return bad("limits.counterparties must be \"any\" or a list of key IDs");
        }
        let limits = [&self.limits.max_amount, &self.confirm.above];
        if limits
            .into_iter()
            .flatten()
            .any(|a| a.currency.is_empty() || a.value.is_sign_negative())
        {
            return bad("money limits need a currency and a value that is not negative");
        }
        Ok(())
    }

    pub fn is_valid_at(&self, at: Timestamp) -> bool {
        self.valid_from <= at && at <= self.valid_until
    }

    /// Kind, `meta.schema` and counterparties of the commitment are within the mandate.
    pub fn check_scope(&self, commitment: &CommitmentPayload) -> Result<(), CoreError> {
        if !self.scope.kinds.contains(&commitment.kind) {
            return Err(CoreError::InvalidMandate(format!(
                "Commitment kind {:?} is not in mandate scope",
                commitment.kind
            )));
        }
        if let Some(allowed) = &self.scope.schemas
            && !commitment
                .schema()
                .is_some_and(|s| allowed.iter().any(|a| a == s))
        {
            return Err(CoreError::InvalidMandate(
                "Commitment meta.schema is not permitted by mandate scope".into(),
            ));
        }
        if let Some(CounterpartyPolicy::List(allowed)) = &self.limits.counterparties
            && let Some(stranger) = commitment.parties.iter().find(|p| {
                p.key_id != self.agent && p.key_id != self.principal && !allowed.contains(&p.key_id)
            })
        {
            return Err(CoreError::InvalidMandate(format!(
                "Counterparty {} is not allowed by mandate",
                stranger.key_id
            )));
        }
        Ok(())
    }

    /// Compare an amount with `limits.max_amount` and `confirm.above`.
    pub fn check_amount(&self, amount: Option<&MoneyAmount>) -> AmountCheck {
        let (max, above) = (&self.limits.max_amount, &self.confirm.above);
        if max.is_none() && above.is_none() {
            return AmountCheck::Allowed;
        }
        let Some(amount) = amount else {
            return AmountCheck::Undeclared;
        };
        if let Some(max) = max {
            if amount.currency != max.currency {
                return AmountCheck::Exceeded(format!(
                    "Currency {} does not match mandate limit currency {}",
                    amount.currency, max.currency
                ));
            }
            if amount.value > max.value {
                return AmountCheck::Exceeded(format!(
                    "Amount {} {} exceeds mandate max_amount ({} {})",
                    amount.value, amount.currency, max.value, max.currency
                ));
            }
        }
        // A threshold in another currency cannot be compared: the principal decides.
        if let Some(above) = above
            && (amount.currency != above.currency || amount.value > above.value)
        {
            return AmountCheck::NeedsHuman;
        }
        AmountCheck::Allowed
    }
}
