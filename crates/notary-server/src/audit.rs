//! `notary-server verify-log`: does the log prove what it claims, on its own?
//!
//! The Merkle tree shows that entries were not changed since they were written; this shows that
//! each entry was right when it was written: canonical, and signed by whom it names.

use std::collections::HashMap;

use notary_core::CoreError;
use notary_core::jcs::canonicalize_json;
use notary_core::keys::{
    verify_commitment_signature, verify_event_signature, verify_key_revocation,
    verify_key_rotation, verify_key_rotation_acceptance, verify_mandate_acceptance,
    verify_mandate_revocation,
};
use notary_core::types::{LogEntryPayload, SignedBy};
use serde_json::Value;

/// How many findings are listed; the rest is counted.
const LISTED: usize = 20;

#[derive(Default)]
pub struct LogAudit {
    pub entries: u64,
    pub problems: u64,
    pub listed: Vec<String>,
    /// `terms_hash` and `parties_hash`, which party signatures are made over.
    commitments: HashMap<String, (String, String)>,
}

impl LogAudit {
    pub fn report(&mut self, problem: String) {
        self.problems += 1;
        if self.listed.len() < LISTED {
            self.listed.push(problem);
        }
    }

    pub fn check(&mut self, index: u64, raw: &[u8]) {
        self.entries += 1;
        if let Err(e) = self.check_entry(raw) {
            self.report(format!("log entry {index}: {e}"));
        }
    }

    fn check_entry(&mut self, raw: &[u8]) -> Result<(), CoreError> {
        let bad = |m: String| Err(CoreError::VerificationFailed(m));
        let value: Value = match serde_json::from_slice(raw) {
            Ok(value) => value,
            Err(e) => return bad(format!("not JSON: {e}")),
        };
        if canonicalize_json(&value)?.as_bytes() != raw {
            return bad("not canonical JSON".into());
        }
        let entry: LogEntryPayload = match serde_json::from_value(value) {
            Ok(entry) => entry,
            Err(e) => return bad(format!("unknown entry: {e}")),
        };
        match &entry {
            LogEntryPayload::KeyRotated {
                old_key_id,
                new_key_id,
                signature,
                new_key_signature,
                ..
            } => {
                verify_key_rotation(old_key_id, new_key_id, signature)?;
                if let Some(accepted) = new_key_signature {
                    verify_key_rotation_acceptance(old_key_id, new_key_id, accepted)?;
                }
            }
            LogEntryPayload::KeyRevoked {
                key_id, signature, ..
            } => verify_key_revocation(key_id, signature)?,
            LogEntryPayload::MandateRegistered { mandate, .. } => {
                mandate.verify_principal()?;
                if mandate.agent_signature.is_some() {
                    mandate.verify_acceptance()?;
                }
            }
            LogEntryPayload::MandateAccepted {
                mandate_id,
                agent,
                agent_signature,
                ..
            } => verify_mandate_acceptance(agent, mandate_id, agent_signature)?,
            LogEntryPayload::MandateRevoked {
                mandate_id,
                principal,
                signature,
                ..
            } => verify_mandate_revocation(principal, mandate_id, signature)?,
            LogEntryPayload::CommitmentCreated {
                commitment_id,
                commitment,
                parties_hash,
                ..
            } => {
                if commitment.commitment_id()? != *commitment_id
                    || commitment.parties_hash()? != *parties_hash
                {
                    return bad("the hashes do not match the commitment".into());
                }
                let signed = (commitment.terms_hash.clone(), parties_hash.clone());
                self.commitments.insert(commitment_id.clone(), signed);
            }
            LogEntryPayload::SignatureAdded {
                commitment_id,
                party_key_id,
                signed_by,
                principal,
                signature,
                ..
            } => {
                let (terms_hash, parties_hash) = self.known(commitment_id)?;
                // A principal who confirms for its agent signs with its own key.
                let signer = match (signed_by, principal) {
                    (SignedBy::Human, Some(principal)) => principal,
                    _ => party_key_id,
                };
                verify_commitment_signature(
                    signer,
                    commitment_id,
                    terms_hash,
                    parties_hash,
                    signature,
                )?;
            }
            LogEntryPayload::EventRecorded {
                commitment_id,
                event_type,
                actor_key_id,
                payload_hash,
                signature,
                ..
            } => {
                self.known(commitment_id)?;
                verify_event_signature(
                    actor_key_id,
                    commitment_id,
                    event_type.as_str(),
                    payload_hash.as_deref().unwrap_or(""),
                    signature,
                )?;
            }
            LogEntryPayload::CommitmentActivated { commitment_id, .. } => {
                self.known(commitment_id)?;
            }
            LogEntryPayload::CommitmentAmended {
                commitment_id,
                amended_by,
                ..
            } => {
                self.known(commitment_id)?;
                self.known(amended_by)?;
            }
            // Vouched for by the notary itself: the keys of identity providers and peers are
            // settings, not log entries.
            LogEntryPayload::KeyRegistered { .. }
            | LogEntryPayload::KeyAttested { .. }
            | LogEntryPayload::PeerCheckpointAnchored { .. } => {}
        }
        Ok(())
    }

    fn known(&self, commitment_id: &str) -> Result<&(String, String), CoreError> {
        self.commitments.get(commitment_id).ok_or_else(|| {
            CoreError::VerificationFailed(format!(
                "commitment {commitment_id} was not created before this entry"
            ))
        })
    }
}
