use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::jcs::{canonicalize_struct, parse_sha256_prefixed};
use crate::keys::{
    verify_checkpoint_signature, verify_commitment_signature, verify_event_signature,
    verify_federation_cosignature, verify_witness_checkpoint, verify_witness_checkpoint_at,
};
use crate::mandate::AmountCheck;
use crate::merkle::{DisclosureProof, hash_leaf, verify_disclosure_proof, verify_inclusion_proof};
use crate::types::{
    CommitmentPayload, LogEntryPayload, NotaryPublicKeyInfo, PartySignatureRecord, Receipt,
    SignedBy, SignedMandate, TrustedWitness, WellKnownNotary,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub commitment_id: String,
    /// What the logged entry of this receipt says happened: `activated`, `signed`, `disputed`...
    #[serde(default)]
    pub event: String,
    pub tree_size: u64,
    pub leaf_index: u64,
    /// Every signature the commitment needs is present and valid.
    #[serde(default)]
    pub fully_signed: bool,
    pub verified_parties: Vec<String>,
    /// Parties whose signature is still needed (only with `allow_incomplete`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_signatures: Vec<String>,
    pub disclosure_verified: bool,
    #[serde(default)]
    pub verified_witnesses: Vec<String>,
    /// Things the receipt cannot prove on its own; read them before relying on it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct WitnessPolicy<'a> {
    pub trusted_witnesses: &'a [TrustedWitness],
    pub min_witnesses: usize,
}

#[derive(Debug, Clone, Default)]
pub struct VerifyOptions<'a> {
    pub witness_policy: Option<WitnessPolicy<'a>>,
    /// Accept a commitment that is not signed by everyone yet. The report then says
    /// `fully_signed: false` and lists who is missing.
    pub allow_incomplete: bool,
}

/// Offline cryptographic verification of a Notary `Receipt` against a `CommitmentPayload`,
/// known Notary public keys (including archived rotated keys), optional `SignedMandate`s for
/// agent signatures, and an optional selective `DisclosureProof`.
///
/// Fails unless every required party signed; see [`VerifyOptions::allow_incomplete`].
pub fn verify(
    receipt: &Receipt,
    commitment: &CommitmentPayload,
    notary_pubkeys: &[NotaryPublicKeyInfo],
    mandates: &[SignedMandate],
    disclosure: Option<&DisclosureProof>,
) -> Result<VerificationReport, CoreError> {
    verify_with_options(
        receipt,
        commitment,
        notary_pubkeys,
        mandates,
        disclosure,
        &VerifyOptions::default(),
    )
}

/// Offline cryptographic verification with optional trusted witness allowlist and quorum policy.
pub fn verify_with_witnesses(
    receipt: &Receipt,
    commitment: &CommitmentPayload,
    notary_pubkeys: &[NotaryPublicKeyInfo],
    mandates: &[SignedMandate],
    disclosure: Option<&DisclosureProof>,
    witness_policy: Option<&WitnessPolicy<'_>>,
) -> Result<VerificationReport, CoreError> {
    verify_with_options(
        receipt,
        commitment,
        notary_pubkeys,
        mandates,
        disclosure,
        &VerifyOptions {
            witness_policy: witness_policy.cloned(),
            allow_incomplete: false,
        },
    )
}

fn failed(msg: impl Into<String>) -> CoreError {
    CoreError::VerificationFailed(msg.into())
}

/// The logged entry must be about this commitment and say what the receipt claims. Otherwise
/// any valid entry of the log could be presented as proof of an unrelated commitment.
fn check_leaf(
    receipt: &Receipt,
    commitment: &CommitmentPayload,
    commitment_id: &str,
) -> Result<(), CoreError> {
    let (leaf_cid, event) = match &receipt.leaf_payload {
        LogEntryPayload::CommitmentCreated {
            commitment_id,
            commitment: logged,
            ..
        } => {
            if logged != commitment {
                return Err(failed("the logged commitment differs from the given one"));
            }
            (commitment_id, "created")
        }
        LogEntryPayload::SignatureAdded {
            commitment_id,
            party_key_id,
            signature,
            ..
        } => {
            if !receipt
                .signatures
                .iter()
                .any(|s| &s.party_key_id == party_key_id && &s.signature == signature)
            {
                return Err(failed("the logged signature is missing from the receipt"));
            }
            (commitment_id, "signed")
        }
        LogEntryPayload::CommitmentActivated { commitment_id, .. } => (commitment_id, "activated"),
        LogEntryPayload::CommitmentAmended { commitment_id, .. } => (commitment_id, "amended"),
        LogEntryPayload::EventRecorded {
            commitment_id,
            event_type,
            actor_key_id,
            payload_hash,
            signature,
            ..
        } => {
            if !commitment.parties.iter().any(|p| &p.key_id == actor_key_id) {
                return Err(failed("the logged event was not recorded by a party"));
            }
            verify_event_signature(
                actor_key_id,
                commitment_id,
                event_type.as_str(),
                payload_hash.as_deref().unwrap_or(""),
                signature,
            )?;
            (commitment_id, event_type.as_str())
        }
        _ => return Err(failed("the logged entry is not about a commitment")),
    };
    if leaf_cid != commitment_id {
        return Err(failed(format!(
            "the logged entry is about another commitment ({leaf_cid})"
        )));
    }
    if receipt.event != event {
        return Err(failed(format!(
            "receipt says '{}' but the logged entry says '{event}'",
            receipt.event
        )));
    }
    Ok(())
}

/// Checks who stands behind one signature record and returns the key that must have signed.
fn check_authority<'a>(
    record: &'a PartySignatureRecord,
    commitment: &CommitmentPayload,
    mandates: &[SignedMandate],
    warnings: &mut Vec<String>,
) -> Result<&'a str, CoreError> {
    let agent = record.party_key_id.as_str();
    match (record.signed_by, record.principal.as_deref()) {
        (SignedBy::Human, None) => Ok(agent),
        // The principal confirmed for its agent: some mandate the agent accepted must link them.
        (SignedBy::Human, Some(principal)) => {
            let linked = mandates.iter().any(|m| {
                m.payload.principal == principal
                    && m.payload.agent == agent
                    && record
                        .mandate_id
                        .as_ref()
                        .is_none_or(|id| *id == m.mandate_id)
                    && m.payload.is_valid_at(record.signed_at)
                    && m.payload.check_scope(commitment).is_ok()
                    && m.verify_principal().is_ok()
                    && m.verify_acceptance().is_ok()
            });
            if !linked {
                return Err(CoreError::InvalidMandate(format!(
                    "principal '{principal}' has no valid mandate accepted by agent '{agent}'"
                )));
            }
            Ok(principal)
        }
        (SignedBy::Agent, principal) => {
            let id = record.mandate_id.as_deref().ok_or_else(|| {
                CoreError::InvalidMandate("agent signature missing mandate_id".into())
            })?;
            let mandate = mandates
                .iter()
                .find(|m| m.mandate_id == id)
                .ok_or_else(|| {
                    CoreError::InvalidMandate(format!(
                        "mandate '{id}' not provided for offline verification"
                    ))
                })?;
            if mandate.payload.agent != agent {
                return Err(CoreError::InvalidMandate(format!(
                    "mandate agent '{}' != signer '{agent}'",
                    mandate.payload.agent
                )));
            }
            if principal.is_some_and(|p| p != mandate.payload.principal) {
                return Err(CoreError::InvalidMandate(
                    "signature principal != mandate principal".into(),
                ));
            }
            mandate.verify_principal()?;
            mandate.payload.check_scope(commitment)?;
            if !mandate.payload.is_valid_at(record.signed_at) {
                return Err(CoreError::InvalidMandate(format!(
                    "mandate '{id}' was not valid at {}",
                    record.signed_at
                )));
            }
            if mandate.agent_signature.is_some() {
                mandate.verify_acceptance()?;
            } else {
                warnings.push(format!(
                    "mandate {id} carries no acceptance by its agent {agent}"
                ));
            }
            match mandate
                .payload
                .check_amount(commitment.declared_amount()?.as_ref())
            {
                AmountCheck::Allowed => {}
                AmountCheck::Undeclared => warnings.push(format!(
                    "the commitment carries no meta.amount: the money limits of mandate {id} cannot be checked"
                )),
                AmountCheck::NeedsHuman => {
                    return Err(CoreError::InvalidMandate(format!(
                        "the amount is above confirm.above of mandate '{id}' and the principal did not sign"
                    )));
                }
                AmountCheck::Exceeded(msg) => return Err(CoreError::InvalidMandate(msg)),
            }
            Ok(agent)
        }
    }
}

/// Offline cryptographic verification with every option.
pub fn verify_with_options(
    receipt: &Receipt,
    commitment: &CommitmentPayload,
    notary_pubkeys: &[NotaryPublicKeyInfo],
    mandates: &[SignedMandate],
    disclosure: Option<&DisclosureProof>,
    options: &VerifyOptions<'_>,
) -> Result<VerificationReport, CoreError> {
    // 1. Recompute commitment_id and verify match
    let computed_commitment_id = commitment.commitment_id()?;
    if computed_commitment_id != receipt.commitment_id {
        return Err(failed(format!(
            "commitment_id mismatch: computed {computed_commitment_id} != receipt {}",
            receipt.commitment_id
        )));
    }

    // 2. The logged entry belongs to this commitment, and its hash is JCS(leaf_payload) with
    //    the 0x00 prefix
    check_leaf(receipt, commitment, &computed_commitment_id)?;
    let leaf_jcs = canonicalize_struct(&receipt.leaf_payload)?;
    let computed_leaf_hash = hash_leaf(leaf_jcs.as_bytes());
    let claimed_leaf_hash = parse_sha256_prefixed(&receipt.leaf_hash)?;
    if computed_leaf_hash != claimed_leaf_hash {
        return Err(failed("leaf_hash does not match JCS(leaf_payload)"));
    }

    // 3. Verify RFC 9162 inclusion_proof against checkpoint root_hash
    let root_bytes = parse_sha256_prefixed(&receipt.checkpoint.payload.root_hash)?;
    let proof_nodes: Vec<[u8; 32]> = receipt
        .inclusion_proof
        .iter()
        .map(|s| parse_sha256_prefixed(s))
        .collect::<Result<_, _>>()?;
    verify_inclusion_proof(
        receipt.leaf_index,
        receipt.checkpoint.payload.tree_size,
        &computed_leaf_hash,
        &proof_nodes,
        &root_bytes,
    )?;

    // 4. Verify checkpoint signature using matching (possibly archived) notary public key
    let checkpoint = &receipt.checkpoint.payload;
    let notary_key = notary_pubkeys
        .iter()
        .find(|k| k.notary_key_id == checkpoint.notary_key_id)
        .ok_or_else(|| {
            failed(format!(
                "unknown notary_key_id '{}'",
                checkpoint.notary_key_id
            ))
        })?;
    if let Some(rotated_at) = notary_key.rotated_at
        && checkpoint.timestamp > rotated_at
    {
        return Err(failed(format!(
            "checkpoint of {} was signed by a notary key retired at {rotated_at}",
            checkpoint.timestamp
        )));
    }
    let checkpoint_jcs = canonicalize_struct(checkpoint)?;
    verify_checkpoint_signature(
        &notary_key.pubkey,
        &checkpoint_jcs,
        &receipt.checkpoint.signature,
    )?;

    // 5. Verify all party signatures over (commitment_id, terms_hash, parties_hash)
    let parties_hash = commitment.parties_hash()?;
    let mut warnings = Vec::new();
    let mut verified_parties: Vec<String> = Vec::with_capacity(receipt.signatures.len());
    let mut seen = HashSet::new();
    for record in &receipt.signatures {
        if !commitment
            .parties
            .iter()
            .any(|p| p.key_id == record.party_key_id)
        {
            return Err(failed(format!(
                "signature from non-party key '{}'",
                record.party_key_id
            )));
        }
        let signer = check_authority(record, commitment, mandates, &mut warnings)?;
        verify_commitment_signature(
            signer,
            &computed_commitment_id,
            &commitment.terms_hash,
            &parties_hash,
            &record.signature,
        )?;
        if seen.insert(record.party_key_id.as_str()) {
            verified_parties.push(record.party_key_id.clone());
        }
    }
    let missing_signatures = commitment.missing_signatures(&verified_parties);
    if !missing_signatures.is_empty() && !options.allow_incomplete {
        return Err(failed(format!(
            "the commitment is not fully signed: no signature from {}",
            missing_signatures.join(", ")
        )));
    }

    // 6. Optional selective disclosure verification against evidence_root
    let disclosure_verified = if let Some(dp) = disclosure {
        let expected_root = commitment.evidence_root.as_deref().ok_or_else(|| {
            CoreError::VerificationFailed(
                "disclosure proof provided but commitment has no evidence_root".into(),
            )
        })?;
        verify_disclosure_proof(dp, expected_root)?;
        true
    } else {
        false
    };

    // 7. Optional witness cosignature verification and quorum enforcement
    let mut verified_witnesses = Vec::new();
    if let Some(policy) = &options.witness_policy {
        for cosig in &receipt.checkpoint.witness_cosignatures {
            let Some(tw) = policy
                .trusted_witnesses
                .iter()
                .find(|w| w.active && w.witness_id == cosig.witness_id)
            else {
                continue;
            };
            if tw.pubkey != cosig.witness_key_id {
                return Err(CoreError::VerificationFailed(format!(
                    "witness key mismatch for '{}': receipt has '{}', trusted '{}'",
                    cosig.witness_id, cosig.witness_key_id, tw.pubkey
                )));
            }
            let sig_ok = verify_witness_checkpoint_at(
                &tw.pubkey,
                &checkpoint_jcs,
                cosig.timestamp,
                &cosig.signature,
            )
            .is_ok()
                || verify_federation_cosignature(&tw.pubkey, &checkpoint_jcs, &cosig.signature)
                    .is_ok()
                || verify_witness_checkpoint(&tw.pubkey, &checkpoint_jcs, &cosig.signature).is_ok();
            if !sig_ok {
                return Err(CoreError::InvalidSignature(format!(
                    "invalid witness cosignature from '{}'",
                    cosig.witness_id
                )));
            }
            if !verified_witnesses.iter().any(|w| w == &cosig.witness_id) {
                verified_witnesses.push(cosig.witness_id.clone());
            }
        }
        if verified_witnesses.len() < policy.min_witnesses {
            return Err(CoreError::VerificationFailed(format!(
                "witness quorum not met: verified {}, required {}",
                verified_witnesses.len(),
                policy.min_witnesses
            )));
        }
    }

    Ok(VerificationReport {
        commitment_id: computed_commitment_id,
        event: receipt.event.clone(),
        fully_signed: missing_signatures.is_empty(),
        missing_signatures,
        warnings,
        tree_size: receipt.checkpoint.payload.tree_size,
        leaf_index: receipt.leaf_index,
        verified_parties,
        disclosure_verified,
        verified_witnesses,
    })
}

/// Mutual cross-notary verification of a federated receipt against a list of known `WellKnownNotary` peers.
pub fn verify_federated_receipt(
    receipt: &Receipt,
    commitment: &CommitmentPayload,
    peers: &[WellKnownNotary],
    mandates: &[SignedMandate],
    disclosure: Option<&DisclosureProof>,
) -> Result<VerificationReport, CoreError> {
    let issuer = peers
        .iter()
        .find(|p| p.notary_id == receipt.notary_id)
        .ok_or_else(|| {
            CoreError::VerificationFailed(format!(
                "unknown issuing notary_id '{}'",
                receipt.notary_id
            ))
        })?;

    if receipt.checkpoint.payload.notary_id != issuer.notary_id {
        return Err(failed("the checkpoint was issued by another notary"));
    }

    let mut report = verify(
        receipt,
        commitment,
        &issuer.public_keys,
        mandates,
        disclosure,
    )?;

    // Verify any peer notary cosignatures on the checkpoint
    let cp_jcs = canonicalize_struct(&receipt.checkpoint.payload)?;
    for cosig in &receipt.checkpoint.witness_cosignatures {
        if let Some(peer) = peers.iter().find(|p| p.notary_id == cosig.witness_id) {
            let valid_key = peer
                .public_keys
                .iter()
                .any(|k| k.notary_key_id == cosig.witness_key_id);
            if !valid_key {
                return Err(CoreError::VerificationFailed(format!(
                    "cosigner key '{}' not found in peer '{}'",
                    cosig.witness_key_id, cosig.witness_id
                )));
            }
            if verify_federation_cosignature(&cosig.witness_key_id, &cp_jcs, &cosig.signature)
                .is_err()
                && verify_witness_checkpoint_at(
                    &cosig.witness_key_id,
                    &cp_jcs,
                    cosig.timestamp,
                    &cosig.signature,
                )
                .is_err()
            {
                verify_witness_checkpoint(&cosig.witness_key_id, &cp_jcs, &cosig.signature)?;
            }
            if !report
                .verified_witnesses
                .iter()
                .any(|w| w == &cosig.witness_id)
            {
                report.verified_witnesses.push(cosig.witness_id.clone());
            }
        }
    }

    Ok(report)
}
