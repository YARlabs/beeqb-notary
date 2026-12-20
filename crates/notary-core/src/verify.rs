use serde::{Deserialize, Serialize};

use crate::error::CoreError;
use crate::jcs::{canonicalize_struct, parse_sha256_prefixed};
use crate::keys::{
    verify_checkpoint_signature, verify_commitment_signature, verify_federation_cosignature,
    verify_mandate_signature, verify_witness_checkpoint, verify_witness_checkpoint_at,
};
use crate::merkle::{DisclosureProof, hash_leaf, verify_disclosure_proof, verify_inclusion_proof};
use crate::types::{
    CommitmentPayload, NotaryPublicKeyInfo, Receipt, SignedBy, SignedMandate, TrustedWitness,
    WellKnownNotary,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub commitment_id: String,
    pub tree_size: u64,
    pub leaf_index: u64,
    pub verified_parties: Vec<String>,
    pub disclosure_verified: bool,
    #[serde(default)]
    pub verified_witnesses: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct WitnessPolicy<'a> {
    pub trusted_witnesses: &'a [TrustedWitness],
    pub min_witnesses: usize,
}

/// Offline cryptographic verification of a Notary `Receipt` against a `CommitmentPayload`,
/// known Notary public keys (including archived rotated keys), optional `SignedMandate`s for
/// agent signatures, and an optional selective `DisclosureProof`.
pub fn verify(
    receipt: &Receipt,
    commitment: &CommitmentPayload,
    notary_pubkeys: &[NotaryPublicKeyInfo],
    mandates: &[SignedMandate],
    disclosure: Option<&DisclosureProof>,
) -> Result<VerificationReport, CoreError> {
    verify_with_witnesses(
        receipt,
        commitment,
        notary_pubkeys,
        mandates,
        disclosure,
        None,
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
    // 1. Recompute commitment_id and verify match
    let computed_commitment_id = commitment.commitment_id()?;
    if computed_commitment_id != receipt.commitment_id {
        return Err(CoreError::VerificationFailed(format!(
            "commitment_id mismatch: computed {computed_commitment_id} != receipt {}",
            receipt.commitment_id
        )));
    }

    // 2. Recompute leaf_hash from JCS(leaf_payload) with 0x00 prefix
    let leaf_jcs = canonicalize_struct(&receipt.leaf_payload)?;
    let computed_leaf_hash = hash_leaf(leaf_jcs.as_bytes());
    let claimed_leaf_hash = parse_sha256_prefixed(&receipt.leaf_hash)?;
    if computed_leaf_hash != claimed_leaf_hash {
        return Err(CoreError::VerificationFailed(
            "leaf_hash does not match JCS(leaf_payload)".into(),
        ));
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
    let notary_key = notary_pubkeys
        .iter()
        .find(|k| k.notary_key_id == receipt.checkpoint.payload.notary_key_id)
        .ok_or_else(|| {
            CoreError::VerificationFailed(format!(
                "unknown notary_key_id '{}'",
                receipt.checkpoint.payload.notary_key_id
            ))
        })?;
    let checkpoint_jcs = canonicalize_struct(&receipt.checkpoint.payload)?;
    verify_checkpoint_signature(
        &notary_key.pubkey,
        &checkpoint_jcs,
        &receipt.checkpoint.signature,
    )?;

    // 5. Verify all party signatures over (commitment_id, terms_hash, parties_hash)
    let parties_hash = commitment.parties_hash()?;
    let mut verified_parties = Vec::with_capacity(receipt.signatures.len());

    for sig_rec in &receipt.signatures {
        if !commitment
            .parties
            .iter()
            .any(|p| p.key_id == sig_rec.party_key_id)
        {
            return Err(CoreError::VerificationFailed(format!(
                "signature from non-party key '{}'",
                sig_rec.party_key_id
            )));
        }

        let signer_key_id = if sig_rec.signed_by == SignedBy::Human
            && let Some(ref principal) = sig_rec.principal
        {
            // Principal confirmed on behalf of their agent: verify a valid mandate links principal -> agent
            let has_mandate = mandates.iter().any(|m| {
                m.payload.principal == *principal
                    && m.payload.agent == sig_rec.party_key_id
                    && m.payload.mandate_id().is_ok_and(|id| id == m.mandate_id)
                    && verify_mandate_signature(principal, &m.mandate_id, &m.signature).is_ok()
            });
            if !has_mandate {
                return Err(CoreError::InvalidMandate(format!(
                    "principal '{principal}' has no valid mandate for agent '{}'",
                    sig_rec.party_key_id
                )));
            }
            principal.as_str()
        } else {
            sig_rec.party_key_id.as_str()
        };

        verify_commitment_signature(
            signer_key_id,
            &computed_commitment_id,
            &commitment.terms_hash,
            &parties_hash,
            &sig_rec.signature,
        )?;

        if sig_rec.signed_by == SignedBy::Agent {
            let mandate_id = sig_rec.mandate_id.as_deref().ok_or_else(|| {
                CoreError::InvalidMandate("agent signature missing mandate_id".into())
            })?;
            let mandate = mandates
                .iter()
                .find(|m| m.mandate_id == mandate_id)
                .ok_or_else(|| {
                    CoreError::InvalidMandate(format!(
                        "mandate '{mandate_id}' not provided for offline verification"
                    ))
                })?;

            let computed_mandate_id = mandate.payload.mandate_id()?;
            if computed_mandate_id != mandate.mandate_id {
                return Err(CoreError::InvalidMandate(
                    "mandate_id does not match mandate payload".into(),
                ));
            }
            if mandate.payload.agent != sig_rec.party_key_id {
                return Err(CoreError::InvalidMandate(format!(
                    "mandate agent '{}' != signer '{}'",
                    mandate.payload.agent, sig_rec.party_key_id
                )));
            }
            if let Some(ref claimed_principal) = sig_rec.principal
                && claimed_principal != &mandate.payload.principal
            {
                return Err(CoreError::InvalidMandate(
                    "signature principal != mandate principal".into(),
                ));
            }
            verify_mandate_signature(
                &mandate.payload.principal,
                &mandate.mandate_id,
                &mandate.signature,
            )?;
        }

        verified_parties.push(sig_rec.party_key_id.clone());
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
    if let Some(policy) = witness_policy {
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
