pub mod client;
pub mod keystore;

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use notary_core::merkle::DisclosureProof;
use notary_core::types::{
    CommitmentPayload, NotaryPublicKeyInfo, Receipt, SignedMandate, WellKnownNotary,
};
use notary_core::{VerificationReport, verify};

/// Offline verification helper used by `notary verify`.
pub fn verify_files(
    receipt_path: &Path,
    commitment_path: &Path,
    notary_keys_path: Option<&Path>,
    mandates_path: Option<&Path>,
    disclosure_path: Option<&Path>,
) -> Result<VerificationReport> {
    let receipt: Receipt = serde_json::from_str(
        &fs::read_to_string(receipt_path)
            .with_context(|| format!("read {}", receipt_path.display()))?,
    )?;
    let commitment: CommitmentPayload = serde_json::from_str(
        &fs::read_to_string(commitment_path)
            .with_context(|| format!("read {}", commitment_path.display()))?,
    )?;

    let notary_pubkeys: Vec<NotaryPublicKeyInfo> = if let Some(p) = notary_keys_path {
        let raw = fs::read_to_string(p)?;
        if let Ok(wk) = serde_json::from_str::<WellKnownNotary>(&raw) {
            wk.public_keys
        } else {
            serde_json::from_str(&raw)?
        }
    } else {
        // Fallback: use notary_key_id from the receipt's own checkpoint when no external well-known file is supplied
        vec![NotaryPublicKeyInfo {
            notary_key_id: receipt.checkpoint.payload.notary_key_id.clone(),
            pubkey: receipt.checkpoint.payload.notary_key_id.clone(),
            active: true,
            valid_from: receipt.checkpoint.payload.timestamp,
            rotated_at: None,
        }]
    };

    let mandates: Vec<SignedMandate> = if let Some(p) = mandates_path {
        serde_json::from_str(&fs::read_to_string(p)?)?
    } else {
        Vec::new()
    };

    let disclosure: Option<DisclosureProof> = if let Some(p) = disclosure_path {
        Some(serde_json::from_str(&fs::read_to_string(p)?)?)
    } else {
        None
    };

    let report = verify(
        &receipt,
        &commitment,
        &notary_pubkeys,
        &mandates,
        disclosure.as_ref(),
    )?;
    Ok(report)
}
