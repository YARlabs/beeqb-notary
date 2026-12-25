pub mod client;

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use notary_core::merkle::DisclosureProof;
use notary_core::types::{
    CommitmentPayload, NotaryPublicKeyInfo, Receipt, SignedMandate, TrustedWitness, WellKnownNotary,
};
use notary_core::{VerificationReport, VerifyOptions, WitnessPolicy, verify_with_options};
use serde_json::Value;

/// A mandate, a list of them, or what `notary mandates list` printed.
fn parse_mandates(mut val: Value) -> Result<Vec<SignedMandate>> {
    if let Some(list) = val.get_mut("mandates") {
        val = list.take();
    }
    let list = match val {
        Value::Array(list) => list,
        one => vec![one],
    };
    list.into_iter()
        .map(|mut item| {
            let mandate = item.get_mut("mandate").map(Value::take).unwrap_or(item);
            Ok(serde_json::from_value(mandate)?)
        })
        .collect()
}

/// Offline verification helper used by `notary verify`.
pub fn verify_files(
    receipt_path: &Path,
    commitment_path: &Path,
    notary_keys_path: Option<&Path>,
    mandates_path: Option<&Path>,
    disclosure_path: Option<&Path>,
) -> Result<VerificationReport> {
    verify_files_with_witnesses(
        receipt_path,
        commitment_path,
        notary_keys_path,
        mandates_path,
        disclosure_path,
        None,
        0,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
/// Offline verification helper with optional trusted witness allowlist and quorum count.
pub fn verify_files_with_witnesses(
    receipt_path: &Path,
    commitment_path: &Path,
    notary_keys_path: Option<&Path>,
    mandates_path: Option<&Path>,
    disclosure_path: Option<&Path>,
    witnesses_path: Option<&Path>,
    min_witnesses: usize,
    allow_incomplete: bool,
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
        parse_mandates(serde_json::from_str(&fs::read_to_string(p)?)?)?
    } else {
        Vec::new()
    };

    let disclosure: Option<DisclosureProof> = if let Some(p) = disclosure_path {
        Some(serde_json::from_str(&fs::read_to_string(p)?)?)
    } else {
        None
    };

    let trusted_witnesses: Vec<TrustedWitness> = if let Some(p) = witnesses_path {
        let raw = fs::read_to_string(p).with_context(|| format!("read {}", p.display()))?;
        let val: serde_json::Value = serde_json::from_str(&raw)?;
        if let Some(arr) = val.get("witnesses") {
            serde_json::from_value(arr.clone())?
        } else {
            serde_json::from_value(val)?
        }
    } else {
        Vec::new()
    };

    let policy = witnesses_path.map(|_| WitnessPolicy {
        trusted_witnesses: &trusted_witnesses,
        min_witnesses,
    });

    let report = verify_with_options(
        &receipt,
        &commitment,
        &notary_pubkeys,
        &mandates,
        disclosure.as_ref(),
        &VerifyOptions {
            witness_policy: policy,
            allow_incomplete,
        },
    )?;
    Ok(report)
}
