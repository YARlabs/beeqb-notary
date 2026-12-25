//! What an offline verifier must refuse: every test here is a receipt that looks right and is
//! not, or a Merkle computation checked against a naive reference.

use notary_core::Timestamp;
use notary_core::jcs::{canonicalize_struct, compute_terms_hash};
use notary_core::keys::{
    SigningKeyPair, sign_checkpoint, sign_commitment, sign_event, sign_key_rotation_acceptance,
    sign_mandate, sign_mandate_acceptance, verify_key_rotation_acceptance,
};
use notary_core::merkle::{DisclosureProof, MerkleTree, hash_leaf};
use notary_core::types::{
    Checkpoint, CheckpointPayload, CommitmentKind, CommitmentPayload, EventType, IdentityLevel,
    LogEntryPayload, MandateConfirm, MandateLimits, MandatePayload, MandateScope, MoneyAmount,
    NotaryPublicKeyInfo, PROTOCOL_VERSION, Party, PartySignatureRecord, Receipt, SignedBy,
    SignedMandate, StorageMode, TrustedWitness,
};
use notary_core::{VerificationReport, VerifyOptions, WitnessPolicy, verify, verify_with_options};
use rand::{Rng as _, SeedableRng as _};
use rust_decimal::Decimal;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::error::Error;
use std::time::Duration;

struct World {
    notary: SigningKeyPair,
    principal: SigningKeyPair,
    alice: SigningKeyPair,
    bob: SigningKeyPair,
    now: Timestamp,
}

impl World {
    fn new() -> Self {
        Self {
            notary: SigningKeyPair::generate(),
            principal: SigningKeyPair::generate(),
            alice: SigningKeyPair::generate(),
            bob: SigningKeyPair::generate(),
            now: Timestamp::now().trunc_micros(),
        }
    }

    fn keys(&self) -> Vec<NotaryPublicKeyInfo> {
        vec![NotaryPublicKeyInfo {
            notary_key_id: self.notary.key_id(),
            pubkey: self.notary.key_id(),
            active: true,
            valid_from: self.now - Duration::from_hours(24),
            rotated_at: None,
        }]
    }

    fn commitment(&self, item: &str, meta: Option<Value>) -> CommitmentPayload {
        let party = |k: &SigningKeyPair, role: &str| Party {
            key_id: k.key_id(),
            role: role.into(),
            must_sign: true,
        };
        CommitmentPayload {
            version: PROTOCOL_VERSION,
            kind: CommitmentKind::Bilateral,
            terms_hash: compute_terms_hash(&[1; 16], &json!({ "item": item })).unwrap(),
            evidence_root: None,
            storage_mode: StorageMode::Public,
            parties: vec![party(&self.alice, "buyer"), party(&self.bob, "seller")],
            quorum: None,
            prev: None,
            valid_until: None,
            meta,
        }
    }

    fn signature(&self, key: &SigningKeyPair, c: &CommitmentPayload) -> PartySignatureRecord {
        PartySignatureRecord {
            party_key_id: key.key_id(),
            signed_by: SignedBy::Human,
            mandate_id: None,
            principal: None,
            signature: sign_commitment(
                key,
                &c.commitment_id().unwrap(),
                &c.terms_hash,
                &c.parties_hash().unwrap(),
            ),
            attested_by: None,
            identity_level: IdentityLevel::L0,
            signed_at: self.now,
        }
    }

    fn activated(&self, c: &CommitmentPayload) -> LogEntryPayload {
        LogEntryPayload::CommitmentActivated {
            version: PROTOCOL_VERSION,
            commitment_id: c.commitment_id().unwrap(),
            timestamp: self.now,
        }
    }

    /// A receipt whose proof and checkpoint are genuine for `leaf`, whatever `leaf` says.
    fn receipt(
        &self,
        c: &CommitmentPayload,
        event: &str,
        leaf: LogEntryPayload,
        signatures: Vec<PartySignatureRecord>,
    ) -> Receipt {
        let jcs = canonicalize_struct(&leaf).unwrap();
        let mut tree = MerkleTree::new();
        tree.push_leaf(b"earlier");
        let leaf_index = tree.push_leaf(jcs.as_bytes());
        let hex_hash = |h: [u8; 32]| format!("sha256:{}", hex::encode(h));
        let payload = CheckpointPayload {
            version: PROTOCOL_VERSION,
            notary_id: "notary.test".into(),
            notary_key_id: self.notary.key_id(),
            tree_size: tree.len(),
            root_hash: hex_hash(tree.root()),
            timestamp: self.now,
        };
        Receipt {
            version: PROTOCOL_VERSION,
            notary_id: "notary.test".into(),
            notary_key_id: self.notary.key_id(),
            commitment_id: c.commitment_id().unwrap(),
            event: event.into(),
            leaf_index,
            leaf_hash: hex_hash(hash_leaf(jcs.as_bytes())),
            leaf_payload: leaf,
            inclusion_proof: tree
                .inclusion_proof(leaf_index, tree.len())
                .unwrap()
                .into_iter()
                .map(hex_hash)
                .collect(),
            checkpoint: Checkpoint {
                signature: sign_checkpoint(&self.notary, &canonicalize_struct(&payload).unwrap()),
                payload,
                witness_cosignatures: vec![],
                timestamp_anchors: vec![],
            },
            signatures,
            witness_cosignatures: vec![],
            timestamp_anchors: vec![],
        }
    }

    fn mandate(&self, max: i64, above: i64) -> SignedMandate {
        let eur = |v| {
            Some(MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(v, 0),
            })
        };
        let payload = MandatePayload {
            version: PROTOCOL_VERSION,
            principal: self.principal.key_id(),
            agent: self.alice.key_id(),
            scope: MandateScope {
                kinds: vec![CommitmentKind::Bilateral],
                schemas: None,
            },
            limits: MandateLimits {
                max_amount: eur(max),
                counterparties: None,
            },
            confirm: MandateConfirm { above: eur(above) },
            valid_from: self.now - Duration::from_hours(1),
            valid_until: self.now + Duration::from_hours(1),
        };
        let mandate_id = payload.mandate_id().unwrap();
        SignedMandate {
            signature: sign_mandate(&self.principal, &mandate_id),
            agent_signature: Some(sign_mandate_acceptance(&self.alice, &mandate_id)),
            mandate_id,
            payload,
        }
    }
}

#[test]
fn a_genuine_receipt_passes() {
    let w = World::new();
    let c = w.commitment("car", None);
    let sigs = vec![w.signature(&w.alice, &c), w.signature(&w.bob, &c)];
    let r = w.receipt(&c, "activated", w.activated(&c), sigs);
    let report = verify(&r, &c, &w.keys(), &[], None).unwrap();
    assert!(report.fully_signed);
    assert_eq!(report.event, "activated");
    assert!(report.warnings.is_empty());
}

#[test]
fn a_leaf_about_something_else_is_refused() {
    let w = World::new();
    let c = w.commitment("car", None);
    let other = w.commitment("house", None);
    let sigs = vec![w.signature(&w.alice, &c), w.signature(&w.bob, &c)];

    let r = w.receipt(&c, "activated", w.activated(&other), sigs.clone());
    assert!(verify(&r, &c, &w.keys(), &[], None).is_err());

    let unrelated = LogEntryPayload::KeyRegistered {
        version: PROTOCOL_VERSION,
        key_id: w.alice.key_id(),
        pubkey: w.alice.key_id(),
        enc_pubkey: None,
        identity_level: IdentityLevel::L0,
        attested_by: None,
        timestamp: w.now,
    };
    let r = w.receipt(&c, "activated", unrelated, sigs);
    assert!(verify(&r, &c, &w.keys(), &[], None).is_err());
}

#[test]
fn the_event_name_must_match_the_leaf() {
    let w = World::new();
    let c = w.commitment("car", None);
    let sigs = vec![w.signature(&w.alice, &c), w.signature(&w.bob, &c)];
    let r = w.receipt(&c, "fulfilled", w.activated(&c), sigs.clone());
    assert!(verify(&r, &c, &w.keys(), &[], None).is_err());

    // An event is checked against its actor's signature.
    let cid = c.commitment_id().unwrap();
    let disputed = |signer: &SigningKeyPair| LogEntryPayload::EventRecorded {
        version: PROTOCOL_VERSION,
        commitment_id: cid.clone(),
        event_type: EventType::Disputed,
        actor_key_id: w.bob.key_id(),
        payload_hash: None,
        signature: sign_event(signer, &cid, "disputed", ""),
        timestamp: w.now,
    };
    let r = w.receipt(&c, "disputed", disputed(&w.bob), sigs.clone());
    verify(&r, &c, &w.keys(), &[], None).unwrap();
    let r = w.receipt(&c, "disputed", disputed(&w.alice), sigs);
    assert!(verify(&r, &c, &w.keys(), &[], None).is_err());
}

#[test]
fn missing_signatures_are_refused_unless_asked_for() {
    let w = World::new();
    let c = w.commitment("car", None);
    let none = w.receipt(&c, "activated", w.activated(&c), vec![]);
    assert!(verify(&none, &c, &w.keys(), &[], None).is_err());

    // The same party twice is still one party.
    let twice = vec![w.signature(&w.alice, &c), w.signature(&w.alice, &c)];
    let r = w.receipt(&c, "activated", w.activated(&c), twice);
    assert!(verify(&r, &c, &w.keys(), &[], None).is_err());

    let options = VerifyOptions {
        allow_incomplete: true,
        ..Default::default()
    };
    let report = verify_with_options(&r, &c, &w.keys(), &[], None, &options).unwrap();
    assert!(!report.fully_signed);
    assert_eq!(report.verified_parties, [w.alice.key_id()]);
    assert_eq!(report.missing_signatures, [w.bob.key_id()]);
}

#[test]
fn a_retired_notary_key_signs_nothing_new() {
    let w = World::new();
    let c = w.commitment("car", None);
    let sigs = vec![w.signature(&w.alice, &c), w.signature(&w.bob, &c)];
    let r = w.receipt(&c, "activated", w.activated(&c), sigs);
    let mut keys = w.keys();
    keys[0].rotated_at = Some(w.now + Duration::from_secs(1));
    verify(&r, &c, &keys, &[], None).unwrap();
    keys[0].rotated_at = Some(w.now - Duration::from_secs(1));
    assert!(verify(&r, &c, &keys, &[], None).is_err());
}

#[test]
fn agent_limits_are_checked_against_the_signed_amount() {
    let w = World::new();
    let check = |amount: Option<&str>, mandate: &SignedMandate| {
        let meta = amount.map(|v| json!({"amount": {"currency": "EUR", "value": v}}));
        let c = w.commitment("car", meta);
        let mut agent = w.signature(&w.alice, &c);
        agent.signed_by = SignedBy::Agent;
        agent.mandate_id = Some(mandate.mandate_id.clone());
        agent.principal = Some(w.principal.key_id());
        let sigs = vec![agent, w.signature(&w.bob, &c)];
        let r = w.receipt(&c, "activated", w.activated(&c), sigs);
        verify(&r, &c, &w.keys(), std::slice::from_ref(mandate), None)
    };
    let mandate = w.mandate(400, 150);
    assert!(check(Some("100"), &mandate).unwrap().warnings.is_empty());
    assert!(check(Some("300"), &mandate).is_err(), "above confirm.above");
    assert!(check(Some("500"), &mandate).is_err(), "above max_amount");
    assert_eq!(check(None, &mandate).unwrap().warnings.len(), 1);

    let mut unaccepted = mandate.clone();
    unaccepted.agent_signature = None;
    assert_eq!(check(Some("100"), &unaccepted).unwrap().warnings.len(), 1);
    unaccepted.agent_signature = Some(sign_mandate_acceptance(&w.bob, &mandate.mandate_id));
    assert!(check(Some("100"), &unaccepted).is_err());
}

#[test]
fn a_principal_needs_a_mandate_the_agent_accepted() {
    let w = World::new();
    let c = w.commitment("car", None);
    let mandate = w.mandate(400, 150);
    let mut for_agent = w.signature(&w.principal, &c);
    for_agent.party_key_id = w.alice.key_id();
    for_agent.principal = Some(w.principal.key_id());
    let r = w.receipt(
        &c,
        "activated",
        w.activated(&c),
        vec![for_agent, w.signature(&w.bob, &c)],
    );
    verify(&r, &c, &w.keys(), std::slice::from_ref(&mandate), None).unwrap();
    assert!(verify(&r, &c, &w.keys(), &[], None).is_err());

    // Anyone can write a mandate that names somebody else's key as the agent.
    let mut unsolicited = mandate;
    unsolicited.agent_signature = None;
    assert!(verify(&r, &c, &w.keys(), &[unsolicited], None).is_err());
}

#[test]
fn rotation_acceptance_binds_both_keys() {
    let (old, new) = (SigningKeyPair::generate(), SigningKeyPair::generate());
    let sig = sign_key_rotation_acceptance(&new, &old.key_id(), &new.key_id());
    verify_key_rotation_acceptance(&old.key_id(), &new.key_id(), &sig).unwrap();
    assert!(verify_key_rotation_acceptance(&new.key_id(), &old.key_id(), &sig).is_err());
}

/// RFC 9162 section 2.1.1, written down literally.
fn reference_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = n.next_power_of_two() / 2;
            let mut h = Sha256::new();
            h.update([1u8]);
            h.update(reference_root(&leaves[..k]));
            h.update(reference_root(&leaves[k..]));
            h.finalize().into()
        }
    }
}

#[test]
fn cached_merkle_roots_match_the_reference() {
    let leaves: Vec<[u8; 32]> = (0..300u32).map(|i| hash_leaf(&i.to_le_bytes())).collect();
    let mut tree = MerkleTree::new();
    for n in 0..=leaves.len() {
        assert_eq!(tree.root(), reference_root(&leaves[..n]), "size {n}");
        for extra in [0usize, 1, 2, 3, 5] {
            let end = (n + extra).min(leaves.len());
            assert_eq!(
                tree.root_with_appended(&leaves[n..end]),
                reference_root(&leaves[..end]),
                "{n} + {extra}"
            );
        }
        if n < leaves.len() {
            tree.push_leaf_hash(leaves[n]);
        }
    }
    for n in 0..=leaves.len() {
        assert_eq!(
            tree.root_at(n as u64).unwrap(),
            reference_root(&leaves[..n])
        );
    }
}

/// `testdata/receipts.json` is what the verifiers of all languages must accept and refuse.
#[test]
fn receipts_are_judged_as_in_every_other_language() {
    let file: Value =
        serde_json::from_str(include_str!("../../../testdata/receipts.json")).unwrap();
    for case in file["cases"].as_array().unwrap() {
        let (name, accepted) = (&case["name"], &case["accepted"]);
        let result = judge(&case["input"]);
        if case["refused"].is_string() {
            let error = result.expect_err(&format!("{name} was accepted"));
            // Refused by a rule, not because the test data does not parse.
            let malformed = case["refused"] == "must_sign";
            assert_eq!(
                error.is::<serde_json::Error>(),
                malformed,
                "{name}: {error}"
            );
            continue;
        }
        let report = result.unwrap_or_else(|e| panic!("{name}: {e}"));
        let got = json!({
            "fully_signed": report.fully_signed,
            "verified_parties": report.verified_parties,
            "missing_signatures": report.missing_signatures,
            "verified_witnesses": report.verified_witnesses,
            "warnings": report.warnings.len(),
        });
        assert_eq!(&got, accepted, "{name}");
    }
}

fn judge(input: &Value) -> Result<VerificationReport, Box<dyn Error>> {
    fn field<T: DeserializeOwned + Default>(
        input: &Value,
        name: &str,
    ) -> Result<T, serde_json::Error> {
        match &input[name] {
            Value::Null => Ok(T::default()),
            given => serde_json::from_value(given.clone()),
        }
    }
    let commitment: CommitmentPayload = serde_json::from_value(input["commitment"].clone())?;
    let witnesses: Vec<TrustedWitness> = field(input, "witnesses")?;
    let quorum: Option<usize> = field(input, "min_witnesses")?;
    // The library leaves the terms to its caller.
    if let Some(proof) = input.get("terms_proof") {
        let salt: [u8; 16] = hex::decode(proof["salt"].as_str().unwrap())?
            .try_into()
            .map_err(|_| "the salt is not 16 bytes")?;
        if compute_terms_hash(&salt, &proof["terms"])? != commitment.terms_hash {
            return Err("other terms".into());
        }
    }
    let options = VerifyOptions {
        witness_policy: (!witnesses.is_empty()).then(|| WitnessPolicy {
            trusted_witnesses: &witnesses,
            min_witnesses: quorum.unwrap_or(1),
        }),
        allow_incomplete: field(input, "allow_incomplete")?,
    };
    Ok(verify_with_options(
        &serde_json::from_value(input["receipt"].clone())?,
        &commitment,
        &field::<Vec<_>>(input, "public_keys")?,
        &field::<Vec<_>>(input, "mandates")?,
        field::<Option<DisclosureProof>>(input, "disclosure")?.as_ref(),
        &options,
    )?)
}

#[test]
fn canonical_json_is_written_as_in_every_other_language() {
    let file: Value = serde_json::from_str(include_str!("../../../testdata/jcs.json")).unwrap();
    for case in file.as_array().unwrap() {
        let value: Value = serde_json::from_str(case["input"].as_str().unwrap()).unwrap();
        assert_eq!(
            canonicalize_struct(&value).unwrap(),
            case["canonical"],
            "{case}"
        );
    }
}

/// Somebody else writes what a verifier reads. Whatever is changed in a receipt, it must answer,
/// and may accept only what still says the same. More rounds: `NOTARY_FUZZ_ROUNDS=1000000`.
#[test]
fn damaged_receipts_never_crash_the_verifier() {
    let file: Value =
        serde_json::from_str(include_str!("../../../testdata/receipts.json")).unwrap();
    let good: Vec<&Value> = file["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["accepted"].is_object() && c["input"].get("terms_proof").is_none())
        .collect();
    let rounds = std::env::var("NOTARY_FUZZ_ROUNDS").map_or(3000, |n| n.parse().unwrap());
    let mut rng = rand::rngs::StdRng::seed_from_u64(rounds);
    for _ in 0..rounds {
        let mut input = good[rng.gen_range(0..good.len())]["input"].clone();
        let before = input["receipt"]["checkpoint"]["root_hash"].clone();
        damage(&mut input, &mut rng);
        if judge(&input).is_ok() {
            assert_eq!(
                input["receipt"]["checkpoint"]["root_hash"], before,
                "{input}"
            );
        }
    }
}

/// Changes one value somewhere inside.
fn damage(value: &mut Value, rng: &mut rand::rngs::StdRng) {
    let inside = match value {
        Value::Object(map) if !map.is_empty() && rng.gen_bool(0.95) => {
            let at = rng.gen_range(0..map.len());
            map.values_mut().nth(at)
        }
        Value::Array(list) if !list.is_empty() && rng.gen_bool(0.95) => {
            let at = rng.gen_range(0..list.len());
            list.get_mut(at)
        }
        _ => None,
    };
    if let Some(inside) = inside {
        return damage(inside, rng);
    }
    *value = match (rng.gen_range(0..8), &*value) {
        (0, _) => Value::Null,
        (1, _) => json!(u64::MAX),
        (2, _) => json!([]),
        (3, _) => json!(-1.5e300),
        (4, _) => json!("é".repeat(50)),
        (_, Value::String(text)) if !text.is_empty() => {
            let mut chars: Vec<char> = text.chars().collect();
            let at = rng.gen_range(0..chars.len());
            match rng.gen_range(0..3) {
                0 => chars[at] = rng.gen_range(' '..'\u{100}'),
                1 => chars.truncate(at),
                _ => chars.insert(at, '0'),
            }
            Value::String(chars.into_iter().collect())
        }
        (_, Value::Number(n)) => json!(n.as_i64().unwrap_or(0) + rng.gen_range(-2..3)),
        _ => json!({}),
    };
}

/// What is hashed must read back as the same value, and have one form only.
#[test]
fn canonical_json_reads_back_as_the_same_value() {
    let file: Value =
        serde_json::from_str(include_str!("../../../testdata/receipts.json")).unwrap();
    let mut rng = rand::rngs::StdRng::seed_from_u64(1);
    for case in file["cases"].as_array().unwrap() {
        for _ in 0..30 {
            let mut value = case["input"].clone();
            damage(&mut value, &mut rng);
            let Ok(text) = canonicalize_struct(&value) else {
                continue;
            };
            let read: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(canonicalize_struct(&read).unwrap(), text);
        }
    }
}
