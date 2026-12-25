use notary_core::Timestamp;
use notary_core::envelope::{
    Recipient, SealedEnvelope, escrow_evidence, open_escrowed, open_evidence, release_share,
    seal_evidence, shamir_combine_2_of_3, shamir_split_2_of_3,
};
use notary_core::jcs::{
    canonicalize_json, canonicalize_struct, compute_clauses_terms_hash, compute_terms_hash,
    sha256_prefixed,
};
use notary_core::keys::{
    EncryptionKeyPair, SigningKeyPair, sign_checkpoint, sign_commitment, sign_event,
    sign_http_request, sign_mandate, sign_mandate_acceptance, verify_commitment_signature,
    verify_event_signature, verify_http_request_signature, verify_mandate_signature,
};
use notary_core::merkle::{
    EvidenceAttachment, EvidenceBundle, MerkleTree, empty_tree_root, hash_leaf,
    verify_consistency_proof, verify_disclosure_proof, verify_inclusion_proof,
};
use notary_core::types::{
    Checkpoint, CheckpointPayload, CommitmentKind, CommitmentPayload, IdentityLevel,
    LogEntryPayload, MandateConfirm, MandateLimits, MandatePayload, MandateScope, MoneyAmount,
    NotaryPublicKeyInfo, PROTOCOL_VERSION, Party, PartySignatureRecord, Receipt, SignedBy,
    SignedMandate, StorageMode,
};
use notary_core::{CoreError, verify};
use rust_decimal::Decimal;
use serde_json::json;
use std::time::Duration;

#[test]
fn jcs_determinism_and_rfc8785() {
    let a = json!({"b": 2, "a": 1, "nested": {"z": true, "a": [3, 2, 1]}});
    let b = json!({"nested": {"a": [3, 2, 1], "z": true}, "a": 1, "b": 2});
    assert_eq!(
        canonicalize_json(&a).unwrap(),
        canonicalize_json(&b).unwrap()
    );
    assert_eq!(
        canonicalize_json(&a).unwrap(),
        r#"{"a":1,"b":2,"nested":{"a":[3,2,1],"z":true}}"#
    );

    // RFC 8785 Section 3.2.2 / number formatting
    let num = json!({"n": 1e+2, "neg_zero": -0.0});
    assert_eq!(
        canonicalize_json(&num).unwrap(),
        r#"{"n":100,"neg_zero":0}"#
    );

    let salt = [7u8; 16];
    assert_eq!(
        compute_terms_hash(&salt, &a).unwrap(),
        compute_terms_hash(&salt, &b).unwrap()
    );
    let other_salt = [8u8; 16];
    assert_ne!(
        compute_terms_hash(&salt, &a).unwrap(),
        compute_terms_hash(&other_salt, &a).unwrap()
    );
}

#[test]
fn ed25519_domain_separation() {
    let key = SigningKeyPair::generate();
    let key_id = key.key_id();
    let cid = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
    let terms = "sha256:0000000000000000000000000000000000000000000000000000000000000002";
    let parties = "sha256:0000000000000000000000000000000000000000000000000000000000000003";

    let commit_sig = sign_commitment(&key, cid, terms, parties);
    verify_commitment_signature(&key_id, cid, terms, parties, &commit_sig).unwrap();

    // Wrong commitment_id fails
    assert!(
        verify_commitment_signature(
            &key_id,
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            terms,
            parties,
            &commit_sig
        )
        .is_err()
    );

    // Domain separation: commit sig cannot verify as mandate, event, or http request
    assert!(verify_mandate_signature(&key_id, cid, &commit_sig).is_err());
    assert!(verify_event_signature(&key_id, cid, "fulfilled", "", &commit_sig).is_err());
    assert!(
        verify_http_request_signature(
            &key_id,
            "POST",
            "/v1/commitments",
            "123",
            "n1",
            "",
            &commit_sig
        )
        .is_err()
    );

    let event_sig = sign_event(&key, cid, "fulfilled", "");
    verify_event_signature(&key_id, cid, "fulfilled", "", &event_sig).unwrap();

    let http_sig = sign_http_request(
        &key,
        "POST",
        "/v1/commitments",
        "1700000000",
        "abc",
        "deadbeef",
    );
    verify_http_request_signature(
        &key_id,
        "POST",
        "/v1/commitments",
        "1700000000",
        "abc",
        "deadbeef",
        &http_sig,
    )
    .unwrap();
}

#[test]
fn merkle_rfc9162_inclusion_and_consistency_all_sizes() {
    let empty = MerkleTree::new();
    assert_eq!(empty.root(), empty_tree_root());
    assert!(empty.inclusion_proof(0, 0).is_err());

    let mut tree = MerkleTree::new();
    for i in 0..33usize {
        tree.push_leaf(format!("leaf-{i}").as_bytes());
    }

    // Test inclusion proofs at various tree sizes (powers of 2 and non-powers of 2)
    for size in [1u64, 2, 3, 4, 5, 7, 8, 15, 16, 17, 32, 33] {
        let root = tree.root_at(size).unwrap();
        for idx in 0..size {
            let leaf_h = tree.leaf_hash(idx).unwrap();
            let proof = tree.inclusion_proof(idx, size).unwrap();
            verify_inclusion_proof(idx, size, &leaf_h, &proof, &root).unwrap();

            // Tampering with leaf hash must fail
            let mut bad_leaf = leaf_h;
            bad_leaf[0] ^= 0xff;
            assert!(verify_inclusion_proof(idx, size, &bad_leaf, &proof, &root).is_err());

            // Tampering with root must fail
            let mut bad_root = root;
            bad_root[0] ^= 0xff;
            assert!(verify_inclusion_proof(idx, size, &leaf_h, &proof, &bad_root).is_err());
        }
    }

    // Test consistency proofs for all pairs 1 <= m <= n <= 33
    for m in 1u64..=33 {
        let r1 = tree.root_at(m).unwrap();
        for n in m..=33 {
            let r2 = tree.root_at(n).unwrap();
            let proof = tree.consistency_proof(m, n).unwrap();
            verify_consistency_proof(m, n, &r1, &r2, &proof).unwrap();

            if m < n {
                let mut bad_r1 = r1;
                bad_r1[0] ^= 0x01;
                assert!(verify_consistency_proof(m, n, &bad_r1, &r2, &proof).is_err());
            }
        }
    }
}

#[test]
fn evidence_bundle_and_selective_disclosure() {
    let bundle = EvidenceBundle {
        terms: json!({"item": "Apartment", "price": "300 EUR"}),
        transcript_turns: vec![
            json!({"from": "agent", "text": "Confirming 300 EUR"}),
            json!({"from": "seller", "text": "Agreed"}),
        ],
        attachments: vec![EvidenceAttachment {
            name: "policy.txt".into(),
            content_type: "text/plain".into(),
            data_b64: "RnJlZSBjYW5jZWxsYXRpb24=".into(),
        }],
        page_snapshots: vec![],
        salt: None,
    };

    let (root, _tree, _leaves) = bundle.build_evidence_tree().unwrap();
    let proof = bundle.disclosure_proof(1).unwrap();
    verify_disclosure_proof(&proof, &root).unwrap();

    // Tampered leaf fails
    let mut tampered = proof.clone();
    tampered.leaf = json!({"kind": "transcript_turn", "index": 1, "value": {"from": "seller", "text": "Disagreed"}});
    assert!(verify_disclosure_proof(&tampered, &root).is_err());

    // Clause-level selective disclosure
    let salt = [42u8; 16];
    let clauses = vec![
        json!({"clause": "price", "val": 100}),
        json!({"clause": "cancel", "days": 3}),
    ];
    let (clauses_root, ctree) = compute_clauses_terms_hash(&salt, &clauses).unwrap();
    let inc = ctree.inclusion_proof(0, 2).unwrap();
    let mut leaf0 = Vec::from(salt);
    leaf0.extend_from_slice(canonicalize_json(&clauses[0]).unwrap().as_bytes());
    let l0_hash = hash_leaf(&leaf0);
    let root_bytes = notary_core::jcs::parse_sha256_prefixed(&clauses_root).unwrap();
    verify_inclusion_proof(0, 2, &l0_hash, &inc, &root_bytes).unwrap();
}

#[test]
fn hpke_envelope_and_shamir_2_of_3() {
    let principal_sig = SigningKeyPair::generate();
    let principal_enc = EncryptionKeyPair::generate();
    let agent_sig = SigningKeyPair::generate();
    let agent_enc = EncryptionKeyPair::generate();
    let stranger_sig = SigningKeyPair::generate();
    let stranger_enc = EncryptionKeyPair::generate();

    let evidence_root = sha256_prefixed(b"evidence");
    let plaintext = b"confidential negotiation transcript and terms";

    // Enforcing principal inclusion rejects missing principal
    let err = seal_evidence(
        plaintext,
        &evidence_root,
        &[Recipient {
            key_id: agent_sig.key_id(),
            enc_pubkey: agent_enc.enc_pubkey_string(),
        }],
        Some(&principal_sig.key_id()),
    )
    .unwrap_err();
    assert!(matches!(err, CoreError::MissingPrincipalRecipient(_)));

    // Valid seal with principal + agent
    let env = seal_evidence(
        plaintext,
        &evidence_root,
        &[
            Recipient {
                key_id: principal_sig.key_id(),
                enc_pubkey: principal_enc.enc_pubkey_string(),
            },
            Recipient {
                key_id: agent_sig.key_id(),
                enc_pubkey: agent_enc.enc_pubkey_string(),
            },
        ],
        Some(&principal_sig.key_id()),
    )
    .unwrap();

    // Both principal and agent decrypt
    assert_eq!(
        open_evidence(&env, &principal_sig.key_id(), &principal_enc.secret).unwrap(),
        plaintext
    );
    assert_eq!(
        open_evidence(&env, &agent_sig.key_id(), &agent_enc.secret).unwrap(),
        plaintext
    );

    // Stranger fails
    assert!(open_evidence(&env, &stranger_sig.key_id(), &stranger_enc.secret).is_err());

    // Tampered evidence_root (AAD) fails
    let mut bad_env = env.clone();
    bad_env.evidence_root = sha256_prefixed(b"wrong");
    assert!(open_evidence(&bad_env, &principal_sig.key_id(), &principal_enc.secret).is_err());

    // Shamir 2-of-3 secret sharing
    let cek = [0xABu8; 32];
    let shares = shamir_split_2_of_3(&cek);
    assert_eq!(shamir_combine_2_of_3(&shares[0], &shares[1]).unwrap(), cek);
    assert_eq!(shamir_combine_2_of_3(&shares[0], &shares[2]).unwrap(), cek);
    assert_eq!(shamir_combine_2_of_3(&shares[1], &shares[2]).unwrap(), cek);
    assert!(shamir_combine_2_of_3(&shares[0], &shares[0]).is_err());
}

/// Any two of three holders open escrowed evidence, whoever wrote it; one alone never does.
#[test]
fn escrowed_evidence_takes_two_of_three() {
    #[derive(serde::Deserialize)]
    struct Vector {
        plaintext: String,
        holders: Vec<serde_json::Value>,
        envelope: SealedEnvelope,
    }
    let vector: Vector =
        serde_json::from_str(include_str!("../../../testdata/escrow.json")).unwrap();
    let keys: Vec<(Recipient, EncryptionKeyPair)> = vector
        .holders
        .iter()
        .map(|h| {
            let secret = hex::decode(h["enc_secret_hex"].as_str().unwrap()).unwrap();
            (
                serde_json::from_value(h.clone()).unwrap(),
                EncryptionKeyPair::from_bytes(&secret.try_into().unwrap()),
            )
        })
        .collect();
    let holders: Vec<Recipient> = keys.iter().map(|k| k.0.clone()).collect();
    let plaintext = vector.plaintext.as_bytes();
    let root = &vector.envelope.evidence_root;
    let own = escrow_evidence(plaintext, root, &holders).unwrap();
    for env in [&vector.envelope, &own] {
        env.validate(true).unwrap();
        assert!(env.validate(false).is_err());
        for (i, (from, from_key)) in keys.iter().enumerate() {
            assert!(open_evidence(env, &from.key_id, &from_key.secret).is_err());
            for (j, (to, to_key)) in keys.iter().enumerate() {
                let share = release_share(env, &from.key_id, &from_key.secret, to).unwrap();
                let opened = open_escrowed(env, &to.key_id, &to_key.secret, &share);
                assert_eq!(opened.is_ok(), i != j, "{i} {j}");
                assert_eq!(opened.unwrap_or(plaintext.to_vec()), plaintext);
                // The share is of use to nobody else.
                let (third, third_key) = &keys[if i == j { (i + 1) % 3 } else { 3 - i - j }];
                if third.key_id != to.key_id {
                    assert!(open_escrowed(env, &third.key_id, &third_key.secret, &share).is_err());
                }
            }
        }
    }
    assert!(escrow_evidence(plaintext, root, &holders[..2]).is_err());
    let twice = [holders[0].clone(), holders[1].clone(), holders[0].clone()];
    assert!(escrow_evidence(plaintext, root, &twice).is_err());
}

#[test]
fn offline_verify_and_forward_compatibility() {
    let notary_key = SigningKeyPair::generate();
    let principal = SigningKeyPair::generate();
    let agent = SigningKeyPair::generate();
    let seller = SigningKeyPair::generate();

    let now = Timestamp::now();
    let terms = json!({"amount": "120", "currency": "EUR", "item": "Room"});
    let terms_hash = compute_terms_hash(&[1u8; 16], &terms).unwrap();

    let bundle = EvidenceBundle {
        terms: terms.clone(),
        transcript_turns: vec![json!({"msg": "ok"})],
        attachments: vec![],
        page_snapshots: vec![],
        salt: None,
    };
    let (evidence_root, _, _) = bundle.build_evidence_tree().unwrap();
    let disclosure = bundle.disclosure_proof(0).unwrap();

    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: Some(evidence_root),
        storage_mode: StorageMode::Sealed,
        parties: vec![
            Party {
                key_id: agent.key_id(),
                role: "buyer".into(),
                must_sign: true,
            },
            Party {
                key_id: seller.key_id(),
                role: "seller".into(),
                must_sign: true,
            },
        ],
        quorum: None,
        prev: None,
        valid_until: Some(now + Duration::from_hours(24 * 7)),
        meta: Some(json!({"schema": "rental/v1"})),
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    // Mandate signed by principal
    let mandate_payload = MandatePayload {
        version: PROTOCOL_VERSION,
        principal: principal.key_id(),
        agent: agent.key_id(),
        scope: MandateScope {
            kinds: vec![CommitmentKind::Bilateral],
            schemas: Some(vec!["rental/v1".into()]),
        },
        limits: MandateLimits {
            max_amount: Some(MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(400, 0),
            }),
            counterparties: None,
        },
        confirm: MandateConfirm {
            above: Some(MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(150, 0),
            }),
        },
        valid_from: now - Duration::from_hours(1),
        valid_until: now + Duration::from_hours(24),
    };
    let mandate_id = mandate_payload.mandate_id().unwrap();
    let mandate = SignedMandate {
        mandate_id: mandate_id.clone(),
        payload: mandate_payload,
        signature: sign_mandate(&principal, &mandate_id),
        agent_signature: Some(sign_mandate_acceptance(&agent, &mandate_id)),
    };

    let leaf_payload = LogEntryPayload::CommitmentActivated {
        version: PROTOCOL_VERSION,
        commitment_id: cid.clone(),
        timestamp: now,
    };
    let leaf_jcs = canonicalize_struct(&leaf_payload).unwrap();
    let mut tree = MerkleTree::new();
    tree.push_leaf(b"prior-entry");
    let leaf_index = tree.push_leaf(leaf_jcs.as_bytes());
    let leaf_hash = format!("sha256:{}", hex::encode(hash_leaf(leaf_jcs.as_bytes())));
    let root_hash = format!("sha256:{}", hex::encode(tree.root()));
    let inclusion_proof: Vec<String> = tree
        .inclusion_proof(leaf_index, tree.len())
        .unwrap()
        .into_iter()
        .map(|h| format!("sha256:{}", hex::encode(h)))
        .collect();

    let cp_payload = CheckpointPayload {
        version: PROTOCOL_VERSION,
        notary_id: "notary.local".into(),
        notary_key_id: notary_key.key_id(),
        tree_size: tree.len(),
        root_hash,
        timestamp: now,
    };
    let cp_sig = sign_checkpoint(&notary_key, &canonicalize_struct(&cp_payload).unwrap());
    let checkpoint = Checkpoint {
        payload: cp_payload,
        signature: cp_sig,
        witness_cosignatures: vec![],
        timestamp_anchors: vec![],
    };

    let receipt = Receipt {
        version: PROTOCOL_VERSION,
        notary_id: "notary.local".into(),
        notary_key_id: notary_key.key_id(),
        commitment_id: cid.clone(),
        event: "activated".into(),
        leaf_index,
        leaf_hash,
        leaf_payload,
        inclusion_proof,
        checkpoint,
        signatures: vec![
            PartySignatureRecord {
                party_key_id: agent.key_id(),
                signed_by: SignedBy::Agent,
                mandate_id: Some(mandate_id),
                principal: Some(principal.key_id()),
                signature: sign_commitment(&agent, &cid, &terms_hash, &phash),
                attested_by: None,
                identity_level: IdentityLevel::L0,
                signed_at: now,
            },
            PartySignatureRecord {
                party_key_id: seller.key_id(),
                signed_by: SignedBy::Human,
                mandate_id: None,
                principal: None,
                signature: sign_commitment(&seller, &cid, &terms_hash, &phash),
                attested_by: None,
                identity_level: IdentityLevel::L0,
                signed_at: now,
            },
        ],
        witness_cosignatures: vec![],
        timestamp_anchors: vec![],
    };

    let notary_keys = vec![NotaryPublicKeyInfo {
        notary_key_id: notary_key.key_id(),
        pubkey: notary_key.key_id(),
        active: true,
        valid_from: now - Duration::from_hours(24),
        rotated_at: None,
    }];

    let report = verify(
        &receipt,
        &commitment,
        &notary_keys,
        std::slice::from_ref(&mandate),
        Some(&disclosure),
    )
    .unwrap();
    assert_eq!(report.commitment_id, cid);
    assert_eq!(report.verified_parties.len(), 2);
    assert!(report.disclosure_verified);

    // Forward-compatible deserialization: inject unknown future fields (e.g., federation_quorum)
    let mut receipt_val = serde_json::to_value(&receipt).unwrap();
    receipt_val["future_federation_field"] = json!({"peer": "notary.partner"});
    receipt_val["checkpoint"]["future_cp_ext"] = json!(123);
    let parsed_receipt: Receipt = serde_json::from_value(receipt_val).unwrap();
    verify(
        &parsed_receipt,
        &commitment,
        &notary_keys,
        std::slice::from_ref(&mandate),
        None,
    )
    .unwrap();

    // Missing mandate fails verification
    assert!(verify(&receipt, &commitment, &notary_keys, &[], None).is_err());

    // Tampered commitment terms_hash fails verification
    let mut bad_commitment = commitment.clone();
    bad_commitment.terms_hash = sha256_prefixed(b"tampered");
    assert!(verify(&receipt, &bad_commitment, &notary_keys, &[mandate], None).is_err());
}

/// `evidence_root` is public in the log. With a salt leaf the root of short, guessable terms
/// can no longer be recomputed by an outsider, and disclosure proofs keep working.
#[test]
fn salted_evidence_root_hides_guessable_terms() {
    let plain = EvidenceBundle {
        terms: json!({"price": "300 EUR"}),
        transcript_turns: vec![],
        attachments: vec![],
        page_snapshots: vec![],
        salt: None,
    };
    let salted = EvidenceBundle {
        salt: Some("00112233445566778899aabbccddeeff".into()),
        ..plain.clone()
    };
    let (plain_root, _, _) = plain.build_evidence_tree().unwrap();
    let (salted_root, _, _) = salted.build_evidence_tree().unwrap();
    assert_ne!(plain_root, salted_root);
    let proof = salted.disclosure_proof(0).unwrap();
    verify_disclosure_proof(&proof, &salted_root).unwrap();
}

#[test]
fn witness_timestamp_binding_quorum_and_c2sp() {
    use notary_core::c2sp::{
        C2SP_KEY_TYPE_ED25519, c2sp_verifier_key, format_c2sp_checkpoint_body,
        format_c2sp_signed_note, sign_c2sp_cosignature_v1, sign_c2sp_note_line,
        verify_c2sp_cosignature_v1, verify_c2sp_note_line,
    };
    use notary_core::keys::{sign_witness_checkpoint_at, verify_witness_checkpoint_at};
    use notary_core::types::{TrustedWitness, WitnessCosignature};
    use notary_core::{WitnessPolicy, verify_with_witnesses};

    let notary = SigningKeyPair::generate();
    let alice = SigningKeyPair::generate();
    let w1 = SigningKeyPair::generate();
    let w2 = SigningKeyPair::generate();
    let now = Timestamp::now().trunc_micros();

    let terms_hash = compute_terms_hash(&[7u8; 16], &json!({"witness_test": true})).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![Party {
            key_id: alice.key_id(),
            role: "issuer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();
    let leaf_payload = LogEntryPayload::CommitmentActivated {
        version: PROTOCOL_VERSION,
        commitment_id: cid.clone(),
        timestamp: now,
    };
    let leaf_jcs = canonicalize_struct(&leaf_payload).unwrap();
    let mut tree = MerkleTree::new();
    let idx = tree.push_leaf(leaf_jcs.as_bytes());
    let cp_payload = CheckpointPayload {
        version: PROTOCOL_VERSION,
        notary_id: "notary.witness.test".into(),
        notary_key_id: notary.key_id(),
        tree_size: 1,
        root_hash: format!("sha256:{}", hex::encode(tree.root())),
        timestamp: now,
    };
    let cp_jcs = canonicalize_struct(&cp_payload).unwrap();

    // 1. Timestamp-bound witness signature
    let w1_ts = now;
    let w1_sig = sign_witness_checkpoint_at(&w1, &cp_jcs, w1_ts);
    verify_witness_checkpoint_at(&w1.key_id(), &cp_jcs, w1_ts, &w1_sig).unwrap();
    assert!(
        verify_witness_checkpoint_at(
            &w1.key_id(),
            &cp_jcs,
            w1_ts + Duration::from_secs(5),
            &w1_sig
        )
        .is_err(),
        "tampered witness timestamp must fail verification"
    );

    // 2. C2SP checkpoint, signed note, and cosignature/v1
    let c2sp_body = format_c2sp_checkpoint_body(
        &cp_payload.notary_id,
        cp_payload.tree_size,
        &cp_payload.root_hash,
    )
    .unwrap();
    let vkey = c2sp_verifier_key(
        &cp_payload.notary_id,
        &notary.key_id(),
        C2SP_KEY_TYPE_ED25519,
    )
    .unwrap();
    assert!(vkey.starts_with("notary.witness.test+"));
    let log_sig_line = sign_c2sp_note_line(&notary, &cp_payload.notary_id, &c2sp_body);
    verify_c2sp_note_line(
        &cp_payload.notary_id,
        &notary.key_id(),
        &c2sp_body,
        &log_sig_line,
    )
    .unwrap();
    assert!(
        verify_c2sp_note_line(
            &cp_payload.notary_id,
            &notary.key_id(),
            "tampered\n",
            &log_sig_line
        )
        .is_err()
    );

    let unix_secs = w1_ts.unix() as u64;
    let w1_c2sp = sign_c2sp_cosignature_v1(&w1, "w1", &c2sp_body, unix_secs);
    let parsed_ts = verify_c2sp_cosignature_v1("w1", &w1.key_id(), &c2sp_body, &w1_c2sp).unwrap();
    assert_eq!(parsed_ts, unix_secs);
    assert!(verify_c2sp_cosignature_v1("w1", &w1.key_id(), "wrong\n", &w1_c2sp).is_err());
    assert!(verify_c2sp_cosignature_v1("w2", &w1.key_id(), &c2sp_body, &w1_c2sp).is_err());
    let note = format_c2sp_signed_note(&c2sp_body, &[log_sig_line, w1_c2sp.clone()]);
    assert!(note.contains("\n\n\u{2014} notary.witness.test "));
    assert!(note.contains("\n\u{2014} w1 "));

    // 3. Quorum verification in verify_with_witnesses
    let w2_sig = sign_witness_checkpoint_at(&w2, &cp_jcs, now);
    let receipt = Receipt {
        version: PROTOCOL_VERSION,
        notary_id: "notary.witness.test".into(),
        notary_key_id: notary.key_id(),
        commitment_id: cid.clone(),
        event: "activated".into(),
        leaf_index: idx,
        leaf_hash: format!("sha256:{}", hex::encode(hash_leaf(leaf_jcs.as_bytes()))),
        leaf_payload,
        inclusion_proof: vec![],
        checkpoint: Checkpoint {
            signature: sign_checkpoint(&notary, &cp_jcs),
            payload: cp_payload,
            witness_cosignatures: vec![
                WitnessCosignature {
                    witness_id: "w1".into(),
                    witness_key_id: w1.key_id(),
                    timestamp: w1_ts,
                    signature: w1_sig.clone(),
                    c2sp_signature: Some(w1_c2sp),
                },
                WitnessCosignature {
                    witness_id: "w2".into(),
                    witness_key_id: w2.key_id(),
                    timestamp: now,
                    signature: w2_sig,
                    c2sp_signature: None,
                },
            ],
            timestamp_anchors: vec![],
        },
        signatures: vec![PartySignatureRecord {
            party_key_id: alice.key_id(),
            signed_by: SignedBy::Human,
            mandate_id: None,
            principal: None,
            signature: sign_commitment(&alice, &cid, &terms_hash, &phash),
            attested_by: None,
            identity_level: IdentityLevel::L0,
            signed_at: now,
        }],
        witness_cosignatures: vec![],
        timestamp_anchors: vec![],
    };
    let notary_keys = vec![NotaryPublicKeyInfo {
        notary_key_id: notary.key_id(),
        pubkey: notary.key_id(),
        active: true,
        valid_from: now,
        rotated_at: None,
    }];
    let trusted = vec![
        TrustedWitness {
            witness_id: "w1".into(),
            pubkey: w1.key_id(),
            endpoint_url: None,
            active: true,
        },
        TrustedWitness {
            witness_id: "w2".into(),
            pubkey: w2.key_id(),
            endpoint_url: None,
            active: true,
        },
    ];

    let report = verify_with_witnesses(
        &receipt,
        &commitment,
        &notary_keys,
        &[],
        None,
        Some(&WitnessPolicy {
            trusted_witnesses: &trusted,
            min_witnesses: 2,
        }),
    )
    .unwrap();
    assert_eq!(report.verified_witnesses, vec!["w1", "w2"]);

    // Quorum failure when min_witnesses = 3
    assert!(
        verify_with_witnesses(
            &receipt,
            &commitment,
            &notary_keys,
            &[],
            None,
            Some(&WitnessPolicy {
                trusted_witnesses: &trusted,
                min_witnesses: 3,
            }),
        )
        .is_err()
    );

    // Mismatched witness pubkey rejected
    let wrong_trusted = vec![TrustedWitness {
        witness_id: "w1".into(),
        pubkey: w2.key_id(),
        endpoint_url: None,
        active: true,
    }];
    assert!(
        verify_with_witnesses(
            &receipt,
            &commitment,
            &notary_keys,
            &[],
            None,
            Some(&WitnessPolicy {
                trusted_witnesses: &wrong_trusted,
                min_witnesses: 1,
            }),
        )
        .is_err()
    );

    // Tampered witness signature rejected
    let mut bad_receipt = receipt.clone();
    bad_receipt.checkpoint.witness_cosignatures[0].timestamp += Duration::from_secs(1);
    assert!(
        verify_with_witnesses(
            &bad_receipt,
            &commitment,
            &notary_keys,
            &[],
            None,
            Some(&WitnessPolicy {
                trusted_witnesses: &trusted,
                min_witnesses: 1,
            }),
        )
        .is_err()
    );
}

/// Written by the Node implementation: evidence sealed earlier, or by another client, must stay
/// readable whatever library this crate uses.
#[test]
fn opens_an_envelope_of_another_implementation() {
    let envelope = serde_json::from_value(serde_json::json!({
        "version": 1,
        "cipher": "chacha20poly1305+hpke-x25519",
        "evidence_root": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "nonce_b64": "s1F8TzssjNI2NC13",
        "ciphertext_b64": "/jUtWPE/wcOZhsFOCn4cRisEdqPFQnNIQ9A=",
        "wrapped_ceks": [
            {
                "recipient_key_id": "ed25519:a",
                "recipient_enc_pubkey": "x25519:E75P6uryBMf9M1j8nAByGIHRdCeBKCJ-xnTzf3_pe20",
                "encapped_key_b64": "gVN9h+TCp/ptGAXmh88tjnI+LGC+f1tvPCb5nb8jBFQ=",
                "wrapped_cek_b64": "Xd2lcZZkCZAjgSDqKuPuzPo/Rgam/JZYILJKd1Eoh2xPYWH2/K1vXH7tY+fwZ/1S"
            }
        ]
    }))
    .unwrap();
    let secret = EncryptionKeyPair::from_bytes(&[7; 32]).secret;
    assert_eq!(
        open_evidence(&envelope, "ed25519:a", &secret).unwrap(),
        b"old bundle"
    );
}

/// `testdata/evidence.json` was written by mcp/notary-mcp: both sides must reach the same root.
#[test]
fn evidence_roots_agree_with_the_node_server() {
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../../testdata/evidence.json")).unwrap();
    for case in cases {
        let bundle: EvidenceBundle = serde_json::from_value(case["bundle"].clone()).unwrap();
        assert_eq!(
            bundle.build_evidence_tree().unwrap().0,
            case["evidence_root"],
            "{case}"
        );
    }
}
