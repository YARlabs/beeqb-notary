use notary_core::Timestamp;
use notary_core::envelope::{Recipient, open_evidence};
use notary_core::jcs::compute_terms_hash;
use notary_core::keys::{EncryptionKeyPair, SigningKeyPair, sign_mandate};
use notary_core::merkle::EvidenceBundle;
use notary_core::types::{
    CommitmentKind, CommitmentPayload, EventType, IdentityLevel, MandateConfirm, MandateLimits,
    MandatePayload, MandateScope, MoneyAmount, PROTOCOL_VERSION, Party, SignedBy, SignedMandate,
    StorageMode,
};
use notary_sdk::{NotaryClient, SdkError};
use notary_server::api::build_app;
use notary_server::init_state;
use rust_decimal::Decimal;
use serde_json::json;
use std::time::Duration;
use tempfile::TempDir;

#[path = "../../../crates/notary-server/tests/support/mod.rs"]
mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rust_sdk_full_e2e_flow_against_live_server() {
    let db = support::TestDb::new().await;

    let temp_dir = TempDir::new().unwrap();
    let config = db.config("notary.rustsdk.test", temp_dir.path());
    let state = init_state(config).await.unwrap();
    let app = build_app(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = NotaryClient::new(format!("http://{addr}"));
    assert_eq!(client.healthz().await.unwrap()["status"], "ok");
    assert_eq!(client.readyz().await.unwrap()["status"], "ready");
    let wk = client.well_known().await.unwrap();

    let principal = SigningKeyPair::generate();
    let principal_enc = EncryptionKeyPair::generate();
    let agent = SigningKeyPair::generate();
    let agent_enc = EncryptionKeyPair::generate();

    client
        .keys()
        .register(
            &principal,
            Some(&principal_enc.enc_pubkey_string()),
            IdentityLevel::L0,
        )
        .await
        .unwrap();
    client
        .keys()
        .register(
            &agent,
            Some(&agent_enc.enc_pubkey_string()),
            IdentityLevel::L0,
        )
        .await
        .unwrap();

    let now = Timestamp::now();
    let m_payload = MandatePayload {
        version: PROTOCOL_VERSION,
        principal: principal.key_id(),
        agent: agent.key_id(),
        scope: MandateScope {
            kinds: vec![CommitmentKind::Purchase],
            schemas: None,
        },
        limits: MandateLimits {
            max_amount: Some(MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(500, 0),
            }),
            counterparties: None,
        },
        confirm: MandateConfirm {
            above: Some(MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(100, 0),
            }),
        },
        valid_from: now - Duration::from_hours(1),
        valid_until: now + Duration::from_hours(24),
    };
    let mid = m_payload.mandate_id().unwrap();
    let mandate = SignedMandate {
        mandate_id: mid.clone(),
        payload: m_payload,
        signature: sign_mandate(&principal, &mid),
        agent_signature: None,
    };
    client
        .mandates()
        .create(&principal, &mandate)
        .await
        .unwrap();
    client.mandates().accept(&agent, &mid).await.unwrap();
    assert_eq!(
        client.mandates().list(&principal).await.unwrap()["mandates"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 1. Seal & upload evidence with principal included
    let terms = json!({"booking": "Hotel", "price": "250 EUR"});
    let bundle = EvidenceBundle {
        terms: terms.clone(),
        transcript_turns: vec![json!({"from": "agent", "text": "Booking 250 EUR"})],
        attachments: vec![],
        page_snapshots: vec![],
        salt: None,
    };
    let ev_root = client
        .evidence()
        .seal_and_upload(
            &agent,
            &bundle,
            &[
                Recipient {
                    key_id: principal.key_id(),
                    enc_pubkey: principal_enc.enc_pubkey_string(),
                },
                Recipient {
                    key_id: agent.key_id(),
                    enc_pubkey: agent_enc.enc_pubkey_string(),
                },
            ],
            Some(&principal.key_id()),
        )
        .await
        .unwrap();

    // Principal fetches and decrypts sealed evidence
    let fetched_env: notary_core::envelope::SealedEnvelope =
        serde_json::from_value(client.evidence().get(&principal, &ev_root).await.unwrap()).unwrap();
    let plain = open_evidence(&fetched_env, &principal.key_id(), &principal_enc.secret).unwrap();
    assert_eq!(plain, serde_json::to_vec(&bundle).unwrap());

    // 2. Agent attempts purchase > confirm.above -> SdkError::NeedsHuman
    let terms_hash = compute_terms_hash(&[51u8; 16], &terms).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Purchase,
        terms_hash,
        evidence_root: Some(ev_root),
        storage_mode: StorageMode::Sealed,
        parties: vec![Party {
            key_id: agent.key_id(),
            role: "buyer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({ "amount": { "currency": "EUR", "value": "250" } })),
    };
    let cid = commitment.commitment_id().unwrap();
    let err = client
        .commitments()
        .create(
            &agent,
            &commitment,
            SignedBy::Agent,
            Some(&mid),
            Some(&MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(250, 0),
            }),
            Some("sdk-idem-1"),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, SdkError::NeedsHuman { .. }));

    // 3. Principal checks approvals.pending and signs
    let pending = client.approvals().pending(&principal).await.unwrap();
    assert_eq!(pending["pending"].as_array().unwrap().len(), 1);
    let act_receipt = client
        .commitments()
        .sign(&principal, &commitment, SignedBy::Human, None, None)
        .await
        .unwrap();
    assert_eq!(act_receipt.event, "activated");

    // 4. Record fulfilled event, fetch receipt, and verify offline
    let ev_receipt = client
        .commitments()
        .event(&agent, &cid, EventType::Fulfilled, None)
        .await
        .unwrap();
    assert_eq!(ev_receipt.event, "fulfilled");

    let fetched_rec = client.receipts().get(&principal, &cid).await.unwrap();
    let listed = client.mandates().list(&principal).await.unwrap();
    let mandate: SignedMandate =
        serde_json::from_value(listed["mandates"][0]["mandate"].clone()).unwrap();
    let report = client
        .verify(&fetched_rec, &commitment, &wk.public_keys, &[mandate], None)
        .unwrap();
    assert_eq!(report.commitment_id, cid);

    let chain = client.commitments().chain(&principal, &cid).await.unwrap();
    assert_eq!(chain["head"], cid);
    assert_eq!(chain["chain"].as_array().unwrap().len(), 1);

    // 5. Public log endpoints
    let cp = client.log().checkpoint().await.unwrap();
    assert!(cp.payload.tree_size >= 4);
    let entries = client
        .log()
        .entries(0, Some(cp.payload.tree_size))
        .await
        .unwrap();
    assert_eq!(
        entries["entries"].as_array().unwrap().len() as u64,
        cp.payload.tree_size
    );

    // 6. A key changes hands with the consent of both keys.
    let next = SigningKeyPair::generate();
    client.keys().rotate(&principal, &next, None).await.unwrap();

    // 7. Something that is not a notary gives an error, not an empty success.
    let page = axum::Router::new().route("/healthz", axum::routing::get(|| async { "<html>" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, page).await });
    let other = NotaryClient::new(format!("http://{addr}"));
    assert!(matches!(other.healthz().await, Err(SdkError::Json(_))));

    drop(db);
}
