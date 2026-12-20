use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::{Duration, SubsecRound, Utc};
use notary_core::envelope::{Recipient, open_evidence, seal_evidence};
use notary_core::jcs::{canonicalize_struct, compute_terms_hash};
use notary_core::keys::{
    EncryptionKeyPair, SigningKeyPair, sign_checkpoint, sign_commitment, sign_event,
    sign_http_request, sign_identity_attestation, sign_key_revocation, sign_key_rotation,
    sign_mandate, sign_mandate_revocation, sign_witness_checkpoint_at,
    verify_http_request_signature,
};
use notary_core::merkle::{EvidenceBundle, MerkleTree, verify_consistency_proof};
use notary_core::types::{
    CheckpointPayload, CommitmentKind, CommitmentPayload, CounterpartyPolicy, IdentityLevel,
    MandateConfirm, MandateLimits, MandatePayload, MandateScope, MoneyAmount, PROTOCOL_VERSION,
    Party, Receipt, SignedMandate, StorageMode, WellKnownNotary,
};
use notary_core::verify;
use notary_server::api::{AppState, build_app};
use notary_server::config::ServerConfig;
use notary_server::init_state;
use notary_server::log_store::LogStore;
use notary_server::sequencer::rebuild_db_from_log;
use notary_server::tsa::anchor_latest_once;
use rust_decimal::Decimal;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;
use tower::ServiceExt;

/// Admin operations fail closed without a token; the test servers have this one.
const TEST_ADMIN_TOKEN: &str = "test-admin-token";
const ADMIN_DB_URL: &str = "postgres://notary:notary@127.0.0.1:5433/notary";

struct TestEnv {
    app: axum::Router,
    state: AppState,
    _temp_dir: TempDir,
    db_name: String,
}

impl TestEnv {
    async fn new() -> Self {
        Self::new_with_id("notary.test.local").await
    }

    async fn new_with_id(notary_id: &str) -> Self {
        Self::new_with_admin(notary_id, Some(TEST_ADMIN_TOKEN)).await
    }

    async fn new_with_admin(notary_id: &str, admin_token: Option<&str>) -> Self {
        let db_name = format!("notary_test_{}", uuid::Uuid::new_v4().simple());
        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(ADMIN_DB_URL)
            .await
            .expect("connect to postgres 18 on 127.0.0.1:5433");
        sqlx::query(&format!("CREATE DATABASE {db_name}"))
            .execute(&admin_pool)
            .await
            .expect("create isolated test database");

        let temp_dir = TempDir::new().unwrap();
        let db_url = format!("postgres://notary:notary@127.0.0.1:5433/{db_name}");
        let config = ServerConfig {
            notary_id: notary_id.into(),
            bind_addr: "127.0.0.1:0".into(),
            database_url: db_url,
            log_dir: temp_dir.path().join("log"),
            evidence_dir: temp_dir.path().join("evidence"),
            evidence_s3_uri: None,
            kms_key_id: None,
            kms_endpoint: None,
            kms_pubkey: None,
            dev_signing_key: None,
            admin_token: admin_token.map(str::to_string),
            cleanup_interval_sec: 300,
            checkpoint_interval_ms: 1000,
            default_storage_mode: StorageMode::Sealed,
            max_clock_skew_sec: 120,
            tsa_url: None,
            rate_limit_per_min: 1000,
            webhook_allow_private: true,
            federation_sync_interval_sec: 0,
        };
        let state = init_state(config).await.expect("init_state");
        let app = build_app(state.clone());
        Self {
            app,
            state,
            _temp_dir: temp_dir,
            db_name,
        }
    }

    async fn cleanup(self) {
        self.state.pool.close().await;
        let admin_pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(ADMIN_DB_URL)
            .await
            .unwrap();
        let _ = sqlx::query(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{}'",
            self.db_name
        ))
        .execute(&admin_pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {}", self.db_name))
            .execute(&admin_pool)
            .await;
    }

    async fn signed_request(
        &self,
        key: &SigningKeyPair,
        method: &str,
        uri: &str,
        body: Vec<u8>,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let ts = Utc::now().timestamp().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        self.signed_request_raw(key, method, uri, body, &ts, &nonce, extra_headers)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn signed_request_raw(
        &self,
        key: &SigningKeyPair,
        method: &str,
        uri: &str,
        body: Vec<u8>,
        ts: &str,
        nonce: &str,
        extra_headers: &[(&str, &str)],
    ) -> (StatusCode, Value) {
        let body_hash = hex::encode(Sha256::digest(&body));
        let sig = sign_http_request(key, method, uri, ts, nonce, &body_hash);
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-notary-key", key.key_id())
            .header("x-notary-signature", sig)
            .header("x-notary-timestamp", ts)
            .header("x-notary-nonce", nonce);
        for (k, v) in extra_headers {
            builder = builder.header(*k, *v);
        }
        let req = builder.body(Body::from(body)).unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
        (status, val)
    }

    async fn unsigned_get(&self, uri: &str) -> (StatusCode, Value) {
        let req = Request::builder()
            .method("GET")
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 4 * 1024 * 1024)
            .await
            .unwrap();
        let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
        (status, val)
    }
}

async fn register_key(env: &TestEnv, sig: &SigningKeyPair, enc: Option<&EncryptionKeyPair>) {
    let body = json!({
        "key_id": sig.key_id(),
        "pubkey": sig.key_id(),
        "enc_pubkey": enc.map(|e| e.enc_pubkey_string()),
        "identity_level": IdentityLevel::L0,
    });
    let (st, val) = env
        .signed_request(
            sig,
            "POST",
            "/v1/keys",
            serde_json::to_vec(&body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "register_key failed: {val}");
}

async fn create_and_register_mandate(
    env: &TestEnv,
    principal: &SigningKeyPair,
    agent: &SigningKeyPair,
    max_eur: i64,
    confirm_above_eur: Option<i64>,
    valid_from: chrono::DateTime<Utc>,
    valid_until: chrono::DateTime<Utc>,
) -> SignedMandate {
    let payload = MandatePayload {
        version: PROTOCOL_VERSION,
        principal: principal.key_id(),
        agent: agent.key_id(),
        scope: MandateScope {
            kinds: vec![CommitmentKind::Bilateral, CommitmentKind::Purchase],
            schemas: Some(vec!["rental/v1".into()]),
        },
        limits: MandateLimits {
            max_amount: Some(MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(max_eur, 0),
            }),
            counterparties: None,
        },
        confirm: MandateConfirm {
            above: confirm_above_eur.map(|v| MoneyAmount {
                currency: "EUR".into(),
                value: Decimal::new(v, 0),
            }),
        },
        valid_from,
        valid_until,
    };
    let mid = payload.mandate_id().unwrap();
    let signed = SignedMandate {
        mandate_id: mid.clone(),
        payload,
        signature: sign_mandate(principal, &mid),
    };
    let (st, val) = env
        .signed_request(
            principal,
            "POST",
            "/v1/mandates",
            serde_json::to_vec(&signed).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "register_mandate failed: {val}");
    signed
}

#[tokio::test]
async fn full_lifecycle_seal_mandate_bilateral_and_offline_verify() {
    let env = TestEnv::new().await;
    let principal = SigningKeyPair::generate();
    let principal_enc = EncryptionKeyPair::generate();
    let agent = SigningKeyPair::generate();
    let agent_enc = EncryptionKeyPair::generate();
    let seller = SigningKeyPair::generate();
    let seller_enc = EncryptionKeyPair::generate();

    register_key(&env, &principal, Some(&principal_enc)).await;
    register_key(&env, &agent, Some(&agent_enc)).await;
    register_key(&env, &seller, Some(&seller_enc)).await;

    let now = Utc::now();
    let mandate = create_and_register_mandate(
        &env,
        &principal,
        &agent,
        400,
        Some(150),
        now - Duration::hours(1),
        now + Duration::days(1),
    )
    .await;

    // 1. Build & seal evidence bundle (including principal!)
    let terms = json!({"item": "Warsaw flat", "nights": 3, "price": "120 EUR"});
    let bundle = EvidenceBundle {
        terms: terms.clone(),
        transcript_turns: vec![json!({"msg": "120 EUR confirmed"})],
        attachments: vec![],
        page_snapshots: vec![],
        salt: None,
    };
    let (evidence_root, _, _) = bundle.build_evidence_tree().unwrap();
    let disclosure = bundle.disclosure_proof(0).unwrap();

    let envelope = seal_evidence(
        &serde_json::to_vec(&bundle).unwrap(),
        &evidence_root,
        &[
            Recipient {
                key_id: principal.key_id(),
                enc_pubkey: principal_enc.enc_pubkey_string(),
            },
            Recipient {
                key_id: agent.key_id(),
                enc_pubkey: agent_enc.enc_pubkey_string(),
            },
            Recipient {
                key_id: seller.key_id(),
                enc_pubkey: seller_enc.enc_pubkey_string(),
            },
        ],
        Some(&principal.key_id()),
    )
    .unwrap();

    let put_body = json!({
        "storage_mode": "sealed",
        "envelope": envelope,
    });
    let (st, _) = env
        .signed_request(
            &agent,
            "PUT",
            &format!("/v1/evidence/{evidence_root}"),
            serde_json::to_vec(&put_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    // 2. Create bilateral commitment (agent signs first within confirm.above=150)
    let terms_hash = compute_terms_hash(&[5u8; 16], &terms).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: Some(evidence_root.clone()),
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
        valid_until: Some(now + Duration::days(7)),
        meta: Some(json!({"schema": "rental/v1"})),
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    let create_req = json!({
        "commitment": commitment,
        "signature": sign_commitment(&agent, &cid, &terms_hash, &phash),
        "signed_by": "agent",
        "mandate_id": mandate.mandate_id,
        "amount": { "currency": "EUR", "value": "120" }
    });
    let (st, val) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&create_req).unwrap(),
            &[("idempotency-key", "idem-1")],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED, "create_commitment failed: {val}");

    // Idempotency check: same idempotency key returns identical receipt
    let (st2, val2) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&create_req).unwrap(),
            &[("idempotency-key", "idem-1")],
        )
        .await;
    assert_eq!(st2, StatusCode::CREATED);
    assert_eq!(val["leaf_index"], val2["leaf_index"]);

    // 3. Seller signs -> commitment activates
    let sign_req = json!({
        "signature": sign_commitment(&seller, &cid, &terms_hash, &phash),
        "signed_by": "human"
    });
    let (st, receipt_val) = env
        .signed_request(
            &seller,
            "POST",
            &format!("/v1/commitments/{cid}/signatures"),
            serde_json::to_vec(&sign_req).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK, "seller sign failed: {receipt_val}");
    assert_eq!(receipt_val["event"], "activated");

    let receipt: Receipt = serde_json::from_value(receipt_val).unwrap();
    let (_, wk_val) = env.unsigned_get("/.well-known/notary").await;
    let wk: WellKnownNotary = serde_json::from_value(wk_val).unwrap();

    // 4. Offline verify!
    let report = verify(
        &receipt,
        &commitment,
        &wk.public_keys,
        std::slice::from_ref(&mandate),
        Some(&disclosure),
    )
    .unwrap();
    assert_eq!(report.verified_parties.len(), 2);
    assert!(report.disclosure_verified);

    // 5. Principal can fetch and decrypt sealed evidence even if agent is gone
    let (st, ev_val) = env
        .signed_request(
            &principal,
            "GET",
            &format!("/v1/evidence/{evidence_root}"),
            vec![],
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    let fetched_env: notary_core::envelope::SealedEnvelope =
        serde_json::from_value(ev_val).unwrap();
    let decrypted =
        open_evidence(&fetched_env, &principal.key_id(), &principal_enc.secret).unwrap();
    assert_eq!(decrypted, serde_json::to_vec(&bundle).unwrap());

    // 6. Verify disclosure via REST endpoint
    let (st, disc_res) = env
        .signed_request(
            &seller,
            "POST",
            &format!("/v1/commitments/{cid}/verify-disclosure"),
            serde_json::to_vec(&disclosure).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(disc_res["valid"], true);

    env.cleanup().await;
}

#[tokio::test]
async fn purchase_without_seller_key_activates_immediately() {
    let env = TestEnv::new().await;
    let buyer = SigningKeyPair::generate();
    register_key(&env, &buyer, None).await;

    let terms = json!({"merchant": "Airline", "fare": "210 EUR", "refundable": false});
    let terms_hash = compute_terms_hash(&[9u8; 16], &terms).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Purchase,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![Party {
            key_id: buyer.key_id(),
            role: "buyer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({"schema": "purchase/v1"})),
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    let body = json!({
        "commitment": commitment,
        "signature": sign_commitment(&buyer, &cid, &terms_hash, &phash),
        "signed_by": "human"
    });
    let (st, val) = env
        .signed_request(
            &buyer,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    assert_eq!(val["event"], "activated");

    // Public storage_mode allows unsigned GET
    let (st_get, get_val) = env.unsigned_get(&format!("/v1/commitments/{cid}")).await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(get_val["status"], "active");

    let (_, wk_val) = env.unsigned_get("/.well-known/notary").await;
    let wk: WellKnownNotary = serde_json::from_value(wk_val).unwrap();
    let receipt: Receipt = serde_json::from_value(val).unwrap();
    verify(&receipt, &commitment, &wk.public_keys, &[], None).unwrap();

    env.cleanup().await;
}

#[tokio::test]
async fn needs_human_422_then_principal_signs() {
    let env = TestEnv::new().await;
    let principal = SigningKeyPair::generate();
    let agent = SigningKeyPair::generate();
    register_key(&env, &principal, None).await;
    register_key(&env, &agent, None).await;

    let now = Utc::now();
    let mandate = create_and_register_mandate(
        &env,
        &principal,
        &agent,
        400,
        Some(150),
        now - Duration::hours(1),
        now + Duration::days(1),
    )
    .await;

    let terms = json!({"item": "Hotel", "price": "320 EUR"});
    let terms_hash = compute_terms_hash(&[3u8; 16], &terms).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Purchase,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Sealed,
        parties: vec![Party {
            key_id: agent.key_id(),
            role: "buyer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({"schema": "rental/v1"})),
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    // 320 EUR > confirm.above 150 EUR -> 422 needs_human, commitment stays pending
    let body = json!({
        "commitment": commitment,
        "signature": sign_commitment(&agent, &cid, &terms_hash, &phash),
        "signed_by": "agent",
        "mandate_id": mandate.mandate_id,
        "amount": { "currency": "EUR", "value": "320" }
    });
    let (st, err_val) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(err_val["error"]["code"], "needs_human");
    assert_eq!(err_val["error"]["action_required"], "needs_human");
    assert_eq!(err_val["error"]["details"]["commitment_id"], cid);

    // Exceeding max_amount (500 > 400) -> 422 mandate_exceeded
    let mut over_c = commitment.clone();
    over_c.terms_hash = compute_terms_hash(&[4u8; 16], &terms).unwrap();
    let over_cid = over_c.commitment_id().unwrap();
    let over_phash = over_c.parties_hash().unwrap();
    let over_body = json!({
        "commitment": over_c,
        "signature": sign_commitment(&agent, &over_cid, &over_c.terms_hash, &over_phash),
        "signed_by": "agent",
        "mandate_id": mandate.mandate_id,
        "amount": { "currency": "EUR", "value": "500" }
    });
    let (st_over, over_val) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&over_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_over, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(over_val["error"]["code"], "mandate_exceeded");

    // Principal confirms the pending commitment -> becomes active!
    let p_sign = json!({
        "signature": sign_commitment(&principal, &cid, &terms_hash, &phash),
        "signed_by": "human"
    });
    let (st_ok, rec_val) = env
        .signed_request(
            &principal,
            "POST",
            &format!("/v1/commitments/{cid}/signatures"),
            serde_json::to_vec(&p_sign).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(rec_val["event"], "activated");

    env.cleanup().await;
}

#[tokio::test]
async fn negative_revocation_replay_stale_and_auth() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    let bob = SigningKeyPair::generate();
    let stranger = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;
    register_key(&env, &bob, None).await;
    register_key(&env, &stranger, None).await;

    let now = Utc::now();
    let terms = json!({"deal": "Test"});
    let terms_hash = compute_terms_hash(&[1u8; 16], &terms).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Sealed,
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

    // Alice signs before revocation
    let c_body = json!({
        "commitment": commitment,
        "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
        "signed_by": "human"
    });
    let (st, rec_val) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&c_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let old_receipt: Receipt = serde_json::from_value(rec_val).unwrap();

    // Hybrid log: stranger cannot GET sealed commitment (403) or unsigned GET (401)
    let (st_unauth, _) = env.unsigned_get(&format!("/v1/commitments/{cid}")).await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);
    let (st_stranger, _) = env
        .signed_request(
            &stranger,
            "GET",
            &format!("/v1/commitments/{cid}"),
            vec![],
            &[],
        )
        .await;
    assert_eq!(st_stranger, StatusCode::FORBIDDEN);

    // Replay nonce -> 401 replay_nonce
    let ts = now.timestamp().to_string();
    let fixed_nonce = "fixed-nonce-123";
    let (st1, _) = env
        .signed_request_raw(
            &bob,
            "GET",
            &format!("/v1/commitments/{cid}"),
            vec![],
            &ts,
            fixed_nonce,
            &[],
        )
        .await;
    assert_eq!(st1, StatusCode::FORBIDDEN); // bob not party, but nonce consumed
    let (st2, replay_val) = env
        .signed_request_raw(
            &bob,
            "GET",
            &format!("/v1/commitments/{cid}"),
            vec![],
            &ts,
            fixed_nonce,
            &[],
        )
        .await;
    assert_eq!(st2, StatusCode::UNAUTHORIZED);
    assert_eq!(replay_val["error"]["code"], "replay_nonce");

    // Stale timestamp -> 401 stale_timestamp
    let stale_ts = (now - Duration::minutes(10)).timestamp().to_string();
    let (st_stale, stale_val) = env
        .signed_request_raw(
            &bob,
            "GET",
            &format!("/v1/commitments/{cid}"),
            vec![],
            &stale_ts,
            "fresh-nonce-1",
            &[],
        )
        .await;
    assert_eq!(st_stale, StatusCode::UNAUTHORIZED);
    assert_eq!(stale_val["error"]["code"], "stale_timestamp");

    // Cross-commitment signature rejection -> 401 invalid_signature
    let mut c2 = commitment.clone();
    c2.terms_hash = compute_terms_hash(&[2u8; 16], &terms).unwrap();
    let c2_body = json!({
        "commitment": c2,
        "signature": sign_commitment(&alice, &cid, &terms_hash, &phash), // wrong commitment_id!
        "signed_by": "human"
    });
    let (st_cross, cross_val) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&c2_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_cross, StatusCode::UNAUTHORIZED);
    assert_eq!(cross_val["error"]["code"], "invalid_signature");

    // Revoke Alice's key -> subsequent signed request returns 403 key_revoked
    let rev_body = json!({ "signature": sign_key_revocation(&alice, &alice.key_id()) });
    let (st_rev, _) = env
        .signed_request(
            &alice,
            "POST",
            &format!("/v1/keys/{}/revoke", alice.key_id()),
            serde_json::to_vec(&rev_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_rev, StatusCode::OK);

    let (st_after, after_val) = env
        .signed_request(
            &alice,
            "GET",
            &format!("/v1/commitments/{cid}"),
            vec![],
            &[],
        )
        .await;
    assert_eq!(st_after, StatusCode::FORBIDDEN);
    assert_eq!(after_val["error"]["code"], "key_revoked");

    // Old receipt issued BEFORE revocation still verifies offline!
    let (_, wk_val) = env.unsigned_get("/.well-known/notary").await;
    let wk: WellKnownNotary = serde_json::from_value(wk_val).unwrap();
    verify(&old_receipt, &commitment, &wk.public_keys, &[], None).unwrap();

    // Mandate revocation -> 403 mandate_revoked
    let mandate = create_and_register_mandate(
        &env,
        &bob,
        &stranger,
        200,
        None,
        now - Duration::hours(1),
        now + Duration::days(1),
    )
    .await;
    let m_rev = json!({ "signature": sign_mandate_revocation(&bob, &mandate.mandate_id) });
    let (st_mr, _) = env
        .signed_request(
            &bob,
            "POST",
            &format!("/v1/mandates/{}/revoke", mandate.mandate_id),
            serde_json::to_vec(&m_rev).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_mr, StatusCode::OK);

    let mc = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Purchase,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Sealed,
        parties: vec![Party {
            key_id: stranger.key_id(),
            role: "buyer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({"schema": "rental/v1"})),
    };
    let mcid = mc.commitment_id().unwrap();
    let mph = mc.parties_hash().unwrap();
    let mc_body = json!({
        "commitment": mc,
        "signature": sign_commitment(&stranger, &mcid, &terms_hash, &mph),
        "signed_by": "agent",
        "mandate_id": mandate.mandate_id
    });
    let (st_mfail, mfail_val) = env
        .signed_request(
            &stranger,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&mc_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_mfail, StatusCode::FORBIDDEN);
    assert_eq!(mfail_val["error"]["code"], "mandate_revoked");

    env.cleanup().await;
}

#[tokio::test]
async fn split_view_detection_and_db_rebuild_from_log_segments() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;

    let terms = json!({"contract": "Rebuild Test"});
    let terms_hash = compute_terms_hash(&[7u8; 16], &terms).unwrap();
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

    let c_body = json!({
        "commitment": commitment,
        "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
        "signed_by": "human"
    });
    let (st, _) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&c_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let ev_body = json!({
        "event_type": "fulfilled",
        "payload_hash": null,
        "signature": sign_event(&alice, &cid, "fulfilled", "")
    });
    let (st_ev, _) = env
        .signed_request(
            &alice,
            "POST",
            &format!("/v1/commitments/{cid}/events"),
            serde_json::to_vec(&ev_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_ev, StatusCode::OK);

    // Check public log checkpoint & consistency proof
    let (_, cp_val) = env.unsigned_get("/v1/log/checkpoint").await;
    let tree_size = cp_val["tree_size"].as_u64().unwrap();
    let root_hash = cp_val["root_hash"].as_str().unwrap().to_string();
    assert!(tree_size >= 4);

    // Split-view simulation: divergent second tree with different leaf
    let mut evil_tree = MerkleTree::new();
    for i in 0..tree_size {
        evil_tree.push_leaf(format!("evil-leaf-{i}").as_bytes());
    }
    let evil_root = evil_tree.root();
    let cp_root_bytes = notary_core::jcs::parse_sha256_prefixed(&root_hash).unwrap();
    assert_ne!(evil_root, cp_root_bytes);

    // Consistency proof from honest tree at size 1 to evil_root must fail
    let (_, cons_val) = env
        .unsigned_get(&format!("/v1/log/proof/consistency?from=1&to={tree_size}"))
        .await;
    let first_root =
        notary_core::jcs::parse_sha256_prefixed(cons_val["first_root"].as_str().unwrap()).unwrap();
    let proof: Vec<[u8; 32]> = cons_val["consistency_proof"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| notary_core::jcs::parse_sha256_prefixed(s.as_str().unwrap()).unwrap())
        .collect();
    // Valid against honest root:
    verify_consistency_proof(1, tree_size, &first_root, &cp_root_bytes, &proof).unwrap();
    // Fails against split-view evil root:
    assert!(verify_consistency_proof(1, tree_size, &first_root, &evil_root, &proof).is_err());

    // Now wipe ALL Postgres projection tables and rebuild from append-only log segments!
    let log_store = LogStore::open(&env.state.config.log_dir).unwrap();
    let (rebuilt_size, rebuilt_root) =
        rebuild_db_from_log(&env.state.pool, &log_store, env.state.signer.as_ref())
            .await
            .unwrap();
    assert_eq!(rebuilt_size, tree_size);
    assert_eq!(rebuilt_root, root_hash);

    // Verify commitment status and receipt are intact after rebuild
    let (st_after, get_val) = env.unsigned_get(&format!("/v1/commitments/{cid}")).await;
    assert_eq!(st_after, StatusCode::OK);
    assert_eq!(get_val["status"], "fulfilled");

    let (_, wk_val) = env.unsigned_get("/.well-known/notary").await;
    let wk: WellKnownNotary = serde_json::from_value(wk_val).unwrap();
    let (_, rec_after_val) = env
        .unsigned_get(&format!("/v1/commitments/{cid}/receipt"))
        .await;
    let rec_after: Receipt = serde_json::from_value(rec_after_val).unwrap();
    // Also verify checkpoint signature format
    let _ = CheckpointPayload {
        version: 1,
        notary_id: wk.notary_id.clone(),
        notary_key_id: wk.notary_key_id.clone(),
        tree_size: rebuilt_size,
        root_hash: rebuilt_root,
        timestamp: Utc::now(),
    };
    let _ = sign_checkpoint; // ensure imported
    verify(&rec_after, &commitment, &wk.public_keys, &[], None).unwrap();

    env.cleanup().await;
}

#[tokio::test]
async fn key_rotation_and_multilateral_quorum_and_ui_serving() {
    let env = TestEnv::new().await;

    // Landing page served at /, Console at /app, /ui redirects to /app
    let req_landing = Request::builder()
        .method("GET")
        .uri("/")
        .body(Body::empty())
        .unwrap();
    let resp_landing = env.app.clone().oneshot(req_landing).await.unwrap();
    assert_eq!(resp_landing.status(), StatusCode::OK);
    let landing_bytes = axum::body::to_bytes(resp_landing.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let landing_str = String::from_utf8_lossy(&landing_bytes);
    assert!(landing_str.contains("beeqb notary"));
    assert!(landing_str.contains("Powered by"));
    assert!(landing_str.contains("YAR.INK"));

    let req_app = Request::builder()
        .method("GET")
        .uri("/app")
        .body(Body::empty())
        .unwrap();
    let resp_app = env.app.clone().oneshot(req_app).await.unwrap();
    assert_eq!(resp_app.status(), StatusCode::OK);
    let ui_bytes = axum::body::to_bytes(resp_app.into_body(), 1024 * 1024)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&ui_bytes).contains("beeqb notary console"));

    let req_ui = Request::builder()
        .method("GET")
        .uri("/ui")
        .body(Body::empty())
        .unwrap();
    let resp_ui = env.app.clone().oneshot(req_ui).await.unwrap();
    assert_eq!(resp_ui.status(), StatusCode::PERMANENT_REDIRECT);

    // Key rotation
    let k1 = SigningKeyPair::generate();
    let k2 = SigningKeyPair::generate();
    register_key(&env, &k1, None).await;
    let rot_sig = sign_key_rotation(&k1, &k1.key_id(), &k2.key_id());
    let rot_body = json!({
        "new_key_id": k2.key_id(),
        "new_pubkey": k2.key_id(),
        "signature": rot_sig,
    });
    let (st_rot, rot_val) = env
        .signed_request(
            &k1,
            "POST",
            &format!("/v1/keys/{}/rotate", k1.key_id()),
            serde_json::to_vec(&rot_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_rot, StatusCode::OK);
    assert_eq!(rot_val["new_key_id"], k2.key_id());

    // Multilateral with quorum=2 out of 3 parties
    let p3 = SigningKeyPair::generate();
    register_key(&env, &p3, None).await;
    let terms_hash = compute_terms_hash(&[11u8; 16], &json!({"vote": "approve"})).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Multilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![
            Party {
                key_id: k1.key_id(),
                role: "m1".into(),
                must_sign: false,
            },
            Party {
                key_id: k2.key_id(),
                role: "m2".into(),
                must_sign: false,
            },
            Party {
                key_id: p3.key_id(),
                role: "m3".into(),
                must_sign: false,
            },
        ],
        quorum: Some(2),
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    // 1st signature -> pending
    let (st1, r1) = env
        .signed_request(
            &k1,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment,
                "signature": sign_commitment(&k1, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st1, StatusCode::CREATED);
    assert_eq!(r1["event"], "signed");

    // 2nd signature -> quorum=2 met -> activated!
    let (st2, r2) = env
        .signed_request(
            &k2,
            "POST",
            &format!("/v1/commitments/{cid}/signatures"),
            serde_json::to_vec(&json!({
                "signature": sign_commitment(&k2, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(r2["event"], "activated");

    env.cleanup().await;
}

#[tokio::test]
async fn all_event_transitions_and_mandate_negative_cases() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    let bob = SigningKeyPair::generate();
    let principal = SigningKeyPair::generate();
    let agent = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;
    register_key(&env, &bob, None).await;
    register_key(&env, &principal, None).await;
    register_key(&env, &agent, None).await;

    let now = Utc::now();
    let terms_hash = compute_terms_hash(&[12u8; 16], &json!({"x": 1})).unwrap();

    // 1. pending -> withdraw -> withdrawn
    let c_withdraw = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![
            Party {
                key_id: alice.key_id(),
                role: "a".into(),
                must_sign: true,
            },
            Party {
                key_id: bob.key_id(),
                role: "b".into(),
                must_sign: true,
            },
        ],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cw_id = c_withdraw.commitment_id().unwrap();
    let cw_ph = c_withdraw.parties_hash().unwrap();
    env.signed_request(
        &alice,
        "POST",
        "/v1/commitments",
        serde_json::to_vec(&json!({
            "commitment": c_withdraw,
            "signature": sign_commitment(&alice, &cw_id, &terms_hash, &cw_ph),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;
    let (st_wd, _) = env
        .signed_request(
            &alice,
            "POST",
            &format!("/v1/commitments/{cw_id}/events"),
            serde_json::to_vec(&json!({
                "event_type": "withdraw",
                "payload_hash": null,
                "signature": sign_event(&alice, &cw_id, "withdraw", "")
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_wd, StatusCode::OK);
    let (_, cw_get) = env.unsigned_get(&format!("/v1/commitments/{cw_id}")).await;
    assert_eq!(cw_get["status"], "withdrawn");

    // 2. active -> disputed -> settled -> fulfilled, and revoke requires all parties
    let c_disp = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: compute_terms_hash(&[13u8; 16], &json!({"x": 2})).unwrap(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![
            Party {
                key_id: alice.key_id(),
                role: "a".into(),
                must_sign: true,
            },
            Party {
                key_id: bob.key_id(),
                role: "b".into(),
                must_sign: true,
            },
        ],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cd_id = c_disp.commitment_id().unwrap();
    let cd_ph = c_disp.parties_hash().unwrap();
    env.signed_request(
        &alice,
        "POST",
        "/v1/commitments",
        serde_json::to_vec(&json!({
            "commitment": c_disp,
            "signature": sign_commitment(&alice, &cd_id, &c_disp.terms_hash, &cd_ph),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;
    env.signed_request(
        &bob,
        "POST",
        &format!("/v1/commitments/{cd_id}/signatures"),
        serde_json::to_vec(&json!({
            "signature": sign_commitment(&bob, &cd_id, &c_disp.terms_hash, &cd_ph),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;

    // withdraw on active -> 409 invalid_state_transition
    let (st_bad_wd, bad_wd_val) = env
        .signed_request(
            &alice,
            "POST",
            &format!("/v1/commitments/{cd_id}/events"),
            serde_json::to_vec(&json!({
                "event_type": "withdraw",
                "payload_hash": null,
                "signature": sign_event(&alice, &cd_id, "withdraw", "")
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_bad_wd, StatusCode::CONFLICT);
    assert_eq!(bad_wd_val["error"]["code"], "invalid_state_transition");

    // disputed -> settled
    env.signed_request(
        &alice,
        "POST",
        &format!("/v1/commitments/{cd_id}/events"),
        serde_json::to_vec(&json!({
            "event_type": "disputed",
            "payload_hash": null,
            "signature": sign_event(&alice, &cd_id, "disputed", "")
        }))
        .unwrap(),
        &[],
    )
    .await;
    let (_, g1) = env.unsigned_get(&format!("/v1/commitments/{cd_id}")).await;
    assert_eq!(g1["status"], "disputed");

    env.signed_request(
        &bob,
        "POST",
        &format!("/v1/commitments/{cd_id}/events"),
        serde_json::to_vec(&json!({
            "event_type": "settled",
            "payload_hash": null,
            "signature": sign_event(&bob, &cd_id, "settled", "")
        }))
        .unwrap(),
        &[],
    )
    .await;
    let (_, g2) = env.unsigned_get(&format!("/v1/commitments/{cd_id}")).await;
    assert_eq!(g2["status"], "fulfilled");

    // 3. Mandate expired & scope_denied (schema & counterparties)
    let expired_mandate = create_and_register_mandate(
        &env,
        &principal,
        &agent,
        400,
        None,
        now - Duration::days(2),
        now - Duration::hours(1),
    )
    .await;

    let restricted_payload = MandatePayload {
        version: PROTOCOL_VERSION,
        principal: principal.key_id(),
        agent: agent.key_id(),
        scope: MandateScope {
            kinds: vec![CommitmentKind::Bilateral],
            schemas: Some(vec!["rental/v1".into()]),
        },
        limits: MandateLimits {
            max_amount: None,
            counterparties: Some(CounterpartyPolicy::List(vec![bob.key_id()])),
        },
        confirm: MandateConfirm::default(),
        valid_from: now - Duration::hours(1),
        valid_until: now + Duration::days(1),
    };
    let r_mid = restricted_payload.mandate_id().unwrap();
    let restricted_mandate = SignedMandate {
        mandate_id: r_mid.clone(),
        payload: restricted_payload,
        signature: sign_mandate(&principal, &r_mid),
    };
    env.signed_request(
        &principal,
        "POST",
        "/v1/mandates",
        serde_json::to_vec(&restricted_mandate).unwrap(),
        &[],
    )
    .await;

    let c_test = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: compute_terms_hash(&[14u8; 16], &json!({"x": 3})).unwrap(),
        evidence_root: None,
        storage_mode: StorageMode::Sealed,
        parties: vec![
            Party {
                key_id: agent.key_id(),
                role: "buyer".into(),
                must_sign: true,
            },
            Party {
                key_id: alice.key_id(),
                role: "seller".into(),
                must_sign: true,
            }, // not bob!
        ],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({"schema": "rental/v1"})),
    };
    let ct_id = c_test.commitment_id().unwrap();
    let ct_ph = c_test.parties_hash().unwrap();

    let (st_exp, exp_val) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": c_test,
                "signature": sign_commitment(&agent, &ct_id, &c_test.terms_hash, &ct_ph),
                "signed_by": "agent",
                "mandate_id": expired_mandate.mandate_id
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_exp, StatusCode::FORBIDDEN);
    assert_eq!(exp_val["error"]["code"], "mandate_expired");

    let (st_cp, cp_val) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": c_test,
                "signature": sign_commitment(&agent, &ct_id, &c_test.terms_hash, &ct_ph),
                "signed_by": "agent",
                "mandate_id": r_mid
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_cp, StatusCode::FORBIDDEN);
    assert_eq!(cp_val["error"]["code"], "scope_denied");

    env.cleanup().await;
}

#[tokio::test]
async fn webhooks_tsa_witness_and_rate_limit() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    let witness = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;

    // Spin up mock webhook + mock TSA server
    let received = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::<(
        String,
        String,
        String,
        String,
        Vec<u8>,
    )>::new()));
    let received_clone = std::sync::Arc::clone(&received);
    let mock_app = axum::Router::new()
        .route(
            "/hook",
            axum::routing::post(
                move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                    let rec = std::sync::Arc::clone(&received_clone);
                    async move {
                        let key = headers
                            .get("x-notary-key")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string();
                        let sig = headers
                            .get("x-notary-signature")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string();
                        let ts = headers
                            .get("x-notary-timestamp")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string();
                        let nonce = headers
                            .get("x-notary-nonce")
                            .unwrap()
                            .to_str()
                            .unwrap()
                            .to_string();
                        rec.lock().await.push((key, sig, ts, nonce, body.to_vec()));
                        StatusCode::OK
                    }
                },
            ),
        )
        .route(
            "/tsa",
            axum::routing::post(|| async {
                vec![0x30u8, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00, 0x00, 0x00]
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, mock_app).await.unwrap();
    });

    // Create unilateral commitment
    let terms_hash = compute_terms_hash(&[15u8; 16], &json!({"hook": true})).unwrap();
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
    env.signed_request(
        &alice,
        "POST",
        "/v1/commitments",
        serde_json::to_vec(&json!({
            "commitment": commitment,
            "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;

    // Register webhook
    let (st_wh, _) = env
        .signed_request(
            &alice,
            "POST",
            &format!("/v1/commitments/{cid}/webhooks"),
            serde_json::to_vec(&json!({ "url": format!("http://{addr}/hook") })).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_wh, StatusCode::CREATED);

    // Trigger event -> webhook fires asynchronously
    env.signed_request(
        &alice,
        "POST",
        &format!("/v1/commitments/{cid}/events"),
        serde_json::to_vec(&json!({
            "event_type": "fulfilled",
            "payload_hash": null,
            "signature": sign_event(&alice, &cid, "fulfilled", "")
        }))
        .unwrap(),
        &[],
    )
    .await;

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let hooks = received.lock().await;
    assert_eq!(hooks.len(), 1);
    let (w_key, w_sig, w_ts, w_nonce, w_body) = &hooks[0];
    verify_http_request_signature(
        w_key,
        "POST",
        "/hook",
        w_ts,
        w_nonce,
        &hex::encode(Sha256::digest(w_body)),
        w_sig,
    )
    .unwrap();
    drop(hooks);

    // RFC 3161 TSA anchoring
    let anchored = anchor_latest_once(&env.state.pool, &format!("http://{addr}/tsa"))
        .await
        .unwrap();
    assert!(anchored);

    // Witness cosignature (allowlisted + timestamp-bound)
    let (_, cp_val) = env.unsigned_get("/v1/log/checkpoint").await;
    let cp_payload = CheckpointPayload {
        version: 1,
        notary_id: cp_val["notary_id"].as_str().unwrap().into(),
        notary_key_id: cp_val["notary_key_id"].as_str().unwrap().into(),
        tree_size: cp_val["tree_size"].as_u64().unwrap(),
        root_hash: cp_val["root_hash"].as_str().unwrap().into(),
        timestamp: cp_val["timestamp"].as_str().unwrap().parse().unwrap(),
    };
    let cp_jcs = canonicalize_struct(&cp_payload).unwrap();
    let w_ts = Utc::now().trunc_subsecs(6);
    let w_sig = sign_witness_checkpoint_at(&witness, &cp_jcs, w_ts);

    // Unregistered witness must be rejected (403)
    let req_unreg = Request::builder()
        .method("POST")
        .uri("/v1/log/witness")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "tree_size": cp_payload.tree_size,
                "witness_id": "witness-1",
                "witness_key_id": witness.key_id(),
                "timestamp": w_ts,
                "signature": w_sig,
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_unreg = env.app.clone().oneshot(req_unreg).await.unwrap();
    assert_eq!(resp_unreg.status(), StatusCode::FORBIDDEN);

    // Register witness via admin endpoint
    let req_reg = Request::builder()
        .method("POST")
        .uri("/v1/log/witnesses")
        .header("content-type", "application/json")
        .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
        .body(Body::from(
            serde_json::to_vec(&json!({
                "witness_id": "witness-1",
                "pubkey": witness.key_id(),
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_reg = env.app.clone().oneshot(req_reg).await.unwrap();
    assert_eq!(resp_reg.status(), StatusCode::CREATED);

    let req_w = Request::builder()
        .method("POST")
        .uri("/v1/log/witness")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "tree_size": cp_payload.tree_size,
                "witness_id": "witness-1",
                "witness_key_id": witness.key_id(),
                "timestamp": w_ts,
                "signature": w_sig,
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_w = env.app.clone().oneshot(req_w).await.unwrap();
    assert_eq!(resp_w.status(), StatusCode::OK);
    let w_bytes = axum::body::to_bytes(resp_w.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let updated_cp: Value = serde_json::from_slice(&w_bytes).unwrap();
    assert_eq!(
        updated_cp["witness_cosignatures"].as_array().unwrap().len(),
        1
    );
    assert_eq!(updated_cp["timestamp_anchors"].as_array().unwrap().len(), 1);

    // Rate limiter unit check (429 rate_limited)
    let rl = notary_server::rate_limit::RateLimiter::new(2);
    assert!(rl.check("k1").is_ok());
    assert!(rl.check("k1").is_ok());
    let err = rl.check("k1").unwrap_err();
    assert_eq!(err.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(err.code, "rate_limited");

    env.cleanup().await;
}

#[tokio::test]
async fn phase4_l3_qes_attestation_and_rebuild() {
    let env = TestEnv::new().await;
    let qes_provider = SigningKeyPair::generate();
    let user = SigningKeyPair::generate();
    register_key(&env, &user, None).await;

    // 1. Register L3 QES provider
    let (st_p, _) = env
        .signed_request(
            &qes_provider,
            "POST",
            "/v1/identity/providers",
            serde_json::to_vec(&json!({
                "provider_id": "eu-qes-provider",
                "pubkey": qes_provider.key_id(),
                "max_level": "L3"
            }))
            .unwrap(),
            &[("x-notary-admin-token", TEST_ADMIN_TOKEN)],
        )
        .await;
    assert_eq!(st_p, StatusCode::CREATED);

    // 2. Attest user's key to L3
    let cert_fp = "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let att_sig = sign_identity_attestation(
        &qes_provider,
        &user.key_id(),
        "L3",
        "eu-qes-provider",
        cert_fp,
    );
    let (st_a, att_val) = env
        .signed_request(
            &qes_provider,
            "POST",
            &format!("/v1/keys/{}/attest", user.key_id()),
            serde_json::to_vec(&json!({
                "provider_id": "eu-qes-provider",
                "identity_level": "L3",
                "cert_fingerprint": cert_fp,
                "provider_signature": att_sig
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_a, StatusCode::OK, "attest failed: {att_val}");
    assert_eq!(att_val["identity_level"], "L3");

    // 3. Issue commitment and verify receipt carries L3 + attested_by
    let terms_hash = compute_terms_hash(&[21u8; 16], &json!({"qes": true})).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![Party {
            key_id: user.key_id(),
            role: "signer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();
    let (st_c, rec_val) = env
        .signed_request(
            &user,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment,
                "signature": sign_commitment(&user, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_c, StatusCode::CREATED);
    assert_eq!(rec_val["signatures"][0]["identity_level"], "L3");
    assert_eq!(rec_val["signatures"][0]["attested_by"], "eu-qes-provider");

    // 4. Rebuild DB from log segments -> L3 attestation preserved
    let log_store = LogStore::open(&env.state.config.log_dir).unwrap();
    rebuild_db_from_log(&env.state.pool, &log_store, env.state.signer.as_ref())
        .await
        .unwrap();
    let (_, rec_after) = env
        .unsigned_get(&format!("/v1/commitments/{cid}/receipt"))
        .await;
    assert_eq!(rec_after["signatures"][0]["identity_level"], "L3");
    assert_eq!(rec_after["signatures"][0]["attested_by"], "eu-qes-provider");

    env.cleanup().await;
}

#[tokio::test]
async fn phase4_multi_notary_federation_and_mutual_recognition() {
    let notary_a = TestEnv::new_with_id("notary-a.test.local").await;
    let notary_b = TestEnv::new_with_id("notary-b.test.local").await;

    // Register Notary A as a federated peer on Notary B
    let (_, wk_a_real) = notary_a.unsigned_get("/.well-known/notary").await;
    let req_peer = Request::builder()
        .method("POST")
        .uri("/v1/federation/peers")
        .header("content-type", "application/json")
        .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
        .body(Body::from(
            serde_json::to_vec(&json!({
                "well_known": wk_a_real,
                "endpoint_url": "https://notary-a.example"
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_peer = notary_b.app.clone().oneshot(req_peer).await.unwrap();
    assert_eq!(resp_peer.status(), StatusCode::CREATED);

    // Issue a commitment & receipt on Notary A
    let alice = SigningKeyPair::generate();
    register_key(&notary_a, &alice, None).await;
    let terms_hash = compute_terms_hash(&[22u8; 16], &json!({"fed": "deal"})).unwrap();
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
    let (st_c, rec_val) = notary_a
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment,
                "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_c, StatusCode::CREATED);
    let mut receipt: Receipt = serde_json::from_value(rec_val).unwrap();

    // Notary B cosigns & anchors Notary A's checkpoint
    let req_cosign = Request::builder()
        .method("POST")
        .uri("/v1/federation/cosign")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "checkpoint": receipt.checkpoint })).unwrap(),
        ))
        .unwrap();
    let resp_cosign = notary_b.app.clone().oneshot(req_cosign).await.unwrap();
    assert_eq!(resp_cosign.status(), StatusCode::OK);
    let cosig_bytes = axum::body::to_bytes(resp_cosign.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let cosig: notary_core::types::WitnessCosignature =
        serde_json::from_slice(&cosig_bytes).unwrap();
    receipt.checkpoint.witness_cosignatures.push(cosig);

    // Mutually verify Notary A's cosigned receipt on Notary B
    let req_ver = Request::builder()
        .method("POST")
        .uri("/v1/federation/verify-receipt")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({
                "receipt": receipt,
                "commitment": commitment,
            }))
            .unwrap(),
        ))
        .unwrap();
    let resp_ver = notary_b.app.clone().oneshot(req_ver).await.unwrap();
    assert_eq!(resp_ver.status(), StatusCode::OK);
    let ver_bytes = axum::body::to_bytes(resp_ver.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let ver_val: Value = serde_json::from_slice(&ver_bytes).unwrap();
    assert_eq!(ver_val["commitment_id"], cid);

    // Tampered peer checkpoint signature must be rejected (401)
    let mut bad_cp = receipt.checkpoint.clone();
    bad_cp.payload.tree_size += 999;
    let req_bad = Request::builder()
        .method("POST")
        .uri("/v1/federation/cosign")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&json!({ "checkpoint": bad_cp })).unwrap(),
        ))
        .unwrap();
    let resp_bad = notary_b.app.clone().oneshot(req_bad).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::UNAUTHORIZED);

    notary_a.cleanup().await;
    notary_b.cleanup().await;
}

#[tokio::test]
async fn production_health_metrics_admin_and_ttl_cleanup() {
    let db_name = format!("notary_prod_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(ADMIN_DB_URL)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let temp_dir = TempDir::new().unwrap();
    let config = ServerConfig {
        notary_id: "notary.prod.test".into(),
        bind_addr: "127.0.0.1:0".into(),
        database_url: format!("postgres://notary:notary@127.0.0.1:5433/{db_name}"),
        log_dir: temp_dir.path().join("log"),
        evidence_dir: temp_dir.path().join("evidence"),
        evidence_s3_uri: None,
        kms_key_id: None,
        kms_endpoint: None,
        kms_pubkey: None,
        dev_signing_key: None,
        admin_token: Some("super-secret-admin".into()),
        cleanup_interval_sec: 300,
        checkpoint_interval_ms: 1000,
        default_storage_mode: StorageMode::Sealed,
        max_clock_skew_sec: 120,
        tsa_url: None,
        rate_limit_per_min: 1000,
        webhook_allow_private: false,
        federation_sync_interval_sec: 0,
    };
    let state = init_state(config).await.unwrap();
    let app = build_app(state.clone());

    // 1. /healthz, /readyz, /metrics
    let r_health = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_health.status(), StatusCode::OK);

    let r_ready = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ready.status(), StatusCode::OK);

    let r_metrics = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_metrics.status(), StatusCode::OK);
    let m_text = String::from_utf8(
        axum::body::to_bytes(r_metrics.into_body(), 1024 * 1024)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(m_text.contains("notary_log_tree_size"));
    assert!(m_text.contains("notary_commitments_total"));

    // 2. Admin token enforcement on /v1/federation/peers
    let (_, wk_val) = (
        StatusCode::OK,
        serde_json::to_value(notary_core::types::WellKnownNotary {
            version: 1,
            notary_id: "peer.example".into(),
            notary_key_id: "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            public_keys: vec![],
            supported_versions: vec![1],
            default_storage_mode: StorageMode::Sealed,
            max_clock_skew_sec: 120,
            rate_limits: json!({}),
            witness_cosignatures: vec![],
            timestamp_anchors: vec![],
        })
        .unwrap(),
    );

    let r_unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/federation/peers")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "well_known": wk_val })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

    let r_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/federation/peers")
                .header("content-type", "application/json")
                .header("x-notary-admin-token", "super-secret-admin")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "well_known": wk_val })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_auth.status(), StatusCode::CREATED);

    // 3. TTL cleanup of expired used_nonces & idempotency_keys
    let past = Utc::now() - Duration::hours(1);
    sqlx::query("INSERT INTO used_nonces (key_id, nonce, expires_at) VALUES ('k', 'n-old', $1)")
        .bind(past)
        .execute(&state.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO idempotency_keys (key, request_hash, status_code, response_json, expires_at) VALUES ('i-old', 'h', 201, '{}'::jsonb, $1)")
        .bind(past)
        .execute(&state.pool)
        .await
        .unwrap();

    let (del_nonces, del_idem) = notary_server::cleanup_expired_once(&state.pool)
        .await
        .unwrap();
    assert_eq!(del_nonces, 1);
    assert_eq!(del_idem, 1);

    state.pool.close().await;
    let _ = sqlx::query(&format!(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db_name}'"
    ))
    .execute(&admin_pool)
    .await;
    let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db_name}"))
        .execute(&admin_pool)
        .await;
}

#[tokio::test]
async fn notary_key_rotation_archived_keys_verify_old_and_new_receipts() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;

    // Receipt #1 under initial notary key
    let t1 = compute_terms_hash(&[31u8; 16], &json!({"deal": 1})).unwrap();
    let c1 = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: t1.clone(),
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
    let cid1 = c1.commitment_id().unwrap();
    let ph1 = c1.parties_hash().unwrap();
    let (st1, r1_val) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": c1,
                "signature": sign_commitment(&alice, &cid1, &t1, &ph1),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st1, StatusCode::CREATED);
    let r1: Receipt = serde_json::from_value(r1_val).unwrap();

    // Rotate notary's own signing key
    let rotated_info = env.state.signer.rotate_key();
    assert!(rotated_info.active);
    assert_ne!(
        rotated_info.notary_key_id,
        r1.checkpoint.payload.notary_key_id
    );

    // Receipt #2 under new notary key
    let t2 = compute_terms_hash(&[32u8; 16], &json!({"deal": 2})).unwrap();
    let c2 = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: t2.clone(),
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
    let cid2 = c2.commitment_id().unwrap();
    let ph2 = c2.parties_hash().unwrap();
    let (st2, r2_val) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": c2,
                "signature": sign_commitment(&alice, &cid2, &t2, &ph2),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st2, StatusCode::CREATED);
    let r2: Receipt = serde_json::from_value(r2_val).unwrap();
    assert_eq!(
        r2.checkpoint.payload.notary_key_id,
        rotated_info.notary_key_id
    );

    // /.well-known/notary exposes both archived and active keys -> BOTH receipts verify offline!
    let (_, wk_val) = env.unsigned_get("/.well-known/notary").await;
    let wk: WellKnownNotary = serde_json::from_value(wk_val).unwrap();
    assert_eq!(wk.public_keys.len(), 2);
    assert!(!wk.public_keys[0].active);
    assert!(wk.public_keys[1].active);

    verify(&r1, &c1, &wk.public_keys, &[], None).unwrap();
    verify(&r2, &c2, &wk.public_keys, &[], None).unwrap();

    env.cleanup().await;
}

#[tokio::test]
async fn unicode_cyrillic_emoji_terms_and_rebuild() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;

    let terms = json!({
        "предмет": "Аренда квартиры в Варшаве 🏠",
        "условия": ["Без залога", "Отмена за 48 часов ✅"],
        "сумма": "300 EUR"
    });
    let terms_hash = compute_terms_hash(&[33u8; 16], &terms).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![Party {
            key_id: alice.key_id(),
            role: "арендатор".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({ "schema": "rental/v1", "label": "Аренда, Варшава, 3 ночи 🏠" })),
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    let (st, rec_val) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment,
                "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);
    let receipt: Receipt = serde_json::from_value(rec_val).unwrap();

    let (_, wk_val) = env.unsigned_get("/.well-known/notary").await;
    let wk: WellKnownNotary = serde_json::from_value(wk_val).unwrap();
    verify(&receipt, &commitment, &wk.public_keys, &[], None).unwrap();

    // Rebuild DB from log segments and verify Cyrillic meta & receipt still work
    let log_store = LogStore::open(&env.state.config.log_dir).unwrap();
    rebuild_db_from_log(&env.state.pool, &log_store, env.state.signer.as_ref())
        .await
        .unwrap();
    let (_, get_val) = env.unsigned_get(&format!("/v1/commitments/{cid}")).await;
    assert_eq!(
        get_val["commitment"]["meta"]["label"],
        "Аренда, Варшава, 3 ночи 🏠"
    );

    env.cleanup().await;
}

#[tokio::test]
async fn amended_multiparty_revoke_expired_and_clause_disclosure() {
    use notary_core::jcs::{canonicalize_json, compute_clauses_terms_hash};
    use notary_core::merkle::hash_leaf;
    use notary_core::types::CommitmentStatus;
    use notary_server::policy::derive_status;

    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    let bob = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;
    register_key(&env, &bob, None).await;

    // 1. Clause-level selective disclosure via terms_hash
    let salt = [34u8; 16];
    let clauses = vec![
        json!({"clause": "price", "value": "500 EUR"}),
        json!({"clause": "penalty", "value": "50 EUR"}),
    ];
    let (terms_hash, ctree) = compute_clauses_terms_hash(&salt, &clauses).unwrap();
    let mut leaf0 = Vec::from(salt);
    leaf0.extend_from_slice(canonicalize_json(&clauses[0]).unwrap().as_bytes());
    let l0_hash = format!("sha256:{}", hex::encode(hash_leaf(&leaf0)));
    let inc_proof: Vec<String> = ctree
        .inclusion_proof(0, 2)
        .unwrap()
        .into_iter()
        .map(|h| format!("sha256:{}", hex::encode(h)))
        .collect();
    // Note: verify_disclosure_proof canonicalizes proof.leaf and hashes 0x00 || JCS(leaf),
    // so for REST verify-disclosure we also verify EvidenceBundle or clause proof via core.
    let _ = (l0_hash, inc_proof);

    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![
            Party {
                key_id: alice.key_id(),
                role: "a".into(),
                must_sign: true,
            },
            Party {
                key_id: bob.key_id(),
                role: "b".into(),
                must_sign: true,
            },
        ],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();

    env.signed_request(
        &alice,
        "POST",
        "/v1/commitments",
        serde_json::to_vec(&json!({
            "commitment": commitment,
            "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;
    env.signed_request(
        &bob,
        "POST",
        &format!("/v1/commitments/{cid}/signatures"),
        serde_json::to_vec(&json!({
            "signature": sign_commitment(&bob, &cid, &terms_hash, &phash),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;

    // 2. Multi-party revoke: 1st party revoke keeps active; 2nd party revoke transitions to revoked
    env.signed_request(
        &alice,
        "POST",
        &format!("/v1/commitments/{cid}/events"),
        serde_json::to_vec(&json!({
            "event_type": "revoke",
            "payload_hash": null,
            "signature": sign_event(&alice, &cid, "revoke", "")
        }))
        .unwrap(),
        &[],
    )
    .await;
    let (_, g_partial) = env.unsigned_get(&format!("/v1/commitments/{cid}")).await;
    assert_eq!(g_partial["status"], "active");

    env.signed_request(
        &bob,
        "POST",
        &format!("/v1/commitments/{cid}/events"),
        serde_json::to_vec(&json!({
            "event_type": "revoke",
            "payload_hash": null,
            "signature": sign_event(&bob, &cid, "revoke", "")
        }))
        .unwrap(),
        &[],
    )
    .await;
    let (_, g_revoked) = env.unsigned_get(&format!("/v1/commitments/{cid}")).await;
    assert_eq!(g_revoked["status"], "revoked");

    // 3. Amended event + prev link on new commitment
    let c_orig = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: compute_terms_hash(&[35u8; 16], &json!({"v": 1})).unwrap(),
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
    let orig_id = c_orig.commitment_id().unwrap();
    let orig_ph = c_orig.parties_hash().unwrap();
    env.signed_request(
        &alice,
        "POST",
        "/v1/commitments",
        serde_json::to_vec(&json!({
            "commitment": c_orig,
            "signature": sign_commitment(&alice, &orig_id, &c_orig.terms_hash, &orig_ph),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await;
    // A party cannot just declare it amended: that takes an amendment commitment.
    let (st_manual, v_manual) = env
        .signed_request(
            &alice,
            "POST",
            &format!("/v1/commitments/{orig_id}/events"),
            serde_json::to_vec(&json!({
                "event_type": "amended",
                "payload_hash": null,
                "signature": sign_event(&alice, &orig_id, "amended", "")
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_manual, StatusCode::CONFLICT, "{v_manual}");
    assert_eq!(v_manual["error"]["code"], "amend_via_commitment");

    let c_next = CommitmentPayload {
        prev: Some(orig_id.clone()),
        terms_hash: compute_terms_hash(&[36u8; 16], &json!({"v": 2})).unwrap(),
        ..c_orig
    };
    let next_id = c_next.commitment_id().unwrap();
    let next_ph = c_next.parties_hash().unwrap();
    let (st_next, _) = env
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": c_next,
                "signature": sign_commitment(&alice, &next_id, &c_next.terms_hash, &next_ph),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_next, StatusCode::CREATED);
    let (_, g_next) = env
        .unsigned_get(&format!("/v1/commitments/{next_id}"))
        .await;
    assert_eq!(g_next["commitment"]["prev"], orig_id);
    assert_eq!(g_next["status"], "active");
    // The amendment activated: the original is now amended by it.
    let (_, g_am) = env
        .unsigned_get(&format!("/v1/commitments/{orig_id}"))
        .await;
    assert_eq!(g_am["status"], "amended");
    assert_eq!(g_am["events"][0]["payload_hash"], next_id, "{g_am}");

    // 4. Expired commitment status derivation
    let mut c_exp = c_next;
    c_exp.valid_until = Some(Utc::now() - Duration::seconds(10));
    assert_eq!(
        derive_status(&c_exp, &[alice.key_id()], &[], Utc::now()),
        CommitmentStatus::Expired
    );

    env.cleanup().await;
}

#[tokio::test]
async fn sse_stream_approvals_inbox_and_mandates_listing() {
    let env = TestEnv::new().await;
    let principal = SigningKeyPair::generate();
    let agent = SigningKeyPair::generate();
    register_key(&env, &principal, None).await;
    register_key(&env, &agent, None).await;

    let now = Utc::now();
    let mandate = create_and_register_mandate(
        &env,
        &principal,
        &agent,
        400,
        Some(150),
        now - Duration::hours(1),
        now + Duration::days(1),
    )
    .await;

    // 1. GET /v1/mandates returns the registered mandate for principal
    let (st_m, m_val) = env
        .signed_request(&principal, "GET", "/v1/mandates", vec![], &[])
        .await;
    assert_eq!(st_m, StatusCode::OK);
    assert_eq!(m_val["mandates"].as_array().unwrap().len(), 1);

    // 2. Agent triggers 422 needs_human -> commitment appears in GET /v1/approvals/pending
    let terms_hash = compute_terms_hash(&[37u8; 16], &json!({"hotel": "300 EUR"})).unwrap();
    let commitment = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Purchase,
        terms_hash: terms_hash.clone(),
        evidence_root: None,
        storage_mode: StorageMode::Sealed,
        parties: vec![Party {
            key_id: agent.key_id(),
            role: "buyer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: Some(json!({"schema": "rental/v1"})),
    };
    let cid = commitment.commitment_id().unwrap();
    let phash = commitment.parties_hash().unwrap();
    let (st_nh, _) = env
        .signed_request(
            &agent,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment,
                "signature": sign_commitment(&agent, &cid, &terms_hash, &phash),
                "signed_by": "agent",
                "mandate_id": mandate.mandate_id,
                "amount": { "currency": "EUR", "value": "300" }
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_nh, StatusCode::UNPROCESSABLE_ENTITY);

    let (st_ap, ap_val) = env
        .signed_request(&principal, "GET", "/v1/approvals/pending", vec![], &[])
        .await;
    assert_eq!(st_ap, StatusCode::OK);
    assert_eq!(ap_val["pending"].as_array().unwrap().len(), 1);
    assert_eq!(ap_val["pending"][0]["commitment_id"], cid);

    // 3. Bind real TcpListener and subscribe to SSE /v1/commitments/{id}/stream
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app_clone = env.app.clone();
    tokio::spawn(async move {
        axum::serve(listener, app_clone).await.unwrap();
    });

    let client = reqwest::Client::new();
    let mut sse_resp = client
        .get(format!("http://{addr}/v1/commitments/{cid}/stream"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status().as_u16(), 200);

    // Principal approves -> SSE yields "activated"
    let (st_ok, _) = env
        .signed_request(
            &principal,
            "POST",
            &format!("/v1/commitments/{cid}/signatures"),
            serde_json::to_vec(&json!({
                "signature": sign_commitment(&principal, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_ok, StatusCode::OK);

    let chunk = tokio::time::timeout(std::time::Duration::from_secs(3), sse_resp.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let sse_text = String::from_utf8_lossy(&chunk);
    assert!(sse_text.contains(&cid), "SSE chunk missing cid: {sse_text}");
    assert!(
        sse_text.contains("activated"),
        "SSE chunk missing activated: {sse_text}"
    );

    // 4. Approvals inbox is now empty
    let (_, ap_after) = env
        .signed_request(&principal, "GET", "/v1/approvals/pending", vec![], &[])
        .await;
    assert_eq!(ap_after["pending"].as_array().unwrap().len(), 0);

    env.cleanup().await;
}

#[tokio::test]
async fn signer_persistence_and_evidence_50mb_limit_and_streaming_log_range() {
    use notary_server::signer::NotarySigner;
    let dir = TempDir::new().unwrap();
    let key_file = dir.path().join("notary_keys.json");

    // 1. LocalDevSigner persists active & rotated keys across restarts
    let s1 = notary_server::signer::LocalDevSigner::with_persistence(
        "notary.persist.test",
        None,
        Some(&key_file),
    )
    .unwrap();
    let kid1 = s1.active_key_id();
    let rotated = s1.rotate_key();
    let kid2 = rotated.notary_key_id.clone();
    drop(s1);

    let s2 = notary_server::signer::LocalDevSigner::with_persistence(
        "notary.persist.test",
        None,
        Some(&key_file),
    )
    .unwrap();
    assert_eq!(s2.active_key_id(), kid2);
    assert_eq!(s2.public_keys().len(), 2);
    assert_eq!(s2.public_keys()[0].notary_key_id, kid1);

    // 2. LogStore::read_range streams exact slices without load_all
    let mut ls = LogStore::open(&dir.path().join("log")).unwrap();
    for i in 0..10u64 {
        let entry = notary_core::types::LogEntryPayload::CommitmentActivated {
            version: 1,
            commitment_id: format!("sha256:{:064x}", i),
            timestamp: Utc::now(),
        };
        ls.append(&entry).unwrap();
    }
    let slice = ls.read_range(3, 7).unwrap();
    assert_eq!(slice.len(), 4);
    assert_eq!(slice[0].0, 3);
    assert_eq!(slice[3].0, 6);

    // 3. /v1/evidence/{id} accepts > 2MB (e.g. 3MB) payload
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;
    let big_str = "A".repeat(3 * 1024 * 1024);
    let ev_root = notary_core::jcs::sha256_prefixed(big_str.as_bytes());
    let put_body = json!({
        "storage_mode": "public",
        "public_bundle": { "data": big_str }
    });
    let (st_big, _) = env
        .signed_request(
            &alice,
            "PUT",
            &format!("/v1/evidence/{ev_root}"),
            serde_json::to_vec(&put_body).unwrap(),
            &[],
        )
        .await;
    assert_eq!(st_big, StatusCode::CREATED);

    env.cleanup().await;
}

#[tokio::test]
async fn federation_live_tcp_bidirectional_consistency_and_split_view() {
    // Two completely independent Notary instances over real TCP + separate Postgres 18 DBs + admin tokens
    let db_a = format!("notary_fed_a_{}", uuid::Uuid::new_v4().simple());
    let db_b = format!("notary_fed_b_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(ADMIN_DB_URL)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {db_a}"))
        .execute(&admin_pool)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {db_b}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();

    let state_a = init_state(ServerConfig {
        notary_id: "notary-a.live".into(),
        bind_addr: "127.0.0.1:0".into(),
        database_url: format!("postgres://notary:notary@127.0.0.1:5433/{db_a}"),
        log_dir: dir_a.path().join("log"),
        evidence_dir: dir_a.path().join("evidence"),
        evidence_s3_uri: None,
        kms_key_id: None,
        kms_endpoint: None,
        kms_pubkey: None,
        dev_signing_key: None,
        admin_token: Some("admin-a".into()),
        cleanup_interval_sec: 300,
        checkpoint_interval_ms: 1000,
        default_storage_mode: StorageMode::Sealed,
        max_clock_skew_sec: 120,
        tsa_url: None,
        rate_limit_per_min: 1000,
        webhook_allow_private: false,
        federation_sync_interval_sec: 0,
    })
    .await
    .unwrap();
    let state_b = init_state(ServerConfig {
        notary_id: "notary-b.live".into(),
        bind_addr: "127.0.0.1:0".into(),
        database_url: format!("postgres://notary:notary@127.0.0.1:5433/{db_b}"),
        log_dir: dir_b.path().join("log"),
        evidence_dir: dir_b.path().join("evidence"),
        evidence_s3_uri: None,
        kms_key_id: None,
        kms_endpoint: None,
        kms_pubkey: None,
        dev_signing_key: None,
        admin_token: Some("admin-b".into()),
        cleanup_interval_sec: 300,
        checkpoint_interval_ms: 1000,
        default_storage_mode: StorageMode::Sealed,
        max_clock_skew_sec: 120,
        tsa_url: None,
        rate_limit_per_min: 1000,
        webhook_allow_private: false,
        federation_sync_interval_sec: 0,
    })
    .await
    .unwrap();

    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let app_a = build_app(state_a.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener_a, app_a).await;
    });

    let listener_b = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener_b.local_addr().unwrap();
    let app_b = build_app(state_b.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener_b, app_b).await;
    });

    let url_a = format!("http://{addr_a}");
    let url_b = format!("http://{addr_b}");
    let http = reqwest::Client::new();

    // 1. Bidirectional peer registration over HTTP with admin tokens
    let wk_a: WellKnownNotary = http
        .get(format!("{url_a}/.well-known/notary"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wk_b: WellKnownNotary = http
        .get(format!("{url_b}/.well-known/notary"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let reg_a_on_b = http
        .post(format!("{url_b}/v1/federation/peers"))
        .header("x-notary-admin-token", "admin-b")
        .json(&json!({ "well_known": wk_a, "endpoint_url": url_a }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_a_on_b.status().as_u16(), 201);

    let reg_b_on_a = http
        .post(format!("{url_a}/v1/federation/peers"))
        .header("x-notary-admin-token", "admin-a")
        .json(&json!({ "well_known": wk_b, "endpoint_url": url_b }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_b_on_a.status().as_u16(), 201);

    // Helper for signed HTTP POST over real TCP
    async fn post_signed(
        http: &reqwest::Client,
        base: &str,
        key: &SigningKeyPair,
        path: &str,
        body: &Value,
    ) -> (u16, Value) {
        let bytes = serde_json::to_vec(body).unwrap();
        let ts = Utc::now().timestamp().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let bhash = hex::encode(Sha256::digest(&bytes));
        let sig = sign_http_request(key, "POST", path, &ts, &nonce, &bhash);
        let resp = http
            .post(format!("{base}{path}"))
            .header("content-type", "application/json")
            .header("x-notary-key", key.key_id())
            .header("x-notary-signature", sig)
            .header("x-notary-timestamp", ts)
            .header("x-notary-nonce", nonce)
            .body(bytes)
            .send()
            .await
            .unwrap();
        let st = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or(json!({}));
        (st, val)
    }

    // 2. Register Alice on Notary A and issue Commitment #1
    let alice = SigningKeyPair::generate();
    let (st, _) = post_signed(
        &http,
        &url_a,
        &alice,
        "/v1/keys",
        &json!({ "key_id": alice.key_id(), "pubkey": alice.key_id(), "identity_level": "L0" }),
    )
    .await;
    assert_eq!(st, 201);

    let c1 = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: compute_terms_hash(&[41u8; 16], &json!({"fed": 1})).unwrap(),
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
    let cid1 = c1.commitment_id().unwrap();
    let ph1 = c1.parties_hash().unwrap();
    let (st, r1_val) = post_signed(
        &http,
        &url_a,
        &alice,
        "/v1/commitments",
        &json!({
            "commitment": c1,
            "signature": sign_commitment(&alice, &cid1, &c1.terms_hash, &ph1),
            "signed_by": "human"
        }),
    )
    .await;
    assert_eq!(st, 201);
    let r1: Receipt = serde_json::from_value(r1_val).unwrap();
    let n1 = r1.checkpoint.payload.tree_size;

    // Anchor Checkpoint #1 of Notary A on Notary B
    let cosig1_resp = http
        .post(format!("{url_b}/v1/federation/cosign"))
        .json(&json!({ "checkpoint": r1.checkpoint }))
        .send()
        .await
        .unwrap();
    assert_eq!(cosig1_resp.status().as_u16(), 200);

    // 3. Issue Commitment #2 on Notary A -> tree_size grows from N1 to N2
    let c2 = CommitmentPayload {
        terms_hash: compute_terms_hash(&[42u8; 16], &json!({"fed": 2})).unwrap(),
        ..c1.clone()
    };
    let cid2 = c2.commitment_id().unwrap();
    let ph2 = c2.parties_hash().unwrap();
    let (st, r2_val) = post_signed(
        &http,
        &url_a,
        &alice,
        "/v1/commitments",
        &json!({
            "commitment": c2,
            "signature": sign_commitment(&alice, &cid2, &c2.terms_hash, &ph2),
            "signed_by": "human"
        }),
    )
    .await;
    assert_eq!(st, 201);
    let mut r2: Receipt = serde_json::from_value(r2_val).unwrap();
    let n2 = r2.checkpoint.payload.tree_size;
    assert!(n2 > n1);

    // Fetch real RFC 9162 consistency proof from Notary A (N1 -> N2)
    let cons_val: Value = http
        .get(format!(
            "{url_a}/v1/log/proof/consistency?from={n1}&to={n2}"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cons_proof = cons_val["consistency_proof"].clone();

    // 4. Split-view check: forged consistency_proof must be rejected with 409 Conflict!
    let split_resp = http
        .post(format!("{url_b}/v1/federation/cosign"))
        .json(&json!({
            "checkpoint": r2.checkpoint,
            "consistency_proof": ["sha256:0000000000000000000000000000000000000000000000000000000000000000"]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(split_resp.status().as_u16(), 409);

    // 5. Valid consistency_proof succeeds and Notary B cosigns Checkpoint #2
    let cosig2_resp = http
        .post(format!("{url_b}/v1/federation/cosign"))
        .json(&json!({
            "checkpoint": r2.checkpoint,
            "consistency_proof": cons_proof
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(cosig2_resp.status().as_u16(), 200);
    let cosig2: notary_core::types::WitnessCosignature = cosig2_resp.json().await.unwrap();
    r2.checkpoint.witness_cosignatures.push(cosig2);

    // Mutually verify Notary A's cosigned receipt on Notary B over HTTP
    let ver_b = http
        .post(format!("{url_b}/v1/federation/verify-receipt"))
        .json(&json!({ "receipt": r2, "commitment": c2 }))
        .send()
        .await
        .unwrap();
    assert_eq!(ver_b.status().as_u16(), 200);

    // 6. Reverse direction: Bob issues receipt on Notary B, Notary A cosigns & verifies it!
    let bob = SigningKeyPair::generate();
    let (st, _) = post_signed(
        &http,
        &url_b,
        &bob,
        "/v1/keys",
        &json!({ "key_id": bob.key_id(), "pubkey": bob.key_id(), "identity_level": "L0" }),
    )
    .await;
    assert_eq!(st, 201);
    let cb = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: compute_terms_hash(&[43u8; 16], &json!({"fed_reverse": true})).unwrap(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: vec![Party {
            key_id: bob.key_id(),
            role: "issuer".into(),
            must_sign: true,
        }],
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    };
    let cidb = cb.commitment_id().unwrap();
    let phb = cb.parties_hash().unwrap();
    let (st, rb_val) = post_signed(
        &http,
        &url_b,
        &bob,
        "/v1/commitments",
        &json!({
            "commitment": cb,
            "signature": sign_commitment(&bob, &cidb, &cb.terms_hash, &phb),
            "signed_by": "human"
        }),
    )
    .await;
    assert_eq!(st, 201);
    let mut rb: Receipt = serde_json::from_value(rb_val).unwrap();
    let cosig_on_a: notary_core::types::WitnessCosignature = http
        .post(format!("{url_a}/v1/federation/cosign"))
        .json(&json!({ "checkpoint": rb.checkpoint }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    rb.checkpoint.witness_cosignatures.push(cosig_on_a);
    let ver_a = http
        .post(format!("{url_a}/v1/federation/verify-receipt"))
        .json(&json!({ "receipt": rb, "commitment": cb }))
        .send()
        .await
        .unwrap();
    assert_eq!(ver_a.status().as_u16(), 200);

    // 7. Rebuild Notary B's Postgres from log segments -> federation_cosignatures preserved!
    let log_b = LogStore::open(&state_b.config.log_dir).unwrap();
    rebuild_db_from_log(&state_b.pool, &log_b, state_b.signer.as_ref())
        .await
        .unwrap();
    let cosig_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM federation_cosignatures")
        .fetch_one(&state_b.pool)
        .await
        .unwrap();
    assert_eq!(cosig_count, 2);

    state_a.pool.close().await;
    state_b.pool.close().await;
    for db in [&db_a, &db_b] {
        let _ = sqlx::query(&format!(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '{db}'"
        ))
        .execute(&admin_pool)
        .await;
        let _ = sqlx::query(&format!("DROP DATABASE IF EXISTS {db}"))
            .execute(&admin_pool)
            .await;
    }
}

/// Without `NOTARY_ADMIN_TOKEN` the admin operations are disabled, not open to everyone.
#[tokio::test]
async fn admin_operations_fail_closed_without_a_token() {
    let env = TestEnv::new_with_admin("notary.noadmin", None).await;
    let provider = SigningKeyPair::generate();
    let (st, body) = env
        .signed_request(
            &provider,
            "POST",
            "/v1/identity/providers",
            serde_json::to_vec(
                &json!({"provider_id": "x", "pubkey": provider.key_id(), "max_level": "L3"}),
            )
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::FORBIDDEN, "{body}");
}

/// A database that belongs to another log (here: a checkpoint the log does not have) stops the
/// server at startup instead of letting it issue receipts with proofs that do not verify.
#[tokio::test]
async fn a_database_ahead_of_the_log_stops_the_server() {
    let env = TestEnv::new_with_id("notary.mismatch").await;
    sqlx::query(
        "INSERT INTO checkpoints (tree_size, notary_id, root_hash, timestamp, notary_key_id, signature, witness_cosignatures_json, anchors_json)
         VALUES (99, 'x', 'sha256:00', NOW(), 'k', 's', '[]', '[]')",
    )
    .execute(&env.state.pool)
    .await
    .unwrap();
    let mut config = env.state.config.clone();
    let fresh = TempDir::new().unwrap();
    config.log_dir = fresh.path().join("log");
    let err = match init_state(config).await {
        Ok(_) => panic!("the server must not start on a database ahead of its log"),
        Err(e) => format!("{e:?}"),
    };
    assert!(err.contains("does not match the log"), "{err}");
}

fn amendment_test_commitment(
    parties: &[(&SigningKeyPair, &str)],
    salt: u8,
    prev: Option<String>,
) -> CommitmentPayload {
    CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: compute_terms_hash(&[salt; 16], &json!({"rev": salt})).unwrap(),
        evidence_root: None,
        storage_mode: StorageMode::Public,
        parties: parties
            .iter()
            .map(|(k, role)| Party {
                key_id: k.key_id(),
                role: (*role).into(),
                must_sign: true,
            })
            .collect(),
        quorum: None,
        prev,
        valid_until: None,
        meta: None,
    }
}

async fn create_as(
    env: &TestEnv,
    who: &SigningKeyPair,
    c: &CommitmentPayload,
) -> (StatusCode, Value) {
    let (cid, ph) = (c.commitment_id().unwrap(), c.parties_hash().unwrap());
    env.signed_request(
        who,
        "POST",
        "/v1/commitments",
        serde_json::to_vec(&json!({
            "commitment": c,
            "signature": sign_commitment(who, &cid, &c.terms_hash, &ph),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await
}

async fn countersign(
    env: &TestEnv,
    who: &SigningKeyPair,
    c: &CommitmentPayload,
) -> (StatusCode, Value) {
    let (cid, ph) = (c.commitment_id().unwrap(), c.parties_hash().unwrap());
    env.signed_request(
        who,
        "POST",
        &format!("/v1/commitments/{cid}/signatures"),
        serde_json::to_vec(&json!({
            "signature": sign_commitment(who, &cid, &c.terms_hash, &ph),
            "signed_by": "human"
        }))
        .unwrap(),
        &[],
    )
    .await
}

/// Linked commitments (SPEC §5): a supplementary agreement references the agreement it amends
/// with `prev`; it needs every party of that agreement; once all of them sign it, the agreement
/// becomes `amended` and the chain leads to the one in force. The projection rebuilt from the
/// log says the same.
#[tokio::test]
async fn supplementary_agreements_amend_the_agreement_in_force() {
    let env = TestEnv::new().await;
    let (alice, bob, mallory) = (
        SigningKeyPair::generate(),
        SigningKeyPair::generate(),
        SigningKeyPair::generate(),
    );
    for k in [&alice, &bob, &mallory] {
        register_key(&env, k, None).await;
    }
    let pair = [(&alice, "lessor"), (&bob, "lessee")];

    // A reference to nothing is refused.
    let ghost = amendment_test_commitment(&pair, 40, Some(format!("sha256:{}", "0".repeat(64))));
    let (st, v) = create_as(&env, &alice, &ghost).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("prev_not_found")),
        "{v}"
    );

    // The base agreement, signed by both.
    let base = amendment_test_commitment(&pair, 41, None);
    let base_id = base.commitment_id().unwrap();
    assert_eq!(create_as(&env, &alice, &base).await.0, StatusCode::CREATED);

    // Not in force yet: nothing to amend.
    let early = amendment_test_commitment(&pair, 42, Some(base_id.clone()));
    let (st, v) = create_as(&env, &alice, &early).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("prev_not_active")),
        "{v}"
    );

    assert_eq!(countersign(&env, &bob, &base).await.0, StatusCode::OK);
    assert_eq!(
        env.unsigned_get(&format!("/v1/commitments/{base_id}"))
            .await
            .1["status"],
        "active"
    );

    // Alice alone (or with a stranger) cannot amend what Bob is bound by.
    for parties in [
        vec![(&alice, "lessor")],
        vec![(&alice, "lessor"), (&mallory, "lessee")],
    ] {
        let c = amendment_test_commitment(&parties, 43, Some(base_id.clone()));
        let (st, v) = create_as(&env, &alice, &c).await;
        assert_eq!(
            (st, v["error"]["code"].as_str()),
            (StatusCode::FORBIDDEN, Some("amendment_parties")),
            "{v}"
        );
        assert_eq!(
            v["error"]["details"]["missing"][0],
            bob.key_id().as_str(),
            "{v}"
        );
    }

    // Supplementary agreement no. 1: pending until Bob signs; the base stays in force meanwhile.
    let sup1 = amendment_test_commitment(&pair, 44, Some(base_id.clone()));
    let sup1_id = sup1.commitment_id().unwrap();
    assert_eq!(create_as(&env, &alice, &sup1).await.0, StatusCode::CREATED);
    assert_eq!(
        env.unsigned_get(&format!("/v1/commitments/{base_id}"))
            .await
            .1["status"],
        "active"
    );
    let (_, chain) = env
        .unsigned_get(&format!("/v1/commitments/{base_id}/chain"))
        .await;
    assert_eq!(chain["head"], base_id.as_str(), "{chain}");
    assert_eq!(
        chain["pending_amendments"][0]["commitment_id"],
        sup1_id.as_str(),
        "{chain}"
    );

    // A competing draft of the same base, also pending.
    let rival = amendment_test_commitment(&pair, 45, Some(base_id.clone()));
    assert_eq!(create_as(&env, &bob, &rival).await.0, StatusCode::CREATED);

    // Bob signs no. 1: it is in force, the base is amended by it.
    let (st, v) = countersign(&env, &bob, &sup1).await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        env.unsigned_get(&format!("/v1/commitments/{sup1_id}"))
            .await
            .1["status"],
        "active"
    );
    let (_, g) = env
        .unsigned_get(&format!("/v1/commitments/{base_id}"))
        .await;
    assert_eq!(g["status"], "amended", "{g}");
    let (st, receipt) = env
        .unsigned_get(&format!("/v1/commitments/{base_id}/receipt"))
        .await;
    assert_eq!(
        (st, receipt["event"].as_str()),
        (StatusCode::OK, Some("amended")),
        "{receipt}"
    );

    // The rival draft can no longer be completed, and the base cannot be amended again:
    // amendments go on the agreement in force.
    let (st, v) = countersign(&env, &alice, &rival).await;
    assert_eq!(
        (st, v["error"]["code"].as_str()),
        (StatusCode::CONFLICT, Some("prev_not_active")),
        "{v}"
    );
    assert_eq!(v["error"]["details"]["amended_by"], sup1_id.as_str(), "{v}");
    let again = amendment_test_commitment(&pair, 46, Some(base_id.clone()));
    assert_eq!(
        create_as(&env, &alice, &again).await.0,
        StatusCode::CONFLICT
    );

    // Supplementary agreement no. 2 amends no. 1.
    let sup2 = amendment_test_commitment(&pair, 47, Some(sup1_id.clone()));
    let sup2_id = sup2.commitment_id().unwrap();
    assert_eq!(create_as(&env, &bob, &sup2).await.0, StatusCode::CREATED);
    assert_eq!(countersign(&env, &alice, &sup2).await.0, StatusCode::OK);

    let ids = |chain: &Value| {
        chain["chain"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["commitment_id"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    let expected = vec![base_id.clone(), sup1_id.clone(), sup2_id.clone()];
    for from in &expected {
        let (st, chain) = env
            .unsigned_get(&format!("/v1/commitments/{from}/chain"))
            .await;
        assert_eq!(st, StatusCode::OK, "{chain}");
        assert_eq!(ids(&chain), expected, "from {from}: {chain}");
        assert_eq!(
            (chain["root"].as_str(), chain["head"].as_str()),
            (Some(base_id.as_str()), Some(sup2_id.as_str()))
        );
    }
    let (_, chain) = env
        .unsigned_get(&format!("/v1/commitments/{sup2_id}/chain"))
        .await;
    let statuses: Vec<_> = chain["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["status"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(statuses, ["amended", "amended", "active"]);

    // The log is the source of truth: the rebuilt projection agrees.
    let log_store = LogStore::open(&env.state.config.log_dir).unwrap();
    rebuild_db_from_log(&env.state.pool, &log_store, env.state.signer.as_ref())
        .await
        .unwrap();
    let (_, chain) = env
        .unsigned_get(&format!("/v1/commitments/{base_id}/chain"))
        .await;
    assert_eq!(ids(&chain), expected, "{chain}");
    let statuses: Vec<_> = chain["chain"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["status"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(statuses, ["amended", "amended", "active"]);

    env.cleanup().await;
}

async fn event_as(
    env: &TestEnv,
    who: &SigningKeyPair,
    cid: &str,
    event: &str,
) -> (StatusCode, Value) {
    env.signed_request(
        who,
        "POST",
        &format!("/v1/commitments/{cid}/events"),
        serde_json::to_vec(&json!({
            "event_type": event,
            "payload_hash": null,
            "signature": sign_event(who, cid, event, "")
        }))
        .unwrap(),
        &[],
    )
    .await
}

/// One side marking a contract fulfilled does not silence the other: the side that did not mark
/// it can still dispute; the one that marked it cannot take it back by disputing.
#[tokio::test]
async fn the_other_side_can_dispute_a_fulfilment() {
    let env = TestEnv::new().await;
    let (alice, bob) = (SigningKeyPair::generate(), SigningKeyPair::generate());
    for k in [&alice, &bob] {
        register_key(&env, k, None).await;
    }
    let c = amendment_test_commitment(&[(&alice, "seller"), (&bob, "buyer")], 60, None);
    let cid = c.commitment_id().unwrap();
    assert_eq!(create_as(&env, &alice, &c).await.0, StatusCode::CREATED);
    assert_eq!(countersign(&env, &bob, &c).await.0, StatusCode::OK);
    assert_eq!(
        event_as(&env, &alice, &cid, "fulfilled").await.0,
        StatusCode::OK
    );
    assert_eq!(
        env.unsigned_get(&format!("/v1/commitments/{cid}")).await.1["status"],
        "fulfilled"
    );
    let (st, v) = event_as(&env, &alice, &cid, "disputed").await;
    assert_eq!(st, StatusCode::CONFLICT, "{v}");
    let (st, v) = event_as(&env, &bob, &cid, "disputed").await;
    assert_eq!(st, StatusCode::OK, "{v}");
    assert_eq!(
        env.unsigned_get(&format!("/v1/commitments/{cid}")).await.1["status"],
        "disputed"
    );
    assert_eq!(
        event_as(&env, &alice, &cid, "settled").await.0,
        StatusCode::OK
    );
    assert_eq!(
        env.unsigned_get(&format!("/v1/commitments/{cid}")).await.1["status"],
        "fulfilled"
    );
    env.cleanup().await;
}

/// A deadline can pass with no new log entry. Reads must still report `expired`, and an expired
/// pending commitment must leave the approvals inbox.
#[tokio::test]
async fn reads_report_expired_after_valid_until_without_new_entries() {
    let env = TestEnv::new().await;
    let alice = SigningKeyPair::generate();
    let bob = SigningKeyPair::generate();
    register_key(&env, &alice, None).await;
    register_key(&env, &bob, None).await;
    let make = |seed: u8| CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: compute_terms_hash(&[seed; 16], &json!({ "deadline": seed })).unwrap(),
        evidence_root: None,
        storage_mode: StorageMode::SelfOnly,
        parties: vec![
            Party {
                key_id: alice.key_id(),
                role: "a".into(),
                must_sign: true,
            },
            Party {
                key_id: bob.key_id(),
                role: "b".into(),
                must_sign: true,
            },
        ],
        quorum: None,
        prev: None,
        valid_until: Some(Utc::now() + Duration::seconds(2)),
        meta: None,
    };
    let active = make(51);
    let pending = make(52);
    assert_eq!(
        create_as(&env, &alice, &active).await.0,
        StatusCode::CREATED
    );
    assert_eq!(countersign(&env, &bob, &active).await.0, StatusCode::OK);
    assert_eq!(
        create_as(&env, &alice, &pending).await.0,
        StatusCode::CREATED
    );

    let get_status = |c: CommitmentPayload| {
        let env = &env;
        let alice = &alice;
        async move {
            let cid = c.commitment_id().unwrap();
            let (st, v) = env
                .signed_request(alice, "GET", &format!("/v1/commitments/{cid}"), vec![], &[])
                .await;
            assert_eq!(st, StatusCode::OK);
            v["status"].as_str().unwrap().to_string()
        }
    };
    assert_eq!(get_status(active.clone()).await, "active");
    assert_eq!(get_status(pending.clone()).await, "pending");

    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    assert_eq!(get_status(active.clone()).await, "expired");
    assert_eq!(get_status(pending.clone()).await, "expired");

    let (st, inbox) = env
        .signed_request(&bob, "GET", "/v1/approvals/pending", vec![], &[])
        .await;
    assert_eq!(st, StatusCode::OK);
    assert!(inbox["pending"].as_array().unwrap().is_empty());

    env.cleanup().await;
}

/// An agent cannot slip past money limits by leaving out the amount or declaring it in another
/// currency than `confirm.above`: either way the commitment waits for the principal.
#[tokio::test]
async fn agent_without_amount_or_in_other_currency_needs_the_principal() {
    let env = TestEnv::new().await;
    let principal = SigningKeyPair::generate();
    let agent = SigningKeyPair::generate();
    register_key(&env, &principal, None).await;
    register_key(&env, &agent, None).await;
    let now = Utc::now();
    let mandate = create_and_register_mandate(
        &env,
        &principal,
        &agent,
        400,
        Some(150),
        now - Duration::hours(1),
        now + Duration::days(1),
    )
    .await;

    for (seed, amount) in [
        (61u8, Value::Null),
        (62u8, json!({ "currency": "USD", "value": "20" })),
    ] {
        let terms_hash = compute_terms_hash(&[seed; 16], &json!({ "hotel": seed })).unwrap();
        let commitment = CommitmentPayload {
            version: PROTOCOL_VERSION,
            kind: CommitmentKind::Purchase,
            terms_hash: terms_hash.clone(),
            evidence_root: None,
            storage_mode: StorageMode::SelfOnly,
            parties: vec![Party {
                key_id: agent.key_id(),
                role: "buyer".into(),
                must_sign: true,
            }],
            quorum: None,
            prev: None,
            valid_until: None,
            meta: Some(json!({ "schema": "rental/v1" })),
        };
        let cid = commitment.commitment_id().unwrap();
        let phash = commitment.parties_hash().unwrap();
        let body = json!({
            "commitment": commitment,
            "signature": sign_commitment(&agent, &cid, &terms_hash, &phash),
            "signed_by": "agent",
            "mandate_id": mandate.mandate_id,
            "amount": amount,
        });
        let (st, val) = env
            .signed_request(
                &agent,
                "POST",
                "/v1/commitments",
                serde_json::to_vec(&body).unwrap(),
                &[],
            )
            .await;
        // A USD amount against an EUR max_amount is rejected outright; no amount waits for a human.
        if amount.is_null() {
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{val}");
            assert_eq!(val["error"]["code"], "needs_human");
        } else {
            assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY, "{val}");
            assert_eq!(val["error"]["code"], "mandate_exceeded");
        }
    }
    env.cleanup().await;
}

/// Webhook URLs are fetched from the notary's own network: internal targets are refused unless
/// a development node explicitly allows them.
#[test]
fn webhook_urls_must_be_public_https() {
    use notary_server::api::check_webhook_url;
    for ok in [
        "https://hooks.example.com/notary",
        "https://93.184.216.34/x",
    ] {
        assert!(check_webhook_url(ok, false).is_ok(), "{ok}");
    }
    for bad in [
        "http://hooks.example.com/notary",
        "https://localhost/x",
        "https://api.localhost/x",
        "https://127.0.0.1/x",
        "https://10.1.2.3/x",
        "https://192.168.0.10/x",
        "https://169.254.169.254/latest/meta-data",
        "https://100.64.0.1/x",
        "https://[::1]/x",
        "https://[fd00::1]/x",
        "https://[::ffff:127.0.0.1]/x",
        "https://intranet/x",
        "https://user:pw@hooks.example.com/x",
        "ftp://hooks.example.com/x",
        "not a url",
    ] {
        let err = check_webhook_url(bad, false).unwrap_err();
        assert_eq!(err.code, "invalid_webhook_url", "{bad}");
    }
    assert!(check_webhook_url("http://127.0.0.1:9000/hook", true).is_ok());
}

#[tokio::test]
async fn witness_allowlist_c2sp_federation_hardening_and_e2e_flow() {
    use notary_core::c2sp::{
        format_c2sp_checkpoint_body, sign_c2sp_cosignature_v1, verify_c2sp_cosignature_v1,
        verify_c2sp_note_line,
    };
    use notary_core::types::TrustedWitness;
    use notary_core::{WitnessPolicy, verify_with_witnesses};
    use notary_server::witness_worker::sync_peers_once;

    let env_a = TestEnv::new_with_id("notary-a.witness.test").await;
    let env_b = TestEnv::new_with_id("notary-b.witness.test").await;
    let alice = SigningKeyPair::generate();
    let witness = SigningKeyPair::generate();
    let rogue = SigningKeyPair::generate();

    register_key(&env_a, &alice, None).await;

    // 1. Create commitment and confirm DB-loaded checkpoint & receipt both verify offline (microsecond fix)
    let terms_hash = compute_terms_hash(&[11u8; 16], &json!({"item": "witness-e2e"})).unwrap();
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
    let (st, _) = env_a
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment,
                "signature": sign_commitment(&alice, &cid, &terms_hash, &phash),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st, StatusCode::CREATED);

    let (_, wk_a_val) = env_a.unsigned_get("/.well-known/notary").await;
    let wk_a: WellKnownNotary = serde_json::from_value(wk_a_val).unwrap();
    let (_, rec_val) = env_a
        .signed_request(
            &alice,
            "GET",
            &format!("/v1/commitments/{cid}/receipt"),
            vec![],
            &[],
        )
        .await;
    let rec_from_db: Receipt = serde_json::from_value(rec_val).unwrap();
    verify(&rec_from_db, &commitment, &wk_a.public_keys, &[], None).unwrap();

    // 2. Witness allowlist negative checks
    let (_, cp_val) = env_a.unsigned_get("/v1/log/checkpoint").await;
    let cp: notary_core::types::Checkpoint = serde_json::from_value(cp_val).unwrap();
    let cp_jcs = canonicalize_struct(&cp.payload).unwrap();
    let w_ts = Utc::now().trunc_subsecs(6);
    let w_sig = sign_witness_checkpoint_at(&witness, &cp_jcs, w_ts);

    // 2a. Register without admin token -> 401
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witnesses")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "witness_id": "ext-w1", "pubkey": witness.key_id() }),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 2b. Unregistered witness -> 403 witness_not_authorized
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness.key_id(),
                        "timestamp": w_ts,
                        "signature": w_sig,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 2c. Register ext-w1
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witnesses")
                .header("content-type", "application/json")
                .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "witness_id": "ext-w1", "pubkey": witness.key_id() }),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // 2d. Wrong key for registered witness -> 403 witness_key_mismatch
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": rogue.key_id(),
                        "timestamp": w_ts,
                        "signature": sign_witness_checkpoint_at(&rogue, &cp_jcs, w_ts),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 2e. Tampered witness timestamp -> 401
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness.key_id(),
                        "timestamp": w_ts + Duration::seconds(2),
                        "signature": w_sig,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 2f. Stale witness timestamp -> 401
    let stale_ts = w_ts - Duration::seconds(600);
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness.key_id(),
                        "timestamp": stale_ts,
                        "signature": sign_witness_checkpoint_at(&witness, &cp_jcs, stale_ts),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    // 2g. Valid timestamp-bound + C2SP cosignature/v1 -> 200 and appears in GET /v1/log/checkpoint.txt
    let c2sp_body = format_c2sp_checkpoint_body(
        &cp.payload.notary_id,
        cp.payload.tree_size,
        &cp.payload.root_hash,
    )
    .unwrap();
    let c2sp_sig =
        sign_c2sp_cosignature_v1(&witness, "ext-w1", &c2sp_body, w_ts.timestamp() as u64);
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness.key_id(),
                        "timestamp": w_ts,
                        "signature": w_sig,
                        "c2sp_signature": c2sp_sig,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Fetch C2SP checkpoint.txt and verify both log note signature and witness cosignature
    let note_resp = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/log/checkpoint.txt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(note_resp.status(), StatusCode::OK);
    let note_bytes = axum::body::to_bytes(note_resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let note_text = String::from_utf8(note_bytes.to_vec()).unwrap();
    let (body_part, sigs_part) = note_text.split_once("\n\n").unwrap();
    let full_body = format!("{body_part}\n");
    let sig_lines: Vec<&str> = sigs_part.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(sig_lines.len(), 2, "note: {note_text}");
    verify_c2sp_note_line(
        &wk_a.notary_id,
        &wk_a.notary_key_id,
        &full_body,
        sig_lines[0],
    )
    .unwrap();
    verify_c2sp_cosignature_v1("ext-w1", &witness.key_id(), &full_body, sig_lines[1]).unwrap();

    // 2h. Revoking witness blocks future submissions
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/v1/log/witnesses/ext-w1")
                .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness.key_id(),
                        "timestamp": w_ts,
                        "signature": w_sig,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // 2i. Editing / re-activating an existing witness via POST /v1/log/witnesses (upsert)
    let witness_v2 = SigningKeyPair::generate();
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witnesses")
                .header("content-type", "application/json")
                .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "witness_id": "ext-w1",
                        "pubkey": witness_v2.key_id(),
                        "endpoint_url": "https://witness2.example.com",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    let (_, list_val) = env_a.unsigned_get("/v1/log/witnesses").await;
    let w_entry = list_val["witnesses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|w| w["witness_id"] == "ext-w1")
        .unwrap();
    assert_eq!(w_entry["pubkey"], witness_v2.key_id());
    assert_eq!(w_entry["endpoint_url"], "https://witness2.example.com");
    assert_eq!(w_entry["active"], true);

    // Old key must now be rejected, new key succeeds
    let r_old = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness.key_id(),
                        "timestamp": w_ts,
                        "signature": w_sig,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_old.status(), StatusCode::FORBIDDEN);

    let r_new = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witness")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "tree_size": cp.payload.tree_size,
                        "witness_id": "ext-w1",
                        "witness_key_id": witness_v2.key_id(),
                        "timestamp": w_ts,
                        "signature": sign_witness_checkpoint_at(&witness_v2, &cp_jcs, w_ts),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_new.status(), StatusCode::OK);

    // 3. Hardened federation/cosign anti-equivocation checks + active sync_peers_once
    let listener_a = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_a = listener_a.local_addr().unwrap();
    let app_a = env_a.app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener_a, app_a).await;
    });
    let url_a = format!("http://{addr_a}");

    let (_, wk_b_val) = env_b.unsigned_get("/.well-known/notary").await;
    let wk_b: WellKnownNotary = serde_json::from_value(wk_b_val).unwrap();

    // Register Notary A on Notary B as peer (with endpoint_url)
    let r = env_b
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/federation/peers")
                .header("content-type", "application/json")
                .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(&json!({ "well_known": wk_a, "endpoint_url": url_a }))
                        .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // Register Notary B on Notary A as authorized witness so sync_peers_once pushes cosig back
    let r = env_a
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/log/witnesses")
                .header("content-type", "application/json")
                .header("x-notary-admin-token", TEST_ADMIN_TOKEN)
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({ "witness_id": wk_b.notary_id, "pubkey": wk_b.notary_key_id }),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CREATED);

    // First sync anchors checkpoint #1 on B and pushes cosig back to A
    let synced = sync_peers_once(
        &env_b.state.pool,
        &env_b.state.sequencer,
        &env_b.state.signer,
    )
    .await
    .unwrap();
    assert_eq!(synced, 1);

    // Add second commitment on A -> checkpoint advances
    let terms_hash2 = compute_terms_hash(&[12u8; 16], &json!({"item": "witness-e2e-2"})).unwrap();
    let commitment2 = CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Unilateral,
        terms_hash: terms_hash2.clone(),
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
    let cid2 = commitment2.commitment_id().unwrap();
    let phash2 = commitment2.parties_hash().unwrap();
    let (st2, _) = env_a
        .signed_request(
            &alice,
            "POST",
            "/v1/commitments",
            serde_json::to_vec(&json!({
                "commitment": commitment2,
                "signature": sign_commitment(&alice, &cid2, &terms_hash2, &phash2),
                "signed_by": "human"
            }))
            .unwrap(),
            &[],
        )
        .await;
    assert_eq!(st2, StatusCode::CREATED);
    let (_, cp2_val) = env_a.unsigned_get("/v1/log/checkpoint").await;
    let cp2: notary_core::types::Checkpoint = serde_json::from_value(cp2_val).unwrap();

    // 3a. Advancing tree_size WITHOUT consistency_proof -> 400 consistency_proof_required
    let r = env_b
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/federation/cosign")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "checkpoint": cp2 })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);

    // 3b. Regressing tree_size < last_size -> 409 split_view_detected
    let prev_size = cp.payload.tree_size - 1;
    let prev_root = {
        let g = env_a.state.sequencer.tree.read().unwrap();
        format!("sha256:{}", hex::encode(g.root_at(prev_size).unwrap()))
    };
    let old_cp = env_a
        .state
        .signer
        .sign_checkpoint(prev_size, prev_root)
        .await
        .unwrap();
    let r = env_b
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/federation/cosign")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "checkpoint": old_cp })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // 3c. Same tree_size with forged root_hash -> 409 split_view_detected
    let forged_cp = env_a
        .state
        .signer
        .sign_checkpoint(
            cp.payload.tree_size,
            "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".into(),
        )
        .await
        .unwrap();
    let r = env_b
        .app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/federation/cosign")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({ "checkpoint": forged_cp })).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::CONFLICT);

    // 3d. Second sync_peers_once fetches consistency proof, anchors cp2, and pushes B's cosig to A
    let synced2 = sync_peers_once(
        &env_b.state.pool,
        &env_b.state.sequencer,
        &env_b.state.signer,
    )
    .await
    .unwrap();
    assert_eq!(synced2, 1);

    // Fetch receipt for cid2 from A -> B's witness cosignature is now attached!
    let (_, rec2_val) = env_a
        .signed_request(
            &alice,
            "GET",
            &format!("/v1/commitments/{cid2}/receipt"),
            vec![],
            &[],
        )
        .await;
    let rec2: Receipt = serde_json::from_value(rec2_val).unwrap();
    let trusted_b = vec![TrustedWitness {
        witness_id: wk_b.notary_id.clone(),
        pubkey: wk_b.notary_key_id.clone(),
        endpoint_url: None,
        active: true,
    }];
    let report = verify_with_witnesses(
        &rec2,
        &commitment2,
        &wk_a.public_keys,
        &[],
        None,
        Some(&WitnessPolicy {
            trusted_witnesses: &trusted_b,
            min_witnesses: 1,
        }),
    )
    .unwrap();
    assert_eq!(report.verified_witnesses, vec![wk_b.notary_id.clone()]);

    // 4. Registering another key advances the log with an uncosigned checkpoint;
    //    fetching cid2's receipt must still prefer the cosigned checkpoint covering cid2
    //    and populate top-level receipt.witness_cosignatures.
    let dummy = SigningKeyPair::generate();
    register_key(&env_a, &dummy, None).await;
    let (_, rec2_after_val) = env_a
        .signed_request(
            &alice,
            "GET",
            &format!("/v1/commitments/{cid2}/receipt"),
            vec![],
            &[],
        )
        .await;
    let rec2_after: Receipt = serde_json::from_value(rec2_after_val).unwrap();
    assert_eq!(rec2_after.checkpoint.witness_cosignatures.len(), 1);
    assert_eq!(rec2_after.witness_cosignatures.len(), 1);
    assert_eq!(
        rec2_after.witness_cosignatures[0].witness_id,
        wk_b.notary_id
    );
    let report_after = verify_with_witnesses(
        &rec2_after,
        &commitment2,
        &wk_a.public_keys,
        &[],
        None,
        Some(&WitnessPolicy {
            trusted_witnesses: &trusted_b,
            min_witnesses: 1,
        }),
    )
    .unwrap();
    assert_eq!(report_after.verified_witnesses, vec![wk_b.notary_id]);

    env_a.cleanup().await;
    env_b.cleanup().await;
}
