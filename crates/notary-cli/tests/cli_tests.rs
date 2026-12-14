use chrono::Utc;
use notary_cli::keystore::KeyFile;
use notary_cli::verify_files;
use notary_core::jcs::{canonicalize_struct, compute_terms_hash};
use notary_core::keys::{SigningKeyPair, sign_checkpoint, sign_commitment};
use notary_core::merkle::{MerkleTree, hash_leaf};
use notary_core::types::{
    Checkpoint, CheckpointPayload, CommitmentKind, CommitmentPayload, IdentityLevel,
    LogEntryPayload, NotaryPublicKeyInfo, PROTOCOL_VERSION, Party, PartySignatureRecord, Receipt,
    SignedBy, StorageMode, WellKnownNotary,
};
use serde_json::json;
use tempfile::TempDir;

#[test]
fn cli_keystore_and_offline_verify_files() {
    let dir = TempDir::new().unwrap();
    let kf_path = dir.path().join("alice.json");
    let kf = KeyFile::generate();
    kf.save(&kf_path).unwrap();
    let loaded = KeyFile::load(&kf_path).unwrap();
    assert_eq!(loaded.key_id, kf.key_id);

    let notary = SigningKeyPair::generate();
    let alice = loaded.signing_key().unwrap();
    let now = Utc::now();

    let terms_hash = compute_terms_hash(&[3u8; 16], &json!({"ok": true})).unwrap();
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
        notary_id: "notary.cli.test".into(),
        notary_key_id: notary.key_id(),
        tree_size: 1,
        root_hash: format!("sha256:{}", hex::encode(tree.root())),
        timestamp: now,
    };
    let cp = Checkpoint {
        signature: sign_checkpoint(&notary, &canonicalize_struct(&cp_payload).unwrap()),
        payload: cp_payload,
        witness_cosignatures: vec![],
        timestamp_anchors: vec![],
    };
    let receipt = Receipt {
        version: PROTOCOL_VERSION,
        notary_id: "notary.cli.test".into(),
        notary_key_id: notary.key_id(),
        commitment_id: cid.clone(),
        event: "activated".into(),
        leaf_index: idx,
        leaf_hash: format!("sha256:{}", hex::encode(hash_leaf(leaf_jcs.as_bytes()))),
        leaf_payload,
        inclusion_proof: vec![],
        checkpoint: cp,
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

    let wk = WellKnownNotary {
        version: PROTOCOL_VERSION,
        notary_id: "notary.cli.test".into(),
        notary_key_id: notary.key_id(),
        public_keys: vec![NotaryPublicKeyInfo {
            notary_key_id: notary.key_id(),
            pubkey: notary.key_id(),
            active: true,
            valid_from: now,
            rotated_at: None,
        }],
        supported_versions: vec![1],
        default_storage_mode: StorageMode::Sealed,
        max_clock_skew_sec: 120,
        rate_limits: json!({}),
        witness_cosignatures: vec![],
        timestamp_anchors: vec![],
    };

    let rec_path = dir.path().join("receipt.json");
    let com_path = dir.path().join("commitment.json");
    let wk_path = dir.path().join("well_known.json");
    std::fs::write(&rec_path, serde_json::to_string(&receipt).unwrap()).unwrap();
    std::fs::write(&com_path, serde_json::to_string(&commitment).unwrap()).unwrap();
    std::fs::write(&wk_path, serde_json::to_string(&wk).unwrap()).unwrap();

    let report = verify_files(&rec_path, &com_path, Some(&wk_path), None, None).unwrap();
    assert_eq!(report.commitment_id, cid);
    assert_eq!(report.verified_parties, vec![alice.key_id()]);
}

#[test]
fn cli_binary_keys_generate_and_verify_e2e() {
    let bin = env!("CARGO_BIN_EXE_notary");
    let dir = TempDir::new().unwrap();
    let kf_path = dir.path().join("gen.json");

    let gen_out = std::process::Command::new(bin)
        .args(["--key-file", kf_path.to_str().unwrap(), "keys", "generate"])
        .output()
        .unwrap();
    assert!(
        gen_out.status.success(),
        "keys generate failed: {:?}",
        gen_out
    );
    let gen_json: serde_json::Value = serde_json::from_slice(&gen_out.stdout).unwrap();
    assert!(gen_json["key_id"].as_str().unwrap().starts_with("ed25519:"));

    // Create signed receipt + commitment and verify via `notary verify`
    let notary = SigningKeyPair::generate();
    let loaded = KeyFile::load(&kf_path).unwrap();
    let alice = loaded.signing_key().unwrap();
    let now = Utc::now();
    let terms_hash = compute_terms_hash(&[9u8; 16], &json!({"e2e": true})).unwrap();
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
        notary_id: "notary.e2e".into(),
        notary_key_id: notary.key_id(),
        tree_size: 1,
        root_hash: format!("sha256:{}", hex::encode(tree.root())),
        timestamp: now,
    };
    let receipt = Receipt {
        version: PROTOCOL_VERSION,
        notary_id: "notary.e2e".into(),
        notary_key_id: notary.key_id(),
        commitment_id: cid.clone(),
        event: "activated".into(),
        leaf_index: idx,
        leaf_hash: format!("sha256:{}", hex::encode(hash_leaf(leaf_jcs.as_bytes()))),
        leaf_payload,
        inclusion_proof: vec![],
        checkpoint: Checkpoint {
            signature: sign_checkpoint(&notary, &canonicalize_struct(&cp_payload).unwrap()),
            payload: cp_payload,
            witness_cosignatures: vec![],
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

    let rec_p = dir.path().join("r.json");
    let com_p = dir.path().join("c.json");
    std::fs::write(&rec_p, serde_json::to_string(&receipt).unwrap()).unwrap();
    std::fs::write(&com_p, serde_json::to_string(&commitment).unwrap()).unwrap();

    let ver_out = std::process::Command::new(bin)
        .args([
            "verify",
            rec_p.to_str().unwrap(),
            "--commitment",
            com_p.to_str().unwrap(),
            "--trust-receipt-key",
        ])
        .output()
        .unwrap();
    assert!(
        ver_out.status.success(),
        "notary verify failed: {:?}",
        ver_out
    );
    let ver_json: serde_json::Value = serde_json::from_slice(&ver_out.stdout).unwrap();
    assert_eq!(ver_json["commitment_id"], cid);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_binary_live_server_full_flow() {
    use notary_core::types::WellKnownNotary;
    use notary_server::api::build_app;
    use notary_server::config::ServerConfig;
    use notary_server::init_state;
    use sqlx::postgres::PgPoolOptions;

    const ADMIN_DB_URL: &str = "postgres://notary:notary@127.0.0.1:5433/notary";
    let db_name = format!("notary_cli_e2e_{}", uuid::Uuid::new_v4().simple());
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(ADMIN_DB_URL)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE DATABASE {db_name}"))
        .execute(&admin_pool)
        .await
        .unwrap();

    let dir = TempDir::new().unwrap();
    let config = ServerConfig {
        notary_id: "notary.cli.e2e".into(),
        bind_addr: "127.0.0.1:0".into(),
        database_url: format!("postgres://notary:notary@127.0.0.1:5433/{db_name}"),
        log_dir: dir.path().join("log"),
        evidence_dir: dir.path().join("evidence"),
        evidence_s3_uri: None,
        kms_key_id: None,
        kms_endpoint: None,
        kms_pubkey: None,
        dev_signing_key: None,
        admin_token: None,
        cleanup_interval_sec: 300,
        checkpoint_interval_ms: 1000,
        default_storage_mode: StorageMode::Sealed,
        max_clock_skew_sec: 120,
        tsa_url: None,
        rate_limit_per_min: 1000,
        webhook_allow_private: false,
    };
    let state = init_state(config).await.unwrap();
    let app = build_app(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let server_url = format!("http://{addr}");

    let bin = env!("CARGO_BIN_EXE_notary");
    let principal_kf = dir.path().join("principal.json");
    let agent_kf = dir.path().join("agent.json");
    let rotated_kf = dir.path().join("agent_rotated.json");

    // Helper closure to run CLI synchronously on blocking thread
    let run_cli = |args: Vec<String>| {
        let out = std::process::Command::new(bin)
            .args(&args)
            .output()
            .expect("spawn notary cli");
        assert!(
            out.status.success(),
            "CLI failed for {:?}\nstdout: {}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };

    // 1. keys generate & register (principal + agent)
    let p_gen = run_cli(vec![
        "--key-file".into(),
        principal_kf.to_str().unwrap().into(),
        "keys".into(),
        "generate".into(),
    ]);
    let p_kid = p_gen["key_id"].as_str().unwrap().to_string();

    let a_gen = run_cli(vec![
        "--key-file".into(),
        agent_kf.to_str().unwrap().into(),
        "keys".into(),
        "generate".into(),
    ]);
    let a_kid = a_gen["key_id"].as_str().unwrap().to_string();

    run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        principal_kf.to_str().unwrap().into(),
        "keys".into(),
        "register".into(),
    ]);
    run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        agent_kf.to_str().unwrap().into(),
        "keys".into(),
        "register".into(),
    ]);

    // 2. mandates create & revoke
    let m_out = dir.path().join("mandate.json");
    let m_val = run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        principal_kf.to_str().unwrap().into(),
        "mandates".into(),
        "create".into(),
        "--agent".into(),
        a_kid.clone(),
        "--kinds".into(),
        "unilateral,purchase".into(),
        "--max-amount".into(),
        "500".into(),
        "--confirm-above".into(),
        "200".into(),
        "--out".into(),
        m_out.to_str().unwrap().into(),
    ]);
    let mid = m_val["mandate_id"].as_str().unwrap().to_string();

    // 3. commit + event + offline verify
    let terms_p = dir.path().join("terms.json");
    let parties_p = dir.path().join("parties.json");
    let out_c = dir.path().join("commitment.json");
    let out_r = dir.path().join("receipt.json");
    let out_tp = dir.path().join("terms-proof.json");
    std::fs::write(&terms_p, r#"{"service":"API access","price":"100 EUR"}"#).unwrap();
    std::fs::write(
        &parties_p,
        serde_json::to_string(&json!([
            { "key_id": a_kid, "role": "buyer", "must_sign": true }
        ]))
        .unwrap(),
    )
    .unwrap();

    let rec_val = run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        agent_kf.to_str().unwrap().into(),
        "commit".into(),
        "--kind".into(),
        "purchase".into(),
        "--terms".into(),
        terms_p.to_str().unwrap().into(),
        "--parties".into(),
        parties_p.to_str().unwrap().into(),
        "--storage-mode".into(),
        "public".into(),
        "--mandate-id".into(),
        mid.clone(),
        "--amount".into(),
        "100".into(),
        "--out-commitment".into(),
        out_c.to_str().unwrap().into(),
        "--out-receipt".into(),
        out_r.to_str().unwrap().into(),
        "--out-terms-proof".into(),
        out_tp.to_str().unwrap().into(),
    ]);
    let tp: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_tp).unwrap()).unwrap();
    assert_eq!(tp["salt"].as_str().unwrap().len(), 32);
    let cid = rec_val["commitment_id"].as_str().unwrap().to_string();
    assert_eq!(rec_val["event"], "activated");

    let ev_val = run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        agent_kf.to_str().unwrap().into(),
        "event".into(),
        cid.clone(),
        "--event-type".into(),
        "fulfilled".into(),
    ]);
    assert_eq!(ev_val["event"], "fulfilled");

    // Fetch /.well-known/notary and verify offline via `notary verify`
    let wk: WellKnownNotary = reqwest::get(format!("{server_url}/.well-known/notary"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let wk_p = dir.path().join("wk.json");
    std::fs::write(&wk_p, serde_json::to_string(&wk).unwrap()).unwrap();
    let m_arr_p = dir.path().join("mandates.json");
    std::fs::write(&m_arr_p, serde_json::to_string(&vec![m_val]).unwrap()).unwrap();

    let ver_val = run_cli(vec![
        "verify".into(),
        out_r.to_str().unwrap().into(),
        "--commitment".into(),
        out_c.to_str().unwrap().into(),
        "--notary-keys".into(),
        wk_p.to_str().unwrap().into(),
        "--mandates".into(),
        m_arr_p.to_str().unwrap().into(),
        "--terms-proof".into(),
        out_tp.to_str().unwrap().into(),
    ]);
    assert_eq!(ver_val["commitment_id"], cid);
    assert_eq!(ver_val["notary_key_pinned"], true);
    assert_eq!(ver_val["terms_verified"], true);

    // 4. mandates revoke, keys rotate, keys revoke
    let m_rev = run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        principal_kf.to_str().unwrap().into(),
        "mandates".into(),
        "revoke".into(),
        mid,
    ]);
    assert!(m_rev.get("revoked_at").is_some());

    let rot_val = run_cli(vec![
        "--server".into(),
        server_url.clone(),
        "--key-file".into(),
        agent_kf.to_str().unwrap().into(),
        "keys".into(),
        "rotate".into(),
        "--new-key-file".into(),
        rotated_kf.to_str().unwrap().into(),
    ]);
    assert_eq!(rot_val["old_key_id"], a_kid);

    let k_rev = run_cli(vec![
        "--server".into(),
        server_url,
        "--key-file".into(),
        principal_kf.to_str().unwrap().into(),
        "keys".into(),
        "revoke".into(),
    ]);
    assert_eq!(k_rev["key_id"], p_kid);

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
