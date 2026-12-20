use chrono::{Duration, Utc};
use notary_core::keys::{EncryptionKeyPair, SigningKeyPair, sign_http_request, sign_mandate};
use notary_core::types::{
    CommitmentKind, IdentityLevel, MandateConfirm, MandateLimits, MandatePayload, MandateScope,
    MoneyAmount, PROTOCOL_VERSION, StorageMode,
};
use notary_mcp::{JsonRpcRequest, McpConfig, McpServer};
use notary_server::api::build_app;
use notary_server::config::ServerConfig;
use notary_server::init_state;
use rust_decimal::Decimal;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use tempfile::TempDir;

const ADMIN_DB_URL: &str = "postgres://notary:notary@127.0.0.1:5433/notary";

#[tokio::test]
async fn mcp_tools_prepare_sign_needs_human_verify_and_no_key_leak() {
    let db_name = format!("notary_mcp_test_{}", uuid::Uuid::new_v4().simple());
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
        notary_id: "notary.mcp.test".into(),
        bind_addr: "127.0.0.1:0".into(),
        database_url: format!("postgres://notary:notary@127.0.0.1:5433/{db_name}"),
        log_dir: temp_dir.path().join("log"),
        evidence_dir: temp_dir.path().join("evidence"),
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
        federation_sync_interval_sec: 0,
    };
    let state = init_state(config).await.unwrap();
    let app = build_app(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base_url = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Create principal & agent keys
    let principal = SigningKeyPair::generate();
    let principal_enc = EncryptionKeyPair::generate();
    let agent = SigningKeyPair::generate();
    let agent_enc = EncryptionKeyPair::generate();
    let agent_secret_hex = hex::encode(agent.secret_bytes());

    let agent_key_file = temp_dir.path().join("agent.json");
    std::fs::write(
        &agent_key_file,
        serde_json::to_string(&json!({
            "key_id": agent.key_id(),
            "enc_pubkey": agent_enc.enc_pubkey_string(),
            "signing_secret_hex": agent_secret_hex,
            "enc_secret_hex": hex::encode(agent_enc.secret_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();

    // Register keys on server
    for (sig, enc) in [(&principal, &principal_enc), (&agent, &agent_enc)] {
        let body = serde_json::to_vec(&json!({
            "key_id": sig.key_id(),
            "pubkey": sig.key_id(),
            "enc_pubkey": enc.enc_pubkey_string(),
            "identity_level": IdentityLevel::L0,
        }))
        .unwrap();
        let ts = Utc::now().timestamp().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let bhash = hex::encode(Sha256::digest(&body));
        let hsig = sign_http_request(sig, "POST", "/v1/keys", &ts, &nonce, &bhash);
        let resp = http
            .post(format!("{base_url}/v1/keys"))
            .header("content-type", "application/json")
            .header("x-notary-key", sig.key_id())
            .header("x-notary-signature", hsig)
            .header("x-notary-timestamp", ts)
            .header("x-notary-nonce", nonce)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);
    }

    // Register mandate (confirm.above = 150 EUR, max = 400 EUR)
    let now = Utc::now();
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
        valid_from: now - Duration::hours(1),
        valid_until: now + Duration::days(1),
    };
    let mid = m_payload.mandate_id().unwrap();
    let signed_mandate = notary_core::types::SignedMandate {
        mandate_id: mid.clone(),
        payload: m_payload,
        signature: sign_mandate(&principal, &mid),
    };
    let m_body = serde_json::to_vec(&signed_mandate).unwrap();
    let ts = Utc::now().timestamp().to_string();
    let nonce = uuid::Uuid::new_v4().to_string();
    let hsig = sign_http_request(
        &principal,
        "POST",
        "/v1/mandates",
        &ts,
        &nonce,
        &hex::encode(Sha256::digest(&m_body)),
    );
    let m_resp = http
        .post(format!("{base_url}/v1/mandates"))
        .header("content-type", "application/json")
        .header("x-notary-key", principal.key_id())
        .header("x-notary-signature", hsig)
        .header("x-notary-timestamp", ts)
        .header("x-notary-nonce", nonce)
        .body(m_body)
        .send()
        .await
        .unwrap();
    assert_eq!(m_resp.status().as_u16(), 201);

    let mcp_cfg = McpConfig::from_key_file(
        &agent_key_file,
        &base_url,
        Some(principal.key_id()),
        Some(principal_enc.enc_pubkey_string()),
        Some(mid.clone()),
    )
    .unwrap();
    let mcp = McpServer::new(mcp_cfg);

    // 1. tools/list
    let list_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(1)),
            method: "tools/list".into(),
            params: json!({}),
        })
        .await;
    assert_eq!(
        list_resp.result.unwrap()["tools"].as_array().unwrap().len(),
        7
    );

    // 2. notary_prepare_commitment (seals & uploads with principal included)
    let prep_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(2)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_prepare_commitment",
                "arguments": {
                    "kind": "purchase",
                    "terms": { "item": "Flight", "price": "100 EUR" },
                    "parties": [{ "key_id": agent.key_id(), "role": "buyer", "must_sign": true }],
                    "transcript_turns": [{ "from": "agent", "text": "Booking flight 100 EUR" }]
                }
            }),
        })
        .await;
    let prep_str = serde_json::to_string(&prep_resp).unwrap();
    assert!(!prep_str.contains(&agent_secret_hex), "private key leaked!");
    let prep_val = prep_resp.result.unwrap()["structuredContent"].clone();
    assert_eq!(prep_val["evidence_uploaded"], true);
    let commitment = prep_val["commitment"].clone();
    let cid = prep_val["commitment_id"].as_str().unwrap().to_string();

    // 3. notary_sign_or_propose within limit (100 EUR <= 150 EUR) -> active!
    let sign_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(3)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_sign_or_propose",
                "arguments": {
                    "commitment": commitment,
                    "amount": { "currency": "EUR", "value": "100" }
                }
            }),
        })
        .await;
    let sign_str = serde_json::to_string(&sign_resp).unwrap();
    assert!(!sign_str.contains(&agent_secret_hex), "private key leaked!");
    let receipt = sign_resp.result.unwrap()["structuredContent"].clone();
    assert_eq!(receipt["event"], "activated");

    // 4. notary_verify offline
    let ver_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(4)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_verify",
                "arguments": {
                    "receipt": receipt,
                    "commitment": commitment,
                    "mandates": [signed_mandate]
                }
            }),
        })
        .await;
    let ver_val = ver_resp.result.unwrap()["structuredContent"].clone();
    assert_eq!(ver_val["commitment_id"], cid);

    // 4b. notary_status, notary_record_event, notary_receipt
    let status_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(41)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_status",
                "arguments": { "commitment_id": cid }
            }),
        })
        .await;
    assert_eq!(
        status_resp.result.unwrap()["structuredContent"]["status"],
        "active"
    );

    let ev_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(42)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_record_event",
                "arguments": { "commitment_id": cid, "event_type": "fulfilled" }
            }),
        })
        .await;
    assert_eq!(
        ev_resp.result.unwrap()["structuredContent"]["event"],
        "fulfilled"
    );

    let rec_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(43)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_receipt",
                "arguments": { "commitment_id": cid }
            }),
        })
        .await;
    assert_eq!(
        rec_resp.result.unwrap()["structuredContent"]["event"],
        "fulfilled"
    );

    let chain_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(44)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_chain",
                "arguments": { "commitment_id": cid }
            }),
        })
        .await;
    let chain_val = chain_resp.result.unwrap()["structuredContent"].clone();
    assert_eq!(chain_val["head"], cid);
    assert_eq!(chain_val["chain"].as_array().unwrap().len(), 1);

    // 5. notary_sign_or_propose over confirm.above (250 EUR > 150 EUR) -> needs_human
    let prep2 = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(5)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_prepare_commitment",
                "arguments": {
                    "kind": "purchase",
                    "terms": { "item": "Hotel", "price": "250 EUR" },
                    "parties": [{ "key_id": agent.key_id(), "role": "buyer", "must_sign": true }]
                }
            }),
        })
        .await;
    let c2 = prep2.result.unwrap()["structuredContent"]["commitment"].clone();
    let nh_resp = mcp
        .handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(6)),
            method: "tools/call".into(),
            params: json!({
                "name": "notary_sign_or_propose",
                "arguments": {
                    "commitment": c2,
                    "amount": { "currency": "EUR", "value": "250" }
                }
            }),
        })
        .await;
    let nh_val = nh_resp.result.unwrap()["structuredContent"].clone();
    assert_eq!(nh_val["action_required"], "needs_human");
    assert_eq!(nh_val["status"], "pending_human_approval");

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

#[test]
fn mcp_binary_stdio_initialize_and_tools_list() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_notary-mcp");
    let dir = TempDir::new().unwrap();
    let kf_path = dir.path().join("agent.json");
    let agent = SigningKeyPair::generate();
    let agent_enc = EncryptionKeyPair::generate();
    std::fs::write(
        &kf_path,
        serde_json::to_string(&json!({
            "key_id": agent.key_id(),
            "enc_pubkey": agent_enc.enc_pubkey_string(),
            "signing_secret_hex": hex::encode(agent.secret_bytes()),
            "enc_secret_hex": hex::encode(agent_enc.secret_bytes()),
        }))
        .unwrap(),
    )
    .unwrap();

    let mut child = Command::new(bin)
        .env("NOTARY_MCP_KEY_FILE", &kf_path)
        .env("NOTARY_SERVER_URL", "http://127.0.0.1:8080")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
    }

    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2);
    let init_resp: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "notary-mcp");
    let list_resp: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 7);
}
