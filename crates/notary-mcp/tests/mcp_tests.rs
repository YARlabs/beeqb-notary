use notary_core::Timestamp;
use notary_core::keys::{EncryptionKeyPair, SigningKeyPair, sign_http_request, sign_mandate};
use notary_core::types::{
    CommitmentKind, IdentityLevel, MandateConfirm, MandateLimits, MandatePayload, MandateScope,
    MoneyAmount, PROTOCOL_VERSION,
};
use notary_mcp::{JsonRpcRequest, McpConfig, McpServer};
use notary_server::api::build_app;
use notary_server::init_state;
use rust_decimal::Decimal;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tempfile::TempDir;

#[path = "../../notary-server/tests/support/mod.rs"]
mod support;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_tools_prepare_sign_needs_human_verify_and_no_key_leak() {
    let db = support::TestDb::new().await;

    let temp_dir = TempDir::new().unwrap();
    let config = db.config("notary.mcp.test", temp_dir.path());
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
        let ts = Timestamp::now().unix().to_string();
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
    let mid = m_payload.mandate_id().unwrap();
    let signed_mandate = notary_core::types::SignedMandate {
        mandate_id: mid.clone(),
        payload: m_payload,
        signature: sign_mandate(&principal, &mid),
        agent_signature: None,
    };
    let m_body = serde_json::to_vec(&signed_mandate).unwrap();
    let ts = Timestamp::now().unix().to_string();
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
        8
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
                    "amount": { "currency": "EUR", "value": "100" },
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
                    "commitment": commitment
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
                    "amount": { "currency": "EUR", "value": "250" },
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
                    "commitment": c2
                }
            }),
        })
        .await;
    let nh_val = nh_resp.result.unwrap()["structuredContent"].clone();
    assert_eq!(nh_val["action_required"], "needs_human");
    assert_eq!(nh_val["status"], "pending_human_approval");

    // 6. Over max_amount nobody has to be waited for: it is an error.
    let call = async |name: &str, arguments: serde_json::Value| {
        mcp.handle_request(JsonRpcRequest {
            jsonrpc: "2.0".into(),
            id: Some(json!(7)),
            method: "tools/call".into(),
            params: json!({ "name": name, "arguments": arguments }),
        })
        .await
        .result
        .unwrap()
    };
    let prep = call(
        "notary_prepare_commitment",
        json!({
            "kind": "purchase",
            "terms": { "item": "Yacht" },
            "amount": { "currency": "EUR", "value": "1000000" },
            "valid_until": "2099-01-01T00:00:00Z",
            "parties": [{ "key_id": agent.key_id(), "role": "buyer", "must_sign": true }]
        }),
    )
    .await;
    let c3 = prep["structuredContent"]["commitment"].clone();
    assert_eq!(c3["valid_until"], "2099-01-01T00:00:00Z");
    let over = call("notary_sign_or_propose", json!({ "commitment": c3 })).await;
    assert_eq!(over["isError"], true, "{over}");

    // 7. A mandate of anyone but the configured principal is not accepted for the agent.
    let stranger = SigningKeyPair::generate();
    let sdk = |key: SigningKeyPair, method: &'static str, path: String, body: serde_json::Value| {
        let (http, url) = (http.clone(), format!("{base_url}{path}"));
        async move {
            let body = body.to_string();
            let ts = Timestamp::now().unix().to_string();
            let nonce = uuid::Uuid::new_v4().to_string();
            let hash = hex::encode(Sha256::digest(&body));
            http.request(method.parse().unwrap(), url)
                .header("content-type", "application/json")
                .header("x-notary-key", key.key_id())
                .header(
                    "x-notary-signature",
                    sign_http_request(&key, method, &path, &ts, &nonce, &hash),
                )
                .header("x-notary-timestamp", ts)
                .header("x-notary-nonce", nonce)
                .body(body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    let reg = json!({ "key_id": stranger.key_id(), "pubkey": stranger.key_id() });
    assert_eq!(
        sdk(stranger.clone(), "POST", "/v1/keys".into(), reg).await,
        201
    );
    let mut payload = signed_mandate.payload.clone();
    payload.principal = stranger.key_id();
    let foreign = notary_core::types::SignedMandate {
        mandate_id: payload.mandate_id().unwrap(),
        signature: sign_mandate(&stranger, &payload.mandate_id().unwrap()),
        payload,
        agent_signature: None,
    };
    let body = serde_json::to_value(&foreign).unwrap();
    assert_eq!(
        sdk(stranger, "POST", "/v1/mandates".into(), body).await,
        201
    );
    let refused = call(
        "notary_sign_or_propose",
        json!({ "commitment": c2, "mandate_id": foreign.mandate_id }),
    )
    .await;
    assert_eq!(refused["isError"], true, "{refused}");

    drop(db);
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
    assert_eq!(list_resp["result"]["tools"].as_array().unwrap().len(), 8);
}
