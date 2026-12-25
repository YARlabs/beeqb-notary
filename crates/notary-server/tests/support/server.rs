//! A notary called in process, with a small signed client.
#![allow(dead_code)]

use axum::body::Body;
use axum::http::Request;
use notary_core::jcs::compute_terms_hash;
use notary_core::keys::{
    SigningKeyPair, sign_commitment, sign_event, sign_http_request, sign_mandate,
};
use notary_core::types::{
    CommitmentKind, CommitmentPayload, MandateLimits, MandatePayload, MandateScope, MoneyAmount,
    PROTOCOL_VERSION, Party, SignedMandate, StorageMode,
};
use notary_server::api::{AppState, build_app};
use notary_server::config::ServerConfig;
use notary_server::init_state;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;
use tower::ServiceExt;

use super::contract;
use super::support::TestDb;

/// A running notary with a small signed client, called in process.
pub struct Server {
    pub state: AppState,
    pub app: axum::Router,
    pub dir: TempDir,
    pub db: TestDb,
}

impl Server {
    pub async fn new() -> Self {
        Self::with(|_| {}).await
    }

    pub async fn with(change: impl FnOnce(&mut ServerConfig)) -> Self {
        let (db, dir) = (TestDb::new().await, TempDir::new().unwrap());
        let mut config = db.config("notary.test", dir.path());
        config.webhook_allow_private = true;
        config.admin_token = Some("admin".into());
        change(&mut config);
        let state = init_state(config).await.expect("the server starts");
        Self {
            app: build_app(state.clone()),
            state,
            dir,
            db,
        }
    }

    /// Stop the server and start it again on the same database and files.
    pub async fn restart(self) -> Self {
        let config = self.state.config.clone();
        self.state.shutdown().await;
        self.state.pool.close().await;
        let state = init_state(config).await.expect("the server starts again");
        Self {
            app: build_app(state.clone()),
            state,
            ..self
        }
    }

    pub async fn send(&self, req: Request<Body>) -> (u16, Value) {
        let (parts, body) = req.into_parts();
        let (method, uri) = (parts.method.to_string(), parts.uri.to_string());
        let sent = axum::body::to_bytes(body, usize::MAX).await.unwrap();
        let req = Request::from_parts(parts, Body::from(sent.clone()));
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let answer = serde_json::from_slice(&body).unwrap_or_default();
        contract::check(&method, &uri, &sent, status, &answer);
        (status, answer)
    }

    pub async fn call(
        &self,
        key: &SigningKeyPair,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (u16, Value) {
        self.call_with(key, method, uri, body, &[]).await
    }

    pub async fn call_with(
        &self,
        key: &SigningKeyPair,
        method: &str,
        uri: &str,
        body: Value,
        headers: &[(&str, &str)],
    ) -> (u16, Value) {
        let body = if body.is_null() {
            Vec::new()
        } else {
            body.to_string().into_bytes()
        };
        let ts = notary_core::Timestamp::now().unix().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let hash = hex::encode(Sha256::digest(&body));
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("x-notary-key", key.key_id())
            .header("x-notary-timestamp", &ts)
            .header("x-notary-nonce", &nonce)
            .header(
                "x-notary-signature",
                sign_http_request(key, method, uri, &ts, &nonce, &hash),
            );
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        self.send(req.body(Body::from(body)).unwrap()).await
    }

    pub async fn get(&self, uri: &str) -> (u16, Value) {
        self.send(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
    }

    /// A new registered key.
    pub async fn key(&self) -> SigningKeyPair {
        let key = SigningKeyPair::generate();
        let body = json!({ "key_id": key.key_id(), "pubkey": key.key_id() });
        let (status, val) = self.call(&key, "POST", "/v1/keys", body).await;
        assert_eq!(status, 201, "{val}");
        key
    }

    pub async fn create(&self, key: &SigningKeyPair, c: &CommitmentPayload) -> (u16, Value) {
        let body = json!({ "commitment": c, "signature": sign(key, c) });
        self.call(key, "POST", "/v1/commitments", body).await
    }

    pub async fn sign(&self, key: &SigningKeyPair, c: &CommitmentPayload) -> (u16, Value) {
        let uri = format!("/v1/commitments/{}/signatures", c.commitment_id().unwrap());
        self.call(key, "POST", &uri, json!({ "signature": sign(key, c) }))
            .await
    }

    pub async fn event(
        &self,
        key: &SigningKeyPair,
        c: &CommitmentPayload,
        event: &str,
    ) -> (u16, Value) {
        let cid = c.commitment_id().unwrap();
        let body = json!({ "event_type": event, "signature": sign_event(key, &cid, event, "") });
        self.call(key, "POST", &format!("/v1/commitments/{cid}/events"), body)
            .await
    }

    pub async fn status(&self, key: &SigningKeyPair, c: &CommitmentPayload) -> String {
        let uri = format!("/v1/commitments/{}", c.commitment_id().unwrap());
        let (status, val) = self.call(key, "GET", &uri, Value::Null).await;
        assert_eq!(status, 200, "{val}");
        val["status"].as_str().unwrap().to_string()
    }

    pub fn log_len(&self) -> u64 {
        self.state.log_store.len()
    }
}

pub fn sign(key: &SigningKeyPair, c: &CommitmentPayload) -> String {
    sign_commitment(
        key,
        &c.commitment_id().unwrap(),
        &c.terms_hash,
        &c.parties_hash().unwrap(),
    )
}

/// A sealed bilateral commitment; every party must sign.
pub fn commitment(item: &str, parties: &[&SigningKeyPair]) -> CommitmentPayload {
    CommitmentPayload {
        version: PROTOCOL_VERSION,
        kind: CommitmentKind::Bilateral,
        terms_hash: compute_terms_hash(&[1; 16], &json!({ "item": item })).unwrap(),
        evidence_root: None,
        storage_mode: StorageMode::Sealed,
        parties: parties
            .iter()
            .map(|k| Party {
                key_id: k.key_id(),
                role: "party".into(),
                must_sign: true,
            })
            .collect(),
        quorum: None,
        prev: None,
        valid_until: None,
        meta: None,
    }
}

/// A mandate for bilateral commitments up to 400 EUR, signed by the principal only.
pub fn mandate(principal: &SigningKeyPair, agent: &SigningKeyPair) -> SignedMandate {
    let now = notary_core::Timestamp::now();
    let payload = MandatePayload {
        version: PROTOCOL_VERSION,
        principal: principal.key_id(),
        agent: agent.key_id(),
        scope: MandateScope {
            kinds: vec![CommitmentKind::Bilateral],
            schemas: None,
        },
        limits: MandateLimits {
            max_amount: Some(MoneyAmount {
                currency: "EUR".into(),
                value: 400.into(),
            }),
            counterparties: None,
        },
        confirm: Default::default(),
        valid_from: now - std::time::Duration::from_hours(1),
        valid_until: now + std::time::Duration::from_hours(24),
    };
    let mandate_id = payload.mandate_id().unwrap();
    SignedMandate {
        signature: sign_mandate(principal, &mandate_id),
        agent_signature: None,
        mandate_id,
        payload,
    }
}
