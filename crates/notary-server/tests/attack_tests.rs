//! Attacks found in the audit of v0.2.0. Each test does what the attacker did and expects it
//! to fail.

use std::net::{Ipv4Addr, SocketAddr};

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::Request;
use notary_core::jcs::{canonicalize_struct, sha256_prefixed};
use notary_core::keys::{
    SigningKeyPair, sign_checkpoint, sign_key_revocation, sign_key_rotation,
    sign_key_rotation_acceptance, sign_mandate_acceptance, sign_mandate_revocation,
};
use notary_core::merkle::hash_leaf;
use notary_core::types::{CheckpointPayload, CommitmentPayload, Party, StorageMode};
use serde_json::{Value, json};

#[path = "support/contract.rs"]
#[allow(dead_code)]
mod contract;
#[path = "support/server.rs"]
mod server;
mod support;
use server::{Server, commitment, mandate, sign};

fn with_amount(mut c: CommitmentPayload, value: &str) -> CommitmentPayload {
    c.meta = Some(json!({ "amount": { "currency": "EUR", "value": value } }));
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_cannot_declare_its_own_identity_level() {
    let s = Server::new().await;
    let key = SigningKeyPair::generate();
    let body = json!({
        "key_id": key.key_id(), "pubkey": key.key_id(),
        "identity_level": "L3", "attested_by": "eu-qes-provider"
    });
    let (status, _) = s.call(&key, "POST", "/v1/keys", body).await;
    assert_eq!(status, 201);
    let mut c = commitment("self", &[&key]);
    c.storage_mode = StorageMode::Public;
    let (_, receipt) = s.create(&key, &c).await;
    assert_eq!(receipt["signatures"][0]["identity_level"], "L0");
    assert!(receipt["signatures"][0]["attested_by"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mandate_means_nothing_until_the_agent_accepts_it() {
    let s = Server::new().await;
    let (mallory, victim, bob) = (s.key().await, s.key().await, s.key().await);
    let c = with_amount(commitment("car", &[&victim, &bob]), "100");
    let cid = c.commitment_id().unwrap();
    assert_eq!(s.create(&bob, &c).await.0, 201);

    // Anyone may write a mandate that names somebody else's key as the agent.
    let m = mandate(&mallory, &victim);
    let (status, val) = s.call(&mallory, "POST", "/v1/mandates", json!(m)).await;
    assert_eq!((status, &val["accepted"]), (201, &json!(false)));
    assert_eq!(s.sign(&mallory, &c).await.0, 403, "signing for the victim");
    let uri = format!("/v1/commitments/{cid}");
    let (status, _) = s.call(&mallory, "GET", &uri, Value::Null).await;
    assert_eq!(status, 403, "reading what the victim signs");
    let (_, inbox) = s
        .call(&mallory, "GET", "/v1/approvals/pending", Value::Null)
        .await;
    assert_eq!(inbox["pending"], json!([]));

    // The victim is not bound by it either.
    let as_agent =
        json!({ "signature": sign(&victim, &c), "signed_by": "agent", "mandate_id": m.mandate_id });
    let sign_uri = format!("{uri}/signatures");
    let (status, val) = s.call(&victim, "POST", &sign_uri, as_agent.clone()).await;
    assert_eq!(status, 403);
    assert_eq!(val["error"]["code"], "mandate_not_accepted");

    // Only the agent accepts, and then the mandate works.
    let accept = format!("/v1/mandates/{}/accept", m.mandate_id);
    let by = |k: &SigningKeyPair| json!({ "signature": sign_mandate_acceptance(k, &m.mandate_id) });
    assert_eq!(s.call(&mallory, "POST", &accept, by(&mallory)).await.0, 403);
    assert_eq!(s.call(&victim, "POST", &accept, by(&mallory)).await.0, 401);
    assert_eq!(s.call(&victim, "POST", &accept, by(&victim)).await.0, 200);
    let (_, inbox) = s
        .call(&mallory, "GET", "/v1/approvals/pending", Value::Null)
        .await;
    assert_eq!(inbox["pending"][0]["commitment_id"], cid);
    let (status, val) = s.call(&victim, "POST", &sign_uri, as_agent).await;
    assert_eq!((status, &val["event"]), (200, &json!("activated")), "{val}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agent_cannot_sign_as_a_human() {
    let s = Server::new().await;
    let (principal, agent, bob) = (s.key().await, s.key().await, s.key().await);
    let mut m = mandate(&principal, &agent);
    m.agent_signature = Some(sign_mandate_acceptance(&agent, &m.mandate_id));
    s.call(&principal, "POST", "/v1/mandates", json!(m)).await;

    let c = with_amount(commitment("yacht", &[&agent, &bob]), "1000000");
    let (status, val) = s.create(&agent, &c).await;
    assert_eq!((status, &val["error"]["code"]), (403, &json!("agent_key")));

    // Nor after the mandate was revoked, which must not lift its limits.
    let revoke = json!({ "signature": sign_mandate_revocation(&principal, &m.mandate_id) });
    let uri = format!("/v1/mandates/{}/revoke", m.mandate_id);
    assert_eq!(s.call(&principal, "POST", &uri, revoke).await.0, 200);
    assert_eq!(s.create(&agent, &c).await.0, 403);

    // Nor by appointing an agent of its own.
    let helper = s.key().await;
    let sub = mandate(&agent, &helper);
    let (status, _) = s.call(&agent, "POST", "/v1/mandates", json!(sub)).await;
    assert_eq!(status, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_amount_is_the_one_inside_the_commitment() {
    let s = Server::new().await;
    let (principal, agent, bob) = (s.key().await, s.key().await, s.key().await);
    let mut m = mandate(&principal, &agent);
    m.agent_signature = Some(sign_mandate_acceptance(&agent, &m.mandate_id));
    s.call(&principal, "POST", "/v1/mandates", json!(m)).await;
    let create = async |c: &CommitmentPayload, amount: Value| {
        let body = json!({
            "commitment": c, "signature": sign(&agent, c), "signed_by": "agent",
            "mandate_id": m.mandate_id, "amount": amount
        });
        let (status, val) = s.call(&agent, "POST", "/v1/commitments", body).await;
        (
            status,
            val["error"]["code"].as_str().unwrap_or("").to_string(),
        )
    };
    let one = json!({ "currency": "EUR", "value": "1" });

    // "1 EUR" next to a commitment that says a million, or says nothing.
    let million = with_amount(commitment("yacht", &[&agent, &bob]), "1000000");
    assert_eq!(
        create(&million, one.clone()).await,
        (400, "amount_mismatch".into())
    );
    assert_eq!(
        create(&million, Value::Null).await,
        (422, "mandate_exceeded".into())
    );
    let silent = commitment("yacht", &[&agent, &bob]);
    assert_eq!(
        create(&silent, one).await,
        (400, "amount_not_in_commitment".into())
    );
    assert_eq!(
        create(&silent, Value::Null).await,
        (422, "needs_human".into())
    );
    // Retried, it still waits for the principal and does not look done.
    assert_eq!(
        create(&silent, Value::Null).await,
        (422, "needs_human".into())
    );
    assert_eq!(s.sign(&principal, &silent).await.0, 200);
    let fine = with_amount(commitment("bike", &[&agent, &bob]), "400");
    assert_eq!(create(&fine, Value::Null).await.0, 201);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn evidence_is_written_once_and_only_by_a_party() {
    let s = Server::new().await;
    let (alice, bob, mallory) = (s.key().await, s.key().await, s.key().await);
    let bundle = json!({ "terms": "the original" });
    let root = sha256_prefixed(canonicalize_struct(&bundle).unwrap().as_bytes());
    let uri = format!("/v1/evidence/{root}");
    let public = |b: &Value| json!({ "storage_mode": "public", "public_bundle": b });

    let forged = public(&json!({ "terms": "something else" }));
    let (status, val) = s.call(&alice, "PUT", &uri, forged.clone()).await;
    assert_eq!(
        (status, &val["error"]["code"]),
        (400, &json!("invalid_hash"))
    );

    let mut c = commitment("car", &[&alice, &bob]);
    c.evidence_root = Some(root.clone());
    assert_eq!(s.create(&alice, &c).await.0, 201);
    // The root is public in the log: a stranger copies it into a commitment of their own.
    let mut copy = commitment("fake", &[&mallory]);
    copy.evidence_root = Some(root.clone());
    assert_eq!(s.create(&mallory, &copy).await.0, 201);
    let sealed = |text: &str| {
        json!({ "storage_mode": "sealed", "envelope": {
            "version": 1, "evidence_root": root, "alg": "x", "nonce_b64": "",
            "ciphertext_b64": text, "wrapped_ceks": []
        }})
    };
    assert_eq!(s.call(&mallory, "PUT", &uri, public(&bundle)).await.0, 403);

    let (status, val) = s.call(&alice, "PUT", &uri, public(&bundle)).await;
    assert_eq!(status, 201, "{val}");
    // Sending it again succeeds and changes nothing, whatever is sent.
    assert_eq!(s.call(&bob, "PUT", &uri, public(&bundle)).await.0, 200);
    let _ = s.call(&bob, "PUT", &uri, sealed("overwritten")).await;
    assert_eq!(s.get(&uri).await, (200, bundle));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_does_not_show_private_meta() {
    let s = Server::new().await;
    let alice = s.key().await;
    let mut private = commitment("private", &[&alice]);
    private.meta = Some(json!({ "note": "SECRET" }));
    let mut public = commitment("public", &[&alice]);
    public.meta = Some(json!({ "note": "OPEN" }));
    public.storage_mode = StorageMode::Public;
    s.create(&alice, &private).await;
    s.create(&alice, &public).await;

    let (_, log) = s.get("/v1/log/entries").await;
    let text = log.to_string();
    assert!(!text.contains("SECRET") && text.contains("OPEN"));
    // The leaf hash is still that of the whole entry.
    let raw = s.state.log_store.read_range(1, 2).unwrap().remove(0).1;
    assert_eq!(log["entries"][1]["redacted"], true);
    assert_eq!(
        log["entries"][1]["leaf_hash"],
        format!("sha256:{}", hex::encode(hash_leaf(&raw)))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_log_is_served_in_pages() {
    let s = Server::new().await;
    let first = s.key().await;
    for i in 0..350 {
        s.create(&first, &commitment(&i.to_string(), &[&first]))
            .await;
    }
    let (mut at, mut seen, len) = (0, 0, s.log_len());
    assert!(len > 1000);
    loop {
        let (_, page) = s.get(&format!("/v1/log/entries?from={at}")).await;
        let entries = page["entries"].as_array().unwrap();
        assert!(entries.len() <= 1000);
        assert_eq!(entries[0]["leaf_index"], at);
        seen += entries.len() as u64;
        match page["next"].as_u64() {
            Some(next) => at = next,
            None => break,
        }
    }
    assert_eq!(seen, len);
    assert_eq!(s.get("/v1/log/entries?from=99999999&to=5").await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_optional_signature_does_not_end_a_dispute() {
    let s = Server::new().await;
    let (alice, bob, witness) = (s.key().await, s.key().await, s.key().await);
    let mut c = commitment("car", &[&alice, &bob]);
    c.parties.push(Party {
        key_id: witness.key_id(),
        role: "witness".into(),
        must_sign: false,
    });
    s.create(&alice, &c).await;
    assert_eq!(s.sign(&bob, &c).await.1["event"], "activated");
    assert_eq!(s.event(&bob, &c, "disputed").await.0, 200);
    assert_eq!(s.sign(&witness, &c).await.0, 200);
    assert_eq!(s.status(&alice, &c).await, "disputed");
    // The receipt is still about the dispute, not about the late signature.
    let uri = format!("/v1/commitments/{}/receipt", c.commitment_id().unwrap());
    let (_, receipt) = s.call(&alice, "GET", &uri, Value::Null).await;
    assert_eq!(receipt["event"], "disputed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_key_takes_on_nothing_new() {
    let s = Server::new().await;
    let (old, bob) = (s.key().await, s.key().await);
    let before = commitment("before", &[&old, &bob]);
    s.create(&bob, &before).await;
    s.sign(&old, &before).await;

    let new = SigningKeyPair::generate();
    let uri = format!("/v1/keys/{}/rotate", old.key_id());
    let mut body = json!({
        "new_key_id": new.key_id(), "new_pubkey": new.key_id(),
        "signature": sign_key_rotation(&old, &old.key_id(), &new.key_id()),
        "new_key_signature": sign_key_rotation_acceptance(&bob, &old.key_id(), &new.key_id()),
    });
    // The new key has to agree: nobody rotates into a key they do not hold.
    assert_eq!(s.call(&old, "POST", &uri, body.clone()).await.0, 401);
    body["new_key_signature"] = json!(sign_key_rotation_acceptance(
        &new,
        &old.key_id(),
        &new.key_id()
    ));
    assert_eq!(s.call(&old, "POST", &uri, body).await.0, 200);

    let (status, val) = s.create(&old, &commitment("after", &[&old, &bob])).await;
    assert_eq!(
        (status, &val["error"]["code"]),
        (403, &json!("key_rotated"))
    );
    // What it signed before stays manageable, and the new key can read it.
    assert_eq!(s.status(&new, &before).await, "active");
    assert_eq!(s.event(&old, &before, "disputed").await.0, 200);

    // A revoked key does not come back.
    let revoke = json!({ "signature": sign_key_revocation(&old, &old.key_id()) });
    let uri = format!("/v1/keys/{}/revoke", old.key_id());
    assert_eq!(s.call(&old, "POST", &uri, revoke).await.0, 200);
    let again = json!({ "key_id": old.key_id(), "pubkey": old.key_id() });
    assert_eq!(s.call(&old, "POST", "/v1/keys", again).await.0, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idempotency_key_belongs_to_its_sender() {
    let s = Server::new().await;
    let (alice, bob) = (s.key().await, s.key().await);
    let send = async |key: &SigningKeyPair, item: &str| {
        let c = commitment(item, &[key]);
        let body = json!({ "commitment": c, "signature": sign(key, &c) });
        s.call_with(
            key,
            "POST",
            "/v1/commitments",
            body,
            &[("idempotency-key", "1")],
        )
        .await
    };
    let (_, first) = send(&alice, "a").await;
    let (status, second) = send(&bob, "b").await;
    assert_eq!(status, 201, "{second}");
    assert_ne!(first["commitment_id"], second["commitment_id"]);
    assert_eq!(send(&alice, "other").await.0, 409);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_are_limited_per_address() {
    let s = Server::with(|c| {
        c.ip_rate_limit_per_min = 3;
        c.trust_proxy = true;
    })
    .await;
    let get = async |uri: &str, forwarded: Option<&str>| {
        let peer = SocketAddr::from((Ipv4Addr::new(203, 0, 113, 7), 1));
        let mut req = Request::builder().uri(uri).extension(ConnectInfo(peer));
        if let Some(f) = forwarded {
            req = req.header("x-forwarded-for", f);
        }
        s.send(req.body(Body::empty()).unwrap()).await.0
    };
    for _ in 0..3 {
        assert_eq!(get("/v1/log/checkpoint", None).await, 200);
    }
    assert_eq!(get("/v1/log/checkpoint", None).await, 429);
    assert_eq!(get("/healthz", None).await, 200);
    // Behind a proxy the last address counts; those before it are the client's own claim.
    for i in 0..3 {
        let f = format!("10.0.0.{i}, 198.51.100.1");
        assert_eq!(get("/v1/log/checkpoint", Some(&f)).await, 200);
    }
    let f = "10.0.0.9, 198.51.100.1";
    assert_eq!(get("/v1/log/checkpoint", Some(f)).await, 429);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_errors_do_not_reach_the_caller() {
    let s = Server::new().await;
    sqlx::query("ALTER TABLE federation_peers RENAME TO hidden")
        .execute(&s.state.pool)
        .await
        .unwrap();
    let (status, val) = s.get("/v1/federation/peers").await;
    assert_eq!(status, 500);
    assert!(!val.to_string().contains("federation_peers"), "{val}");
    assert!(val["error"]["details"]["error_id"].is_string());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeating_a_cosign_request_does_not_grow_the_log() {
    let s = Server::new().await;
    let peer = SigningKeyPair::generate();
    let well_known = json!({
        "version": 1, "notary_id": "peer", "notary_key_id": peer.key_id(),
        "public_keys": [{ "notary_key_id": peer.key_id(), "pubkey": peer.key_id(), "active": true, "valid_from": "2026-01-01T00:00:00Z" }],
        "supported_versions": [1], "default_storage_mode": "sealed", "max_clock_skew_sec": 120, "rate_limits": {}
    });
    let post = async |uri: &str, body: Value| {
        let req = Request::post(uri)
            .header("content-type", "application/json")
            .header("x-notary-admin-token", "admin");
        s.send(req.body(Body::from(body.to_string())).unwrap())
            .await
    };
    let (status, val) = post("/v1/federation/peers", json!({ "well_known": well_known })).await;
    assert_eq!(status, 201, "{val}");
    let payload = CheckpointPayload {
        version: 1,
        notary_id: "peer".into(),
        notary_key_id: peer.key_id(),
        tree_size: 5,
        root_hash: sha256_prefixed(b"root"),
        timestamp: notary_core::Timestamp::now(),
    };
    let mut checkpoint = json!(payload);
    checkpoint["signature"] = json!(sign_checkpoint(
        &peer,
        &canonicalize_struct(&payload).unwrap()
    ));
    for _ in 0..3 {
        let body = json!({ "checkpoint": checkpoint });
        let (status, val) = post("/v1/federation/cosign", body).await;
        assert_eq!(status, 200, "{val}");
    }
    assert_eq!(s.log_len(), 1);
}

/// Everybody sees their own commitments and nobody else's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_holds_only_own_commitments() {
    let s = Server::new().await;
    let (alice, bob, agent) = (s.key().await, s.key().await, s.key().await);
    let ids = |v: &Value| -> Vec<String> {
        let list = v["commitments"].as_array().unwrap();
        let id = |c: &Value| c["commitment_id"].as_str().unwrap().to_string();
        list.iter().map(id).collect()
    };
    let list = async |key: &SigningKeyPair, query: &str| {
        let uri = format!("/v1/commitments{query}");
        let (status, val) = s.call(key, "GET", &uri, Value::Null).await;
        assert_eq!(status, 200, "{val}");
        val
    };
    let mut made = Vec::new();
    for item in ["one", "two", "three"] {
        let c = commitment(item, &[&alice, &bob]);
        assert_eq!(s.create(&alice, &c).await.0, 201);
        made.insert(0, c.commitment_id().unwrap());
    }
    let page = list(&bob, "?limit=2").await;
    assert_eq!(ids(&page), made[..2]);
    let rest = list(&bob, &format!("?limit=2&before={}", page["next"])).await;
    assert_eq!(
        (ids(&rest), &rest["next"]),
        (made[2..].to_vec(), &Value::Null)
    );
    assert_eq!(ids(&list(&bob, "?status=active").await).len(), 0);
    assert_eq!(ids(&list(&agent, "").await).len(), 0);
    assert_eq!(s.get("/v1/commitments").await.0, 401);
    assert_eq!(
        s.call(&bob, "GET", "/v1/commitments?status=x", Value::Null)
            .await
            .0,
        400
    );

    // What an agent signed belongs to its principal as well, and only to that one.
    let (m, carol) = (mandate(&alice, &agent), s.key().await);
    assert_eq!(
        s.call(&alice, "POST", "/v1/mandates", json!(m)).await.0,
        201
    );
    let accepted = json!({ "signature": sign_mandate_acceptance(&agent, &m.mandate_id) });
    let uri = format!("/v1/mandates/{}/accept", m.mandate_id);
    assert_eq!(s.call(&agent, "POST", &uri, accepted).await.0, 200);
    let mut c = commitment("four", &[&agent, &bob]);
    c.meta = Some(json!({ "amount": { "currency": "EUR", "value": "1" } }));
    let id = c.commitment_id().unwrap();
    let body = json!({ "commitment": c, "signature": sign(&agent, &c), "signed_by": "agent", "mandate_id": m.mandate_id });
    let (status, val) = s.call(&agent, "POST", "/v1/commitments", body).await;
    assert_eq!(status, 201, "{val}");
    for (key, count) in [(&alice, 4), (&agent, 1), (&bob, 4), (&carol, 0)] {
        let own = ids(&list(key, "").await);
        assert_eq!(own.len(), count);
        assert_eq!(own.contains(&id), count > 0);
    }
}

/// PostgreSQL cannot store U+0000: such a request is the caller's fault, not the server's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nul_character_is_refused() {
    let s = Server::new().await;
    let alice = s.key().await;
    for (text, expected) in [("a\0b", 400), ("a\\u0000b", 201)] {
        let mut c = commitment("car", &[&alice]);
        c.meta = Some(json!({ "note": text }));
        assert_eq!(s.create(&alice, &c).await.0, expected);
    }
}
