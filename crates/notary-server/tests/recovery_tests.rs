//! Faults: the database or the process fails at the worst moment, and nothing is lost,
//! duplicated or left half done.

use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use notary_core::jcs::{canonicalize_json, canonicalize_struct, sha256_prefixed};
use notary_core::keys::{sign_mandate_acceptance, sign_mandate_revocation};
use notary_core::types::{LogEntryPayload, Receipt, SignedBy};
use notary_core::verify;
use notary_server::api::build_app;
use notary_server::backup::{backup, restore, verify_backup, verify_log};
use notary_server::init_state;
use notary_server::log_store::LogStore;
use notary_server::projection::rebuild_db_from_log;
use notary_server::webhooks::deliver_due;
use serde_json::{Value, json};
use tempfile::TempDir;

#[path = "support/contract.rs"]
#[allow(dead_code)]
mod contract;
#[path = "support/server.rs"]
mod server;
mod support;
use server::{Server, commitment, mandate, sign};
use support::TestDb;

async fn sql(s: &Server, statement: &str) {
    sqlx::raw_sql(statement)
        .execute(&s.state.pool)
        .await
        .unwrap();
}

const FAIL: &str =
    "CREATE FUNCTION fail() RETURNS trigger AS $$ BEGIN RAISE 'broken'; END $$ LANGUAGE plpgsql;";

/// Everything the log determines, without row IDs.
async fn snapshot(s: &Server) -> Vec<Value> {
    let mut out = Vec::new();
    for (table, key) in [
        ("keys", "key_id"),
        ("mandates", "mandate_id"),
        ("commitments", "commitment_id"),
        ("signatures", "leaf_index"),
        ("events", "leaf_index"),
        ("projection_state", "id"),
    ] {
        out.extend(
            sqlx::query_scalar::<_, Value>(&format!(
                "SELECT to_jsonb(t) - 'id' FROM {table} t ORDER BY {key}"
            ))
            .fetch_all(&s.state.pool)
            .await
            .unwrap(),
        );
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_database_error_leaves_the_log_untouched() {
    let s = Server::new().await;
    let alice = s.key().await;
    let c = commitment("car", &[&alice]);
    let len = s.log_len();
    sql(&s, &format!("{FAIL} CREATE TRIGGER t BEFORE INSERT ON signatures FOR EACH ROW EXECUTE FUNCTION fail()")).await;
    for _ in 0..3 {
        assert_eq!(s.create(&alice, &c).await.0, 500);
    }
    assert_eq!(s.log_len(), len);
    sql(&s, "DROP TRIGGER t ON signatures").await;
    assert_eq!(s.create(&alice, &c).await.0, 201);
    assert_eq!(s.log_len(), len + 3);
}

/// Requests that arrive together are written together. What spoils the transaction of one does
/// not fail the others, and each gets the receipt of its own entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_group_survives_a_faulty_member() {
    let s = Server::new().await;
    let (alice, bob) = (s.key().await, s.key().await);
    sql(&s, &format!("{FAIL} CREATE TRIGGER t BEFORE INSERT ON signatures FOR EACH ROW WHEN (NEW.party_key_id = '{}') EXECUTE FUNCTION fail()", bob.key_id())).await;
    let names: Vec<String> = (0..30).map(|i| format!("car {i}")).collect();
    let requests = names.iter().enumerate().map(|(i, name)| {
        let key = if i % 10 == 5 { &bob } else { &alice };
        let c = commitment(name, &[key]);
        let s = &s;
        async move { (i, s.create(key, &c).await, c) }
    });
    let mut leaves = Vec::new();
    for (i, (status, val), c) in futures_util::future::join_all(requests).await {
        if i % 10 == 5 {
            assert_eq!(status, 500, "{val}");
            continue;
        }
        assert_eq!(status, 201, "{val}");
        let receipt: Receipt = serde_json::from_value(val).unwrap();
        let keys = s.state.signer.public_keys();
        assert!(verify(&receipt, &c, &keys, &[], None).unwrap().fully_signed);
        leaves.push(receipt.leaf_index);
    }
    leaves.sort_unstable();
    leaves.dedup();
    assert_eq!(leaves.len(), 27);
    assert_eq!(s.log_len(), 2 + 27 * 3);
}

/// The commit fails after the entries were written to the log.
async fn lose_a_commit() -> (Server, notary_core::keys::SigningKeyPair) {
    let s = Server::new().await;
    let alice = s.key().await;
    sql(&s, &format!("{FAIL} CREATE CONSTRAINT TRIGGER t AFTER INSERT ON signatures DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail()")).await;
    let (status, val) = s.create(&alice, &commitment("car", &[&alice])).await;
    assert_eq!(
        (status, &val["error"]["code"]),
        (503, &json!("unavailable"))
    );
    assert_eq!(s.log_len(), 4);
    sql(&s, "DROP TRIGGER t ON signatures").await;
    (s, alice)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_commit_is_made_up_for_by_the_next_write() {
    let (s, alice) = lose_a_commit().await;
    let c = commitment("car", &[&alice]);
    // The caller repeats the request and gets the receipt of what was recorded already.
    let (status, receipt) = s.create(&alice, &c).await;
    assert_eq!((status, &receipt["event"]), (201, &json!("activated")));
    assert_eq!(s.log_len(), 4);
    assert_eq!(s.status(&alice, &c).await, "active");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_commit_is_made_up_for_on_restart() {
    let (s, alice) = lose_a_commit().await;
    let s = s.restart().await;
    assert_eq!(
        s.status(&alice, &commitment("car", &[&alice])).await,
        "active"
    );
}

/// A crash inside a group write can keep the last signature and lose the activation after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_activation_is_completed_on_start() {
    let s = Server::new().await;
    let alice = s.key().await;
    let c = commitment("car", &[&alice]);
    let cid = c.commitment_id().unwrap();
    s.state.shutdown().await;
    let now = notary_core::Timestamp::now();
    let entries = [
        LogEntryPayload::CommitmentCreated {
            version: 1,
            commitment_id: cid.clone(),
            commitment: c.clone(),
            parties_hash: c.parties_hash().unwrap(),
            timestamp: now,
        },
        LogEntryPayload::SignatureAdded {
            version: 1,
            commitment_id: cid,
            party_key_id: alice.key_id(),
            signed_by: SignedBy::Human,
            mandate_id: None,
            principal: None,
            signature: sign(&alice, &c),
            timestamp: now,
        },
    ]
    .map(|e| canonicalize_struct(&e).unwrap().into_bytes());
    LogStore::open(&s.state.config.log_dir)
        .unwrap()
        .append(&entries)
        .unwrap();

    let s = s.restart().await;
    for _ in 0..100 {
        if s.status(&alice, &c).await == "active" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(s.status(&alice, &c).await, "active");
    assert_eq!(s.log_len(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuild_gives_the_same_database() {
    let s = Server::new().await;
    let (principal, agent, bob) = (s.key().await, s.key().await, s.key().await);
    let mut m = mandate(&principal, &agent);
    m.agent_signature = Some(sign_mandate_acceptance(&agent, &m.mandate_id));
    s.call(&principal, "POST", "/v1/mandates", json!(m)).await;
    let later = mandate(&principal, &bob);
    s.call(&principal, "POST", "/v1/mandates", json!(later))
        .await;
    let accept = json!({ "signature": sign_mandate_acceptance(&bob, &later.mandate_id) });
    let uri = format!("/v1/mandates/{}/accept", later.mandate_id);
    assert_eq!(s.call(&bob, "POST", &uri, accept).await.0, 200);

    let base = commitment("base", &[&principal]);
    s.create(&principal, &base).await;
    let mut amendment = commitment("amended", &[&principal]);
    amendment.prev = Some(base.commitment_id().unwrap());
    s.create(&principal, &amendment).await;
    s.event(&principal, &amendment, "fulfilled").await;
    assert_eq!(s.status(&principal, &base).await, "amended");
    let revoke = json!({ "signature": sign_mandate_revocation(&principal, &later.mandate_id) });
    let uri = format!("/v1/mandates/{}/revoke", later.mandate_id);
    s.call(&principal, "POST", &uri, revoke).await;

    let before = snapshot(&s).await;
    assert!(before.len() > 10);
    let checkpoints = "SELECT COUNT(*) FROM checkpoints";
    let kept: i64 = sqlx::query_scalar(checkpoints)
        .fetch_one(&s.state.pool)
        .await
        .unwrap();
    // Twice, on a database that is full: it used to fail and leave the tables empty.
    for _ in 0..2 {
        rebuild_db_from_log(&s.state.pool, &s.state.log_store, s.state.signer.as_ref())
            .await
            .unwrap();
        assert_eq!(snapshot(&s).await, before);
    }
    let after: i64 = sqlx::query_scalar(checkpoints)
        .fetch_one(&s.state.pool)
        .await
        .unwrap();
    assert_eq!(after, kept);
}

/// A database written by v0.2.0 is rebuilt once, which also drops self-declared levels.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_older_database_is_rebuilt_on_start() {
    let s = Server::new().await;
    let alice = s.key().await;
    sql(
        &s,
        "UPDATE projection_state SET version = 0; UPDATE keys SET identity_level = 'L3'",
    )
    .await;
    let s = s.restart().await;
    let level: String = sqlx::query_scalar("SELECT identity_level FROM keys WHERE key_id = $1")
        .bind(alice.key_id())
        .fetch_one(&s.state.pool)
        .await
        .unwrap();
    assert_eq!(level, "L0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_servers_cannot_write_one_log() {
    let s = Server::new().await;
    let err = init_state(s.state.config.clone()).await.err().unwrap();
    assert!(err.message.contains("in use"), "{}", err.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn webhooks_survive_a_burst_a_failure_and_a_restart() {
    let hits = Arc::new(AtomicU32::new(0));
    let down = Arc::new(AtomicU32::new(1));
    let (h, d) = (Arc::clone(&hits), Arc::clone(&down));
    let hook = axum::Router::new().route(
        "/hook",
        axum::routing::post(move || {
            let (h, d) = (Arc::clone(&h), Arc::clone(&d));
            async move {
                if d.load(Ordering::SeqCst) == 1 {
                    return axum::http::StatusCode::BAD_GATEWAY;
                }
                h.fetch_add(1, Ordering::SeqCst);
                axum::http::StatusCode::OK
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, hook).await });

    let s = Server::new().await;
    let alice = s.key().await;
    let watched = commitment("watched", &[&alice]);
    s.create(&alice, &watched).await;
    let uri = format!(
        "/v1/commitments/{}/webhooks",
        watched.commitment_id().unwrap()
    );
    s.call(&alice, "POST", &uri, json!({ "url": url })).await;
    // More events than the broadcast channel holds used to end the worker for good.
    let event = s.state.sequencer.sse_tx.clone();
    for _ in 0..5000 {
        let _ = event.send(notary_server::projection::CommitmentEvent {
            commitment_id: "x".into(),
            event_type: "x".into(),
            status: notary_core::types::CommitmentStatus::Active,
            leaf_index: 0,
            timestamp: notary_core::Timestamp::now(),
        });
    }
    s.event(&alice, &watched, "disputed").await;
    s.event(&alice, &watched, "settled").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let s = s.restart().await;
    down.store(0, Ordering::SeqCst);
    sql(&s, "UPDATE webhook_deliveries SET next_attempt_at = NOW()").await;
    let _ = deliver_due(&s.state.pool, &s.state.signer, true).await;
    let order: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json->>'event_type' FROM webhook_deliveries WHERE delivered_at IS NOT NULL ORDER BY delivered_at",
    )
    .fetch_all(&s.state.pool)
    .await
    .unwrap();
    assert_eq!(
        order,
        ["disputed", "fulfilled"].map(|e| if e == "fulfilled" { "settled" } else { e })
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

/// The binary with the environment a compose file gives it: optional variables are empty.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_binary_stops_on_sigterm() {
    let (db, dir) = (TestDb::new().await, TempDir::new().unwrap());
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut child = Command::new(env!("CARGO_BIN_EXE_notary-server"))
        .env("NOTARY_BIND_ADDR", format!("127.0.0.1:{port}"))
        .env("NOTARY_DATABASE_URL", &db.url)
        .env("NOTARY_LOG_DIR", dir.path().join("log"))
        .env("NOTARY_EVIDENCE_DIR", dir.path().join("evidence"))
        .env("NOTARY_TSA_URL", "")
        .env("NOTARY_KMS_ENDPOINT", "")
        .env("NOTARY_KMS_KEY_ID", "")
        .env("NOTARY_KMS_PUBKEY", "")
        .env("NOTARY_ADMIN_TOKEN", "")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let ready = format!("http://127.0.0.1:{port}/readyz");
    let started = Instant::now();
    let workers = loop {
        match reqwest::get(&ready).await {
            Ok(r) if r.status().is_success() => break r.json::<Value>().await.unwrap(),
            _ => assert!(started.elapsed() < Duration::from_secs(40), "not ready"),
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(workers["workers"].get("tsa").is_none(), "{workers}");
    Command::new("kill")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    let stopping = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            stopping.elapsed() < Duration::from_secs(15),
            "still running"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(status.success(), "{status}");
}

/// The rehearsal: copy a working notary, lose the machine, start again from the copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notary_starts_again_from_its_backup() {
    let s = Server::new().await;
    let (alice, bob) = (s.key().await, s.key().await);
    let bundle = json!({ "photo": "a scratch on the door" });
    let root = sha256_prefixed(canonicalize_json(&bundle).unwrap().as_bytes());
    let mut c = commitment("car", &[&alice, &bob]);
    c.evidence_root = Some(root.clone());
    let cid = c.commitment_id().unwrap();
    let (status, _) = s
        .call(
            &alice,
            "PUT",
            &format!("/v1/evidence/{root}"),
            json!({ "storage_mode": "public", "public_bundle": bundle }),
        )
        .await;
    assert_eq!(status, 201);
    assert_eq!(s.create(&alice, &c).await.0, 201);
    let witness = json!({ "witness_id": "w", "pubkey": bob.key_id() });
    let admin = [("x-notary-admin-token", "admin")];
    let added = s
        .call_with(&bob, "POST", "/v1/log/witnesses", witness, &admin)
        .await;
    assert_eq!(added.0, 201);
    let hook = json!({ "url": "http://127.0.0.1:1/hook" });
    let uri = format!("/v1/commitments/{cid}/webhooks");
    assert_eq!(s.call(&alice, "POST", &uri, hook).await.0, 201);

    let copies = TempDir::new().unwrap();
    let copy = copies.path().join("copy");
    let first = backup(&s.state.config, &copy, true).await.unwrap();
    assert_eq!((first.tree_size, first.evidence_files), (4, 1));
    // The server goes on, and the next run brings the same copy up to date.
    assert_eq!(s.sign(&bob, &c).await.0, 200);
    let second = backup(&s.state.config, &copy, true).await.unwrap();
    assert_eq!(second.tree_size, 6);
    let (_, audit) = verify_backup(&copy).unwrap();
    assert_eq!(audit.listed, Vec::<String>::new());
    let (_, audit) = verify_log(&s.state.config).await.unwrap();
    assert_eq!(audit.listed, Vec::<String>::new());
    let before = snapshot(&s).await;
    let key = s.state.signer.active_key_id();
    let Server { state, dir, db, .. } = s;
    state.shutdown().await;
    state.pool.close().await;
    drop((dir, db));

    let (db, dir) = (TestDb::new().await, TempDir::new().unwrap());
    let config = db.config("notary.test", dir.path());
    let mut other = config.clone();
    other.notary_id = "another".into();
    assert!(restore(&other, &copy).await.is_err());
    assert_eq!(restore(&config, &copy).await.unwrap().tree_size, 6);
    // Never over an existing notary.
    assert!(restore(&config, &copy).await.is_err());
    let state = init_state(config).await.unwrap();
    let s = Server {
        app: build_app(state.clone()),
        state,
        dir,
        db,
    };
    assert_eq!(snapshot(&s).await, before);
    assert_eq!(s.state.signer.active_key_id(), key);
    assert_eq!(s.get(&format!("/v1/evidence/{root}")).await, (200, bundle));
    assert_eq!(
        s.get("/v1/log/witnesses").await.1["witnesses"][0]["witness_id"],
        "w"
    );
    let (_, hooks) = s.call(&alice, "GET", &uri, Value::Null).await;
    assert_eq!(hooks["webhooks"].as_array().unwrap().len(), 1, "{hooks}");
    // It goes on where it stopped.
    assert_eq!(s.event(&alice, &c, "disputed").await.0, 200);
    assert_eq!(s.log_len(), 7);
    let (_, audit) = verify_log(&s.state.config).await.unwrap();
    assert_eq!(audit.problems, 0, "{:?}", audit.listed);

    // The copy says so when a file in it was changed, and a log that does not continue it (here
    // a new notary) does not overwrite it.
    let fresh = Server::new().await;
    fresh.key().await;
    assert!(backup(&fresh.state.config, &copy, true).await.is_err());
    let segment = copy.join("log/seg-00000001.log");
    let mut bytes = std::fs::read(&segment).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&segment, bytes).unwrap();
    assert!(verify_backup(&copy).is_err());
}

/// A log that is intact as a file but holds an entry its author never signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_entry_is_found_in_the_log() {
    let s = Server::new().await;
    let (alice, bob) = (s.key().await, s.key().await);
    let c = commitment("car", &[&alice, &bob]);
    assert_eq!(s.create(&alice, &c).await.0, 201);
    s.state.shutdown().await;
    let forged = LogEntryPayload::SignatureAdded {
        version: 1,
        commitment_id: c.commitment_id().unwrap(),
        party_key_id: bob.key_id(),
        signed_by: SignedBy::Human,
        mandate_id: None,
        principal: None,
        signature: sign(&alice, &c),
        timestamp: notary_core::Timestamp::now(),
    };
    LogStore::open(&s.state.config.log_dir)
        .unwrap()
        .append(&[canonicalize_struct(&forged).unwrap().into_bytes()])
        .unwrap();
    let (_, audit) = verify_log(&s.state.config).await.unwrap();
    assert_eq!(audit.problems, 1);
    assert!(audit.listed[0].starts_with("log entry 4: invalid signature"));
}
