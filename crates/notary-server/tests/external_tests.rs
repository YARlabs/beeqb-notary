//! The services a notary can lean on, for real and not as mocks: a key in Vault or OpenBao,
//! evidence in S3 and time stamps of an RFC 3161 authority (played by `openssl ts`).
//!
//! ```sh
//! docker run -d -p 8200:8200 -e BAO_DEV_ROOT_TOKEN_ID=root openbao/openbao server -dev
//! docker run -d -p 7070:7070 -e ROOT_ACCESS_KEY=test -e ROOT_SECRET_KEY=testsecret \
//!     versity/versitygw --port :7070 posix /tmp
//! NOTARY_TEST_VAULT=http://127.0.0.1:8200 NOTARY_TEST_S3=http://127.0.0.1:7070 \
//!     cargo test -p notary-server --test external_tests
//! ```

use std::path::Path;
use std::process::Command;

use axum::body::Bytes;
use axum::http::header;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use notary_core::jcs::parse_sha256_prefixed;
use notary_core::merkle::EvidenceBundle;
use notary_core::types::{Checkpoint, Receipt};
use notary_core::verify;
use notary_server::config::{KmsKind, Secret};
use notary_server::evidence_store::{EvidenceStore, S3EvidenceStore};
use notary_server::tsa::anchor_latest_once;
use serde_json::{Value, json};
use tempfile::TempDir;

#[path = "support/contract.rs"]
#[allow(dead_code)]
mod contract;
#[path = "support/server.rs"]
mod server;
mod support;
use server::{Server, commitment};

/// The address of a service, or None (with a note) if this run has none.
fn service(name: &str) -> Option<String> {
    let url = std::env::var(name).ok().filter(|v| !v.is_empty());
    if url.is_none() {
        eprintln!("skipped: {name} is not set");
    }
    url
}

async fn vault(method: &str, url: &str, body: Value) -> Value {
    let resp = reqwest::Client::new()
        .request(method.parse().unwrap(), url)
        .header("X-Vault-Token", "root")
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    assert!(status.is_success(), "{url}: {status} {text}");
    serde_json::from_str(&text).unwrap_or_default()
}

/// The public key of one version of a Transit key, as `NOTARY_KMS_PUBKEY` wants it.
async fn vault_pubkey(key_url: &str, version: &str) -> String {
    let key = vault("GET", key_url, json!({})).await;
    let public = key["data"]["keys"][version]["public_key"].as_str().unwrap();
    let raw = STANDARD.decode(public).unwrap();
    format!("ed25519:{}", URL_SAFE_NO_PAD.encode(raw))
}

#[tokio::test]
async fn a_key_in_vault_signs_receipts() {
    let Some(address) = service("NOTARY_TEST_VAULT") else {
        return;
    };
    let mount = format!("transit-{}", uuid::Uuid::new_v4().simple());
    let key_url = format!("{address}/v1/{mount}/keys/notary");
    vault(
        "POST",
        &format!("{address}/v1/sys/mounts/{mount}"),
        json!({ "type": "transit" }),
    )
    .await;
    vault("POST", &key_url, json!({ "type": "ed25519" })).await;
    let first = vault_pubkey(&key_url, "1").await;

    let mut s = Server::with(|c| {
        c.kms_kind = KmsKind::Vault;
        c.kms_endpoint = Some(address.clone());
        c.kms_key_id = Some(format!("{mount}/notary"));
        c.kms_pubkey = Some(first.clone());
        c.kms_token = Some(Secret::Value("root".into()));
    })
    .await;
    let alice = s.key().await;
    let old = commitment("car", &[&alice]);
    let receipt = receipt(s.create(&alice, &old).await);
    assert_eq!(receipt.checkpoint.payload.notary_key_id, first);
    let keys = |s: &Server| s.state.signer.public_keys();
    verify(&receipt, &old, &keys(&s), &[], None).unwrap();

    // Rotating the key in Vault alone changes nothing: the new one is not published yet.
    vault("POST", &format!("{key_url}/rotate"), json!({})).await;
    let c = commitment("house", &[&alice]);
    let same = self::receipt(s.create(&alice, &c).await);
    assert_eq!(same.checkpoint.payload.notary_key_id, first);

    // The administrator names the new key; receipts of the old one stay good.
    let second = vault_pubkey(&key_url, "2").await;
    assert_ne!(first, second);
    s.state.shutdown().await;
    let mut config = s.state.config.clone();
    config.kms_pubkey = Some(second.clone());
    s.state = notary_server::init_state(config).await.unwrap();
    s.app = notary_server::api::build_app(s.state.clone());
    let c = commitment("boat", &[&alice]);
    let new = self::receipt(s.create(&alice, &c).await);
    assert_eq!(new.checkpoint.payload.notary_key_id, second);
    verify(&new, &c, &keys(&s), &[], None).unwrap();
    verify(&receipt, &old, &keys(&s), &[], None).unwrap();

    // Without the KMS nothing is recorded, and nothing is lost.
    let len = s.log_len();
    vault(
        "DELETE",
        &format!("{address}/v1/sys/mounts/{mount}"),
        json!({}),
    )
    .await;
    let c = commitment("plane", &[&alice]);
    assert_eq!(s.create(&alice, &c).await.0, 503);
    assert_eq!(s.log_len(), len);
}

fn receipt((status, body): (u16, Value)) -> Receipt {
    assert_eq!(status, 201, "{body}");
    serde_json::from_value(body).unwrap()
}

#[tokio::test]
async fn evidence_is_kept_in_s3() {
    let Some(address) = service("NOTARY_TEST_S3") else {
        return;
    };
    let bucket = format!("notary-{}", uuid::Uuid::new_v4().simple());
    // The other tests of this file read none of these.
    unsafe {
        std::env::set_var("AWS_ACCESS_KEY_ID", "test");
        std::env::set_var("AWS_SECRET_ACCESS_KEY", "testsecret");
        std::env::set_var("NOTARY_S3_ENDPOINT", &address);
    }
    let store = S3EvidenceStore::from_uri(&format!("s3://{bucket}/some/prefix")).unwrap();
    // A PUT without a key creates the bucket.
    let (url, auth, date, hash) = store
        .sign_v4("PUT", "", b"", notary_core::Timestamp::now())
        .unwrap();
    let created = reqwest::Client::new()
        .put(url)
        .header("authorization", auth)
        .header("x-amz-date", date)
        .header("x-amz-content-sha256", hash)
        .send()
        .await
        .unwrap();
    assert!(created.status().is_success(), "{created:?}");

    let s = Server::with(|c| c.evidence_s3_uri = Some(format!("s3://{bucket}/some/prefix"))).await;
    let alice = s.key().await;
    let bundle = EvidenceBundle {
        terms: json!({ "item": "Билет ✈" }),
        transcript_turns: vec![json!({ "role": "user", "text": "Да" })],
        attachments: vec![],
        page_snapshots: vec![],
        salt: Some("07".repeat(16)),
    };
    let root = bundle.build_evidence_tree().unwrap().0;
    let uri = format!("/v1/evidence/{root}");
    let body = json!({ "storage_mode": "public", "public_bundle": bundle });
    let (status, answer) = s.call(&alice, "PUT", &uri, body).await;
    assert_eq!(status, 201, "{answer}");
    let mut c = commitment("ticket", &[&alice]);
    c.evidence_root = Some(root.clone());
    assert_eq!(s.create(&alice, &c).await.0, 201);
    let (status, answer) = s.call(&alice, "GET", &uri, Value::Null).await;
    assert_eq!((status, &answer["terms"]), (200, &bundle.terms));

    // In the bucket, and nothing on the disk of the server.
    assert!(!store.get(&root).await.unwrap().is_empty());
    let on_disk = std::fs::read_dir(s.dir.path().join("evidence"));
    assert!(on_disk.map_or(0, Iterator::count) == 0);
    let absent = store.get(&format!("sha256:{}", "0".repeat(64))).await;
    assert_eq!(absent.unwrap_err().status.as_u16(), 404);
}

fn openssl(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("openssl")
        .current_dir(dir)
        .args(args)
        .output()
        .expect("openssl");
    let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
    assert!(out.status.success(), "openssl {args:?}: {text}");
    text
}

const TSA_CONFIG: &str = "
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:true
[tsa]
extendedKeyUsage = critical, timeStamping
[ts]
serial = serial
default_policy = 1.2.3.4
digests = sha256
signer_digest = sha256
ess_cert_id_alg = sha256
";

#[tokio::test]
async fn checkpoints_are_stamped_by_a_time_authority() {
    let dir = TempDir::new().unwrap();
    let at = dir.path().to_path_buf();
    std::fs::write(at.join("tsa.cnf"), TSA_CONFIG).unwrap();
    std::fs::write(at.join("serial"), "01").unwrap();
    for name in ["ca", "tsa"] {
        openssl(
            &at,
            &[
                "ecparam",
                "-name",
                "prime256v1",
                "-genkey",
                "-noout",
                "-out",
                &format!("{name}.pem"),
            ],
        );
        openssl(
            &at,
            &[
                "req",
                "-new",
                "-config",
                "tsa.cnf",
                "-key",
                &format!("{name}.pem"),
                "-subj",
                &format!("/CN={name}"),
                "-out",
                &format!("{name}.csr"),
            ],
        );
    }
    openssl(
        &at,
        &[
            "x509",
            "-req",
            "-in",
            "ca.csr",
            "-key",
            "ca.pem",
            "-extfile",
            "tsa.cnf",
            "-extensions",
            "ca",
            "-out",
            "ca.crt",
        ],
    );
    openssl(
        &at,
        &[
            "x509",
            "-req",
            "-in",
            "tsa.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.pem",
            "-CAcreateserial",
            "-extfile",
            "tsa.cnf",
            "-extensions",
            "tsa",
            "-out",
            "tsa.crt",
        ],
    );

    let authority = at.clone();
    let app = axum::Router::new().route(
        "/tsr",
        post(move |query: Bytes| async move {
            std::fs::write(authority.join("query.tsq"), query).unwrap();
            openssl(
                &authority,
                &[
                    "ts",
                    "-reply",
                    "-config",
                    "tsa.cnf",
                    "-section",
                    "ts",
                    "-queryfile",
                    "query.tsq",
                    "-signer",
                    "tsa.crt",
                    "-inkey",
                    "tsa.pem",
                    "-out",
                    "reply.tsr",
                ],
            );
            let reply = std::fs::read(authority.join("reply.tsr")).unwrap();
            (
                [(header::CONTENT_TYPE, "application/timestamp-reply")],
                reply,
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/tsr", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let s = Server::new().await;
    s.key().await;
    assert!(anchor_latest_once(&s.state.pool, &url).await.unwrap());
    assert!(
        !anchor_latest_once(&s.state.pool, &url).await.unwrap(),
        "once is enough"
    );

    // Anyone checks the token with the certificate of the authority.
    let (_, checkpoint) = s.get("/v1/log/checkpoint").await;
    let checkpoint: Checkpoint = serde_json::from_value(checkpoint).unwrap();
    let [anchor] = &checkpoint.timestamp_anchors[..] else {
        panic!("no anchor: {checkpoint:?}");
    };
    std::fs::write(
        at.join("token.tsr"),
        STANDARD.decode(&anchor.token_b64).unwrap(),
    )
    .unwrap();
    let root = hex::encode(parse_sha256_prefixed(&checkpoint.payload.root_hash).unwrap());
    let checked = openssl(
        &at,
        &[
            "ts",
            "-verify",
            "-digest",
            &root,
            "-in",
            "token.tsr",
            "-CAfile",
            "ca.crt",
        ],
    );
    assert!(checked.contains("Verification: OK"), "{checked}");
}
