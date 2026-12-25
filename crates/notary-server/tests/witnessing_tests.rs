//! Notaries that watch each other: witnessing on request, and federation in both directions.

#[path = "support/mod.rs"]
mod support;

use notary_core::keys::{SigningKeyPair, sign_http_request};
use notary_core::types::Checkpoint;
use notary_server::api::{AppState, build_app};
use notary_server::config::{ServerConfig, WitnessPolicy};
use notary_server::init_state;
use notary_server::witness_worker::sync_peers_once;
use notary_server::witnessing::ask_witnesses_once;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::TestDb;
use tempfile::TempDir;

const ADMIN: &str = "admin";

/// A notary on a real port, named after its address, as a public one is named after its domain.
struct Notary {
    state: AppState,
    url: String,
    http: reqwest::Client,
    _db: TestDb,
    _dir: TempDir,
}

impl Notary {
    async fn start(change: impl FnOnce(&mut ServerConfig)) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (db, dir) = (TestDb::new().await, TempDir::new().unwrap());
        let mut config = ServerConfig {
            admin_token: Some(ADMIN.into()),
            webhook_allow_private: true,
            ..db.config(&address, dir.path())
        };
        change(&mut config);
        let state = init_state(config).await.unwrap();
        let app = build_app(state.clone());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            state,
            url: format!("http://{address}"),
            http: reqwest::Client::new(),
            _db: db,
            _dir: dir,
        }
    }

    fn id(&self) -> &str {
        self.state.signer.notary_id()
    }

    async fn get(&self, path: &str) -> (u16, Value) {
        let resp = self.http.get(format!("{}{path}", self.url)).send().await;
        let resp = resp.unwrap();
        (resp.status().as_u16(), resp.json().await.unwrap())
    }

    async fn post(&self, path: &str, admin: bool, body: Value) -> (u16, Value) {
        let mut req = self.http.post(format!("{}{path}", self.url)).json(&body);
        if admin {
            req = req.header("x-notary-admin-token", ADMIN);
        }
        let resp = req.send().await.unwrap();
        (resp.status().as_u16(), resp.json().await.unwrap())
    }

    /// Something happens on this notary: its log grows by one entry.
    async fn register_key(&self) {
        let key = SigningKeyPair::generate();
        let body =
            json!({ "key_id": key.key_id(), "pubkey": key.key_id(), "identity_level": "L0" })
                .to_string();
        let time = notary_core::Timestamp::now().unix().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let hash = hex::encode(Sha256::digest(&body));
        let signature = sign_http_request(&key, "POST", "/v1/keys", &time, &nonce, &hash);
        let resp = self
            .http
            .post(format!("{}/v1/keys", self.url))
            .header("content-type", "application/json")
            .header("x-notary-key", key.key_id())
            .header("x-notary-signature", signature)
            .header("x-notary-timestamp", time)
            .header("x-notary-nonce", nonce)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
    }

    async fn add_peer(&self, peer: &Notary, with_url: bool) {
        let (_, well_known) = peer.get("/.well-known/notary").await;
        let url = with_url.then_some(&peer.url);
        let body = json!({ "well_known": well_known, "endpoint_url": url });
        let (status, val) = self.post("/v1/federation/peers", true, body).await;
        assert_eq!(status, 201, "{val}");
    }

    async fn sync(&self) -> usize {
        sync_peers_once(&self.state.pool, &self.state.sequencer, &self.state.signer)
            .await
            .unwrap()
    }

    async fn checkpoint(&self) -> Checkpoint {
        serde_json::from_value(self.get("/v1/log/checkpoint").await.1).unwrap()
    }

    async fn size(&self) -> u64 {
        self.checkpoint().await.payload.tree_size
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_notaries_that_sync_with_each_other_come_to_rest() {
    let (a, b) = (Notary::start(|_| ()).await, Notary::start(|_| ()).await);
    a.add_peer(&b, true).await;
    b.add_peer(&a, true).await;
    a.register_key().await;
    b.register_key().await;
    for _ in 0..3 {
        a.sync().await;
        b.sync().await;
    }
    let rest = (a.size().await, b.size().await);
    for _ in 0..5 {
        a.sync().await;
        b.sync().await;
    }
    assert_eq!((a.size().await, b.size().await), rest);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn news_of_a_peer_are_still_anchored() {
    let (a, b) = (Notary::start(|_| ()).await, Notary::start(|_| ()).await);
    a.add_peer(&b, true).await;
    b.add_peer(&a, true).await;
    a.register_key().await;
    b.sync().await;
    a.sync().await;
    let before = b.size().await;
    assert_eq!(b.sync().await, 0);
    a.register_key().await;
    assert_eq!(b.sync().await, 1);
    assert_eq!(b.sync().await, 0);
    assert_eq!(b.size().await, before + 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_we_cannot_look_into_is_anchored_rarely() {
    let (a, b) = (Notary::start(|_| ()).await, Notary::start(|_| ()).await);
    b.add_peer(&a, false).await;
    for size in 1..=3 {
        a.register_key().await;
        let proof = match size {
            1 => Value::Null,
            _ => {
                let range = format!("from={}&to={size}", size - 1);
                let (_, val) = a.get(&format!("/v1/log/proof/consistency?{range}")).await;
                val["consistency_proof"].clone()
            }
        };
        let body = json!({ "checkpoint": a.checkpoint().await, "consistency_proof": proof });
        let (status, val) = b.post("/v1/federation/cosign", false, body).await;
        assert_eq!(status, 200, "{val}");
        // The size to continue from is the one cosigned last, anchored or not.
        let (_, peers) = b.get("/v1/federation/peers").await;
        assert_eq!(peers["peers"][0]["last_tree_size"], size);
        assert_eq!(b.size().await, 1);
    }
}

async fn asks(notary: &Notary) -> Result<(), String> {
    let tree = &notary.state.sequencer.tree;
    ask_witnesses_once(&notary.state.pool, tree, &notary.state.config).await
}

/// A notary that has `witness` in its settings, and an entry in its log.
async fn asking(witness: &Notary) -> Notary {
    let url = witness.url.clone();
    let notary = Notary::start(|config| {
        config.public_url = Some(format!("http://{}", config.notary_id));
        config.witness_urls = vec![url];
    })
    .await;
    notary.register_key().await;
    notary
}

async fn witness(policy: WitnessPolicy) -> Notary {
    Notary::start(|config| config.witness_policy = policy).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_witness_cosigns_at_once() {
    let w = witness(WitnessPolicy::Open).await;
    let n = asking(&w).await;
    for _ in 0..3 {
        asks(&n).await.unwrap();
        let checkpoint = n.checkpoint().await;
        let [cosignature] = &checkpoint.witness_cosignatures[..] else {
            panic!("{checkpoint:?}");
        };
        assert_eq!(cosignature.witness_id, w.id());
        // Nothing changed, so nothing is asked again.
        asks(&n).await.unwrap();
        assert_eq!(n.checkpoint().await.witness_cosignatures.len(), 1);
        n.register_key().await;
    }
    // The witness is on the list that verifiers fetch, and its own log is untouched.
    let (_, list) = n.get("/v1/log/witnesses").await;
    assert_eq!(list["witnesses"][0]["witness_id"], w.id());
    assert_eq!(list["witnesses"][0]["active"], true);
    assert_eq!(w.size().await, 0);
    let (_, logs) = w.get("/v1/witness/logs").await;
    assert_eq!(logs["policy"], "open");
    assert_eq!(logs["logs"][0]["notary_id"], n.id());
    assert_eq!(logs["logs"][0]["tree_size"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_witness_that_wants_approval_waits_for_its_administrator() {
    let w = witness(WitnessPolicy::Approval).await;
    let n = asking(&w).await;
    assert!(asks(&n).await.unwrap_err().contains("administrator"));
    let body = json!({ "checkpoint": n.checkpoint().await });
    let (status, val) = w.post("/v1/witness/cosign", false, body).await;
    assert_eq!(
        (status, &val["error"]["code"]),
        (403, &json!("witnessing_pending"))
    );

    let path = format!("/v1/witness/logs/{}", n.id());
    let (status, _) = w.post(&path, false, json!({ "active": true })).await;
    assert_eq!(status, 401);
    let (status, val) = w.post(&path, true, json!({ "active": true })).await;
    assert_eq!((status, &val["status"]), (200, &json!("active")));
    asks(&n).await.unwrap();
    assert_eq!(n.checkpoint().await.witness_cosignatures.len(), 1);

    // It can also stop, and asking again does not help.
    w.post(&path, true, json!({ "active": false })).await;
    n.register_key().await;
    assert!(asks(&n).await.unwrap_err().contains("refused"));
    assert!(n.checkpoint().await.witness_cosignatures.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_witness_is_off_unless_it_is_told_otherwise() {
    let w = Notary::start(|_| ()).await;
    let n = asking(&w).await;
    assert!(asks(&n).await.unwrap_err().contains("403"));
    let (status, val) = w.get("/v1/witness/logs").await;
    assert_eq!((status, &val["policy"]), (200, &json!("off")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_can_take_the_name_of_another_notary() {
    let w = witness(WitnessPolicy::Open).await;
    let thief = Notary::start(|config| config.notary_id = "bank.example".into()).await;
    let (status, val) = w
        .post("/v1/witness/logs", false, json!({ "url": thief.url }))
        .await;
    assert_eq!(
        (status, &val["error"]["code"]),
        (400, &json!("notary_id_mismatch"))
    );
    let (status, _) = w
        .post("/v1/witness/logs", false, json!({ "url": w.url }))
        .await;
    assert_eq!(status, 400);
    assert_eq!(w.get("/v1/witness/logs").await.1["logs"], json!([]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewritten_history_gets_no_cosignature() {
    let w = witness(WitnessPolicy::Open).await;
    let n = asking(&w).await;
    n.register_key().await;
    asks(&n).await.unwrap();
    let forged = |size, root: u8| {
        let root = format!("sha256:{}", hex::encode([root; 32]));
        n.state.signer.sign_checkpoint(size, root)
    };
    let cosign = async |checkpoint: Checkpoint, proof: Value| {
        let body = json!({ "checkpoint": checkpoint, "consistency_proof": proof });
        w.post("/v1/witness/cosign", false, body).await.0
    };
    assert_eq!(cosign(forged(1, 1).await.unwrap(), Value::Null).await, 409);
    assert_eq!(cosign(forged(2, 1).await.unwrap(), Value::Null).await, 409);
    assert_eq!(cosign(forged(3, 1).await.unwrap(), Value::Null).await, 400);
    let hash = format!("sha256:{}", hex::encode([2; 32]));
    assert_eq!(
        cosign(forged(3, 1).await.unwrap(), json!([hash])).await,
        409
    );
    // A checkpoint that the notary did not sign.
    let mut stranger = n.checkpoint().await;
    stranger.payload.tree_size = 9;
    assert_eq!(cosign(stranger, Value::Null).await, 401);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn both_sides_may_rotate_their_keys() {
    let w = witness(WitnessPolicy::Open).await;
    let n = asking(&w).await;
    asks(&n).await.unwrap();
    for notary in [&n, &w] {
        let key = notary.state.signer.rotate_key().unwrap().notary_key_id;
        n.register_key().await;
        asks(&n).await.unwrap();
        let checkpoint = n.checkpoint().await;
        assert_eq!(checkpoint.witness_cosignatures.len(), 1);
        assert!(json!(checkpoint).to_string().contains(&key));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revoked_or_replaced_witness_is_not_used() {
    let w = witness(WitnessPolicy::Open).await;
    let n = asking(&w).await;
    // Another key under the same name: somebody else answers at that address.
    let stranger = SigningKeyPair::generate().key_id();
    let body = json!({ "witness_id": w.id(), "pubkey": stranger });
    assert_eq!(n.post("/v1/log/witnesses", true, body).await.0, 201);
    assert!(asks(&n).await.unwrap_err().contains("another key"));

    let path = format!("{}/v1/log/witnesses/{}", n.url, w.id());
    let revoke = n.http.delete(path).header("x-notary-admin-token", ADMIN);
    assert_eq!(revoke.send().await.unwrap().status(), 200);
    asks(&n).await.unwrap();
    assert!(n.checkpoint().await.witness_cosignatures.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_notaries_that_witness_each_other_come_to_rest() {
    let w = witness(WitnessPolicy::Open).await;
    let n = asking(&w).await;
    // The same in the other direction, with the settings of a server that was restarted.
    let mut open = n.state.config.clone();
    open.witness_policy = WitnessPolicy::Open;
    let n_app = build_app(AppState {
        config: open,
        ..n.state.clone()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let n_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, n_app).await.unwrap() });
    w.register_key().await;
    let mut config = w.state.config.clone();
    config.public_url = Some(w.url.clone());
    config.witness_urls = vec![n_url];
    let sizes = (n.size().await, w.size().await);
    for _ in 0..5 {
        asks(&n).await.unwrap();
        ask_witnesses_once(&w.state.pool, &w.state.sequencer.tree, &config)
            .await
            .unwrap();
    }
    assert_eq!((n.size().await, w.size().await), sizes);
    assert_eq!(n.checkpoint().await.witness_cosignatures.len(), 1);
    assert_eq!(w.checkpoint().await.witness_cosignatures.len(), 1);
}
