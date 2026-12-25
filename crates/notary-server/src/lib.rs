pub mod access;
pub mod api;
pub mod audit;
pub mod auth;
pub mod backup;
pub mod config;
pub mod error;
pub mod evidence_store;
pub mod log_store;
pub mod outbound;
pub mod policy;
pub mod projection;
pub mod rate_limit;
pub mod receipts;
pub mod sequencer;
pub mod signer;
pub mod telemetry;
pub mod tsa;
pub mod webhooks;
pub mod witness_worker;
pub mod witnessing;
pub mod workers;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use notary_core::merkle::MerkleTree;
use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;
use tokio::sync::Semaphore;

use crate::api::AppState;
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::evidence_store::{EvidenceStore, LocalEvidenceStore, S3EvidenceStore};
use crate::log_store::LogStore;
use crate::projection::{PROJECTION_VERSION, catch_up, rebuild_db_from_log};
use crate::rate_limit::RateLimiter;
use crate::sequencer::SequencerHandle;
use crate::signer::{KEY_FILE, KmsHttpSigner, LocalDevSigner, NotarySigner};
use crate::tsa::anchor_latest_once;
use crate::webhooks::deliver_due;
use crate::witness_worker::sync_peers_once;
use crate::witnessing::ask_witnesses_once;
use crate::workers::Workers;

/// How many uploads of evidence and open event streams are served at a time.
const MAX_UPLOADS: usize = 4;
const MAX_STREAMS: usize = 1000;
/// How many notaries are looked up at a time because somebody asked for a witness, and how often
/// the same one is per minute.
const MAX_NOTARY_READS: usize = 8;
const NOTARY_READS_PER_MIN: u32 = 10;

/// The log, opened for writing, with its Merkle tree, the signer and the database.
struct Core {
    pool: PgPool,
    log: LogStore,
    tree: Arc<RwLock<MerkleTree>>,
    signer: Arc<dyn NotarySigner>,
}

async fn open_core(config: &ServerConfig) -> Result<Core, ApiError> {
    let mut tree = MerkleTree::new();
    let log = LogStore::open_with(&config.log_dir, |_, raw| {
        tree.push_leaf(raw);
    })?;
    let signer = open_signer(config)?;
    let pool = connect(&config.database_url).await?;
    run_migrations(&pool).await?;
    for k in signer.public_keys() {
        sqlx::query(
            "INSERT INTO notary_keys (notary_key_id, pubkey, active, valid_from, rotated_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (notary_key_id) DO UPDATE SET active = EXCLUDED.active, rotated_at = EXCLUDED.rotated_at",
        )
        .bind(&k.notary_key_id)
        .bind(&k.pubkey)
        .bind(k.active)
        .bind(k.valid_from)
        .bind(k.rotated_at)
        .execute(&pool)
        .await?;
    }
    Ok(Core {
        pool,
        log,
        tree: Arc::new(RwLock::new(tree)),
        signer,
    })
}

/// The database may still be starting next to the server, so the first connection gets half a
/// minute.
async fn connect(url: &str) -> Result<PgPool, ApiError> {
    let give_up = Instant::now() + Duration::from_secs(30);
    loop {
        let result = PgPoolOptions::new()
            .max_connections(16)
            .acquire_timeout(Duration::from_secs(5))
            .connect(url)
            .await;
        match result {
            Ok(pool) => return Ok(pool),
            Err(e) if Instant::now() < give_up => {
                tracing::warn!(error = %e, "the database is not available yet");
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => {
                return Err(ApiError::internal(format!(
                    "cannot connect to the database: {e}"
                )));
            }
        }
    }
}

fn open_signer(config: &ServerConfig) -> Result<Arc<dyn NotarySigner>, ApiError> {
    Ok(match config.kms().map_err(ApiError::internal)? {
        Some((endpoint, key_id, pubkey)) => Arc::new(
            KmsHttpSigner::new(
                config.notary_id.clone(),
                key_id,
                endpoint,
                pubkey,
                Some(&config.log_dir),
            )?
            .speaking(config.kms_kind, config.kms_token.clone()),
        ),
        None => Arc::new(LocalDevSigner::with_persistence(
            config.notary_id.clone(),
            config.signing_key.as_deref(),
            Some(&config.log_dir.join(KEY_FILE)),
            config.key_passphrase.as_deref(),
        )?),
    })
}

pub async fn init_state(config: ServerConfig) -> Result<AppState, ApiError> {
    let Core {
        pool,
        log,
        tree,
        signer,
    } = open_core(&config).await?;
    let reader = log.reader();

    check_projection_matches_log(&pool, &tree).await?;
    let version: i32 = sqlx::query_scalar("SELECT version FROM projection_state WHERE id = 1")
        .fetch_one(&pool)
        .await?;
    if version > PROJECTION_VERSION {
        return Err(ApiError::internal(
            "the database was written by a newer notary-server; upgrade, or run `notary-server rebuild`",
        ));
    }
    if version < PROJECTION_VERSION {
        let (size, _) = rebuild_db_from_log(&pool, &reader, signer.as_ref()).await?;
        tracing::info!(size, "rebuilt the database from the log for this version");
    } else {
        catch_up(&pool, &reader, &tree, signer.as_ref()).await?;
    }

    let evidence_store: Arc<dyn EvidenceStore> = match config.s3_uri() {
        Some(uri) => Arc::new(S3EvidenceStore::from_uri(uri)?),
        _ => Arc::new(LocalEvidenceStore::new(&config.evidence_dir)?),
    };
    let sequencer = Arc::new(SequencerHandle::spawn(
        pool.clone(),
        log,
        tree,
        Arc::clone(&signer),
    ));
    let workers = Arc::new(Workers::default());
    spawn_workers(&workers, &config, &pool, &sequencer, &signer);

    Ok(AppState {
        rate_limiter: Arc::new(RateLimiter::new(config.rate_limit_per_min)),
        ip_rate_limiter: Arc::new(RateLimiter::new(config.ip_rate_limit_per_min)),
        config,
        pool,
        sequencer,
        log_store: reader,
        evidence_store,
        signer,
        workers,
        uploads: Arc::new(Semaphore::new(MAX_UPLOADS)),
        streams: Arc::new(Semaphore::new(MAX_STREAMS)),
        notary_reads: Arc::new(Semaphore::new(MAX_NOTARY_READS)),
        notary_read_limiter: Arc::new(RateLimiter::new(NOTARY_READS_PER_MIN)),
        stopping: Arc::new(AtomicBool::new(false)),
        http_metrics: Arc::default(),
        metrics_cache: Arc::default(),
    })
}

fn spawn_workers(
    workers: &Arc<Workers>,
    config: &ServerConfig,
    pool: &PgPool,
    sequencer: &Arc<SequencerHandle>,
    signer: &Arc<dyn NotarySigner>,
) {
    if let Some(url) = config.tsa_url.clone().filter(|u| !u.trim().is_empty()) {
        let pool = pool.clone();
        workers.spawn("tsa", Duration::from_secs(60), None, move || {
            let (pool, url) = (pool.clone(), url.clone());
            async move {
                anchor_latest_once(&pool, &url)
                    .await
                    .map(drop)
                    .map_err(|e| e.to_string())
            }
        });
    }
    {
        let (pool, signer) = (pool.clone(), Arc::clone(signer));
        let allow_private = config.webhook_allow_private;
        workers.spawn(
            "webhooks",
            Duration::from_secs(5),
            Some(Arc::clone(&sequencer.outbox)),
            move || {
                let (pool, signer) = (pool.clone(), Arc::clone(&signer));
                async move {
                    deliver_due(&pool, &signer, allow_private)
                        .await
                        .map(drop)
                        .map_err(|e| e.message)
                }
            },
        );
    }
    {
        let pool = pool.clone();
        let every = Duration::from_secs(config.cleanup_interval_sec.max(10));
        workers.spawn("cleanup", every, None, move || {
            let pool = pool.clone();
            async move {
                cleanup_expired_once(&pool)
                    .await
                    .map(drop)
                    .map_err(|e| e.message)
            }
        });
    }
    if !config.witness_urls.is_empty() {
        let (pool, tree) = (pool.clone(), Arc::clone(&sequencer.tree));
        let config = Arc::new(config.clone());
        let every = Duration::from_secs(config.witness_interval_sec.max(5));
        workers.spawn("witnesses", every, None, move || {
            let (pool, tree, config) = (pool.clone(), Arc::clone(&tree), Arc::clone(&config));
            async move { ask_witnesses_once(&pool, &tree, &config).await }
        });
    }
    if config.federation_sync_interval_sec > 0 {
        let (pool, sequencer, signer) = (pool.clone(), Arc::clone(sequencer), Arc::clone(signer));
        let every = Duration::from_secs(config.federation_sync_interval_sec.max(5));
        workers.spawn("federation", every, None, move || {
            let (pool, sequencer, signer) =
                (pool.clone(), Arc::clone(&sequencer), Arc::clone(&signer));
            async move {
                sync_peers_once(&pool, &sequencer, &signer)
                    .await
                    .map(drop)
                    .map_err(|e| e.message)
            }
        });
    }
}

/// `notary-server rebuild`: recreate the database from the log.
pub async fn rebuild(config: &ServerConfig) -> Result<(u64, String), ApiError> {
    let core = open_core(config).await?;
    rebuild_db_from_log(&core.pool, &core.log.reader(), core.signer.as_ref()).await
}

/// `notary-server rotate-key`: continue with a new signing key. The log lock makes sure that no
/// server is running with the old one.
pub async fn rotate_notary_key(config: &ServerConfig) -> Result<String, ApiError> {
    if config.signing_key.is_some() {
        return Err(ApiError::internal(
            "the key comes from NOTARY_SIGNING_KEY: change it there and restart; the old public key stays published",
        ));
    }
    let core = open_core(config).await?;
    Ok(core.signer.rotate_key()?.notary_key_id)
}

/// The log is the source of truth; PostgreSQL is a projection of it. A projection that is ahead
/// of the log, or whose latest checkpoint has another root, belongs to another log (a lost or
/// swapped log volume, a shared database): serving from it would issue receipts whose inclusion
/// proofs do not verify. Refuse to start instead.
async fn check_projection_matches_log(
    pool: &PgPool,
    tree: &RwLock<MerkleTree>,
) -> Result<(), ApiError> {
    let checkpoint: Option<(i64, String)> = sqlx::query_as(
        "SELECT tree_size, root_hash FROM checkpoints ORDER BY tree_size DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    let projected: i64 = sqlx::query_scalar(
        "SELECT GREATEST(leaf_count, (SELECT COALESCE(MAX(created_leaf_index), -1) + 1 FROM commitments)) FROM projection_state WHERE id = 1",
    )
    .fetch_one(pool)
    .await?;
    let tree = tree.read().unwrap();
    let log_len = tree.len();
    let mismatch = |what: String| {
        ApiError::internal(format!(
            "the database does not match the log ({what}); point NOTARY_LOG_DIR at this database's \
             log, or, if the log is the right one, recreate the database from it with \
             `notary-server rebuild`"
        ))
    };
    if projected as u64 > log_len {
        return Err(mismatch(format!(
            "it has {projected} entries, the log has {log_len} entries"
        )));
    }
    if let Some((size, root)) = checkpoint {
        let size = size as u64;
        if size > log_len {
            return Err(mismatch(format!(
                "checkpoint of size {size}, the log has {log_len} entries"
            )));
        }
        let ours = tree
            .root_at(size)
            .map(|r| format!("sha256:{}", hex::encode(r)))
            .map_err(|e| mismatch(e.to_string()))?;
        if ours != root {
            return Err(mismatch(format!(
                "checkpoint {size} has root {root}, the log gives {ours}"
            )));
        }
    }
    Ok(())
}

pub async fn run_migrations(pool: &PgPool) -> Result<(), ApiError> {
    sqlx::migrate!("./migrations")
        .run(pool)
        .await
        .map_err(|e| ApiError::internal(format!("migration failed: {e}")))?;
    Ok(())
}

/// Delete expired replay-protection nonces and idempotency records, and webhook deliveries that
/// were finished a week ago.
pub async fn cleanup_expired_once(pool: &PgPool) -> Result<(u64, u64), ApiError> {
    let nonces = sqlx::query("DELETE FROM used_nonces WHERE expires_at < NOW()")
        .execute(pool)
        .await?
        .rows_affected();
    let idem = sqlx::query("DELETE FROM idempotency_keys WHERE expires_at < NOW()")
        .execute(pool)
        .await?
        .rows_affected();
    sqlx::query(
        "DELETE FROM webhook_deliveries WHERE COALESCE(delivered_at, failed_at) < NOW() - INTERVAL '7 days'",
    )
    .execute(pool)
    .await?;
    Ok((nonces, idem))
}
