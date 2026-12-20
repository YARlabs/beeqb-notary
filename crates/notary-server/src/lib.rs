pub mod api;
pub mod auth;
pub mod config;
pub mod error;
pub mod evidence_store;
pub mod log_store;
pub mod policy;
pub mod rate_limit;
pub mod sequencer;
pub mod signer;
pub mod tsa;
pub mod webhooks;
pub mod witness_worker;

use std::sync::Arc;

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::api::AppState;
use crate::config::ServerConfig;
use crate::error::ApiError;
use crate::evidence_store::{EvidenceStore, LocalEvidenceStore, S3EvidenceStore};
use crate::log_store::LogStore;
use crate::rate_limit::RateLimiter;
use crate::sequencer::SequencerHandle;
use crate::signer::{KmsHttpSigner, LocalDevSigner, NotarySigner};
use crate::tsa::spawn_tsa_worker;
use crate::webhooks::spawn_webhook_worker;
use crate::witness_worker::spawn_federation_sync_worker;

pub async fn init_state(config: ServerConfig) -> Result<AppState, ApiError> {
    let pool = PgPoolOptions::new()
        .max_connections(16)
        .connect(&config.database_url)
        .await?;

    run_migrations(&pool).await?;

    let signer: Arc<dyn NotarySigner> =
        match (&config.kms_endpoint, &config.kms_key_id, &config.kms_pubkey) {
            (Some(ep), Some(kid), Some(pk)) if !ep.trim().is_empty() => {
                Arc::new(KmsHttpSigner::new(config.notary_id.clone(), kid, ep, pk))
            }
            _ => {
                let signer_path = config.log_dir.join("notary_keys.json");
                Arc::new(LocalDevSigner::with_persistence(
                    config.notary_id.clone(),
                    config.dev_signing_key.as_deref(),
                    Some(&signer_path),
                )?)
            }
        };

    for k in signer.public_keys() {
        sqlx::query(
            "INSERT INTO notary_keys (notary_key_id, pubkey, active, valid_from, rotated_at)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (notary_key_id) DO NOTHING",
        )
        .bind(&k.notary_key_id)
        .bind(&k.pubkey)
        .bind(k.active)
        .bind(k.valid_from)
        .bind(k.rotated_at)
        .execute(&pool)
        .await?;
    }

    let log_store = Arc::new(LogStore::open(&config.log_dir)?);
    let log_store_for_seq = LogStore::open(&config.log_dir)?;
    let sequencer = Arc::new(SequencerHandle::spawn(
        pool.clone(),
        log_store_for_seq,
        Arc::clone(&signer),
    )?);

    check_projection_matches_log(&pool, &sequencer).await?;

    let evidence_store: Arc<dyn EvidenceStore> = match &config.evidence_s3_uri {
        Some(uri) if !uri.trim().is_empty() => Arc::new(S3EvidenceStore::from_uri(uri)?),
        _ => Arc::new(LocalEvidenceStore::new(&config.evidence_dir)?),
    };

    let rate_limiter = Arc::new(RateLimiter::new(config.rate_limit_per_min));

    spawn_tsa_worker(pool.clone(), config.tsa_url.clone());
    spawn_webhook_worker(
        pool.clone(),
        Arc::clone(&signer),
        sequencer.sse_tx.subscribe(),
    );
    spawn_cleanup_worker(pool.clone(), config.cleanup_interval_sec);
    spawn_federation_sync_worker(
        pool.clone(),
        Arc::clone(&sequencer),
        Arc::clone(&signer),
        config.federation_sync_interval_sec,
    );

    Ok(AppState {
        config,
        pool,
        sequencer,
        log_store,
        evidence_store,
        signer,
        rate_limiter,
    })
}

/// The log is the source of truth; PostgreSQL is a projection of it. A projection that is ahead
/// of the log, or whose latest checkpoint has another root, belongs to another log (a lost or
/// swapped log volume, a shared database): serving from it would issue receipts whose inclusion
/// proofs do not verify. Refuse to start instead.
async fn check_projection_matches_log(
    pool: &PgPool,
    sequencer: &SequencerHandle,
) -> Result<(), ApiError> {
    let checkpoint: Option<(i64, String)> = sqlx::query_as(
        "SELECT tree_size, root_hash FROM checkpoints ORDER BY tree_size DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;
    let (max_leaf,): (Option<i64>,) =
        sqlx::query_as("SELECT MAX(created_leaf_index) FROM commitments")
            .fetch_one(pool)
            .await?;
    let tree = sequencer.tree.read().unwrap();
    let log_len = tree.len();
    let mismatch = |what: String| {
        ApiError::internal(format!(
            "the database does not match the log ({what}); point NOTARY_LOG_DIR at this database's \
             log, or use a fresh database and rebuild it from the log (rebuild_db_from_log)"
        ))
    };
    if let Some(leaf) = max_leaf
        && leaf as u64 >= log_len
    {
        return Err(mismatch(format!(
            "a commitment at leaf {leaf}, the log has {log_len} entries"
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

/// Delete expired replay-protection nonces and idempotency records.
pub async fn cleanup_expired_once(pool: &PgPool) -> Result<(u64, u64), ApiError> {
    let nonces = sqlx::query("DELETE FROM used_nonces WHERE expires_at < NOW()")
        .execute(pool)
        .await?
        .rows_affected();
    let idem = sqlx::query("DELETE FROM idempotency_keys WHERE expires_at < NOW()")
        .execute(pool)
        .await?
        .rows_affected();
    Ok((nonces, idem))
}

fn spawn_cleanup_worker(pool: PgPool, interval_sec: u64) {
    let secs = interval_sec.max(10);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(secs));
        // The first tick fires at once; the first cleanup belongs one interval after startup.
        interval.tick().await;
        loop {
            interval.tick().await;
            if let Err(e) = cleanup_expired_once(&pool).await {
                tracing::warn!(error = %e.message, "expired nonce/idempotency cleanup failed");
            }
        }
    });
}
