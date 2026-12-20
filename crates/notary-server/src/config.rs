use std::env;
use std::path::PathBuf;

use notary_core::types::StorageMode;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub notary_id: String,
    pub bind_addr: String,
    pub database_url: String,
    pub log_dir: PathBuf,
    pub evidence_dir: PathBuf,
    pub evidence_s3_uri: Option<String>,
    pub kms_key_id: Option<String>,
    pub kms_endpoint: Option<String>,
    pub kms_pubkey: Option<String>,
    pub dev_signing_key: Option<String>,
    pub admin_token: Option<String>,
    pub cleanup_interval_sec: u64,
    pub checkpoint_interval_ms: u64,
    pub default_storage_mode: StorageMode,
    pub max_clock_skew_sec: u64,
    pub tsa_url: Option<String>,
    pub rate_limit_per_min: u32,
    /// Allow webhooks to plain-http, localhost and private-network addresses (development only).
    pub webhook_allow_private: bool,
    /// Interval in seconds for active federation peer checkpoint sync (`0` = disabled).
    pub federation_sync_interval_sec: u64,
}

impl ServerConfig {
    pub fn from_env() -> Self {
        let storage_mode = match env::var("NOTARY_DEFAULT_STORAGE_MODE")
            .unwrap_or_else(|_| "sealed".into())
            .as_str()
        {
            "self" => StorageMode::SelfOnly,
            "escrowed" => StorageMode::Escrowed,
            "public" => StorageMode::Public,
            _ => StorageMode::Sealed,
        };

        Self {
            notary_id: env::var("NOTARY_ID").unwrap_or_else(|_| "notary.local".into()),
            bind_addr: env::var("NOTARY_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into()),
            database_url: env::var("NOTARY_DATABASE_URL")
                .unwrap_or_else(|_| "postgres://notary:notary@127.0.0.1:5433/notary".into()),
            log_dir: PathBuf::from(
                env::var("NOTARY_LOG_DIR").unwrap_or_else(|_| "./data/log".into()),
            ),
            evidence_dir: PathBuf::from(
                env::var("NOTARY_EVIDENCE_DIR").unwrap_or_else(|_| "./data/evidence".into()),
            ),
            evidence_s3_uri: env::var("NOTARY_EVIDENCE_S3_URI").ok(),
            kms_key_id: env::var("NOTARY_KMS_KEY_ID").ok(),
            kms_endpoint: env::var("NOTARY_KMS_ENDPOINT").ok(),
            kms_pubkey: env::var("NOTARY_KMS_PUBKEY").ok(),
            dev_signing_key: env::var("NOTARY_DEV_SIGNING_KEY").ok(),
            admin_token: env::var("NOTARY_ADMIN_TOKEN").ok(),
            cleanup_interval_sec: env::var("NOTARY_CLEANUP_INTERVAL_SEC")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(300),
            checkpoint_interval_ms: env::var("NOTARY_CHECKPOINT_INTERVAL_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(1000),
            default_storage_mode: storage_mode,
            max_clock_skew_sec: env::var("NOTARY_MAX_CLOCK_SKEW_SEC")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(120),
            tsa_url: env::var("NOTARY_TSA_URL").ok(),
            rate_limit_per_min: env::var("NOTARY_RATE_LIMIT_PER_MIN")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(600),
            webhook_allow_private: matches!(
                env::var("NOTARY_WEBHOOK_ALLOW_PRIVATE").as_deref(),
                Ok("1") | Ok("true")
            ),
            federation_sync_interval_sec: env::var("NOTARY_FEDERATION_SYNC_INTERVAL_SEC")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        }
    }
}
