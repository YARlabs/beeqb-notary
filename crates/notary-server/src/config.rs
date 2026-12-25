use std::env;
use std::path::{Path, PathBuf};
use std::str::FromStr;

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
    pub kms_kind: KmsKind,
    /// Sent to the KMS with every request.
    pub kms_token: Option<Secret>,
    /// The signing key, given from outside. It is not written to disk then.
    pub signing_key: Option<String>,
    /// Encrypts the signing key that the server keeps in its log directory.
    pub key_passphrase: Option<String>,
    pub admin_token: Option<String>,
    pub cleanup_interval_sec: u64,
    pub default_storage_mode: StorageMode,
    pub max_clock_skew_sec: u64,
    pub tsa_url: Option<String>,
    /// Signed requests per minute of one key.
    pub rate_limit_per_min: u32,
    /// Requests per minute of one client address, signed or not.
    pub ip_rate_limit_per_min: u32,
    /// The server is reachable only through a reverse proxy, so the client address is the last
    /// one in `X-Forwarded-For`.
    pub trust_proxy: bool,
    /// Allow webhooks to plain-http, localhost and private-network addresses (development only).
    pub webhook_allow_private: bool,
    /// Interval in seconds for active federation peer checkpoint sync (`0` = disabled).
    pub federation_sync_interval_sec: u64,
    /// Whether other notaries may have this one as their witness.
    pub witness_policy: WitnessPolicy,
    /// Notaries that shall witness this one.
    pub witness_urls: Vec<String>,
    /// How often the newest checkpoint is sent to them.
    pub witness_interval_sec: u64,
    /// Where others reach this notary; `https://{notary_id}` if not set.
    pub public_url: Option<String>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            notary_id: "notary.local".into(),
            bind_addr: "127.0.0.1:8080".into(),
            database_url: "postgres://notary:notary@127.0.0.1:5433/notary".into(),
            log_dir: "./data/log".into(),
            evidence_dir: "./data/evidence".into(),
            evidence_s3_uri: None,
            kms_key_id: None,
            kms_endpoint: None,
            kms_pubkey: None,
            kms_kind: KmsKind::Proxy,
            kms_token: None,
            signing_key: None,
            key_passphrase: None,
            admin_token: None,
            cleanup_interval_sec: 300,
            default_storage_mode: StorageMode::Sealed,
            max_clock_skew_sec: 120,
            tsa_url: None,
            rate_limit_per_min: 600,
            ip_rate_limit_per_min: 3000,
            trust_proxy: false,
            webhook_allow_private: false,
            federation_sync_interval_sec: 0,
            witness_policy: WitnessPolicy::Off,
            witness_urls: Vec::new(),
            witness_interval_sec: 60,
            public_url: None,
        }
    }
}

/// Who agrees to witness another notary that asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WitnessPolicy {
    /// Nobody: requests are refused.
    Off,
    /// The administrator, one by one.
    Approval,
    /// The server itself, at once.
    Open,
}

impl WitnessPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Approval => "approval",
            Self::Open => "open",
        }
    }
}

/// How to talk to the service that holds the signing key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsKind {
    /// `POST /v1/kms/{key}/sign` with `domain` and `message`: a small service in front of any HSM.
    Proxy,
    /// HashiCorp Vault or OpenBao, Transit engine.
    Vault,
}

/// A secret that may change while the server runs, when it is read from a file.
#[derive(Clone)]
pub enum Secret {
    Value(String),
    File(PathBuf),
}

impl Secret {
    pub fn read(&self) -> Result<String, String> {
        match self {
            Self::Value(value) => Ok(value.clone()),
            Self::File(path) => read_secret(path),
        }
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Value(_) => f.write_str("Secret(..)"),
            Self::File(path) => write!(f, "Secret({})", path.display()),
        }
    }
}

fn read_secret(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the secret in {}: {e}", path.display()))?;
    match text.trim() {
        "" => Err(format!("the secret in {} is empty", path.display())),
        value => Ok(value.to_string()),
    }
}

/// An environment variable; an empty one (as compose files pass for `${VAR:-}`) counts as unset.
pub fn env_opt(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_vars(env_opt)
    }

    /// A value that is set but cannot be used is an error: a typo must not silently turn into
    /// the default.
    pub fn from_vars(var: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        fn parsed<T: FromStr>(name: &str, value: Option<String>, default: T) -> Result<T, String> {
            match value {
                None => Ok(default),
                Some(v) => v.parse().map_err(|_| format!("{name}: invalid value")),
            }
        }
        let flag = |name: &str| match var(name).as_deref() {
            None | Some("0" | "false") => Ok(false),
            Some("1" | "true") => Ok(true),
            Some(_) => Err(format!("{name}: expected true or false")),
        };
        let number = |name: &str, default: u64| parsed(name, var(name), default);
        let small = |name: &str, default: u32| parsed(name, var(name), default);
        // `NAME_FILE` names a file that holds the value, as Docker and Kubernetes mount secrets.
        let secret = |name: &str| match (var(name), var(&format!("{name}_FILE"))) {
            (Some(value), _) => Ok(Some(value)),
            (None, None) => Ok(None),
            (None, Some(path)) => read_secret(Path::new(&path)).map(Some),
        };
        let d = Self::default();
        let config = Self {
            notary_id: var("NOTARY_ID").unwrap_or(d.notary_id),
            bind_addr: var("NOTARY_BIND_ADDR").unwrap_or(d.bind_addr),
            database_url: secret("NOTARY_DATABASE_URL")?.unwrap_or(d.database_url),
            log_dir: var("NOTARY_LOG_DIR").map_or(d.log_dir, PathBuf::from),
            evidence_dir: var("NOTARY_EVIDENCE_DIR").map_or(d.evidence_dir, PathBuf::from),
            evidence_s3_uri: var("NOTARY_EVIDENCE_S3_URI"),
            kms_key_id: var("NOTARY_KMS_KEY_ID"),
            kms_endpoint: var("NOTARY_KMS_ENDPOINT"),
            kms_pubkey: var("NOTARY_KMS_PUBKEY"),
            kms_kind: match var("NOTARY_KMS_KIND").as_deref() {
                None | Some("proxy") => KmsKind::Proxy,
                Some("vault") => KmsKind::Vault,
                Some(_) => return Err("NOTARY_KMS_KIND: expected proxy or vault".into()),
            },
            kms_token: match (var("NOTARY_KMS_TOKEN"), var("NOTARY_KMS_TOKEN_FILE")) {
                (Some(value), _) => Some(Secret::Value(value)),
                (None, Some(path)) => Some(Secret::File(path.into())),
                (None, None) => None,
            },
            signing_key: match secret("NOTARY_SIGNING_KEY")? {
                Some(key) => Some(key),
                // The name before 0.3.
                None => secret("NOTARY_DEV_SIGNING_KEY")?,
            },
            key_passphrase: secret("NOTARY_KEY_PASSPHRASE")?,
            admin_token: secret("NOTARY_ADMIN_TOKEN")?,
            cleanup_interval_sec: number("NOTARY_CLEANUP_INTERVAL_SEC", d.cleanup_interval_sec)?,
            default_storage_mode: match var("NOTARY_DEFAULT_STORAGE_MODE").as_deref() {
                None | Some("sealed") => StorageMode::Sealed,
                Some("self") => StorageMode::SelfOnly,
                Some("escrowed") => StorageMode::Escrowed,
                Some("public") => StorageMode::Public,
                Some(_) => {
                    return Err(
                        "NOTARY_DEFAULT_STORAGE_MODE: expected sealed, self, escrowed or public"
                            .into(),
                    );
                }
            },
            max_clock_skew_sec: number("NOTARY_MAX_CLOCK_SKEW_SEC", d.max_clock_skew_sec)?,
            tsa_url: var("NOTARY_TSA_URL"),
            rate_limit_per_min: small("NOTARY_RATE_LIMIT_PER_MIN", d.rate_limit_per_min)?,
            ip_rate_limit_per_min: small("NOTARY_IP_RATE_LIMIT_PER_MIN", d.ip_rate_limit_per_min)?,
            trust_proxy: flag("NOTARY_TRUST_PROXY")?,
            webhook_allow_private: flag("NOTARY_WEBHOOK_ALLOW_PRIVATE")?,
            federation_sync_interval_sec: number(
                "NOTARY_FEDERATION_SYNC_INTERVAL_SEC",
                d.federation_sync_interval_sec,
            )?,
            witness_policy: match var("NOTARY_WITNESS_POLICY").as_deref() {
                None | Some("off") => WitnessPolicy::Off,
                Some("approval") => WitnessPolicy::Approval,
                Some("open") => WitnessPolicy::Open,
                Some(_) => {
                    return Err("NOTARY_WITNESS_POLICY: expected off, approval or open".into());
                }
            },
            witness_urls: var("NOTARY_WITNESS_URLS")
                .unwrap_or_default()
                .split(',')
                .map(|url| url.trim().trim_end_matches('/').to_string())
                .filter(|url| !url.is_empty())
                .collect(),
            witness_interval_sec: number("NOTARY_WITNESS_INTERVAL_SEC", d.witness_interval_sec)?,
            public_url: var("NOTARY_PUBLIC_URL"),
        };
        for (name, url) in [
            ("NOTARY_TSA_URL", &config.tsa_url),
            ("NOTARY_KMS_ENDPOINT", &config.kms_endpoint),
            ("NOTARY_PUBLIC_URL", &config.public_url),
        ]
        .into_iter()
        .map(|(name, url)| (name, url.as_ref()))
        .chain(
            config
                .witness_urls
                .iter()
                .map(|url| ("NOTARY_WITNESS_URLS", Some(url))),
        ) {
            if let Some(url) = url
                && !reqwest::Url::parse(url).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
            {
                return Err(format!("{name}: expected an http(s) URL"));
            }
        }
        config.kms()?;
        Ok(config)
    }

    pub fn public_url(&self) -> String {
        self.public_url
            .clone()
            .unwrap_or_else(|| format!("https://{}", self.notary_id))
    }

    pub fn s3_uri(&self) -> Option<&str> {
        self.evidence_s3_uri
            .as_deref()
            .map(str::trim)
            .filter(|uri| !uri.is_empty())
    }

    /// `(endpoint, key_id, pubkey)` of the KMS, if one is configured. Half a configuration is an
    /// error: falling back to a local key would put receipts under a key nobody expects.
    pub fn kms(&self) -> Result<Option<(&str, &str, &str)>, String> {
        fn set(v: &Option<String>) -> Option<&str> {
            v.as_deref().map(str::trim).filter(|v| !v.is_empty())
        }
        match (
            set(&self.kms_endpoint),
            set(&self.kms_key_id),
            set(&self.kms_pubkey),
        ) {
            (Some(endpoint), Some(key), Some(pubkey)) => Ok(Some((endpoint, key, pubkey))),
            (None, None, None) => Ok(None),
            _ => Err(
                "set all of NOTARY_KMS_ENDPOINT, NOTARY_KMS_KEY_ID and NOTARY_KMS_PUBKEY, or none"
                    .into(),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(vars: &[(&str, &str)]) -> Result<ServerConfig, String> {
        ServerConfig::from_vars(|name| {
            vars.iter()
                .find(|(n, _)| *n == name)
                .map(|(_, v)| v.to_string())
        })
    }

    #[test]
    fn invalid_values_are_errors() {
        assert_eq!(with(&[]).unwrap().rate_limit_per_min, 600);
        assert!(with(&[("NOTARY_RATE_LIMIT_PER_MIN", "many")]).is_err());
        assert!(with(&[("NOTARY_WITNESS_POLICY", "yes")]).is_err());
        assert!(with(&[("NOTARY_WITNESS_URLS", "https://a.example, b.example")]).is_err());
        let two = with(&[(
            "NOTARY_WITNESS_URLS",
            "https://a.example/, https://b.example",
        )]);
        assert_eq!(
            two.unwrap().witness_urls,
            ["https://a.example", "https://b.example"]
        );
        assert!(with(&[("NOTARY_TSA_URL", "tsa.example")]).is_err());
        assert!(with(&[("NOTARY_TSA_URL", "https://tsa.example")]).is_ok());
        assert!(with(&[("NOTARY_KMS_KEY_ID", "k")]).is_err());
        assert!(with(&[("NOTARY_DEFAULT_STORAGE_MODE", "sealled")]).is_err());
    }

    #[test]
    fn secrets_can_come_from_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "abc\n").unwrap();
        let path = path.to_str().unwrap();
        for name in ["NOTARY_SIGNING_KEY_FILE", "NOTARY_DEV_SIGNING_KEY_FILE"] {
            let config = with(&[(name, path)]).unwrap();
            assert_eq!(config.signing_key.as_deref(), Some("abc"));
        }
        assert!(with(&[("NOTARY_ADMIN_TOKEN_FILE", "/nonexistent")]).is_err());
        assert!(with(&[("NOTARY_KMS_KIND", "vault")]).is_ok());
    }

    #[test]
    fn empty_variables_are_unset() {
        // SAFETY: no other test reads this variable.
        unsafe { env::set_var("NOTARY_TEST_EMPTY", " ") };
        assert_eq!(env_opt("NOTARY_TEST_EMPTY"), None);
    }
}
