use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use notary_core::Timestamp;
use notary_core::jcs::parse_sha256_prefixed;
use sha2::{Digest, Sha256};

use crate::config::env_opt;
use crate::error::ApiError;
use crate::log_store::sync_dir;

type HmacSha256 = Hmac<Sha256>;

#[async_trait]
pub trait EvidenceStore: Send + Sync {
    async fn put(&self, evidence_root: &str, bytes: &[u8]) -> Result<String, ApiError>;
    async fn get(&self, evidence_root: &str) -> Result<Vec<u8>, ApiError>;
}

/// Content-addressed local filesystem storage for evidence bundles.
#[derive(Clone)]
pub struct LocalEvidenceStore {
    dir: PathBuf,
}

impl LocalEvidenceStore {
    pub fn new(dir: &Path) -> Result<Self, ApiError> {
        fs::create_dir_all(dir)
            .map_err(|e| ApiError::internal(format!("failed to create evidence dir: {e}")))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }
}

#[async_trait]
impl EvidenceStore for LocalEvidenceStore {
    async fn put(&self, evidence_root: &str, bytes: &[u8]) -> Result<String, ApiError> {
        let hash = parse_sha256_prefixed(evidence_root)?;
        let hex_name = hex::encode(hash);
        let path = self.dir.join(format!("{hex_name}.bin"));
        // Complete under its final name or not there at all, also after a crash.
        let tmp = self
            .dir
            .join(format!("{hex_name}.{}.tmp", uuid::Uuid::new_v4()));
        let written = fs::File::create(&tmp)
            .and_then(|mut f| f.write_all(bytes).and_then(|()| f.sync_all()))
            .and_then(|()| fs::rename(&tmp, &path));
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(ApiError::internal(format!(
                "failed to write evidence blob: {e}"
            )));
        }
        sync_dir(&self.dir)?;
        Ok(format!("file://{}", path.display()))
    }

    async fn get(&self, evidence_root: &str) -> Result<Vec<u8>, ApiError> {
        let hash = parse_sha256_prefixed(evidence_root)?;
        let hex_name = hex::encode(hash);
        let path = self.dir.join(format!("{hex_name}.bin"));
        fs::read(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ApiError::not_found("evidence_not_found", "Evidence blob not found")
            } else {
                ApiError::internal(format!("failed to read evidence blob: {e}"))
            }
        })
    }
}

/// S3-compatible object store using AWS Signature V4 (`s3://bucket/prefix`).
#[derive(Clone)]
pub struct S3EvidenceStore {
    pub bucket: String,
    pub prefix: String,
    pub endpoint: String,
    pub region: String,
    pub access_key: String,
    pub secret_key: String,
    http: reqwest::Client,
}

impl S3EvidenceStore {
    pub fn from_uri(s3_uri: &str) -> Result<Self, ApiError> {
        let (bucket, prefix) = parse_s3_uri(s3_uri)?;
        let region = env_opt("AWS_REGION").unwrap_or_else(|| "us-east-1".into());
        let endpoint = env_opt("NOTARY_S3_ENDPOINT")
            .unwrap_or_else(|| format!("https://s3.{region}.amazonaws.com"));
        let access_key = env_opt("AWS_ACCESS_KEY_ID")
            .ok_or_else(|| ApiError::internal("AWS_ACCESS_KEY_ID is required for S3 store"))?;
        let secret_key = env_opt("AWS_SECRET_ACCESS_KEY")
            .ok_or_else(|| ApiError::internal("AWS_SECRET_ACCESS_KEY is required for S3 store"))?;

        Ok(Self {
            bucket,
            prefix,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            region,
            access_key,
            secret_key,
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(60))
                .build()
                .map_err(|e| ApiError::internal(format!("failed to build HTTP client: {e}")))?,
        })
    }

    fn object_key(&self, evidence_root: &str) -> Result<String, ApiError> {
        let hash = parse_sha256_prefixed(evidence_root)?;
        let hex_name = hex::encode(hash);
        if self.prefix.is_empty() {
            Ok(format!("{hex_name}.bin"))
        } else {
            Ok(format!("{}/{hex_name}.bin", self.prefix))
        }
    }

    /// Compute AWS SigV4 Authorization header + x-amz-date + x-amz-content-sha256.
    pub fn sign_v4(
        &self,
        method: &str,
        key: &str,
        payload: &[u8],
        now: Timestamp,
    ) -> Result<(String, String, String, String), ApiError> {
        let host = self
            .endpoint
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("s3.amazonaws.com");
        let canonical_uri = format!("/{}/{key}", self.bucket);
        let payload_hash = hex::encode(Sha256::digest(payload));
        let amz_date = aws_date(now);
        let date_stamp = amz_date[..8].to_string();

        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", self.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        )?;
        let k_region = hmac_sha256(&k_date, self.region.as_bytes())?;
        let k_service = hmac_sha256(&k_region, b"s3")?;
        let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
        let sig = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
            self.access_key
        );
        let url = format!("{}{canonical_uri}", self.endpoint);
        Ok((url, auth, amz_date, payload_hash))
    }
}

#[async_trait]
impl EvidenceStore for S3EvidenceStore {
    async fn put(&self, evidence_root: &str, bytes: &[u8]) -> Result<String, ApiError> {
        let key = self.object_key(evidence_root)?;
        let (url, auth, amz_date, payload_hash) =
            self.sign_v4("PUT", &key, bytes, Timestamp::now())?;
        let resp = self
            .http
            .put(&url)
            .header("authorization", auth)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .body(bytes.to_vec())
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("S3 PUT failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(ApiError::internal(format!(
                "S3 PUT returned HTTP {}",
                resp.status()
            )));
        }
        Ok(format!("s3://{}/{key}", self.bucket))
    }

    async fn get(&self, evidence_root: &str) -> Result<Vec<u8>, ApiError> {
        let key = self.object_key(evidence_root)?;
        let (url, auth, amz_date, payload_hash) =
            self.sign_v4("GET", &key, b"", Timestamp::now())?;
        let resp = self
            .http
            .get(&url)
            .header("authorization", auth)
            .header("x-amz-date", amz_date)
            .header("x-amz-content-sha256", payload_hash)
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("S3 GET failed: {e}")))?;
        if resp.status().as_u16() == 404 {
            return Err(ApiError::not_found(
                "evidence_not_found",
                "Evidence blob not found",
            ));
        }
        if !resp.status().is_success() {
            return Err(ApiError::internal(format!(
                "S3 GET returned HTTP {}",
                resp.status()
            )));
        }
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| ApiError::internal(format!("S3 body read failed: {e}")))
    }
}

pub fn parse_s3_uri(uri: &str) -> Result<(String, String), ApiError> {
    let rest = uri
        .strip_prefix("s3://")
        .ok_or_else(|| ApiError::internal(format!("invalid S3 URI '{uri}'")))?;
    let mut parts = rest.splitn(2, '/');
    let bucket = parts.next().unwrap_or("").trim().to_string();
    if bucket.is_empty() {
        return Err(ApiError::internal(format!(
            "missing bucket in S3 URI '{uri}'"
        )));
    }
    let prefix = parts.next().unwrap_or("").trim_matches('/').to_string();
    Ok((bucket, prefix))
}

/// `20261212T120000Z`.
fn aws_date(t: Timestamp) -> String {
    let digits: String = t.to_string().replace(['-', ':'], "");
    format!("{}Z", &digits[..15])
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| ApiError::internal(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn s3_uri_and_sigv4_signing() {
        let (bucket, prefix) = parse_s3_uri("s3://notary-blobs/prod/v1/").unwrap();
        assert_eq!(bucket, "notary-blobs");
        assert_eq!(prefix, "prod/v1");

        let store = S3EvidenceStore {
            bucket,
            prefix,
            endpoint: "http://127.0.0.1:9000".into(),
            region: "us-east-1".into(),
            access_key: "minioadmin".into(),
            secret_key: "minioadmin".into(),
            http: reqwest::Client::new(),
        };
        let dt = "2026-12-12T12:00:00.5Z".parse().unwrap();
        let (url, auth, amz_date, p_hash) = store
            .sign_v4("PUT", "prod/v1/abc.bin", b"hello", dt)
            .unwrap();
        assert_eq!(url, "http://127.0.0.1:9000/notary-blobs/prod/v1/abc.bin");
        assert_eq!(amz_date, "20261212T120000Z");
        assert_eq!(
            p_hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=minioadmin/20261212/us-east-1/s3/aws4_request"
        ));
    }
}
