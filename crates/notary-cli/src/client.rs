use std::time::Duration;

use anyhow::Result;
use notary_core::Timestamp;
use notary_core::keys::{SigningKeyPair, sign_http_request};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// The server answered, but not with success.
#[derive(Debug, thiserror::Error)]
#[error("HTTP {status}: {body}")]
pub struct HttpError {
    pub status: u16,
    pub body: String,
}

/// Whether trying again later can help: the server was not reachable, busy or restarting.
pub fn is_temporary(e: &anyhow::Error) -> bool {
    e.downcast_ref::<reqwest::Error>().is_some()
        || e.downcast_ref::<HttpError>()
            .is_some_and(|h| h.status >= 500 || h.status == 429)
}

/// A proxy in front of the server may answer with something other than JSON: keep it as text.
async fn read_response(resp: reqwest::Response) -> Result<(u16, Value)> {
    let status = resp.status().as_u16();
    let text = resp.text().await?;
    let val = serde_json::from_str(&text).unwrap_or(Value::String(text));
    Ok((status, val))
}

#[derive(Clone)]
pub struct NotaryHttpClient {
    pub base_url: String,
    pub http: reqwest::Client,
}

impl NotaryHttpClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .timeout(Duration::from_secs(120))
                .build()
                .expect("an HTTP client"),
        }
    }

    pub async fn signed_json(
        &self,
        key: &SigningKeyPair,
        method: &str,
        path_and_query: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let body_bytes = match body {
            Some(v) => serde_json::to_vec(v)?,
            None => Vec::new(),
        };
        let ts = Timestamp::now().unix().to_string();
        let nonce = uuid::Uuid::new_v4().to_string();
        let body_hash = hex::encode(Sha256::digest(&body_bytes));
        let sig = sign_http_request(key, method, path_and_query, &ts, &nonce, &body_hash);

        let url = format!("{}{}", self.base_url, path_and_query);
        let req_method = reqwest::Method::from_bytes(method.as_bytes())?;
        let mut req = self
            .http
            .request(req_method, &url)
            .header("content-type", "application/json")
            .header("x-notary-key", key.key_id())
            .header("x-notary-signature", sig)
            .header("x-notary-timestamp", ts)
            .header("x-notary-nonce", nonce);

        if !body_bytes.is_empty() {
            req = req.body(body_bytes);
        }

        let resp = req.send().await?;
        read_response(resp).await
    }

    pub async fn unsigned_get(&self, path_and_query: &str) -> Result<(u16, Value)> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let resp = self.http.get(&url).send().await?;
        read_response(resp).await
    }

    pub async fn unsigned_post_json(
        &self,
        path_and_query: &str,
        body: &Value,
    ) -> Result<(u16, Value)> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let resp = self.http.post(&url).json(body).send().await?;
        read_response(resp).await
    }

    pub async fn admin_json(
        &self,
        method: &str,
        path_and_query: &str,
        admin_token: Option<&str>,
        body: Option<&Value>,
    ) -> Result<(u16, Value)> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let req_method = reqwest::Method::from_bytes(method.as_bytes())?;
        let mut req = self.http.request(req_method, &url);
        if let Some(tok) = admin_token {
            req = req.header("x-notary-admin-token", tok);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send().await?;
        read_response(resp).await
    }

    pub fn ensure_ok(status: u16, val: &Value) -> Result<()> {
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(HttpError {
                status,
                body: serde_json::to_string_pretty(val)?,
            }
            .into())
        }
    }
}
