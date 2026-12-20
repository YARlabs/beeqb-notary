use anyhow::{Result, bail};
use chrono::Utc;
use notary_core::keys::{SigningKeyPair, sign_http_request};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Clone)]
pub struct NotaryHttpClient {
    pub base_url: String,
    pub http: reqwest::Client,
}

impl NotaryHttpClient {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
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
        let ts = Utc::now().timestamp().to_string();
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
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        Ok((status, val))
    }

    pub async fn unsigned_get(&self, path_and_query: &str) -> Result<(u16, Value)> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let resp = self.http.get(&url).send().await?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        Ok((status, val))
    }

    pub async fn unsigned_post_json(
        &self,
        path_and_query: &str,
        body: &Value,
    ) -> Result<(u16, Value)> {
        let url = format!("{}{}", self.base_url, path_and_query);
        let resp = self.http.post(&url).json(body).send().await?;
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        Ok((status, val))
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
        let status = resp.status().as_u16();
        let val: Value = resp.json().await.unwrap_or(Value::Null);
        Ok((status, val))
    }

    pub fn ensure_ok(status: u16, val: &Value) -> Result<()> {
        if (200..300).contains(&status) {
            Ok(())
        } else {
            bail!("HTTP {status}: {}", serde_json::to_string_pretty(val)?);
        }
    }
}
