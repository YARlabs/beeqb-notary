use std::env;
use std::path::PathBuf;

use anyhow::Result;
use notary_mcp::{JsonRpcRequest, McpConfig, McpServer};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[tokio::main]
async fn main() -> Result<()> {
    let key_file = PathBuf::from(
        env::var("NOTARY_MCP_KEY_FILE")
            .map_err(|_| anyhow::anyhow!("NOTARY_MCP_KEY_FILE env var is required"))?,
    );
    let server_url =
        env::var("NOTARY_SERVER_URL").unwrap_or_else(|_| "http://127.0.0.1:8080".into());
    let principal_key_id = env::var("NOTARY_PRINCIPAL_KEY_ID").ok();
    let principal_enc_pubkey = env::var("NOTARY_PRINCIPAL_ENC_PUBKEY").ok();
    let mandate_id = env::var("NOTARY_MANDATE_ID").ok();

    let config = McpConfig::from_key_file(
        &key_file,
        server_url,
        principal_key_id,
        principal_enc_pubkey,
        mandate_id,
    )?;
    let server = McpServer::new(config);

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(e) => {
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("parse error: {e}") }
                });
                stdout.write_all(err_resp.to_string().as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
                continue;
            }
        };
        let resp = server.handle_request(req).await;
        stdout
            .write_all(serde_json::to_string(&resp)?.as_bytes())
            .await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }

    Ok(())
}
