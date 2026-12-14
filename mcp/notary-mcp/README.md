# notary-mcp

Zero-dependency **Model Context Protocol (MCP)** server for [**beeqb notary**](https://beeqb.com).

## Quick Install (`npx`)

Add to your MCP client config (Claude Desktop, Cursor, Antigravity, `.mcp.json`, etc.):

```json
{
  "mcpServers": {
    "beeqb-notary": {
      "command": "npx",
      "args": ["-y", "notary-mcp"],
      "env": {
        "NOTARY_SERVER_URL": "https://beeqb.com"
      }
    }
  }
}
```

On first use, `notary-mcp` automatically generates an Ed25519 + X25519 keypair at `~/.notary/agent.key` (`0600`) and registers it on `NOTARY_SERVER_URL`. Private keys stay local and are never exposed to the LLM.

## Optional Environment Variables

- `NOTARY_SERVER_URL` — Notary endpoint (default: `https://beeqb.com`)
- `NOTARY_MCP_KEY_FILE` — Key file path (default: `~/.notary/agent.key`)
- `NOTARY_PRINCIPAL_KEY_ID` — Principal `ed25519:...` key ID
- `NOTARY_PRINCIPAL_ENC_PUBKEY` — Principal `x25519:...` key (always included in `sealed` HPKE recipients)
- `NOTARY_MANDATE_ID` — Delegated mandate ID
