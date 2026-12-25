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
- `NOTARY_KEY_PASSPHRASE`, or better `NOTARY_KEY_PASSPHRASE_FILE` or `NOTARY_KEY_PASSPHRASE_COMMAND`
  (for example a call to the system keychain) — a new key file is then encrypted. Encrypt an existing
  one with `notary keys encrypt`

Node 20 or later.

A mandate takes effect once the agent accepts it. `notary-mcp` does this on first use, but only for a
mandate of the configured principal or, when no principal is set, with the configured ID.

## Tools

`notary_prepare_commitment`, `notary_sign_or_propose`, `notary_list`, `notary_status`,
`notary_receipt`, `notary_chain`, `notary_record_event`, `notary_verify`.

With `storage_mode: "escrowed"` name exactly three `recipients`: any two of them open the evidence
together, one alone cannot.

## 0.3.0

- The salt is part of `evidence_root`, as in the other implementations. Earlier versions left it out:
  public evidence was refused, and equal terms gave equal roots.
- `escrowed` splits the key 2 of 3; the server no longer takes the old envelope.
- `notary_list`, encrypted key files, and the same verifier as in the web console and the SDKs.
