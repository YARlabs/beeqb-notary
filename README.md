# beeqb notary

**beeqb notary** ([beeqb.com](https://beeqb.com)) is an independent, free, open-source cryptographic notarization service for humans, organizations, and AI agents (*Powered by [YAR.INK](https://yar.ink)*). It proves *who* agreed to *what* terms and *not later than when* — without storing plaintext contracts, without trusting the parties, and with offline-verifiable receipts.

> **Documentation:** [yar.ink/docs/notary](https://yar.ink/docs/notary/overview) · **Source:** [github.com/yarlabs/beeqb-notary](https://github.com/yarlabs/beeqb-notary)
>
> **What beeqb notary does not do:** It is not a payment processor, escrow bank, or arbitrator. It issues tamper-evident cryptographic proofs backed by an append-only RFC 9162 Merkle transparency log.

---

## Key Features

- **Zero Plaintext Exposure:** Only salted `terms_hash`, `evidence_root`, and `commitment_id` are notarized. Optional evidence bundles default to **`sealed`** mode using **ChaCha20-Poly1305 + HPKE (X25519)** envelope encryption where the human principal is always included as a recipient.
- **Append-Only Transparency Log (RFC 9162):** Every key registration, mandate, commitment, signature, and lifecycle event is appended to CRC32-framed binary log segments and an RFC 9162 Merkle tree with `inclusion_proof` and `consistency_proof`. The entire PostgreSQL 18 projection can be wiped and rebuilt from scratch from the log segments (`rebuild_db_from_log`).
- **Offline Verification:** Anyone with a `receipt.json`, `commitment.json`, and the notary's published keys (`/.well-known/notary`) can verify everything offline via `notary verify` or the browser console — zero network calls required. The verifier never trusts the key named inside the receipt itself.
- **Terms Proofs:** `notary commit` saves the terms together with their random salt (`notary-terms-<id>.json`, mode `0600`). Without the salt nobody can later show that the terms match `terms_hash`, so keep this file with the agreement.
- **AI Agent Mandates & Human-in-the-Loop (`422 needs_human`):** Principals issue signed mandates with `scope`, `limits.max_amount`, `counterparties`, and `confirm.above`. Exceeding `confirm.above` parks the commitment in `pending` and returns `422 needs_human` for principal approval.
- **Local MCP Server (`notary-mcp`):** Keeps the agent's `Ed25519` private key strictly outside LLM context.
- **Phase 3 & 4 Ready:** S3-compatible (`AWS SigV4`) evidence storage, HTTP KMS/HSM signer (`KmsHttpSigner`), signed Webhooks + SSE, ASN.1 DER RFC 3161 TSA anchoring, `L0`–`L3` QES identity attestation, independent Witnesses, and Multi-Notary Federation.

---

## Architecture

```text
Clients (Humans, Web UI, CLI, AI Agents via notary-mcp, SDKs)
        │  HTTPS + Ed25519 Signed Requests (X-Notary-Key / Signature / Timestamp / Nonce)
        ▼
┌──────────────────────────────────────────────────────────────────────┐
│  notary-server (REST API, Rate Limiter, Policy & Mandate Engine)     │
├──────────────────────────────────────────────────────────────────────┤
│  Single-Writer Sequencer (mpsc actor)                                │
│   ├── Append-Only Binary Merkle Log Segments (fsync + CRC32)         │
│   └── PostgreSQL 18 Projection (keys, mandates, commitments, events) │
├──────────────────────────────────────────────────────────────────────┤
│  Signer (LocalDevSigner / KmsHttpSigner) & EvidenceStore (Local/S3)  │
└──────────────────────────────────────────────────────────────────────┘
        ├── Asynchronous RFC 3161 TSA Anchoring Worker
        ├── Signed Webhook Delivery Worker & SSE Stream
        └── Independent Witnesses & Federated Peer Notaries
```

### Repository Layout

```text
Notary/
├── crates/
│   ├── notary-core/      # RFC 8785 JCS, Ed25519 domain separation, RFC 9162 Merkle, HPKE, Shamir 2-of-3, verify()
│   ├── notary-server/    # REST API, Sequencer, Postgres 18 migrations, S3/Local store, KMS, TSA, Web UI
│   ├── notary-cli/       # `notary` CLI (keys, mandates, commit, sign, event, offline verify)
│   └── notary-mcp/       # Local stdio JSON-RPC 2.0 MCP server for AI agents
├── skills/notary/        # SKILL.md behavioral guide for AI agents
├── sdk/
│   ├── typescript/       # Zero-dependency Node 24+ TypeScript SDK
│   ├── python/           # Python 3.10+ SDK
│   └── dart/             # Dart 3.3+ SDK
├── docs/SPEC.ru.md       # Original Russian design specification
├── Dockerfile
└── docker-compose.yml
```

---

## Cryptographic Model

| Primitive | Standard / Format | Purpose |
|---|---|---|
| Canonical JSON | RFC 8785 (JCS) | Deterministic `commitment_id`, `mandate_id`, `terms_hash`, Merkle leaves |
| Content Addressing | `sha256:<hex>` | `commitment_id = SHA-256(JCS(commitment_without_sigs))`, `terms_hash = SHA-256(salt \|\| JCS(terms))` |
| Party & Notary Keys | `ed25519:<base64url>` | Signing keys strictly separated from `x25519:<base64url>` encryption keys |
| Domain Separation | `NOTARY-v1/<ctx>\0...` | `commit`, `event`, `mandate`, `checkpoint`, `http`, `key-rotate`, `key-revoke`, `mandate-revoke`, `witness`, `attest`, `federation` |
| Transparency Log | RFC 9162 | `0x00` leaf prefix, `0x01` interior node prefix, inclusion & consistency proofs |
| Envelope Encryption | ChaCha20-Poly1305 + HPKE (`X25519`) | `sealed` / `escrowed` evidence bundles; 2-of-3 GF(256) Shamir secret sharing |

---

## Quickstart

### Prerequisites
- **Source:** `git clone https://github.com/yarlabs/beeqb-notary && cd beeqb-notary`
- **Rust `nightly`** (Edition 2024, pinned by `rust-toolchain.toml`)
- **Docker** (for PostgreSQL 18)

### 1. Start PostgreSQL 18
```bash
docker compose up -d --wait
```

### 2. Configure & Run `notary-server`
```bash
cp .env.example .env            # edit as needed; the server reads the environment, not the file
set -a; source .env; set +a
cargo run --bin notary-server
```
- **Web UI Console:** [http://127.0.0.1:8080/](http://127.0.0.1:8080/)
- **Health / Readiness / Metrics:** `/healthz`, `/readyz`, `/metrics`
- **Discovery:** `/.well-known/notary`

### 3. Run Full Stack in Docker
```bash
docker compose --profile server up --build -d
```

### 4. Use the CLI (`notary`)
```bash
# Generate Ed25519 + X25519 keypair locally (~/.notary/keys/default.json, mode 0600)
cargo run --bin notary -- keys generate

# Register public key on the server
cargo run --bin notary -- keys register

# Notarize terms (saves notary-terms-<id>.json with the salt — keep it)
cargo run --bin notary -- commit --kind bilateral --terms terms.json --parties parties.json \
  --storage-mode self --out-commitment commitment.json --out-receipt receipt.json

# Verify a receipt 100% offline against the notary's published keys
curl -s http://127.0.0.1:8080/.well-known/notary > well_known.json
cargo run --bin notary -- verify receipt.json --commitment commitment.json \
  --notary-keys well_known.json --terms-proof notary-terms-<id>.json
```

---

## AI Agent Integration (`notary-mcp`)

Run `notary-mcp` over stdio as a local MCP server so the agent's private key never enters the LLM context:

```bash
NOTARY_MCP_KEY_FILE=~/.notary/keys/agent.json \
NOTARY_SERVER_URL=http://127.0.0.1:8080 \
NOTARY_PRINCIPAL_KEY_ID="ed25519:..." \
NOTARY_PRINCIPAL_ENC_PUBKEY="x25519:..." \
NOTARY_MANDATE_ID="sha256:..." \
cargo run --bin notary-mcp
```

Exposed MCP tools:
- `notary_prepare_commitment` — canonicalizes terms, builds `evidence_root`, seals via HPKE (always including the principal), uploads to `/v1/evidence/{id}` before signing, and returns `terms_proof` (the salt) for the principal to keep.
- `notary_sign_or_propose` — signs under the agent's mandate; returns `action_required: "needs_human"` on `422`.
- `notary_status` / `notary_receipt` — signed commitment & receipt queries.
- `notary_chain` — amendment chain (`root` → `head` → `pending_amendments`).
- `notary_record_event` — records `fulfilled`, `disputed`, `settled`, `revoke`.
- `notary_verify` — cryptographic verification against the notary's published keys (passed as `well_known`, or fetched from `NOTARY_SERVER_URL`), with optional mandates, disclosure proof and `terms_proof`.

See [skills/notary/SKILL.md](skills/notary/SKILL.md) for the agent behavioral policy.

---

## Multi-Notary Federation & Witnesses

Each organization or operator runs its own independent `notary-server` instance. Servers do **not** share a database or trust each other's state implicitly.

### Independent Witnesses (Allowlist + Quorum + C2SP)
1. **Register, edit, or revoke a witness (admin):** authorized witnesses are stored in the `witnesses` allowlist via `POST /v1/log/witnesses` (requires `X-Notary-Admin-Token`; upsert by `witness_id` updates `pubkey`/`endpoint_url` and re-activates), listed via `GET /v1/log/witnesses`, and revoked via `DELETE /v1/log/witnesses/{id}` (also manageable in the Web Console at `/app#log`).
2. **Run an external witness (`notary witness run`):**
   ```bash
   notary --key-file ~/.notary/witness.key keys generate
   # Register pubkey on the target notary (admin)
   notary --server https://beeqb.com witness register \
     --witness-id witness-1 --pubkey ed25519:... --admin-token "$NOTARY_ADMIN_TOKEN"
   # Poll checkpoints, verify pinned keys & RFC 9162 consistency proofs, push timestamp-bound + C2SP cosignatures
   notary --server https://beeqb.com --key-file ~/.notary/witness.key witness run \
     --witness-id witness-1 --state-file ~/.notary/witness-state.json --interval-sec 60
   ```
   A custom external service can follow the same protocol: pin `/.well-known/notary`, poll `GET /v1/log/checkpoint`, verify `GET /v1/log/proof/consistency?from=<last>&to=<new>`, sign `NOTARY-v1/witness\0<JCS(CheckpointPayload)>\0<timestamp_rfc3339>`, and POST to `POST /v1/log/witness` (optional `c2sp_signature` supported).
3. **C2SP `tlog-checkpoint` / `signed-note` endpoint:** `GET /v1/log/checkpoint.txt` serves the latest checkpoint in standard C2SP signed-note format (`X-Notary-C2sp-Vkey` response header carries the verifier key) together with any attached `cosignature/v1` witness signatures, ready for external public witness networks such as Omniwitness.
4. **Offline quorum verification:**
   ```bash
   curl -s https://beeqb.com/v1/log/witnesses > witnesses.json
   notary verify receipt.json --commitment commitment.json \
     --notary-keys notary-keys.json --witnesses witnesses.json --min-witnesses 1
   ```
   Witness signatures are bound to `timestamp` (`NOTARY-v1/witness\0<jcs>\0<rfc3339_micros>`), and `POST /v1/log/witness` rejects unregistered/revoked witnesses (`403`), key mismatches (`403`), stale timestamps (`401`), and tampered timestamps (`401`).

### Multi-Notary Federation & Active Sync
1. A peer's `/.well-known/notary` document is registered via `POST /v1/federation/peers` (protected by `X-Notary-Admin-Token`).
2. Cross-notary checkpoint anchoring (`POST /v1/federation/cosign`) strictly rejects rollbacks (`tree_size < last_size`, `409`), equivocation at the same size (`409`), and advancing `tree_size` without an RFC 9162 `consistency_proof` (`400 consistency_proof_required`). Valid checkpoints are cosigned (`NOTARY-v1/federation\0`) and recorded in the local Merkle log.
3. Setting `NOTARY_FEDERATION_SYNC_INTERVAL_SEC` (e.g., `60`) enables the background sync worker that polls registered peers with `endpoint_url`, verifies consistency proofs, anchors checkpoints locally, and pushes timestamp-bound witness cosignatures back to each peer's `/v1/log/witness`.
4. Mutual receipt verification (`POST /v1/federation/verify-receipt`) validates both the issuing notary's receipt/inclusion proof and any peer cosignatures.

---

## REST API Overview

| Method | Path | Auth | Description |
|---|---|---|---|
| `GET` | `/` | Public | **beeqb notary** Landing Page |
| `GET` | `/app` (`/ui` → `/app`) | Public | Standalone WebCrypto Console |
| `GET` | `/healthz`, `/readyz`, `/metrics` | Public | Liveness, DB readiness, Prometheus metrics |
| `GET` | `/.well-known/notary` | Public | Notary ID, active/archived public keys, limits |
| `POST` | `/v1/keys` | Signed | Register Ed25519 + X25519 public keys |
| `POST` | `/v1/keys/{id}/rotate`, `/revoke` | Signed | Rotate or revoke a party key |
| `POST` | `/v1/identity/providers` | Admin + Signed | Register L1–L3 QES identity provider |
| `POST` | `/v1/keys/{id}/attest` | Signed (Provider) | Attest party key to L1/L2/L3 |
| `GET/POST` | `/v1/mandates` | Signed | List or register signed agent mandate |
| `POST` | `/v1/mandates/{id}/revoke` | Signed (Principal) | Revoke agent mandate |
| `GET` | `/v1/approvals/pending` | Signed | Pending commitments awaiting principal approval |
| `POST` | `/v1/commitments` | Signed | Create commitment (idempotent; `422 needs_human` on limit) |
| `POST` | `/v1/commitments/{id}/signatures` | Signed | Add party or principal confirmation signature (auto-marks `prev` as `amended` on activation) |
| `POST` | `/v1/commitments/{id}/events` | Signed | Record `fulfilled`, `disputed`, `settled`, `revoke`, `withdraw` |
| `GET` | `/v1/commitments/{id}`, `/receipt`, `/chain` | Signed (or Public) | Hybrid-visibility state, receipt, and amendment chain (`root → head`) |
| `GET` | `/v1/commitments/{id}/stream` | Public | Real-time SSE event stream |
| `GET/POST` | `/v1/commitments/{id}/webhooks` | Signed (Party) | Register or list Notary-signed webhooks |
| `POST` | `/v1/commitments/{id}/verify-disclosure` | Public | Verify selective disclosure Merkle proof |
| `PUT/GET` | `/v1/evidence/{id}` | Signed (or Public) | Upload or fetch `sealed`/`escrowed`/`public` evidence |
| `GET` | `/v1/log/checkpoint`, `/entries` | Public | Latest signed checkpoint and log entries |
| `GET` | `/v1/log/checkpoint.txt` | Public | Latest checkpoint as C2SP `signed-note` (`tlog-checkpoint` + `cosignature/v1`) |
| `GET` | `/v1/log/proof/inclusion`, `/consistency` | Public | RFC 9162 inclusion and consistency proofs |
| `GET/POST` | `/v1/log/witnesses` | Admin (POST) | List or register authorized witnesses in allowlist |
| `DELETE` | `/v1/log/witnesses/{id}` | Admin | Revoke an authorized witness |
| `POST` | `/v1/log/witness` | Allowlisted Witness (Signed) | Attach timestamp-bound (+ optional C2SP) witness cosignature |
| `GET/POST` | `/v1/federation/peers` | Admin (POST) | List or register federated peer notaries |
| `POST` | `/v1/federation/cosign`, `/verify-receipt` | Public (Signed payloads) | Cross-notary checkpoint cosigning and mutual verification |

---

## Testing

```bash
# Rust clippy + unit + PostgreSQL 18 integration + binary E2E tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# TypeScript SDK tests (Node 24+)
node --test sdk/typescript/test/sdk.test.mjs

# Python SDK tests
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
