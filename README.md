# beeqb notary

**beeqb notary** ([beeqb.com](https://beeqb.com)) is an independent, free, open-source cryptographic notarization service for humans, organizations, and AI agents (*Powered by [YAR.INK](https://yar.ink)*). It proves *who* agreed to *what* terms and *not later than when* — without storing plaintext contracts, without trusting the parties, and with offline-verifiable receipts.

> **Documentation:** [yar.ink/docs/notary](https://yar.ink/docs/notary/overview) · **Source:** [github.com/yarlabs/beeqb-notary](https://github.com/yarlabs/beeqb-notary)
>
> **What beeqb notary does not do:** It is not a payment processor, escrow bank, or arbitrator. It issues tamper-evident cryptographic proofs backed by an append-only RFC 9162 Merkle transparency log.

---

## Key Features

- **Zero Plaintext Exposure:** Only salted `terms_hash`, `evidence_root`, and `commitment_id` are notarized. Optional evidence bundles default to **`sealed`** mode using **ChaCha20-Poly1305 + HPKE (X25519)** envelope encryption where the human principal is always included as a recipient.
- **Append-Only Transparency Log (RFC 9162):** Every key registration, mandate, commitment, signature, and lifecycle event is appended to CRC32-framed binary log segments and an RFC 9162 Merkle tree with `inclusion_proof` and `consistency_proof`. The entire PostgreSQL 18 projection can be wiped and rebuilt from the log segments (`notary-server rebuild`); the server also does this by itself when the two disagree at start.
- **Escrowed evidence, 2 of 3:** the content key is split between three holders (both parties and an arbiter); any two open the bundle, one alone and the notary cannot.
- **Offline Verification:** Anyone with a `receipt.json`, `commitment.json`, and the notary's published keys (`/.well-known/notary`) can verify everything offline via `notary verify`, the browser console, or `verifyReceipt` / `verify_receipt` in the TypeScript, Python and Dart SDKs — zero network calls required. All of them must pass the same test vectors. The verifier never trusts the key named inside the receipt itself.
- **Terms Proofs:** `notary commit` saves the terms together with their random salt (`notary-terms-<id>.json`, mode `0600`). Without the salt nobody can later show that the terms match `terms_hash`, so keep this file with the agreement.
- **AI Agent Mandates & Human-in-the-Loop (`422 needs_human`):** Principals issue signed mandates with `scope`, `limits.max_amount`, `counterparties`, and `confirm.above`; the agent accepts it with its own signature. Limits apply to `meta.amount`, which every party signs. A commitment above `confirm.above`, or without `meta.amount`, stays `pending` with `422 needs_human` until the principal signs.
- **Local MCP Server (`notary-mcp`):** Keeps the agent's `Ed25519` private key strictly outside LLM context.
- **Phase 3 & 4 Ready:** S3-compatible (`AWS SigV4`) evidence storage, signing by Vault / OpenBao Transit or an HTTP KMS (`KmsHttpSigner`), key rotation, signed Webhooks + SSE, ASN.1 DER RFC 3161 TSA anchoring, `L0`–`L3` QES identity attestation, independent Witnesses, and Multi-Notary Federation.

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
│   ├── rust/             # Rust SDK
│   ├── typescript/       # Zero-dependency Node 24+ TypeScript SDK
│   ├── python/           # Python 3.10+ SDK
│   └── dart/             # Dart 3.3+ SDK
├── testdata/             # Vectors that every language must agree on
├── monitoring/           # Prometheus alert rules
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
| Domain Separation | `NOTARY-v1/<ctx>\0...` | `commit`, `event`, `mandate`, `mandate-accept`, `mandate-revoke`, `checkpoint`, `http`, `key-rotate`, `key-rotate-accept`, `key-revoke`, `witness`, `attest`, `federation` |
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
- **Web UI:** [http://127.0.0.1:8080/](http://127.0.0.1:8080/), the console at `/app` (English and Russian, light and dark)
- **Health / Readiness / Metrics:** `/healthz`, `/readyz`, `/metrics`
- **Discovery:** `/.well-known/notary`

An empty variable counts as unset; a value that cannot be used stops the start with an error.

| Variable | Default | Meaning |
|---|---|---|
| `NOTARY_ID`, `NOTARY_BIND_ADDR`, `NOTARY_DATABASE_URL` | | Name of the notary, address to listen on, PostgreSQL |
| `NOTARY_LOG_DIR`, `NOTARY_EVIDENCE_DIR` | `./data/…` | The log (the only original: **back it up**) and evidence files |
| `NOTARY_EVIDENCE_S3_URI`, `NOTARY_S3_ENDPOINT`, `AWS_*` | | Evidence in S3 instead of files |
| `NOTARY_SIGNING_KEY` | generated in the log directory | Signing key as a hex seed; it is not written to disk. `NOTARY_DEV_SIGNING_KEY` is the old name |
| `NOTARY_KEY_PASSPHRASE` | | Encrypts the generated key (`notary_keys.json`), also one that is already there |
| `NOTARY_KMS_ENDPOINT`, `_KEY_ID`, `_PUBKEY` | | Signing by an external KMS: all three or none |
| `NOTARY_KMS_KIND`, `NOTARY_KMS_TOKEN` | `proxy` | `vault` for the Transit engine of Vault or OpenBao; `NOTARY_KMS_KEY_ID` is then `name` or `mount/name` |
| `NOTARY_ADMIN_TOKEN` | | Enables the admin routes |
| `NOTARY_RATE_LIMIT_PER_MIN`, `NOTARY_IP_RATE_LIMIT_PER_MIN` | `600`, `3000` | Requests per minute from one key and from one address |
| `NOTARY_TRUST_PROXY` | `false` | `true` behind a reverse proxy: the client address then comes from `X-Forwarded-For` |
| `NOTARY_MAX_CLOCK_SKEW_SEC` | `120` | Allowed age of a signed request |
| `NOTARY_DEFAULT_STORAGE_MODE`, `NOTARY_CLEANUP_INTERVAL_SEC` | `sealed`, `300` | |
| `NOTARY_TSA_URL` | | RFC 3161 time-stamping authority |
| `NOTARY_WITNESS_URLS` | | Notaries that shall witness this one, comma-separated, such as `https://beeqb.com` |
| `NOTARY_WITNESS_POLICY` | `off` | Whether others may have this notary as a witness: `off`, `approval` or `open` |
| `NOTARY_WITNESS_INTERVAL_SEC`, `NOTARY_PUBLIC_URL` | `60`, `https://{NOTARY_ID}` | How often checkpoints go to the witnesses; where they reach this notary |
| `NOTARY_FEDERATION_SYNC_INTERVAL_SEC` | `0` (off) | Sync with peer notaries |
| `NOTARY_WEBHOOK_ALLOW_PRIVATE` | `false` | Development only: webhooks to private addresses |
| `RUST_LOG`, `NOTARY_LOG_FORMAT` | `info`, `text` | `json` writes one object per line |

Secrets can come from files: add `_FILE` to `NOTARY_SIGNING_KEY`, `NOTARY_KEY_PASSPHRASE`, `NOTARY_KMS_TOKEN`,
`NOTARY_ADMIN_TOKEN` or `NOTARY_DATABASE_URL`.

#### Operations
- One process per log directory: a second one refuses to start.
- `notary-server rebuild` recreates the tables from the log; `notary-server rotate-key` continues with a new signing key and keeps the old public keys published. Stop the server before either.
- `SIGTERM` finishes the open requests and closes the log. `/readyz` and `/metrics` report failing background work (TSA, webhooks, cleanup).

- Alert rules for Prometheus: [monitoring/alerts.yml](monitoring/alerts.yml).

#### Backup and restore
The log directory is the original of everything. The signing key, evidence and a few settings that only the database has (webhooks, witnesses, peers) cannot be computed from it.

```bash
notary-server backup /backup/notary       # next to the running server; run it often, only news is copied
notary-server verify-log /backup/notary   # checks every signature, the tree and all checkpoints, without a database
notary-server restore /backup/notary      # into an empty log directory and an empty database
```

- The copy holds the signing key as it is on disk: encrypted with `NOTARY_KEY_PASSPHRASE`, otherwise plain. `--without-key` leaves it out; keep it elsewhere then. A key from the environment or a KMS is never in the copy.
- Evidence in S3 is not copied: use the versioning and replication of the bucket.
- **An old copy is a last resort.** Receipts issued after it point to entries that no longer exist, and witnesses that saw the longer log report the notary as divergent and stop signing. That is what they are for. Copy often, prefer the original log directory whenever it still reads, and tell the operators of your witnesses if you had to go back.
- A torn last write (power loss) is cut off at start and kept as `.torn`. Any other damage stops the start: restore a copy.

#### Upgrading from 0.2.0
- **Before the upgrade** copy the log directory and the database. The first start adds a migration and rebuilds the tables, about 40,000 entries per second; the server listens after that. Going back to 0.2.0 means restoring that copy.
- **The signing key:** one given in the environment is no longer written to disk. If you relied on the file, keep the variable. A key file from 0.2.0 is read as before, and encrypted once `NOTARY_KEY_PASSPHRASE` is set.
- **`escrowed` evidence is really split now.** The old envelope gave every recipient the whole key; the server refuses it for new uploads (`400 invalid_envelope`), and old bundles still open. Update `notary-mcp` and the CLI together with the server.
- **Evidence roots of the Node `notary-mcp` before 0.3.0 left out the salt**, so public bundles were refused and predictable content could be guessed. New ones match the other implementations; `notary evidence open` still opens the old ones and says so.
- One checkpoint may now cover several entries that were written together, so not every tree size has its own.
- `POST /v1/commitments` answers as before; `GET /v1/commitments` is new. `/openapi.json` describes the whole API.
- `/app` loads its scripts from `/app/console.mjs`, `/app/crypto.mjs`, `/app/page.mjs` and `/app/verify.mjs`, and the landing page needs `/app/page.mjs`: a proxy that passes only chosen paths must pass these too.
- **Mandates need the agent's acceptance.** Those registered earlier have none and stop working until the agent accepts them: `notary mandates accept <id>`, the console, or `notary-mcp`, which does it by itself for its configured principal.
- **State the amount in `meta.amount`** (`{"currency", "value"}`). An amount next to the signature is no longer enough: nobody signs it. Without `meta.amount` a mandate with money limits asks the principal.
- **Rotating a party key** also needs `new_key_signature`, made with the new key. Rotated keys can sign nothing new, and keys acting under a mandate can neither rotate nor sign as `human`.
- `GET /v1/log/entries` is paged (`next`) and leaves out private fields (`redacted`; `leaf_hash` still allows checking the tree). The event stream of a private commitment needs a signed request.
- The verifiers now refuse a receipt with missing required signatures (`--allow-incomplete` shows it anyway) or with a log entry about something else.
- `notary keys register` has no `--level` and `--attested-by`: only an identity provider raises the level.
- `NOTARY_CHECKPOINT_INTERVAL_MS` had no effect and is gone.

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

# Let an agent act for you; the agent then accepts
cargo run --bin notary -- mandates create --help
cargo run --bin notary -- --key-file agent.json mandates accept sha256:...

# What you take part in, and one of them in detail
cargo run --bin notary -- list --status active
cargo run --bin notary -- show sha256:...

# Protect a key file with a passphrase from NOTARY_KEY_PASSPHRASE, _FILE or _COMMAND
cargo run --bin notary -- keys encrypt

# Escrowed evidence: a second holder releases their share to the one who opens it
cargo run --bin notary -- evidence release sha256:... --to ed25519:... --out share.json
cargo run --bin notary -- evidence open sha256:... --share share.json --out bundle.json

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
- `notary_sign_or_propose` — signs under the agent's mandate; returns `action_required: "needs_human"` when the principal has to sign. A mandate from the configured principal (or with the configured ID) is accepted on first use.
- `notary_list` — the commitments this key takes part in, newest first.
- `notary_status` / `notary_receipt` — signed commitment & receipt queries.
- `notary_chain` — amendment chain (`root` → `head` → `pending_amendments`).
- `notary_record_event` — records `fulfilled`, `disputed`, `settled`, `revoke`.
- `notary_verify` — cryptographic verification against the notary's published keys (passed as `well_known`, or fetched from `NOTARY_SERVER_URL`), with optional mandates, disclosure proof and `terms_proof`.

See [skills/notary/SKILL.md](skills/notary/SKILL.md) for the agent behavioral policy.

---

## Multi-Notary Federation & Witnesses

Each organization or operator runs its own independent `notary-server` instance. Servers do **not** share a database or trust each other's state implicitly.

### Another notary as your witness
One setting is enough on the side that wants a witness:
```bash
NOTARY_ID=notary.example.com          # the domain at which this server answers over HTTPS
NOTARY_WITNESS_URLS=https://beeqb.com
```
The server then asks the witness, puts it on its own allowlist, and sends every new checkpoint with a consistency proof. The witness reads `https://<NOTARY_ID>/.well-known/notary`, so nobody can enroll under a name that is not theirs, and cosigns only what continues the last checkpoint it saw.

The witness agrees by `NOTARY_WITNESS_POLICY`: `off` (default) refuses, `approval` waits for the administrator in `/app#admin`, `open` agrees at once. The administrator can refuse any notary at any time. Witnessing adds nothing to the log of the witness, so two notaries may witness each other. `GET /v1/witness/logs` lists whom a notary watches.

### Independent Witnesses (Allowlist + Quorum + C2SP)
1. **Register, edit, or revoke a witness (admin):** authorized witnesses are stored in the `witnesses` allowlist via `POST /v1/log/witnesses` (requires `X-Notary-Admin-Token`; upsert by `witness_id` updates `pubkey`/`endpoint_url` and re-activates), listed via `GET /v1/log/witnesses`, and revoked via `DELETE /v1/log/witnesses/{id}` (also manageable in the Web Console at `/app#admin`).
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
   Growth that consists only of a peer's own anchors is cosigned but not anchored; otherwise two notaries that sync with each other would write an entry about each other's last entry for ever. A peer whose log cannot be read (no `endpoint_url`) is anchored at most once an hour.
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
| `POST` | `/v1/keys/{id}/rotate`, `/revoke` | Signed | Rotate (signed by the old and the new key) or revoke a party key |
| `POST` | `/v1/identity/providers` | Admin + Signed | Register L1–L3 QES identity provider |
| `POST` | `/v1/keys/{id}/attest` | Signed (Provider) | Attest party key to L1/L2/L3 |
| `GET/POST` | `/v1/mandates` | Signed | List or register signed agent mandate |
| `POST` | `/v1/mandates/{id}/accept` | Signed (Agent) | Accept a mandate; it has no effect before that |
| `POST` | `/v1/mandates/{id}/revoke` | Signed (Principal) | Revoke agent mandate |
| `GET` | `/v1/approvals/pending` | Signed | Pending commitments awaiting principal approval |
| `GET` | `/openapi.json` | Public | OpenAPI 3.1 description of this API |
| `GET` | `/v1/commitments` | Signed | Commitments of the calling key: `status`, `before`, `limit`; `next` continues |
| `POST` | `/v1/commitments` | Signed | Create commitment (idempotent; `422 needs_human` on limit) |
| `POST` | `/v1/commitments/{id}/signatures` | Signed | Add party or principal confirmation signature (auto-marks `prev` as `amended` on activation) |
| `POST` | `/v1/commitments/{id}/events` | Signed | Record `fulfilled`, `disputed`, `settled`, `revoke`, `withdraw` |
| `GET` | `/v1/commitments/{id}`, `/receipt`, `/chain` | Signed (or Public) | Hybrid-visibility state, receipt, and amendment chain (`root → head`) |
| `GET` | `/v1/commitments/{id}/stream` | Signed (or Public) | Real-time SSE event stream |
| `GET/POST` | `/v1/commitments/{id}/webhooks` | Signed (Party) | Register or list Notary-signed webhooks |
| `POST` | `/v1/commitments/{id}/verify-disclosure` | Public | Verify selective disclosure Merkle proof |
| `PUT/GET` | `/v1/evidence/{id}` | Signed (or Public) | Upload or fetch `sealed`/`escrowed`/`public` evidence |
| `GET` | `/v1/log/checkpoint`, `/entries` | Public | Latest signed checkpoint and log entries (paged) |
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
# The Rust tests need PostgreSQL; each makes a database of its own and drops it
docker compose up -d --wait postgres

# Rust clippy + unit + PostgreSQL 18 integration + binary E2E tests
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# Node MCP server tests
npm --prefix mcp/notary-mcp test

# TypeScript SDK tests (Node 24+)
node --test sdk/typescript/test/sdk.test.mjs

# Python SDK tests
PYTHONPATH=sdk/python python3 -m unittest discover -s sdk/python/tests

# Dart SDK tests
(cd sdk/dart && dart pub get && dart test)

# The web console in a headless Chrome, against a running server (Node 22+)
# (NOTARY_TEST_ADMIN_TOKEN adds the test of the administration). Its cryptography and translations need no server.
NOTARY_TEST_SERVER_URL=http://127.0.0.1:8080 node --test crates/notary-server/tests/console.test.mjs
node --test crates/notary-server/tests/console_unit.test.mjs
```

With `NOTARY_TEST_SERVER_URL` set, the MCP, TypeScript and Python tests also run against that server.
`crates/notary-server/tests/external_tests.rs` says how to test with a real Vault / OpenBao and S3.
`NOTARY_FUZZ_ROUNDS=1000000` makes the fuzz test of the verifier run longer.
`NOTARY_TEST_DATABASE_URL` points the Rust tests at another PostgreSQL (default: port 5433).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
