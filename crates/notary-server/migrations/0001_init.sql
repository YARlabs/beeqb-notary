CREATE TABLE IF NOT EXISTS keys (
    key_id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    enc_pubkey TEXT,
    identity_level TEXT NOT NULL DEFAULT 'L0',
    attested_by TEXT,
    rotated_to TEXT,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS mandates (
    mandate_id TEXT PRIMARY KEY,
    principal_key_id TEXT NOT NULL,
    agent_key_id TEXT NOT NULL,
    scope_json JSONB NOT NULL,
    limits_json JSONB NOT NULL,
    confirm_above JSONB,
    valid_from TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    signature TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mandates_agent ON mandates(agent_key_id);
CREATE INDEX IF NOT EXISTS idx_mandates_principal ON mandates(principal_key_id);

CREATE TABLE IF NOT EXISTS commitments (
    commitment_id TEXT PRIMARY KEY,
    version INT NOT NULL DEFAULT 1,
    kind TEXT NOT NULL,
    terms_hash TEXT NOT NULL,
    evidence_root TEXT,
    storage_mode TEXT NOT NULL DEFAULT 'sealed',
    parties_json JSONB NOT NULL,
    quorum INT,
    prev_id TEXT,
    valid_until TIMESTAMPTZ,
    status TEXT NOT NULL,
    meta_json JSONB,
    payload_json JSONB NOT NULL,
    created_leaf_index BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS signatures (
    id TEXT PRIMARY KEY,
    commitment_id TEXT NOT NULL REFERENCES commitments(commitment_id) ON DELETE CASCADE,
    party_key_id TEXT NOT NULL,
    signed_by_role TEXT NOT NULL,
    mandate_id TEXT,
    principal_key_id TEXT,
    signature TEXT NOT NULL,
    leaf_index BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE(commitment_id, party_key_id)
);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    commitment_id TEXT NOT NULL REFERENCES commitments(commitment_id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    actor_key_id TEXT NOT NULL,
    payload_hash TEXT,
    signature TEXT NOT NULL,
    leaf_index BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_commitment ON events(commitment_id);

CREATE TABLE IF NOT EXISTS evidence_blobs (
    evidence_root TEXT PRIMARY KEY,
    storage_mode TEXT NOT NULL,
    ciphertext_uri TEXT NOT NULL,
    wrapped_ceks_json JSONB NOT NULL,
    size_bytes BIGINT NOT NULL,
    uploader_key_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS checkpoints (
    tree_size BIGINT PRIMARY KEY,
    notary_id TEXT NOT NULL,
    root_hash TEXT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    notary_key_id TEXT NOT NULL,
    signature TEXT NOT NULL,
    witness_cosignatures_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    anchors_json JSONB NOT NULL DEFAULT '[]'::jsonb
);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    key TEXT PRIMARY KEY,
    request_hash TEXT NOT NULL,
    status_code INT NOT NULL,
    response_json JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS used_nonces (
    key_id TEXT NOT NULL,
    nonce TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (key_id, nonce)
);

CREATE TABLE IF NOT EXISTS notary_keys (
    notary_key_id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    active BOOLEAN NOT NULL,
    valid_from TIMESTAMPTZ NOT NULL,
    rotated_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    commitment_id TEXT NOT NULL,
    url TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);
