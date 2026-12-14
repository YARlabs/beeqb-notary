CREATE TABLE IF NOT EXISTS identity_providers (
    provider_id TEXT PRIMARY KEY,
    pubkey TEXT NOT NULL,
    max_level TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS federation_peers (
    notary_id TEXT PRIMARY KEY,
    endpoint_url TEXT,
    well_known_json JSONB NOT NULL,
    last_tree_size BIGINT NOT NULL DEFAULT 0,
    last_root_hash TEXT,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS federation_cosignatures (
    peer_notary_id TEXT NOT NULL,
    tree_size BIGINT NOT NULL,
    root_hash TEXT NOT NULL,
    cosignature TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (peer_notary_id, tree_size)
);
