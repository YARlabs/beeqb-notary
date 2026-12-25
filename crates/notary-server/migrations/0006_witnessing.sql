-- The newest checkpoint of every other notary that we cosigned or anchored. It must survive a
-- rebuild from the log: without it we could cosign two different histories.
CREATE TABLE IF NOT EXISTS seen_checkpoints (
    notary_id TEXT PRIMARY KEY,
    tree_size BIGINT NOT NULL,
    root_hash TEXT NOT NULL,
    seen_at TIMESTAMPTZ NOT NULL
);

-- Notaries that asked us to be their witness.
CREATE TABLE IF NOT EXISTS witness_logs (
    notary_id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    well_known_json JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'blocked')),
    created_at TIMESTAMPTZ NOT NULL
);
