-- PostgreSQL is a projection of the log. `leaf_count` is how much of the log it reflects;
-- `version` is the projection code that wrote it: an older one is rebuilt from the log on start.
CREATE TABLE projection_state (
    id INT PRIMARY KEY CHECK (id = 1),
    version INT NOT NULL,
    leaf_count BIGINT NOT NULL
);
INSERT INTO projection_state (id, version, leaf_count)
VALUES (1, 0, COALESCE((SELECT MAX(tree_size) FROM checkpoints), 0));

-- A mandate has no effect until its agent accepted it.
ALTER TABLE mandates ADD COLUMN accepted_at TIMESTAMPTZ;
ALTER TABLE commitments ADD COLUMN activated_leaf_index BIGINT;

CREATE INDEX idx_commitments_evidence ON commitments(evidence_root) WHERE evidence_root IS NOT NULL;
CREATE INDEX idx_commitments_prev ON commitments(prev_id) WHERE prev_id IS NOT NULL;
CREATE INDEX idx_commitments_status ON commitments(status, created_at DESC);
CREATE INDEX idx_commitments_parties ON commitments USING GIN (parties_json jsonb_path_ops);
CREATE INDEX idx_keys_rotated_to ON keys(rotated_to) WHERE rotated_to IS NOT NULL;
CREATE INDEX idx_used_nonces_expires ON used_nonces(expires_at);
CREATE INDEX idx_idempotency_expires ON idempotency_keys(expires_at);
CREATE INDEX idx_webhooks_commitment ON webhooks(commitment_id);
CREATE INDEX idx_checkpoints_witnessed ON checkpoints(tree_size) WHERE witness_cosignatures_json <> '[]'::jsonb;
CREATE INDEX idx_checkpoints_anchored ON checkpoints(tree_size) WHERE anchors_json <> '[]'::jsonb;

-- Webhook outbox: filled in the same transaction as the change it reports.
CREATE TABLE webhook_deliveries (
    id BIGSERIAL PRIMARY KEY,
    webhook_id TEXT NOT NULL,
    url TEXT NOT NULL,
    payload_json JSONB NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ,
    failed_at TIMESTAMPTZ,
    last_error TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries(next_attempt_at)
    WHERE delivered_at IS NULL AND failed_at IS NULL;
