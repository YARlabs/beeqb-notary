-- What the agents of a principal signed, for GET /v1/commitments.
CREATE INDEX idx_signatures_principal ON signatures(principal_key_id) WHERE principal_key_id IS NOT NULL;
