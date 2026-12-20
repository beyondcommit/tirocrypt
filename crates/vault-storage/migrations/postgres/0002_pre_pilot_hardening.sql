ALTER TABLE seal_metadata ADD COLUMN generation BIGINT NOT NULL DEFAULT 1 CHECK (generation >= 1);
ALTER TABLE seal_metadata ADD COLUMN wrapped_rk BYTEA NULL;
ALTER TABLE seal_metadata ADD COLUMN wrapped_rk_nonce BYTEA NULL;
ALTER TABLE audit_events ADD COLUMN details_json JSONB NULL;
