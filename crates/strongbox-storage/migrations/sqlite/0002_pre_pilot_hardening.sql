ALTER TABLE seal_metadata ADD COLUMN generation INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1);
ALTER TABLE seal_metadata ADD COLUMN wrapped_rk BLOB NULL;
ALTER TABLE seal_metadata ADD COLUMN wrapped_rk_nonce BLOB NULL;
ALTER TABLE audit_events ADD COLUMN details_json TEXT NULL;
