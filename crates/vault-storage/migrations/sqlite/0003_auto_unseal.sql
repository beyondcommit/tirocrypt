ALTER TABLE seal_metadata ADD COLUMN auto_seal_ciphertext BLOB NULL;
ALTER TABLE seal_metadata ADD COLUMN auto_seal_key_id TEXT NULL;
ALTER TABLE seal_metadata ADD COLUMN auto_seal_mechanism TEXT NULL;
