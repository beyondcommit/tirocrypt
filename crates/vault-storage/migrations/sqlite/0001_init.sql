CREATE TABLE seal_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seal_type TEXT NOT NULL,
    threshold INTEGER NOT NULL CHECK (threshold >= 1 AND threshold <= 255),
    shares INTEGER NOT NULL CHECK (shares >= 1 AND shares <= 255),
    canary_ciphertext BLOB NOT NULL,
    canary_nonce BLOB NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE namespaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    deleted_at TEXT NULL
);

CREATE TABLE key_specs (
    id TEXT PRIMARY KEY,
    namespace_id TEXT NOT NULL REFERENCES namespaces(id),
    name TEXT NOT NULL,
    algorithm INTEGER NOT NULL,
    algorithm_params TEXT NOT NULL,
    allowed_ops INTEGER NOT NULL,
    current_version INTEGER NOT NULL,
    min_decryption_version INTEGER NOT NULL,
    require_aad INTEGER NOT NULL CHECK (require_aad IN (0, 1)),
    max_payload_bytes INTEGER NOT NULL,
    auto_rotate INTEGER NOT NULL CHECK (auto_rotate IN (0, 1)),
    rotation_interval_secs INTEGER NULL,
    next_rotation_at TEXT NULL,
    state TEXT NOT NULL CHECK (state IN ('Active', 'DecryptOnly', 'Disabled', 'PendingDeletion')),
    delete_after TEXT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (namespace_id, name),
    CHECK ((state = 'PendingDeletion') = (delete_after IS NOT NULL))
);

CREATE INDEX idx_key_specs_due_rotation
    ON key_specs (next_rotation_at)
    WHERE state = 'Active' AND auto_rotate = 1 AND next_rotation_at IS NOT NULL;

CREATE INDEX idx_key_specs_due_purge
    ON key_specs (delete_after)
    WHERE state = 'PendingDeletion' AND delete_after IS NOT NULL;

CREATE TABLE key_versions (
    key_spec_id TEXT NOT NULL REFERENCES key_specs(id),
    version INTEGER NOT NULL,
    wrapped_dek BLOB NOT NULL,
    wrap_nonce BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('Active', 'DecryptOnly', 'Destroyed')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (key_spec_id, version)
);

CREATE TABLE policies (
    id TEXT PRIMARY KEY,
    namespace_id TEXT NOT NULL REFERENCES namespaces(id),
    name TEXT NOT NULL,
    rules TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE (namespace_id, name)
);

CREATE TABLE policy_bindings (
    id TEXT PRIMARY KEY,
    namespace_id TEXT NOT NULL REFERENCES namespaces(id),
    policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('Principal', 'Role')),
    subject_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE (namespace_id, policy_id, subject_type, subject_id)
);

CREATE INDEX idx_policy_bindings_policy
    ON policy_bindings (policy_id);

CREATE INDEX idx_policy_bindings_ns_subject
    ON policy_bindings (namespace_id, subject_id);

CREATE TABLE service_tokens (
    id TEXT PRIMARY KEY,
    namespace_id TEXT NOT NULL REFERENCES namespaces(id),
    name TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    policy_ids TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT NULL
);

CREATE INDEX idx_service_tokens_ns_created
    ON service_tokens (namespace_id, created_at DESC);

CREATE TABLE audit_events (
    event_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    request_id TEXT NOT NULL,
    namespace_id TEXT NULL,
    principal_id TEXT NULL,
    auth_method TEXT NULL,
    action TEXT NOT NULL,
    resource_key_spec TEXT NULL,
    resource_key_version INTEGER NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('Success', 'Denied', 'Error')),
    error_code TEXT NULL,
    aad_sha256 TEXT NULL,
    client_addr TEXT NULL,
    chain_status TEXT NOT NULL CHECK (chain_status IN ('Signed', 'UnsealedPending')),
    prev_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL,
    signature TEXT NULL,
    UNIQUE (node_id, boot_id, seq)
);

CREATE INDEX idx_audit_events_ns_ts
    ON audit_events (namespace_id, timestamp DESC);

CREATE INDEX idx_audit_events_node_seq
    ON audit_events (node_id, seq DESC);
