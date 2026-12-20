CREATE TABLE seal_metadata (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    seal_type TEXT NOT NULL,
    threshold SMALLINT NOT NULL CHECK (threshold >= 1 AND threshold <= 255),
    shares SMALLINT NOT NULL CHECK (shares >= 1 AND shares <= 255),
    canary_ciphertext BYTEA NOT NULL,
    canary_nonce BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE namespaces (
    id UUID PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ NULL
);

CREATE TABLE key_specs (
    id UUID PRIMARY KEY,
    namespace_id UUID NOT NULL REFERENCES namespaces(id),
    name TEXT NOT NULL,
    algorithm SMALLINT NOT NULL,
    algorithm_params JSONB NOT NULL,
    allowed_ops SMALLINT NOT NULL,
    current_version BIGINT NOT NULL,
    min_decryption_version BIGINT NOT NULL,
    require_aad BOOLEAN NOT NULL,
    max_payload_bytes BIGINT NOT NULL,
    auto_rotate BOOLEAN NOT NULL,
    rotation_interval_secs BIGINT NULL,
    next_rotation_at TIMESTAMPTZ NULL,
    state TEXT NOT NULL CHECK (state IN ('Active', 'DecryptOnly', 'Disabled', 'PendingDeletion')),
    delete_after TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (namespace_id, name),
    CHECK ((state = 'PendingDeletion') = (delete_after IS NOT NULL))
);

CREATE INDEX idx_key_specs_due_rotation
    ON key_specs (next_rotation_at)
    WHERE state = 'Active' AND auto_rotate = TRUE AND next_rotation_at IS NOT NULL;

CREATE INDEX idx_key_specs_due_purge
    ON key_specs (delete_after)
    WHERE state = 'PendingDeletion' AND delete_after IS NOT NULL;

CREATE TABLE key_versions (
    key_spec_id UUID NOT NULL REFERENCES key_specs(id),
    version BIGINT NOT NULL,
    wrapped_dek BYTEA NOT NULL,
    wrap_nonce BYTEA NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('Active', 'DecryptOnly', 'Destroyed')),
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (key_spec_id, version)
);

CREATE TABLE policies (
    id UUID PRIMARY KEY,
    namespace_id UUID NOT NULL REFERENCES namespaces(id),
    name TEXT NOT NULL,
    rules JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    UNIQUE (namespace_id, name)
);

CREATE TABLE policy_bindings (
    id UUID PRIMARY KEY,
    namespace_id UUID NOT NULL REFERENCES namespaces(id),
    policy_id UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
    subject_type TEXT NOT NULL CHECK (subject_type IN ('Principal', 'Role')),
    subject_id TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    UNIQUE (namespace_id, policy_id, subject_type, subject_id)
);

CREATE INDEX idx_policy_bindings_policy
    ON policy_bindings (policy_id);

CREATE INDEX idx_policy_bindings_ns_subject
    ON policy_bindings (namespace_id, subject_id);

CREATE TABLE service_tokens (
    id UUID PRIMARY KEY,
    namespace_id UUID NOT NULL REFERENCES namespaces(id),
    name TEXT NOT NULL,
    token_hash BYTEA NOT NULL UNIQUE CHECK (octet_length(token_hash) = 32),
    policy_ids JSONB NOT NULL,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_service_tokens_ns_created
    ON service_tokens (namespace_id, created_at DESC);

CREATE TABLE audit_events (
    event_id UUID PRIMARY KEY,
    node_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    timestamp TIMESTAMPTZ NOT NULL,
    request_id TEXT NOT NULL,
    namespace_id UUID NULL,
    principal_id TEXT NULL,
    auth_method TEXT NULL,
    action TEXT NOT NULL,
    resource_key_spec TEXT NULL,
    resource_key_version BIGINT NULL,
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
