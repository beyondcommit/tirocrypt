use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::{json, Value};
use vault_audit::verify::verify_jsonl_file;
use vault_core::{Action, CipherAlgorithm, Effect, KeyState, PolicyRule, SubjectType};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::client::VaultClient;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AlgorithmArg {
    #[value(name = "hkdf-aes256-gcm")]
    HkdfAes256Gcm,
    #[value(name = "aes256-gcm-siv")]
    Aes256GcmSiv,
    #[value(name = "xchacha20-poly1305")]
    XChaCha20Poly1305,
    #[value(name = "ff1")]
    FpeFf1,
}

impl From<AlgorithmArg> for CipherAlgorithm {
    fn from(value: AlgorithmArg) -> Self {
        match value {
            AlgorithmArg::HkdfAes256Gcm => CipherAlgorithm::HkdfAes256Gcm,
            AlgorithmArg::Aes256GcmSiv => CipherAlgorithm::Aes256GcmSiv,
            AlgorithmArg::FpeFf1 => CipherAlgorithm::FpeFf1,
            AlgorithmArg::XChaCha20Poly1305 => CipherAlgorithm::XChaCha20Poly1305,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum KeyStateArg {
    Active,
    #[value(name = "decrypt-only")]
    DecryptOnly,
    Disabled,
}

impl From<KeyStateArg> for KeyState {
    fn from(value: KeyStateArg) -> Self {
        match value {
            KeyStateArg::Active => KeyState::Active,
            KeyStateArg::DecryptOnly => KeyState::DecryptOnly,
            KeyStateArg::Disabled => KeyState::Disabled,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SubjectTypeArg {
    Principal,
    Role,
}

impl From<SubjectTypeArg> for SubjectType {
    fn from(value: SubjectTypeArg) -> Self {
        match value {
            SubjectTypeArg::Principal => SubjectType::Principal,
            SubjectTypeArg::Role => SubjectType::Role,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EffectArg {
    Allow,
    Deny,
}

impl From<EffectArg> for Effect {
    fn from(value: EffectArg) -> Self {
        match value {
            EffectArg::Allow => Effect::Allow,
            EffectArg::Deny => Effect::Deny,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialize an uninitialized vault cluster.
    Init(InitArgs),
    /// Submit a Shamir unseal share (reads from stdin when '-' or --stdin is used).
    Unseal(UnsealArgs),
    /// Manage Shamir key-share rekey operations.
    Rekey {
        #[command(subcommand)]
        cmd: RekeyCommand,
    },
    /// Immediately seal the vault node, or manage seal migration.
    Seal(SealArgs),
    /// Show node health and seal status.
    Status,
    /// Fetch the node's current Ed25519 audit public key.
    AuditPubkey,
    /// Manage tenant namespaces.
    Ns {
        #[command(subcommand)]
        cmd: NsCommand,
    },
    /// Manage cryptographic key specifications.
    Key {
        #[command(subcommand)]
        cmd: KeyCommand,
    },
    /// Manage RBAC policies and bindings.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCommand,
    },
    /// Manage scoped service tokens.
    Token {
        #[command(subcommand)]
        cmd: TokenCommand,
    },
    /// Encrypt plaintext using a key spec.
    Encrypt(EncryptArgs),
    /// Decrypt ciphertext using a key spec.
    Decrypt(DecryptArgs),
    /// Rewrap ciphertext to the current key version.
    Rewrap(RewrapArgs),
    /// Transform structured files (G6 connector sequence, JSON first).
    Transform {
        #[command(subcommand)]
        cmd: TransformCommand,
    },
    /// Generate or decrypt envelope data keys.
    Datakey {
        #[command(subcommand)]
        cmd: DatakeyCommand,
    },
    /// Query online audit logs or verify an offline JSONL audit file.
    Audit {
        #[command(subcommand)]
        cmd: AuditCommand,
    },
    /// Local data discovery (DISC-002): inventory sensitive fields in
    /// local data stores. Runs fully offline; no server is contacted.
    Discovery {
        #[command(subcommand)]
        cmd: DiscoveryCommand,
    },
}

#[derive(Debug, Args)]
pub struct InitArgs {
    #[arg(long, default_value_t = 3)]
    pub threshold: u8,
    #[arg(long, default_value_t = 5)]
    pub shares: u8,
}

#[derive(Debug, Args)]
pub struct UnsealArgs {
    /// Base64-encoded Shamir share, or '-' to read from stdin.
    #[arg(conflicts_with = "auto")]
    pub share: Option<String>,
    /// Read base64-encoded Shamir share from stdin.
    #[arg(long, conflicts_with = "auto")]
    pub stdin: bool,
    /// Retry automatic unseal using the configured external seal wrapper.
    #[arg(long)]
    pub auto: bool,
}

#[derive(Debug, Args)]
pub struct SealArgs {
    #[command(subcommand)]
    pub cmd: Option<SealCommand>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SealTargetArg {
    Auto,
    Shamir,
}

impl SealTargetArg {
    fn as_str(self) -> &'static str {
        match self {
            SealTargetArg::Auto => "auto",
            SealTargetArg::Shamir => "shamir",
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SealCommand {
    /// Migrate persisted seal metadata between Shamir and configured auto-seal.
    Migrate {
        /// Target seal mode ("auto" or "shamir").
        #[arg(long, value_enum)]
        target: SealTargetArg,
        /// Base64-encoded current Shamir share (repeatable).
        #[arg(long = "share", conflicts_with = "stdin")]
        shares: Vec<String>,
        /// Read base64-encoded current Shamir shares from stdin (one per line).
        #[arg(long)]
        stdin: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum RekeyCommand {
    /// Start a quorum-authorized Shamir rekey operation.
    Init {
        #[arg(long)]
        new_shares: u8,
        #[arg(long)]
        new_threshold: u8,
    },
    /// Submit an existing Shamir share toward an active rekey operation.
    Update {
        #[arg(long)]
        nonce: String,
        /// Base64-encoded Shamir share, or '-' to read from stdin.
        share: Option<String>,
        /// Read base64-encoded Shamir share from stdin.
        #[arg(long)]
        stdin: bool,
    },
    /// Cancel an in-progress rekey operation.
    Cancel,
    /// Check current rekey status.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum NsCommand {
    /// Create a namespace.
    Create { name: String },
    /// List all namespaces.
    List {
        #[arg(long)]
        offset: Option<u64>,
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Get namespace details.
    Get { name: String },
}

#[derive(Debug, Subcommand)]
pub enum TransformCommand {
    /// Encrypt (default) or decrypt (--decrypt) selected string
    /// fields across every record of a JSON file. `--selector` is
    /// repeatable for a coordinated multi-field pass. The document is
    /// a record object or an array of record objects; each selector
    /// is a dotted field path relative to each record. Every field of
    /// every record is validated before any transform call, and
    /// output is written atomically (temp file + rename) only on
    /// full success, so a failed pass leaves no partial output.
    Json(TransformJsonArgs),
    /// Encrypt (default) or decrypt (--decrypt) named columns
    /// across every row of a CSV file (RFC 4180 subset: quoted fields
    /// with doubled-quote escapes and embedded newlines). `--column`
    /// is repeatable for a coordinated multi-column pass. Header is
    /// required; each column must appear exactly once. Output quoting
    /// is normalized. Same bounds and atomic output as `json`.
    Csv(TransformCsvArgs),
}

#[derive(Debug, Args)]
pub struct TransformCsvArgs {
    /// Key specification name used for every row.
    #[arg(long)]
    pub key: String,
    /// Header name of the column to transform. Repeatable: several
    /// columns are transformed together in one coordinated pass.
    #[arg(long, required = true)]
    pub column: Vec<String>,
    /// Fail before any transform call when a selected column's input
    /// values are not unique across rows. The check is on the values
    /// read from the input file, so under `--decrypt` two distinct
    /// ciphertexts for one plaintext are not duplicates. Empty cells
    /// count as values: two blank cells in a selected column are a
    /// duplicate.
    #[arg(long)]
    pub require_unique: bool,
    /// Decrypt the selected column instead of encrypting it.
    #[arg(long)]
    pub decrypt: bool,
    /// Validate and count rows without transform calls or output.
    #[arg(long)]
    pub dry_run: bool,
    /// Retries per record for transient (429/5xx) server errors.
    #[arg(long, default_value_t = 2)]
    pub max_retries: u32,
    /// Input CSV file.
    #[arg(long)]
    pub input: PathBuf,
    /// Output CSV file (replaced atomically on success).
    #[arg(long)]
    pub output: PathBuf,
    /// UTF-8 Additional Authenticated Data.
    #[arg(long)]
    pub aad: Option<String>,
    /// Base64-encoded Additional Authenticated Data.
    #[arg(long)]
    pub aad_b64: Option<String>,
    /// Maximum number of data rows (excluding the header).
    #[arg(long, default_value_t = 10_000)]
    pub max_records: usize,
    /// Maximum input size in bytes.
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    pub max_bytes: u64,
}

#[derive(Debug, Args)]
pub struct TransformJsonArgs {
    /// Key specification name used for every record.
    #[arg(long)]
    pub key: String,
    /// Dotted field selector, e.g. `user.email`. Repeatable: several
    /// fields are transformed together in one coordinated pass.
    #[arg(long, required = true)]
    pub selector: Vec<String>,
    /// Fail before any transform call when a selected field's input
    /// values are not unique across records. The check is on the
    /// values read from the input file, so under `--decrypt` two
    /// distinct ciphertexts for one plaintext are not duplicates.
    #[arg(long)]
    pub require_unique: bool,
    /// Decrypt the selected field instead of encrypting it.
    #[arg(long)]
    pub decrypt: bool,
    /// Validate and count records without transform calls or output.
    #[arg(long)]
    pub dry_run: bool,
    /// Retries per record for transient (429/5xx) server errors.
    #[arg(long, default_value_t = 2)]
    pub max_retries: u32,
    /// Input JSON file.
    #[arg(long)]
    pub input: PathBuf,
    /// Output JSON file (replaced atomically on success).
    #[arg(long)]
    pub output: PathBuf,
    /// UTF-8 Additional Authenticated Data.
    #[arg(long)]
    pub aad: Option<String>,
    /// Base64-encoded Additional Authenticated Data.
    #[arg(long)]
    pub aad_b64: Option<String>,
    /// Maximum number of records (root array length, or 1).
    #[arg(long, default_value_t = 10_000)]
    pub max_records: usize,
    /// Maximum input size in bytes.
    #[arg(long, default_value_t = 16 * 1024 * 1024)]
    pub max_bytes: u64,
}

#[derive(Debug, Subcommand)]
pub enum KeyCommand {
    /// Create a key specification.
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = AlgorithmArg::HkdfAes256Gcm)]
        algorithm: AlgorithmArg,
        #[arg(long)]
        ff1_format: Option<String>,
        #[arg(long)]
        allowed_ops: Option<u8>,
        #[arg(long, default_value_t = false)]
        require_aad: bool,
        #[arg(long)]
        max_payload_bytes: Option<u32>,
        #[arg(long, default_value_t = false)]
        auto_rotate: bool,
        #[arg(long)]
        rotation_interval_secs: Option<u64>,
    },
    /// Import a caller-supplied 32-byte DEK as a new key spec
    /// (BYOK). The DEK is read from --dek-file (raw 32 bytes or
    /// base64 text), wrapped locally under the server's single-use
    /// import token key, and never sent or printed in clear.
    Import {
        name: String,
        /// File holding the DEK: exactly 32 raw bytes, or base64
        /// text. A file of exactly 32 bytes is always read as raw,
        /// even if its contents look like base64.
        #[arg(long)]
        dek_file: PathBuf,
        #[arg(long, value_enum, default_value_t = AlgorithmArg::HkdfAes256Gcm)]
        algorithm: AlgorithmArg,
        #[arg(long)]
        allowed_ops: Option<u8>,
        #[arg(long, default_value_t = false)]
        require_aad: bool,
        #[arg(long)]
        max_payload_bytes: Option<u32>,
        #[arg(long, default_value_t = false)]
        auto_rotate: bool,
        #[arg(long)]
        rotation_interval_secs: Option<u64>,
    },
    /// Get a key specification.
    Get { name: String },
    /// List key specifications in the namespace.
    List {
        #[arg(long)]
        offset: Option<u64>,
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Server-side key posture report (POST-001): inventory by
    /// algorithm and state, plus experimental-algorithm,
    /// rotation-overdue, pending-deletion, deprecated-algorithm
    /// (with --deprecated-algorithms) and stale-key (with
    /// --stale-after-days) findings. Metadata only.
    Posture {
        /// Flag active keys not updated within this many days as stale.
        #[arg(long)]
        stale_after_days: Option<u64>,
        /// Algorithms your policy treats as deprecated; keys using
        /// one are flagged. Repeat or comma-separate.
        #[arg(long, value_delimiter = ',')]
        deprecated_algorithms: Vec<AlgorithmArg>,
    },
    /// List key version metadata for a key specification.
    Versions { name: String },
    /// Rotate a key specification to a new version.
    Rotate { name: String },
    /// Update key specification policy fields.
    Update {
        name: String,
        #[arg(long)]
        allowed_ops: Option<u8>,
        #[arg(long)]
        min_decryption_version: Option<u32>,
        #[arg(long)]
        require_aad: Option<bool>,
        #[arg(long)]
        max_payload_bytes: Option<u32>,
        #[arg(long, value_enum)]
        state: Option<KeyStateArg>,
        #[arg(long)]
        auto_rotate: Option<bool>,
        #[arg(long)]
        rotation_interval_secs: Option<u64>,
    },
    /// Schedule a key specification for deletion after a grace period.
    Delete {
        name: String,
        #[arg(long)]
        grace_period_secs: Option<u64>,
    },
    /// Cancel scheduled key deletion.
    CancelDelete { name: String },
    /// Purge old destroyed key versions.
    PurgeVersions { name: String },
}

#[derive(Debug, Subcommand)]
pub enum PolicyCommand {
    /// Create a policy from JSON rules, a rules file (JSON, or YAML for `.yaml`/`.yml`), or inline flags.
    Create {
        name: String,
        #[arg(long, conflicts_with = "rules_file")]
        rules_json: Option<String>,
        #[arg(long)]
        rules_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = EffectArg::Allow)]
        effect: EffectArg,
        #[arg(long)]
        pattern: Option<String>,
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        /// Restrict the inline rule to these key algorithms
        /// (POL-001); empty means any algorithm.
        #[arg(long, value_delimiter = ',')]
        algorithms: Vec<AlgorithmArg>,
    },
    /// Dry-run validate policy rules without creating a policy.
    Validate {
        name: Option<String>,
        #[arg(long, conflicts_with = "rules_file")]
        rules_json: Option<String>,
        #[arg(long)]
        rules_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = EffectArg::Allow)]
        effect: EffectArg,
        #[arg(long)]
        pattern: Option<String>,
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        /// Restrict the inline rule to these key algorithms
        /// (POL-001); empty means any algorithm.
        #[arg(long, value_delimiter = ',')]
        algorithms: Vec<AlgorithmArg>,
    },
    /// Update an existing policy's rules (PUT).
    Update {
        name: String,
        #[arg(long, conflicts_with = "rules_file")]
        rules_json: Option<String>,
        #[arg(long)]
        rules_file: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = EffectArg::Allow)]
        effect: EffectArg,
        #[arg(long)]
        pattern: Option<String>,
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
        /// Restrict the inline rule to these key algorithms
        /// (POL-001); empty means any algorithm.
        #[arg(long, value_delimiter = ',')]
        algorithms: Vec<AlgorithmArg>,
    },
    /// Dry-run validate every policy in a declarative plan file (JSON, or YAML for `.yaml`/`.yml`).
    Plan {
        /// Plan file shaped as `{ "policies": [{ "name": "...", "rules": [...] }] }` (JSON, or YAML for `.yaml`/`.yml`).
        #[arg(long)]
        file: PathBuf,
    },
    /// Validate then atomically (verified rollback) create or update policies from a declarative plan file (JSON, or YAML for `.yaml`/`.yml`).
    Apply {
        /// Plan file shaped as `{ "policies": [{ "name": "...", "rules": [...] }] }` (JSON, or YAML for `.yaml`/`.yml`).
        #[arg(long)]
        file: PathBuf,
        /// Refuse to apply unless the plan's canonical hash (printed
        /// by `policy plan` as `plan_hash`) matches this approved
        /// value, binding the apply to the exact reviewed plan.
        #[arg(long)]
        approved_hash: Option<String>,
    },
    /// Report drift between a declarative plan file (JSON, or YAML for `.yaml`/`.yml`) and current policies.
    Drift {
        /// Plan file shaped as `{ "policies": [{ "name": "...", "rules": [...] }] }` (JSON, or YAML for `.yaml`/`.yml`).
        #[arg(long)]
        file: PathBuf,
    },
    /// Get a policy by name.
    Get { name: String },
    /// List policies in the namespace.
    List {
        #[arg(long)]
        offset: Option<u64>,
        #[arg(long)]
        limit: Option<u64>,
    },
    /// List bindings attached to a policy.
    Bindings { name: String },
    /// Delete a policy by name.
    Delete { name: String },
    /// Bind a policy to a principal or role.
    Bind {
        policy_name: String,
        #[arg(long, value_enum)]
        subject_type: SubjectTypeArg,
        #[arg(long)]
        subject_id: String,
    },
    /// Unbind a policy binding by UUID.
    Unbind { policy_name: String, binding_id: Uuid },
}

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Mint a scoped service token.
    Create {
        name: String,
        #[arg(long = "policy-id", required = true)]
        policy_ids: Vec<Uuid>,
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,
    },
    /// List service tokens in the namespace.
    List {
        #[arg(long)]
        offset: Option<u64>,
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Revoke a service token by UUID.
    Revoke { id: Uuid },
}

#[derive(Debug, Args)]
pub struct EncryptArgs {
    pub key_spec: String,
    /// Plaintext UTF-8 string, or '-' to read raw bytes from stdin.
    pub plaintext: Option<String>,
    /// Read raw plaintext bytes from stdin.
    #[arg(long)]
    pub stdin: bool,
    /// Base64-encoded plaintext (mutually exclusive with positional plaintext / --stdin).
    #[arg(long)]
    pub plaintext_b64: Option<String>,
    /// UTF-8 Additional Authenticated Data.
    #[arg(long)]
    pub aad: Option<String>,
    /// Base64-encoded Additional Authenticated Data.
    #[arg(long)]
    pub aad_b64: Option<String>,
}

#[derive(Debug, Args)]
pub struct DecryptArgs {
    pub key_spec: String,
    /// Ciphertext ('<prefix>...'), or '-' to read from stdin.
    pub ciphertext: Option<String>,
    #[arg(long)]
    pub stdin: bool,
    #[arg(long)]
    pub aad: Option<String>,
    #[arg(long)]
    pub aad_b64: Option<String>,
    #[arg(long)]
    pub key_version: Option<u32>,
    /// Write raw decrypted bytes directly to stdout instead of JSON.
    #[arg(long, default_value_t = false)]
    pub raw: bool,
}

#[derive(Debug, Args)]
pub struct RewrapArgs {
    pub key_spec: String,
    /// Ciphertext ('<prefix>...'), or '-' to read from stdin.
    pub ciphertext: Option<String>,
    #[arg(long)]
    pub stdin: bool,
    #[arg(long)]
    pub aad: Option<String>,
    #[arg(long)]
    pub aad_b64: Option<String>,
    #[arg(long)]
    pub key_version: Option<u32>,
}

#[derive(Debug, Subcommand)]
pub enum DatakeyCommand {
    /// Generate a new data encryption key (wrapped + optional plaintext).
    Generate {
        key_spec: String,
        #[arg(long)]
        aad: Option<String>,
        #[arg(long)]
        aad_b64: Option<String>,
        #[arg(long, default_value_t = false)]
        no_plaintext: bool,
    },
    /// Unwrap a previously generated data encryption key.
    Decrypt {
        key_spec: String,
        wrapped_key: String,
        #[arg(long)]
        aad: Option<String>,
        #[arg(long)]
        aad_b64: Option<String>,
        #[arg(long)]
        key_version: Option<u32>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DiscoveryCommand {
    /// Inventory a local SQLite database's schema (read-only). Column
    /// names are classified with the SDK's schema inventory; with
    /// `--sample-rows`, a bounded number of values per table are also
    /// content-scanned (numbers stored as integers are scanned too).
    /// The report carries kinds and counts only — sampled values never
    /// appear in it.
    Sqlite {
        /// Path to the SQLite database file.
        #[arg(long)]
        database: PathBuf,
        /// Rows per table to content-scan (0 = schema only, max 10000).
        #[arg(long, default_value_t = 0)]
        sample_rows: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Query audit events from the server.
    Query {
        #[arg(long)]
        action: Option<String>,
        #[arg(long)]
        key_spec: Option<String>,
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        #[arg(long)]
        offset: Option<u64>,
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Encryption inventory for the namespace (GOV-004): key posture,
    /// policy names, and service-token status counts. Metadata only.
    Inventory {
        /// Flag active keys not updated within this many days as stale.
        #[arg(long)]
        stale_after_days: Option<u64>,
        /// Algorithms your policy treats as deprecated; keys using
        /// one are flagged in the embedded posture report.
        #[arg(long, value_delimiter = ',')]
        deprecated_algorithms: Vec<AlgorithmArg>,
        /// Desired-policy plan file (same format as `policy plan`); when
        /// given, the report also carries policy drift findings.
        #[arg(long)]
        plan: Option<PathBuf>,
    },
    /// Build a formal access-review report from online audit events (requires a queryable audit sink).
    Report {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        to: Option<String>,
        /// Maximum events to aggregate; report marks truncation when more remain.
        #[arg(long, default_value_t = 10_000)]
        max_events: u64,
    },
    /// Offline verification of a JSONL audit log file against an Ed25519 public key.
    Verify {
        /// Base64-encoded 32-byte Ed25519 public key.
        #[arg(long)]
        pubkey: String,
        /// Path to the JSONL audit log file.
        file: PathBuf,
    },
    /// Verify a JSONL audit log and write a portable evidence bundle (JSON).
    Bundle {
        /// Base64-encoded 32-byte Ed25519 public key.
        #[arg(long)]
        pubkey: String,
        /// Output path for the evidence bundle JSON.
        #[arg(long)]
        out: PathBuf,
        /// Path to the JSONL audit log file.
        file: PathBuf,
    },
    /// Build an RFC 3161 TimeStampReq over a file's SHA-256 (optionally submit to a TSA).
    Timestamp {
        /// Output path for the DER TimeStampReq (.tsq).
        #[arg(long)]
        out: PathBuf,
        /// Optional TSA URL; when set, POSTs the request and saves the .tsr reply.
        #[arg(long)]
        tsa_url: Option<String>,
        /// Output path for the DER TimeStampResp (.tsr); required with --tsa-url.
        #[arg(long)]
        tsr_out: Option<PathBuf>,
        /// File to timestamp (typically an evidence bundle).
        file: PathBuf,
    },
    /// Upload an evidence bundle to S3 with Object Lock (WORM) retention.
    AnchorS3 {
        /// S3 endpoint (e.g. https://s3.amazonaws.com or MinIO URL).
        #[arg(long)]
        endpoint: String,
        /// Bucket name (must have Object Lock enabled).
        #[arg(long)]
        bucket: String,
        /// Object key for the bundle.
        #[arg(long)]
        key: String,
        /// Retention days in COMPLIANCE mode.
        #[arg(long, default_value_t = 365)]
        retain_days: u32,
        /// AWS region.
        #[arg(long, default_value = "us-east-1")]
        region: String,
        /// Evidence bundle file to upload.
        file: PathBuf,
    },
}

fn read_stdin_bytes() -> Result<Zeroizing<Vec<u8>>, String> {
    let mut buf = Zeroizing::new(Vec::new());
    std::io::stdin()
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    Ok(buf)
}

fn read_stdin_trimmed_secret(label: &str) -> Result<Zeroizing<String>, String> {
    let bytes = read_stdin_bytes()?;
    let s = String::from_utf8(bytes.to_vec())
        .map_err(|_| format!("{label} from stdin must be valid UTF-8"))?;
    let trimmed = Zeroizing::new(s.trim().to_string());
    if trimmed.is_empty() {
        return Err(format!("{label} from stdin must not be empty"));
    }
    Ok(trimmed)
}

fn resolve_aad_b64(aad: Option<String>, aad_b64: Option<String>) -> Result<Option<String>, String> {
    match (aad, aad_b64) {
        (Some(_), Some(_)) => Err("specify at most one of --aad or --aad-b64".into()),
        (Some(raw), None) => Ok(Some(STANDARD.encode(raw.as_bytes()))),
        (None, Some(b64)) => Ok(Some(b64)),
        (None, None) => Ok(None),
    }
}

fn parse_action(raw: &str) -> Result<Action, String> {
    let normalized: String = raw
        .trim()
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    match normalized.as_str() {
        "encrypt" => Ok(Action::Encrypt),
        "decrypt" => Ok(Action::Decrypt),
        "rewrap" => Ok(Action::Rewrap),
        "generatedatakey" => Ok(Action::GenerateDataKey),
        "decryptdatakey" => Ok(Action::DecryptDataKey),
        "rewrapdatakey" => Ok(Action::RewrapDataKey),
        "keyread" => Ok(Action::KeyRead),
        "keycreate" => Ok(Action::KeyCreate),
        "keyupdate" => Ok(Action::KeyUpdate),
        "keyrotate" => Ok(Action::KeyRotate),
        "keydelete" => Ok(Action::KeyDelete),
        "policyadmin" => Ok(Action::PolicyAdmin),
        "tokenadmin" => Ok(Action::TokenAdmin),
        "auditread" => Ok(Action::AuditRead),
        "namespaceadmin" => Ok(Action::NamespaceAdmin),
        "systemadmin" => Ok(Action::SystemAdmin),
        _ => Err(format!("unknown policy action '{raw}'")),
    }
}

fn resolve_share_input(share: Option<&str>, stdin: bool) -> Result<Zeroizing<String>, String> {
    match (share, stdin) {
        (Some("-"), _) | (None, true) => read_stdin_trimmed_secret("share"),
        (Some(s), false) => {
            let trimmed = Zeroizing::new(s.trim().to_string());
            if trimmed.is_empty() {
                return Err("share must not be empty".into());
            }
            Ok(trimmed)
        }
        (Some(_), true) => Err("cannot specify both positional share and --stdin".into()),
        (None, false) => Err("share is required (pass <SHARE>, '-', or --stdin)".into()),
    }
}

fn resolve_shares_list(
    mut shares: Vec<String>,
    stdin: bool,
) -> Result<Vec<Zeroizing<String>>, String> {
    if stdin {
        let raw = read_stdin_bytes()?;
        let text = Zeroizing::new(
            String::from_utf8(raw.to_vec())
                .map_err(|_| "shares from stdin must be valid UTF-8".to_string())?,
        );
        let parsed: Vec<Zeroizing<String>> = text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| Zeroizing::new(line.to_string()))
            .collect();
        if parsed.is_empty() {
            return Err("at least one Shamir share is required on stdin".into());
        }
        return Ok(parsed);
    }

    let mut out = Vec::with_capacity(shares.len());
    for mut s in shares.drain(..) {
        let trimmed = Zeroizing::new(s.trim().to_string());
        s.zeroize();
        if trimmed.is_empty() {
            return Err("share must not be empty".into());
        }
        out.push(trimmed);
    }
    if out.is_empty() {
        return Err("at least one Shamir share is required (pass --share <B64> or --stdin)".into());
    }
    Ok(out)
}

fn resolve_policy_rules(
    rules_json: Option<String>,
    rules_file: Option<PathBuf>,
    effect: EffectArg,
    pattern: Option<String>,
    actions: Vec<String>,
    algorithms: Vec<AlgorithmArg>,
) -> Result<Vec<PolicyRule>, String> {
    if let Some(raw) = rules_json {
        serde_json::from_str(&raw).map_err(|e| format!("invalid --rules-json: {e}"))
    } else if let Some(path) = rules_file {
        let raw = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read rules file '{}': {e}", path.display()))?;
        // `.yaml`/`.yml` files parse as YAML (POL-001); every other
        // file keeps the historical JSON parsing, so existing rules
        // files are unaffected. Parsed rules flow into the same
        // server-side validation as JSON rules either way.
        if is_yaml_path(&path) {
            serde_yaml::from_str(&raw)
                .map_err(|e| format!("invalid YAML in '{}': {e}", path.display()))
        } else {
            serde_json::from_str(&raw)
                .map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))
        }
    } else if let Some(pat) = pattern {
        if actions.is_empty() {
            return Err("--actions is required when using --pattern".into());
        }
        let parsed_actions = actions
            .iter()
            .map(|a| parse_action(a))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(vec![PolicyRule {
            effect: effect.into(),
            key_spec_pattern: pat,
            actions: parsed_actions,
            algorithms: algorithms.into_iter().map(CipherAlgorithm::from).collect(),
        }])
    } else {
        Err("provide --rules-json, --rules-file, or (--pattern and --actions)".into())
    }
}

#[derive(Debug, Deserialize, PartialEq)]
struct PolicyPlanFile {
    policies: Vec<PolicyPlanPolicy>,
}

#[derive(Debug, Deserialize, PartialEq)]
struct PolicyPlanPolicy {
    name: String,
    rules: Vec<PolicyRule>,
}

/// Whether a file path selects YAML parsing: a `.yaml` or `.yml`
/// extension (case-insensitive). Every other path keeps JSON parsing.
fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
}

fn parse_policy_plan_str(raw: &str) -> Result<Vec<PolicyPlanPolicy>, String> {
    let parsed: PolicyPlanFile =
        serde_json::from_str(raw).map_err(|e| format!("invalid policy plan JSON: {e}"))?;
    validate_policy_plan(parsed)
}

fn parse_policy_plan_yaml_str(raw: &str) -> Result<Vec<PolicyPlanPolicy>, String> {
    let parsed: PolicyPlanFile =
        serde_yaml::from_str(raw).map_err(|e| format!("invalid policy plan YAML: {e}"))?;
    validate_policy_plan(parsed)
}

/// Post-parse plan checks, shared by the JSON and YAML parsers so a
/// plan means the same thing in either format (and hashes the same:
/// the canonical plan hash is computed from the typed rules).
fn validate_policy_plan(parsed: PolicyPlanFile) -> Result<Vec<PolicyPlanPolicy>, String> {
    if parsed.policies.is_empty() {
        return Err("policy plan must contain at least one policy".into());
    }
    let mut names = std::collections::HashSet::new();
    for policy in &parsed.policies {
        if policy.name.trim().is_empty() {
            return Err("policy plan policy name must not be empty".into());
        }
        if !names.insert(policy.name.as_str()) {
            return Err(format!(
                "policy plan contains duplicate policy name '{}'",
                policy.name
            ));
        }
    }
    Ok(parsed.policies)
}

fn read_policy_plan_file(path: &PathBuf) -> Result<Vec<PolicyPlanPolicy>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read policy plan '{}': {e}", path.display()))?;
    let parsed = if is_yaml_path(path) {
        parse_policy_plan_yaml_str(&raw)
    } else {
        parse_policy_plan_str(&raw)
    };
    parsed.map_err(|e| format!("invalid policy plan '{}': {e}", path.display()))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyApplyAction {
    Create,
    Update,
    Unchanged,
}

/// Canonical hash of a policy plan for hash-bound approval: policies
/// sorted by name, each serialized as `{"name","rules"}` through the
/// typed rule structs (so input key order does not matter), SHA-256
/// over the canonical JSON. An approver reviews the plan, records
/// this hash, and `policy apply --approved-hash` refuses any plan
/// whose hash differs.
fn policy_plan_hash(policies: &[PolicyPlanPolicy]) -> Result<String, String> {
    let mut sorted: Vec<&PolicyPlanPolicy> = policies.iter().collect();
    sorted.sort_by(|a, b| a.name.cmp(&b.name));
    let canonical: Vec<Value> = sorted
        .iter()
        .map(|policy| {
            serde_json::to_value(&policy.rules)
                .map(|rules| json!({ "name": policy.name, "rules": canonical_rules(&rules) }))
        })
        .collect::<Result<_, _>>()
        .map_err(|e| format!("failed to encode policy plan for hashing: {e}"))?;
    let bytes = serde_json::to_vec(&canonical)
        .map_err(|e| format!("failed to encode policy plan for hashing: {e}"))?;
    Ok(crate::sigv4::sha256_hex(&bytes))
}

/// Canonicalize a rules JSON array for drift comparison and plan
/// hashing: an empty `algorithms` list (POL-001) is the same
/// restriction as the field being absent, which is how policies
/// written before the field existed are serialized by older
/// servers, and a non-empty list is a set, so its order is not
/// meaningful (Terraform emits set order, plan authors may reorder).
fn canonical_rules(rules: &Value) -> Value {
    let Some(items) = rules.as_array() else {
        return rules.clone();
    };
    let items = items
        .iter()
        .map(|rule| {
            let mut rule = rule.clone();
            if let Some(obj) = rule.as_object_mut() {
                match obj.get_mut("algorithms") {
                    Some(Value::Array(list)) if list.is_empty() => {
                        obj.remove("algorithms");
                    }
                    Some(Value::Array(list)) => {
                        list.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                    }
                    _ => {}
                }
            }
            rule
        })
        .collect();
    Value::Array(items)
}

fn policy_apply_action(existing: Option<&Value>, desired_rules: &Value) -> PolicyApplyAction {
    let desired_rules = canonical_rules(desired_rules);
    match existing {
        None => PolicyApplyAction::Create,
        Some(policy)
            if policy
                .get("rules")
                .map(canonical_rules)
                .as_ref()
                == Some(&desired_rules) =>
        {
            PolicyApplyAction::Unchanged
        }
        Some(_) => PolicyApplyAction::Update,
    }
}

/// One mutation already performed by `policy apply`, recorded so a
/// later failure can roll the whole plan back (POL-002 atomic apply).
/// This is compensating rollback, not a server-side transaction: if a
/// rollback step itself fails, the caller reports which policies could
/// not be restored instead of claiming atomicity.
#[derive(Debug, PartialEq)]
enum AppliedPolicy {
    Created { name: String },
    Updated { name: String, previous_rules: Value },
    Unchanged { name: String },
}

#[derive(Debug, PartialEq)]
enum RollbackStep {
    Delete { name: String },
    Restore { name: String, previous_rules: Value },
}

/// Rollback steps for `applied`, in reverse application order.
/// `Unchanged` policies need no compensation.
fn rollback_plan(applied: &[AppliedPolicy]) -> Vec<RollbackStep> {
    applied
        .iter()
        .rev()
        .filter_map(|applied| match applied {
            AppliedPolicy::Created { name } => Some(RollbackStep::Delete { name: name.clone() }),
            AppliedPolicy::Updated {
                name,
                previous_rules,
            } => Some(RollbackStep::Restore {
                name: name.clone(),
                previous_rules: previous_rules.clone(),
            }),
            AppliedPolicy::Unchanged { .. } => None,
        })
        .collect()
}

fn key_state_name(key: &Value) -> String {
    match key.get("state") {
        Some(Value::String(state)) => state.clone(),
        Some(Value::Object(map)) => map
            .keys()
            .next()
            .cloned()
            .unwrap_or_else(|| "Unknown".into()),
        _ => "Unknown".into(),
    }
}

fn parse_rfc3339(value: Option<&Value>) -> Option<time::OffsetDateTime> {
    value
        .and_then(Value::as_str)
        .and_then(|s| {
            time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
        })
}

/// Wire (serde) name of a cipher algorithm, as it appears in key
/// metadata returned by the server.
fn algorithm_wire_name(algorithm: CipherAlgorithm) -> &'static str {
    match algorithm {
        CipherAlgorithm::HkdfAes256Gcm => "HkdfAes256Gcm",
        CipherAlgorithm::Aes256GcmSiv => "Aes256GcmSiv",
        CipherAlgorithm::XChaCha20Poly1305 => "XChaCha20Poly1305",
        CipherAlgorithm::FpeFf1 => "FpeFf1",
    }
}

/// Build the POST-001 server-side key posture report from key
/// metadata (as returned by the key list endpoint). Counts keys by
/// algorithm and state and flags, per key: FF1 (experimental, G3 gate
/// open), rotation overdue (`next_rotation_at` in the past while
/// active), pending deletion, keys using an operator-declared
/// deprecated algorithm, and — only when `stale_after_days` is
/// given — active keys not updated within that window. Metadata only;
/// no key material or payloads are read.
fn build_key_posture(
    namespace: &str,
    keys: &[Value],
    now: time::OffsetDateTime,
    stale_after_days: Option<u64>,
    deprecated_algorithms: &[CipherAlgorithm],
) -> Value {
    let deprecated: std::collections::HashSet<&'static str> = deprecated_algorithms
        .iter()
        .map(|a| algorithm_wire_name(*a))
        .collect();
    let mut by_algorithm = std::collections::BTreeMap::new();
    let mut by_state = std::collections::BTreeMap::new();
    let mut findings = Vec::new();
    for key in keys {
        let name = key
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>");
        let algorithm = key
            .get("algorithm")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        *by_algorithm.entry(algorithm.to_string()).or_insert(0u64) += 1;
        let state = key_state_name(key);
        *by_state.entry(state.clone()).or_insert(0u64) += 1;
        if algorithm == "FpeFf1" {
            findings.push(json!({
                "key": name,
                "kind": "experimental_algorithm",
                "detail": "FF1 is experimental and not cleared for production (G3 gate open)",
            }));
        }
        if deprecated.contains(algorithm) {
            findings.push(json!({
                "key": name,
                "kind": "deprecated_algorithm",
                "detail": format!(
                    "key uses {algorithm}, declared deprecated by operator policy"
                ),
            }));
        }
        if state == "PendingDeletion" {
            findings.push(json!({
                "key": name,
                "kind": "pending_deletion",
                "detail": "key is scheduled for deletion",
            }));
        }
        // Present-but-unparseable timestamps are reported, not hidden.
        let updated_raw = key.get("updated_at");
        let updated = parse_rfc3339(updated_raw);
        if updated_raw.is_some_and(|v| !v.is_null()) && updated.is_none() {
            findings.push(json!({
                "key": name,
                "kind": "malformed_metadata",
                "detail": "updated_at is not a valid RFC 3339 timestamp",
            }));
        }
        if state == "Active" {
            let policy = key.get("rotation_policy");
            let next_raw = policy.and_then(|p| p.get("next_rotation_at"));
            let next_rotation = parse_rfc3339(next_raw);
            if next_raw.is_some_and(|v| !v.is_null()) && next_rotation.is_none() {
                findings.push(json!({
                    "key": name,
                    "kind": "malformed_metadata",
                    "detail": "next_rotation_at is not a valid RFC 3339 timestamp",
                }));
            }
            let auto_rotate = policy
                .and_then(|p| p.get("auto_rotate"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if auto_rotate {
                if let Some(next) = next_rotation {
                    if next <= now {
                        findings.push(json!({
                            "key": name,
                            "kind": "rotation_overdue",
                            "detail": format!("rotation was due at {next}"),
                        }));
                    }
                }
            }
            if let (Some(days), Some(updated)) = (stale_after_days, updated) {
                let threshold = time::Duration::days(days.min(i64::MAX as u64) as i64);
                if now - updated > threshold {
                    findings.push(json!({
                        "key": name,
                        "kind": "stale_key",
                        "detail": format!(
                            "active key not updated for {} days (threshold {days})",
                            (now - updated).whole_days()
                        ),
                    }));
                }
            }
        }
    }
    json!({
        "namespace": namespace,
        "total_keys": keys.len(),
        "by_algorithm": by_algorithm,
        "by_state": by_state,
        "finding_count": findings.len(),
        "findings": findings,
    })
}

/// Parse a dotted field selector for `transform json`. Segments must
/// be non-empty and may not contain array syntax or whitespace.
fn parse_json_selector(selector: &str) -> Result<Vec<String>, String> {
    let segments: Vec<String> = selector.split('.').map(str::to_string).collect();
    if segments.iter().any(|s| {
        s.is_empty()
            || s.chars()
                .any(|c| c.is_whitespace() || matches!(c, '[' | ']'))
    }) {
        return Err(format!(
            "invalid selector '{selector}': expected dotted field names like 'user.email'"
        ));
    }
    Ok(segments)
}

/// Parse DEK file contents for `key import`: exactly 32 raw bytes,
/// or base64 text decoding to 32 bytes. Anything else is rejected;
/// the bytes are never logged or echoed.
fn parse_dek_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    if raw.len() == 32 {
        return Ok(raw.to_vec());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| "DEK file must be 32 raw bytes or base64 text".to_string())?;
    let decoded = STANDARD
        .decode(text.trim())
        .map_err(|_| "DEK file must be 32 raw bytes or base64 text".to_string())?;
    if decoded.len() != 32 {
        return Err(format!(
            "DEK must be 32 bytes, got {}",
            decoded.len()
        ));
    }
    Ok(decoded)
}

/// Parse the repeatable `--selector` set for a coordinated
/// multi-field transform (MIG-006). Duplicate selectors and
/// overlapping selectors (one a segment-wise prefix of another, so
/// write-back would interfere) are rejected before any work.
fn parse_json_selectors(selectors: &[String]) -> Result<Vec<Vec<String>>, String> {
    if selectors.is_empty() {
        return Err("at least one --selector is required".into());
    }
    let mut parsed: Vec<Vec<String>> = Vec::with_capacity(selectors.len());
    for selector in selectors {
        let segments = parse_json_selector(selector)?;
        for existing in &parsed {
            if *existing == segments {
                return Err(format!("duplicate selector '{selector}'"));
            }
            let shorter = existing.len().min(segments.len());
            if existing[..shorter] == segments[..shorter] {
                return Err(format!(
                    "selector '{selector}' overlaps an earlier selector"
                ));
            }
        }
        parsed.push(segments);
    }
    Ok(parsed)
}

/// Enforce a uniqueness constraint over collected targets
/// (MIG-006): duplicates fail closed, naming the selector and the
/// record index of the repeat, before any transform call.
fn check_unique_targets(selector: &str, targets: &[String]) -> Result<(), String> {
    let mut seen = std::collections::HashMap::new();
    for (index, target) in targets.iter().enumerate() {
        if let Some(first) = seen.insert(target.as_str(), index) {
            return Err(format!(
                "selector '{selector}' value at record {index} duplicates record {first}"
            ));
        }
    }
    Ok(())
}

fn json_records(document: &Value, max_records: usize) -> Result<Vec<&Value>, String> {
    let records: Vec<&Value> = match document {
        Value::Array(items) => items.iter().collect(),
        Value::Object(_) => vec![document],
        _ => return Err("JSON document must be an object or an array of objects".into()),
    };
    if records.len() > max_records {
        return Err(format!(
            "document has {} records, exceeding --max-records {max_records}",
            records.len()
        ));
    }
    if records.iter().any(|r| !r.is_object()) {
        return Err("every JSON record must be an object".into());
    }
    Ok(records)
}

fn navigate<'a>(record: &'a Value, selector: &[String]) -> Option<&'a Value> {
    let mut current = record;
    for segment in selector {
        current = current.as_object()?.get(segment)?;
    }
    Some(current)
}

/// Collect the selected string from every record, in record order.
/// Fails closed before any transform call when a record lacks the
/// field or it is not a string.
fn collect_json_targets(
    document: &Value,
    selector: &[String],
    max_records: usize,
) -> Result<Vec<String>, String> {
    let mut targets = Vec::new();
    for (index, record) in json_records(document, max_records)?.iter().enumerate() {
        let leaf = navigate(record, selector).ok_or_else(|| {
            format!("record {index} has no field at selector '{}'", selector.join("."))
        })?;
        let text = leaf.as_str().ok_or_else(|| {
            format!(
                "record {index} field at selector '{}' is not a string",
                selector.join(".")
            )
        })?;
        targets.push(text.to_string());
    }
    Ok(targets)
}

/// Write transformed outputs back into the document at the selector,
/// in the same record order `collect_json_targets` used.
fn apply_json_targets(
    document: &mut Value,
    selector: &[String],
    outputs: &[String],
    max_records: usize,
) -> Result<(), String> {
    // Re-collect via mutable navigation; lengths must match exactly.
    fn navigate_mut<'a>(record: &'a mut Value, selector: &[String]) -> Option<&'a mut Value> {
        let mut current = record;
        for segment in selector {
            current = current.as_object_mut()?.get_mut(segment)?;
        }
        Some(current)
    }
    let mut records: Vec<&mut Value> = match document {
        Value::Array(items) => items.iter_mut().collect(),
        Value::Object(_) => vec![document],
        _ => return Err("JSON document must be an object or an array of objects".into()),
    };
    if records.len() > max_records || records.len() != outputs.len() {
        return Err(format!(
            "transform output count {} does not match record count {}",
            outputs.len(),
            records.len()
        ));
    }
    for (index, (record, output)) in records.iter_mut().zip(outputs).enumerate() {
        let leaf = navigate_mut(record, selector).ok_or_else(|| {
            format!("record {index} has no field at selector '{}'", selector.join("."))
        })?;
        *leaf = Value::String(output.clone());
    }
    Ok(())
}

/// Read a file with a hard byte bound: the metadata length is a fast
/// path, and the actual read is capped at `max_bytes + 1` so a growing
/// or special file cannot bypass the bound.
fn read_bounded_input(path: &std::path::Path, max_bytes: u64) -> Result<String, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|e| format!("failed to read input '{}': {e}", path.display()))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "input '{}' is {} bytes, exceeding --max-bytes {max_bytes}",
            path.display(),
            metadata.len()
        ));
    }
    let mut raw = String::new();
    let read = std::fs::File::open(path)
        .map_err(|e| format!("failed to read input '{}': {e}", path.display()))?
        .take(max_bytes + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed to read input '{}': {e}", path.display()))?;
    if read as u64 > max_bytes {
        return Err(format!(
            "input '{}' exceeds --max-bytes {max_bytes}",
            path.display()
        ));
    }
    Ok(raw)
}

/// Parse the supported CSV subset (RFC 4180): comma-separated fields,
/// LF or CRLF record endings, and double-quoted fields with
/// doubled-quote escapes and embedded newlines. A quote is only
/// special at the start of a field. Every row must have the header's
/// field count.
fn parse_csv(text: &str) -> Result<Vec<Vec<String>>, String> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut field = String::new();
    let mut row: Vec<String> = Vec::new();
    let mut chars = text.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;
    let mut row_started = false;
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
                row_started = true;
            }
            ',' => {
                row.push(std::mem::take(&mut field));
                field_started = false;
                row_started = true;
            }
            '\r' | '\n' => {
                if c == '\r' && chars.peek() == Some(&'\n') {
                    chars.next();
                }
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                field_started = false;
                row_started = false;
            }
            _ => {
                field.push(c);
                field_started = true;
                row_started = true;
            }
        }
    }
    if in_quotes {
        return Err("unterminated quoted CSV field".into());
    }
    if row_started || !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    if rows.is_empty() {
        return Err("CSV input is empty; a header row is required".into());
    }
    let width = rows[0].len();
    for (index, row) in rows.iter().enumerate() {
        if row.len() != width {
            return Err(format!(
                "CSV row {index} has {} fields, expected {width}",
                row.len()
            ));
        }
    }
    Ok(rows)
}

/// Serialize rows in the same CSV subset, quoting fields that contain
/// a comma, quote, CR, or LF. Record endings are LF.
fn serialize_csv(rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    for row in rows {
        let fields: Vec<String> = row
            .iter()
            .map(|f| {
                if f.chars().any(|c| matches!(c, ',' | '"' | '\r' | '\n')) {
                    format!("\"{}\"", f.replace('"', "\"\""))
                } else {
                    f.clone()
                }
            })
            .collect();
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

/// Resolve the repeatable `--column` set for a coordinated
/// multi-column CSV transform (MIG-006). Duplicate requested names
/// are rejected; each name must appear exactly once in the header.
fn csv_column_indices(header: &[String], columns: &[String]) -> Result<Vec<usize>, String> {
    if columns.is_empty() {
        return Err("at least one --column is required".into());
    }
    let mut indices = Vec::with_capacity(columns.len());
    for column in columns {
        if columns.iter().filter(|c| *c == column).count() > 1 {
            return Err(format!("duplicate column '{column}'"));
        }
        indices.push(csv_column_index(header, column)?);
    }
    Ok(indices)
}

/// Serialize the rows and reconcile before writing: re-parse the
/// serialized output and confirm the row count and every selected
/// column's values match the server outputs. Returns the serialized
/// document on success.
fn reconcile_csv_rows(
    rows: &[Vec<String>],
    columns: &[usize],
    all_outputs: &[Vec<String>],
) -> Result<String, String> {
    let serialized = serialize_csv(rows);
    let reparsed = parse_csv(&serialized)?;
    if reparsed.len() != rows.len() {
        return Err(
            "reconciliation failed: serialized CSV does not match server outputs".into(),
        );
    }
    for (column, outputs) in columns.iter().zip(all_outputs) {
        if reparsed[1..]
            .iter()
            .map(|row| row[*column].as_str())
            .ne(outputs.iter().map(String::as_str))
        {
            return Err(
                "reconciliation failed: serialized CSV does not match server outputs".into(),
            );
        }
    }
    Ok(serialized)
}

/// Resolve the index of `column` in the CSV header; it must appear
/// exactly once.
fn csv_column_index(header: &[String], column: &str) -> Result<usize, String> {
    let matches: Vec<usize> = header
        .iter()
        .enumerate()
        .filter(|(_, name)| name.as_str() == column)
        .map(|(index, _)| index)
        .collect();
    match matches.as_slice() {
        [index] => Ok(*index),
        [] => Err(format!("CSV header has no column '{column}'")),
        _ => Err(format!("CSV header contains column '{column}' more than once")),
    }
}

/// Write `contents` to `path` atomically: an exclusively created
/// temp file (random name, never following symlinks or truncating an
/// existing file) in the same directory, synced, given the existing
/// output's permissions when there is one, then renamed. On failure
/// the previous output is untouched and the temp file is removed.
fn write_file_atomic(path: &std::path::Path, contents: &[u8]) -> Result<(), String> {
    use std::io::Write as _;
    let mut tmp = std::path::PathBuf::new();
    let mut file = None;
    for _ in 0..16 {
        tmp = std::path::PathBuf::from(format!(
            "{}.tmp-{}",
            path.display(),
            Uuid::new_v4().simple()
        ));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
        {
            Ok(f) => {
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "failed to create temporary output '{}': {e}",
                    tmp.display()
                ))
            }
        }
    }
    let mut file = file.ok_or("failed to create a unique temporary output file")?;
    let write_result = file
        .write_all(contents)
        .and_then(|()| file.sync_all());
    if let Err(e) = write_result {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "failed to write temporary output '{}': {e}",
            tmp.display()
        ));
    }
    if let Ok(existing) = std::fs::metadata(path) {
        let _ = std::fs::set_permissions(&tmp, existing.permissions());
    }
    drop(file);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to replace output '{}': {e}", path.display())
    })
}

/// Aggregate a namespace encryption inventory (GOV-004) from key,
/// policy, and service-token metadata. Token status is derived from
/// `revoked_at`/`expires_at` only; no token values or hashes are
/// read. Residency is not reported: the data model carries no region
/// information, so this report makes no residency claim.
#[allow(clippy::too_many_arguments)]
fn build_encryption_inventory(
    namespace: &str,
    keys: &[Value],
    policies: &[Value],
    tokens: &[Value],
    now: time::OffsetDateTime,
    stale_after_days: Option<u64>,
    deprecated_algorithms: &[CipherAlgorithm],
    desired: Option<&[PolicyPlanPolicy]>,
) -> Result<Value, String> {
    let mut policy_names: Vec<String> = policies
        .iter()
        .filter_map(|p| p.get("name").and_then(Value::as_str).map(str::to_string))
        .collect();
    policy_names.sort();
    let (mut active, mut revoked, mut expired) = (0u64, 0u64, 0u64);
    for token in tokens {
        if token.get("revoked_at").is_some_and(|v| !v.is_null()) {
            revoked += 1;
        } else if parse_rfc3339(token.get("expires_at")).is_some_and(|exp| exp <= now) {
            expired += 1;
        } else {
            active += 1;
        }
    }
    let mut report = json!({
        "namespace": namespace,
        "keys": build_key_posture(namespace, keys, now, stale_after_days, deprecated_algorithms),
        "policies": {
            "total": policies.len(),
            "names": policy_names,
        },
        "tokens": {
            "total": tokens.len(),
            "active": active,
            "revoked": revoked,
            "expired": expired,
        },
    });
    // POST-001: with a desired plan, the unified view also carries the
    // policy drift findings (same computation as `policy drift`; the
    // caller server-validates the plan first, as `policy drift` does).
    if let Some(desired) = desired {
        let mut existing = std::collections::HashMap::new();
        for policy in policies {
            let name = policy
                .get("name")
                .and_then(Value::as_str)
                .ok_or("policy list item missing name")?;
            existing.insert(name.to_string(), policy.clone());
        }
        let entries = build_policy_drift(desired, &existing)?;
        report["policy_drift"] = Value::Array(
            entries
                .iter()
                .map(|e| json!({"name": e.name, "action": e.action}))
                .collect(),
        );
    }
    Ok(report)
}

/// Fetch every page of a list endpoint shaped `{items, total}`.
async fn list_all_items(client: &VaultClient, path: &str) -> Result<Vec<Value>, String> {
    let mut items = Vec::new();
    let mut offset = 0u64;
    loop {
        let page = client
            .get_with_query(
                path,
                &[
                    ("offset".to_string(), offset.to_string()),
                    ("limit".to_string(), "500".to_string()),
                ],
                true,
            )
            .await?;
        let page_items = page
            .get("items")
            .and_then(Value::as_array)
            .ok_or("list response missing items")?;
        let total = page
            .get("total")
            .and_then(Value::as_u64)
            .ok_or("list response missing total")?;
        let remaining = (total as usize).saturating_sub(items.len());
        items.extend(page_items.iter().take(remaining).cloned());
        offset += page_items.len() as u64;
        if items.len() as u64 >= total || page_items.is_empty() {
            break;
        }
    }
    Ok(items)
}

#[derive(Debug, PartialEq, Eq)]
struct PolicyDriftEntry {
    name: String,
    action: &'static str,
}

fn build_policy_drift(
    desired: &[PolicyPlanPolicy],
    existing: &std::collections::HashMap<String, Value>,
) -> Result<Vec<PolicyDriftEntry>, String> {
    let mut entries = Vec::with_capacity(desired.len());
    let mut desired_names = std::collections::HashSet::new();
    for policy in desired {
        desired_names.insert(policy.name.as_str());
        let desired_rules = serde_json::to_value(&policy.rules)
            .map_err(|e| format!("failed to encode policy rules: {e}"))?;
        let action = match policy_apply_action(existing.get(&policy.name), &desired_rules) {
            PolicyApplyAction::Create => "create",
            PolicyApplyAction::Update => "update",
            PolicyApplyAction::Unchanged => "unchanged",
        };
        entries.push(PolicyDriftEntry {
            name: policy.name.clone(),
            action,
        });
    }
    let mut extras: Vec<&String> = existing
        .keys()
        .filter(|name| !desired_names.contains(name.as_str()))
        .collect();
    extras.sort();
    entries.extend(extras.into_iter().map(|name| PolicyDriftEntry {
        name: name.clone(),
        action: "extra",
    }));
    Ok(entries)
}

fn build_access_review(
    namespace: &str,
    events: &[Value],
    from: Option<&str>,
    to: Option<&str>,
    truncated: bool,
) -> Value {
    use std::collections::BTreeMap;

    let mut outcomes = BTreeMap::<String, u64>::new();
    let mut actions = BTreeMap::<String, u64>::new();
    let mut principals = BTreeMap::<String, Value>::new();
    let mut key_specs = BTreeMap::<String, Value>::new();
    let mut nodes = std::collections::BTreeSet::new();
    let mut chain_statuses = BTreeMap::<String, u64>::new();
    let mut first_timestamp: Option<String> = None;
    let mut last_timestamp: Option<String> = None;

    for event in events {
        let action = event
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        let outcome = event
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string();
        *actions.entry(action.clone()).or_default() += 1;
        *outcomes.entry(outcome.clone()).or_default() += 1;
        if let Some(node) = event.get("node_id").and_then(Value::as_str) {
            nodes.insert(node.to_string());
        }
        if let Some(status) = event.get("chain_status").and_then(Value::as_str) {
            *chain_statuses.entry(status.to_string()).or_default() += 1;
        }
        if let Some(ts) = event.get("timestamp").and_then(Value::as_str) {
            if first_timestamp.as_deref().is_none_or(|f| ts < f) {
                first_timestamp = Some(ts.to_string());
            }
            if last_timestamp.as_deref().is_none_or(|l| ts > l) {
                last_timestamp = Some(ts.to_string());
            }
        }

        let principal = event
            .get("principal_id")
            .and_then(Value::as_str)
            .unwrap_or("anonymous")
            .to_string();
        let entry = principals.entry(principal).or_insert_with(|| {
            json!({
                "total": 0,
                "success": 0,
                "denied": 0,
                "error": 0,
                "actions": {},
            })
        });
        entry["total"] = json!(entry["total"].as_u64().unwrap_or(0) + 1);
        let outcome_key = match outcome.as_str() {
            "Success" => "success",
            "Denied" => "denied",
            _ => "error",
        };
        entry[outcome_key] = json!(entry[outcome_key].as_u64().unwrap_or(0) + 1);
        let count = entry["actions"][&action].as_u64().unwrap_or(0) + 1;
        entry["actions"][action.clone()] = json!(count);

        if let Some(key_spec) = event.get("resource_key_spec").and_then(Value::as_str) {
            let key_entry = key_specs.entry(key_spec.to_string()).or_insert_with(|| {
                json!({ "events": 0, "key_versions": [] })
            });
            key_entry["events"] = json!(key_entry["events"].as_u64().unwrap_or(0) + 1);
            if let Some(version) = event.get("resource_key_version").and_then(Value::as_u64) {
                let versions = key_entry["key_versions"].as_array_mut().unwrap();
                if !versions.iter().any(|v| v.as_u64() == Some(version)) {
                    versions.push(json!(version));
                    versions.sort_by_key(|v| v.as_u64().unwrap_or(0));
                }
            }
        }
    }

    json!({
        "kind": "tirocrypt.access-review",
        "report_version": 1,
        "namespace": namespace,
        "from": from,
        "to": to,
        "truncated": truncated,
        "event_count": events.len(),
        "first_timestamp": first_timestamp,
        "last_timestamp": last_timestamp,
        "outcomes": outcomes,
        "actions": actions,
        "principals": principals,
        "key_specs": key_specs,
        "nodes": nodes,
        "chain_statuses": chain_statuses,
    })
}

fn pagination_query(offset: Option<u64>, limit: Option<u64>) -> Vec<(String, String)> {
    let mut params = Vec::new();
    if let Some(o) = offset {
        params.push(("offset".into(), o.to_string()));
    }
    if let Some(l) = limit {
        params.push(("limit".into(), l.to_string()));
    }
    params
}

fn print_json(val: &Value) -> Result<(), String> {
    let out = serde_json::to_string_pretty(val)
        .map_err(|e| format!("failed to format JSON output: {e}"))?;
    println!("{out}");
    Ok(())
}

/// Run the local SQLite discovery connector (DISC-002) and print its
/// report. Fully offline: no server client is constructed for it.
pub async fn run_discovery_sqlite(database: &Path, sample_rows: u32) -> Result<(), String> {
    let report = crate::discovery::inventory_sqlite(database, sample_rows).await?;
    print_json(&report)
}

pub fn run_offline_audit_verify(pubkey_b64: &str, file: &PathBuf) -> Result<(), String> {
    let raw_pk = STANDARD
        .decode(pubkey_b64.trim())
        .map_err(|e| format!("invalid base64 in --pubkey: {e}"))?;
    let pubkey: [u8; 32] = raw_pk
        .try_into()
        .map_err(|_| "Ed25519 --pubkey must decode to exactly 32 bytes".to_string())?;

    let report = verify_jsonl_file(file, &pubkey)
        .map_err(|e| format!("audit verification failed: {e}"))?;

    print_json(&json!({
        "verified": true,
        "total_events": report.total_events,
        "signed_events": report.signed_events,
        "unsealed_pending_events": report.unsealed_pending_events,
        "nodes_verified": report.nodes_verified,
    }))
}

pub fn run_offline_audit_bundle(pubkey_b64: &str, file: &PathBuf, out: &PathBuf) -> Result<(), String> {
    use sha2::{Digest, Sha256};

    let raw_pk = STANDARD
        .decode(pubkey_b64.trim())
        .map_err(|e| format!("invalid base64 in --pubkey: {e}"))?;
    let pubkey: [u8; 32] = raw_pk
        .try_into()
        .map_err(|_| "Ed25519 --pubkey must decode to exactly 32 bytes".to_string())?;

    let report = verify_jsonl_file(file, &pubkey)
        .map_err(|e| format!("audit verification failed: {e}"))?;
    let bytes = std::fs::read(file).map_err(|e| format!("failed to read audit log: {e}"))?;
    let digest = Sha256::digest(&bytes);
    let sha256_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();

    let bundle = json!({
        "bundle_version": 1,
        "kind": "tirocrypt.audit-evidence",
        "generated_by": format!("tirocrypt-cli {}", env!("CARGO_PKG_VERSION")),
        "audit_log": {
            "file_name": file.file_name().map(|n| n.to_string_lossy().into_owned()),
            "sha256": sha256_hex,
            "bytes": bytes.len(),
        },
        "audit_pubkey_b64": pubkey_b64.trim(),
        "verification": {
            "verified": true,
            "total_events": report.total_events,
            "signed_events": report.signed_events,
            "unsealed_pending_events": report.unsealed_pending_events,
            "nodes_verified": report.nodes_verified,
        },
    });
    let text = serde_json::to_string_pretty(&bundle)
        .map_err(|e| format!("failed to format bundle: {e}"))?;
    std::fs::write(out, format!("{text}\n"))
        .map_err(|e| format!("failed to write bundle '{}': {e}", out.display()))?;
    print_json(&json!({
        "bundle": out.display().to_string(),
        "verified": true,
        "total_events": report.total_events,
        "sha256": bundle["audit_log"]["sha256"],
    }))
}

pub fn run_audit_timestamp(
    file: &PathBuf,
    out: &PathBuf,
) -> Result<[u8; 32], String> {
    use sha2::{Digest, Sha256};
    let bytes = std::fs::read(file).map_err(|e| format!("failed to read file: {e}"))?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let tsq = crate::timestamp::build_timestamp_req(&digest, nonce);
    std::fs::write(out, &tsq).map_err(|e| format!("failed to write tsq: {e}"))?;
    let sha256_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    print_json(&json!({
        "tsq": out.display().to_string(),
        "sha256": sha256_hex,
        "nonce": nonce,
    }))?;
    Ok(digest)
}

pub async fn submit_timestamp(
    tsq_path: &PathBuf,
    tsa_url: &str,
    tsr_out: &PathBuf,
) -> Result<(), String> {
    let tsq = std::fs::read(tsq_path).map_err(|e| format!("failed to read tsq: {e}"))?;
    let http = reqwest::Client::new();
    let resp = http
        .post(tsa_url)
        .header("Content-Type", "application/timestamp-query")
        .body(tsq)
        .send()
        .await
        .map_err(|e| format!("TSA request failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("TSA returned HTTP {}", resp.status()));
    }
    let der = resp
        .bytes()
        .await
        .map_err(|e| format!("failed to read TSA reply: {e}"))?;
    let status = crate::timestamp::parse_timestamp_resp_status(&der)?;
    if status > 1 {
        return Err(format!("TSA rejected timestamp request (PKIStatus {status})"));
    }
    std::fs::write(tsr_out, &der).map_err(|e| format!("failed to write tsr: {e}"))?;
    print_json(&json!({
        "tsr": tsr_out.display().to_string(),
        "pki_status": status,
    }))
}

pub async fn run_audit_anchor_s3(
    file: &PathBuf,
    endpoint: &str,
    bucket: &str,
    key: &str,
    retain_days: u32,
    region: &str,
) -> Result<(), String> {
    let access = std::env::var("AWS_ACCESS_KEY_ID")
        .map_err(|_| "AWS_ACCESS_KEY_ID not set".to_string())?;
    let secret = Zeroizing::new(
        std::env::var("AWS_SECRET_ACCESS_KEY")
            .map_err(|_| "AWS_SECRET_ACCESS_KEY not set".to_string())?,
    );
    let body = std::fs::read(file).map_err(|e| format!("failed to read bundle: {e}"))?;
    let payload_hash = crate::sigv4::sha256_hex(&body);
    let now = time::OffsetDateTime::now_utc();
    let amz_date = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let retain_until = now + time::Duration::days(i64::from(retain_days));
    let retain_str = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        retain_until.year(),
        u8::from(retain_until.month()),
        retain_until.day(),
        retain_until.hour(),
        retain_until.minute(),
        retain_until.second()
    );
    let endpoint = endpoint.trim_end_matches('/');
    let uri_path = format!("/{bucket}/{key}");
    let url = format!("{endpoint}{uri_path}");
    let host = url
        .split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .ok_or("invalid endpoint")?
        .to_string();
    let headers = vec![
        ("host".to_string(), host),
        ("x-amz-content-sha256".to_string(), payload_hash.clone()),
        ("x-amz-date".to_string(), amz_date.clone()),
        (
            "x-amz-object-lock-mode".to_string(),
            "COMPLIANCE".to_string(),
        ),
        (
            "x-amz-object-lock-retain-until-date".to_string(),
            retain_str.clone(),
        ),
    ];
    let auth = crate::sigv4::sign(
        &crate::sigv4::SigV4 {
            access_key: &access,
            secret_key: &secret,
            region,
            service: "s3",
        },
        "PUT",
        &uri_path,
        "",
        &headers,
        &payload_hash,
        &amz_date,
    );
    let http = reqwest::Client::new();
    let mut req = http.put(&url).header("Authorization", auth);
    for (k, v) in &headers {
        if k != "host" {
            req = req.header(k.as_str(), v.as_str());
        }
    }
    let resp = req
        .body(body)
        .send()
        .await
        .map_err(|e| format!("S3 PUT failed: {e}"))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let text = resp.text().await.unwrap_or_default();
        return Err(format!("S3 PUT returned HTTP {code}: {}", &text[..text.len().min(300)]));
    }
    print_json(&json!({
        "anchored": true,
        "bucket": bucket,
        "key": key,
        "object_lock_mode": "COMPLIANCE",
        "retain_until": retain_str,
        "sha256": payload_hash,
    }))
}

/// Whether a transform error is transient and worth retrying:
/// rate limiting (429) and server-side 5xx only. Client errors,
/// auth failures, and malformed responses are never retried.
fn is_retryable_transform_error(error: &str) -> bool {
    error.contains("server error (429") || error.contains("server error (5")
}

/// Reconcile a transformed JSON document before it is written: the
/// record count and every selected value must match the outputs the
/// server returned, in order.
fn reconcile_json_targets(
    document: &Value,
    selector: &[String],
    outputs: &[String],
    max_records: usize,
) -> Result<(), String> {
    let actual = collect_json_targets(document, selector, max_records)?;
    if actual != outputs {
        return Err(format!(
            "reconciliation failed: transformed document holds {} selected values, expected {}",
            actual.len(),
            outputs.len()
        ));
    }
    Ok(())
}

/// Encrypt or decrypt each target value via the data-plane API, in
/// order, with bounded retries on transient errors. Used by the file
/// transform connectors; errors name the record index and never
/// include a value.
async fn transform_values(
    client: &VaultClient,
    namespace: &str,
    key: &str,
    decrypt: bool,
    aad: Option<&str>,
    targets: &[String],
    max_retries: u32,
) -> Result<Vec<String>, String> {
    let mut outputs = Vec::with_capacity(targets.len());
    for (index, target) in targets.iter().enumerate() {
        let mut attempt = 0u32;
        let output = loop {
            let result: Result<String, String> = async {
        let output = if decrypt {
            let mut body = json!({ "ciphertext": target });
            if let Some(a) = aad {
                body["aad"] = json!(a);
            }
            let res = client
                .post_json(
                    &format!("/v1/namespaces/{namespace}/keys/{key}/decrypt"),
                    &body,
                    true,
                )
                .await
                .map_err(|e| format!("record {index} decrypt failed: {e}"))?;
            let b64 = res.get("plaintext").and_then(Value::as_str).ok_or_else(|| {
                format!("record {index}: missing plaintext in decrypt response")
            })?;
            let decoded = STANDARD.decode(b64).map_err(|e| {
                format!("record {index}: invalid base64 in decrypt response: {e}")
            })?;
            String::from_utf8(decoded)
                .map_err(|_| format!("record {index} decrypted value is not valid UTF-8"))?
        } else {
            let mut body = json!({ "plaintext": STANDARD.encode(target.as_bytes()) });
            if let Some(a) = aad {
                body["aad"] = json!(a);
            }
            let res = client
                .post_json(
                    &format!("/v1/namespaces/{namespace}/keys/{key}/encrypt"),
                    &body,
                    true,
                )
                .await
                .map_err(|e| format!("record {index} encrypt failed: {e}"))?;
            res.get("ciphertext")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("record {index}: missing ciphertext in encrypt response"))?
                .to_string()
        };
            Ok(output)
            }
            .await;
            match result {
                Ok(output) => break output,
                Err(e) if attempt < max_retries && is_retryable_transform_error(&e) => {
                    attempt += 1;
                    tokio::time::sleep(std::time::Duration::from_millis(
                        100 * u64::from(attempt),
                    ))
                    .await;
                }
                Err(e) => return Err(e),
            }
        };
        outputs.push(output);
    }
    Ok(outputs)
}

pub async fn execute(client: &VaultClient, namespace: &str, cmd: Command) -> Result<(), String> {
    match cmd {
        // Intercepted in `main` before any network client exists.
        Command::Discovery { .. } => {
            Err("discovery commands run locally and do not reach this dispatch".to_string())
        }
        Command::Init(args) => {
            let res = client
                .post_json(
                    "/v1/sys/init",
                    &json!({ "threshold": args.threshold, "shares": args.shares }),
                    false,
                )
                .await?;
            print_json(&res)
        }
        Command::Unseal(args) => {
            if args.auto {
                let res = client.post_empty("/v1/sys/unseal/auto", false).await?;
                return print_json(&res);
            }
            let share = resolve_share_input(args.share.as_deref(), args.stdin)?;
            let payload = Zeroizing::new(json!({ "share": share.as_str() }).to_string());
            let body: Value = serde_json::from_str(&payload)
                .map_err(|e| format!("internal JSON error: {e}"))?;
            let res = client.post_json("/v1/sys/unseal", &body, false).await?;
            print_json(&res)
        }
        Command::Rekey { cmd } => match cmd {
            RekeyCommand::Init {
                new_shares,
                new_threshold,
            } => {
                let res = client
                    .post_json(
                        "/v1/sys/rekey/init",
                        &json!({ "new_shares": new_shares, "new_threshold": new_threshold }),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            RekeyCommand::Update {
                nonce,
                share,
                stdin,
            } => {
                let share = resolve_share_input(share.as_deref(), stdin)?;
                let payload =
                    Zeroizing::new(json!({ "nonce": nonce, "share": share.as_str() }).to_string());
                let body: Value = serde_json::from_str(&payload)
                    .map_err(|e| format!("internal JSON error: {e}"))?;
                let res = client.post_json("/v1/sys/rekey/update", &body, false).await?;
                print_json(&res)
            }
            RekeyCommand::Cancel => {
                let res = client
                    .delete("/v1/sys/rekey")
                    .await?
                    .unwrap_or_else(|| json!({ "canceled": true }));
                print_json(&res)
            }
            RekeyCommand::Status => {
                let res = client.get("/v1/sys/rekey/status").await?;
                print_json(&res)
            }
        },
        Command::Seal(args) => match args.cmd {
            None => {
                let res = client.post_empty("/v1/sys/seal", true).await?;
                print_json(&res)
            }
            Some(SealCommand::Migrate {
                target,
                shares,
                stdin,
            }) => {
                let resolved = resolve_shares_list(shares, stdin)?;
                let share_refs: Vec<&str> = resolved.iter().map(|s| s.as_str()).collect();
                let payload = Zeroizing::new(
                    json!({
                        "target": target.as_str(),
                        "shares": share_refs,
                    })
                    .to_string(),
                );
                let body: Value = serde_json::from_str(&payload)
                    .map_err(|e| format!("internal JSON error: {e}"))?;
                let res = client
                    .post_json("/v1/sys/seal/migrate", &body, true)
                    .await?;
                print_json(&res)
            }
        },
        Command::Status => {
            let (_health_code, health) = client.get_allow_503("/v1/sys/health").await?;
            let seal_status = client.get("/v1/sys/seal-status").await?;
            print_json(&json!({
                "health": health,
                "seal_status": seal_status,
            }))
        }
        Command::AuditPubkey => {
            let res = client.get("/v1/sys/audit-pubkey").await?;
            print_json(&res)
        }
        Command::Ns { cmd } => match cmd {
            NsCommand::Create { name } => {
                let res = client
                    .post_json("/v1/namespaces", &json!({ "name": name }), true)
                    .await?;
                print_json(&res)
            }
            NsCommand::List { offset, limit } => {
                let params = pagination_query(offset, limit);
                let res = client.get_with_query("/v1/namespaces", &params, true).await?;
                print_json(&res)
            }
            NsCommand::Get { name } => {
                let res = client
                    .get_with_query(&format!("/v1/namespaces/{name}"), &[], true)
                    .await?;
                print_json(&res)
            }
        },
        Command::Key { cmd } => match cmd {
            KeyCommand::Create {
                name,
                algorithm,
                ff1_format,
                allowed_ops,
                require_aad,
                max_payload_bytes,
                auto_rotate,
                rotation_interval_secs,
            } => {
                let alg: CipherAlgorithm = algorithm.into();
                let mut body = json!({
                    "name": name,
                    "algorithm": alg,
                    "ff1_format": ff1_format,
                    "require_aad": require_aad,
                    "rotation_policy": {
                        "auto_rotate": auto_rotate,
                        "interval_secs": rotation_interval_secs,
                    },
                });
                if let Some(ops) = allowed_ops {
                    body["allowed_ops"] = json!(ops);
                }
                if let Some(max_bytes) = max_payload_bytes {
                    body["max_payload_bytes"] = json!(max_bytes);
                }
                let res = client
                    .post_json(&format!("/v1/namespaces/{namespace}/keys"), &body, true)
                    .await?;
                print_json(&res)
            }
            KeyCommand::Import {
                name,
                dek_file,
                algorithm,
                allowed_ops,
                require_aad,
                max_payload_bytes,
                auto_rotate,
                rotation_interval_secs,
            } => {
                let alg: CipherAlgorithm = algorithm.into();
                if alg == CipherAlgorithm::FpeFf1 {
                    return Err("FF1 key material cannot be imported".into());
                }
                // Read and wrap the DEK locally; it is never sent or
                // printed in clear, and the wrap key is single-use.
                let raw = Zeroizing::new(std::fs::read(&dek_file).map_err(|e| {
                    format!("failed to read DEK file '{}': {e}", dek_file.display())
                })?);
                let dek = Zeroizing::new(parse_dek_bytes(&raw)?);
                let token = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/keys/import-token"),
                        &json!({ "name": name }),
                        true,
                    )
                    .await?;
                let token_id = token
                    .get("token_id")
                    .and_then(Value::as_str)
                    .ok_or("import token response missing token_id")?;
                let token_uuid = Uuid::parse_str(token_id)
                    .map_err(|_| "import token response has malformed token_id".to_string())?;
                let namespace_id = token
                    .get("namespace_id")
                    .and_then(Value::as_str)
                    .ok_or("import token response missing namespace_id")?;
                let namespace_uuid = Uuid::parse_str(namespace_id)
                    .map_err(|_| "import token response has malformed namespace_id".to_string())?;
                let wrapping_key = Zeroizing::new(
                    STANDARD
                        .decode(
                            token
                                .get("wrapping_key")
                                .and_then(Value::as_str)
                                .ok_or("import token response missing wrapping_key")?,
                        )
                        .map_err(|_| {
                            "import token response has malformed wrapping_key".to_string()
                        })?,
                );
                let wrapped = vault_crypto::wrap_imported_dek(
                    &wrapping_key,
                    namespace_uuid,
                    token_uuid,
                    &dek,
                )
                .map_err(|e| format!("failed to wrap DEK for import: {e}"))?;
                let mut body = json!({
                    "name": name,
                    "algorithm": alg,
                    "token_id": token_id,
                    "wrapped_dek": STANDARD.encode(&wrapped),
                    "require_aad": require_aad,
                    "rotation_policy": {
                        "auto_rotate": auto_rotate,
                        "interval_secs": rotation_interval_secs,
                    },
                });
                if let Some(ops) = allowed_ops {
                    body["allowed_ops"] = json!(ops);
                }
                if let Some(max_bytes) = max_payload_bytes {
                    body["max_payload_bytes"] = json!(max_bytes);
                }
                let res = client
                    .post_json(&format!("/v1/namespaces/{namespace}/keys/import"), &body, true)
                    .await?;
                print_json(&res)
            }
            KeyCommand::Get { name } => {
                let res = client
                    .get_with_query(&format!("/v1/namespaces/{namespace}/keys/{name}"), &[], true)
                    .await?;
                print_json(&res)
            }
            KeyCommand::List { offset, limit } => {
                let params = pagination_query(offset, limit);
                let res = client
                    .get_with_query(&format!("/v1/namespaces/{namespace}/keys"), &params, true)
                    .await?;
                print_json(&res)
            }
            KeyCommand::Posture {
                stale_after_days,
                deprecated_algorithms,
            } => {
                let keys =
                    list_all_items(client, &format!("/v1/namespaces/{namespace}/keys")).await?;
                let deprecated: Vec<CipherAlgorithm> = deprecated_algorithms
                    .iter()
                    .map(|a| CipherAlgorithm::from(*a))
                    .collect();
                print_json(&build_key_posture(
                    namespace,
                    &keys,
                    time::OffsetDateTime::now_utc(),
                    stale_after_days,
                    &deprecated,
                ))
            }
            KeyCommand::Versions { name } => {
                let res = client
                    .get_with_query(
                        &format!("/v1/namespaces/{namespace}/keys/{name}/versions"),
                        &[],
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            KeyCommand::Rotate { name } => {
                let res = client
                    .post_empty(
                        &format!("/v1/namespaces/{namespace}/keys/{name}/rotate"),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            KeyCommand::Update {
                name,
                allowed_ops,
                min_decryption_version,
                require_aad,
                max_payload_bytes,
                state,
                auto_rotate,
                rotation_interval_secs,
            } => {
                let mut body = serde_json::Map::new();
                if let Some(ops) = allowed_ops {
                    body.insert("allowed_ops".into(), json!(ops));
                }
                if let Some(min_v) = min_decryption_version {
                    body.insert("min_decryption_version".into(), json!(min_v));
                }
                if let Some(req_aad) = require_aad {
                    body.insert("require_aad".into(), json!(req_aad));
                }
                if let Some(max_b) = max_payload_bytes {
                    body.insert("max_payload_bytes".into(), json!(max_b));
                }
                if let Some(st) = state {
                    let ks: KeyState = st.into();
                    body.insert("state".into(), json!(ks));
                }
                if auto_rotate.is_some() || rotation_interval_secs.is_some() {
                    let (resolved_auto_rotate, resolved_interval_secs) =
                        if auto_rotate.is_none() || rotation_interval_secs.is_none() {
                            let existing = client
                                .get_with_query(
                                    &format!("/v1/namespaces/{namespace}/keys/{name}"),
                                    &[],
                                    true,
                                )
                                .await?;
                            let rp = existing.get("rotation_policy");
                            let cur_auto = rp
                                .and_then(|v| v.get("auto_rotate"))
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let cur_interval = rp
                                .and_then(|v| v.get("interval_secs"))
                                .and_then(Value::as_u64);
                            (
                                auto_rotate.unwrap_or(cur_auto),
                                rotation_interval_secs.or(cur_interval),
                            )
                        } else {
                            (auto_rotate.unwrap_or(false), rotation_interval_secs)
                        };
                    body.insert(
                        "rotation_policy".into(),
                        json!({
                            "auto_rotate": resolved_auto_rotate,
                            "interval_secs": resolved_interval_secs,
                        }),
                    );
                }
                let res = client
                    .patch_json(
                        &format!("/v1/namespaces/{namespace}/keys/{name}"),
                        &Value::Object(body),
                    )
                    .await?;
                print_json(&res)
            }
            KeyCommand::Delete {
                name,
                grace_period_secs,
            } => {
                let path = format!("/v1/namespaces/{namespace}/keys/{name}/delete");
                let res = match grace_period_secs {
                    Some(secs) => {
                        client
                            .post_json(&path, &json!({ "grace_period_secs": secs }), true)
                            .await?
                    }
                    None => client.post_empty(&path, true).await?,
                };
                print_json(&res)
            }
            KeyCommand::CancelDelete { name } => {
                let res = client
                    .post_empty(
                        &format!("/v1/namespaces/{namespace}/keys/{name}/cancel-delete"),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            KeyCommand::PurgeVersions { name } => {
                let res = client
                    .post_empty(
                        &format!("/v1/namespaces/{namespace}/keys/{name}/purge-versions"),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
        },
        Command::Policy { cmd } => match cmd {
            PolicyCommand::Create {
                name,
                rules_json,
                rules_file,
                effect,
                pattern,
                actions,
                algorithms,
            } => {
                let rules = resolve_policy_rules(
                    rules_json,
                    rules_file,
                    effect,
                    pattern,
                    actions,
                    algorithms,
                )?;
                let res = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/policies"),
                        &json!({ "name": name, "rules": rules }),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::Validate {
                name,
                rules_json,
                rules_file,
                effect,
                pattern,
                actions,
                algorithms,
            } => {
                let rules = resolve_policy_rules(
                    rules_json,
                    rules_file,
                    effect,
                    pattern,
                    actions,
                    algorithms,
                )?;
                let res = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/policies/validate"),
                        &json!({ "name": name, "rules": rules }),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::Plan { file } => {
                let policies = read_policy_plan_file(&file)?;
                let plan_hash = policy_plan_hash(&policies)?;
                let mut results = Vec::with_capacity(policies.len());
                for policy in &policies {
                    let res = client
                        .post_json(
                            &format!("/v1/namespaces/{namespace}/policies/validate"),
                            &json!({ "name": policy.name, "rules": policy.rules }),
                            true,
                        )
                        .await
                        .map_err(|e| format!("policy '{}' failed validation: {e}", policy.name))?;
                    results.push(res);
                }
                print_json(&json!({
                    "namespace": namespace,
                    "valid": true,
                    "plan_hash": plan_hash,
                    "policy_count": results.len(),
                    "policies": results,
                }))
            }
            PolicyCommand::Apply { file, approved_hash } => {
                let policies = read_policy_plan_file(&file)?;
                let plan_hash = policy_plan_hash(&policies)?;
                if let Some(approved) = &approved_hash {
                    if approved.trim() != plan_hash {
                        return Err(format!(
                            "plan hash mismatch: approved {approved}, current {plan_hash}; re-review the plan and approve its current hash"
                        ));
                    }
                }
                // Validate the complete plan before mutating any policy.
                for policy in &policies {
                    client
                        .post_json(
                            &format!("/v1/namespaces/{namespace}/policies/validate"),
                            &json!({ "name": policy.name, "rules": policy.rules }),
                            true,
                        )
                        .await
                        .map_err(|e| {
                            format!("policy '{}' failed validation: {e}", policy.name)
                        })?;
                }
                let mut results = Vec::with_capacity(policies.len());
                let mut applied: Vec<AppliedPolicy> = Vec::new();
                let mut apply_error: Option<String> = None;
                for policy in &policies {
                    // On a mutation error the request may still have
                    // committed server-side, so the error also carries a
                    // compensating entry for this policy itself.
                    let step_result: Result<AppliedPolicy, (String, Option<AppliedPolicy>)> = async {
                        let desired_rules = serde_json::to_value(&policy.rules).map_err(|e| {
                            (format!("failed to encode policy rules: {e}"), None)
                        })?;
                        let policy_path =
                            format!("/v1/namespaces/{namespace}/policies/{}", policy.name);
                        let existing = client.get_optional(&policy_path).await.map_err(|e| {
                            (format!("policy '{}' lookup failed: {e}", policy.name), None)
                        })?;
                        let action = policy_apply_action(existing.as_ref(), &desired_rules);
                        match action {
                            PolicyApplyAction::Create => {
                                client
                                    .post_json(
                                        &format!("/v1/namespaces/{namespace}/policies"),
                                        &json!({ "name": policy.name, "rules": policy.rules }),
                                        true,
                                    )
                                    .await
                                    .map_err(|e| {
                                        (
                                            format!("policy '{}' create failed: {e}", policy.name),
                                            Some(AppliedPolicy::Created {
                                                name: policy.name.clone(),
                                            }),
                                        )
                                    })?;
                                Ok(AppliedPolicy::Created {
                                    name: policy.name.clone(),
                                })
                            }
                            PolicyApplyAction::Update => {
                                // Refuse to mutate without a restorable
                                // snapshot of the previous rules.
                                let previous_rules = existing
                                    .as_ref()
                                    .and_then(|p| p.get("rules"))
                                    .filter(|r| r.is_array())
                                    .cloned()
                                    .ok_or_else(|| {
                                        (
                                            format!(
                                                "policy '{}' existing rules are not an array; refusing to update without a restorable snapshot",
                                                policy.name
                                            ),
                                            None,
                                        )
                                    })?;
                                client
                                    .put_json(&policy_path, &json!({ "rules": policy.rules }))
                                    .await
                                    .map_err(|e| {
                                        (
                                            format!("policy '{}' update failed: {e}", policy.name),
                                            Some(AppliedPolicy::Updated {
                                                name: policy.name.clone(),
                                                previous_rules: previous_rules.clone(),
                                            }),
                                        )
                                    })?;
                                Ok(AppliedPolicy::Updated {
                                    name: policy.name.clone(),
                                    previous_rules,
                                })
                            }
                            PolicyApplyAction::Unchanged => Ok(AppliedPolicy::Unchanged {
                                name: policy.name.clone(),
                            }),
                        }
                    }
                    .await;
                    match step_result {
                        Ok(done) => {
                            results.push(json!({
                                "name": policy.name,
                                "action": match &done {
                                    AppliedPolicy::Created { .. } => "create",
                                    AppliedPolicy::Updated { .. } => "update",
                                    AppliedPolicy::Unchanged { .. } => "unchanged",
                                },
                            }));
                            applied.push(done);
                        }
                        Err((e, maybe_applied)) => {
                            if let Some(done) = maybe_applied {
                                applied.push(done);
                            }
                            apply_error = Some(e);
                            break;
                        }
                    }
                }
                if let Some(error) = apply_error {
                    // Atomic apply: undo every mutation made (including a
                    // possibly-committed failing step), in reverse order,
                    // then verify each policy is back to its prior state.
                    // Anything not verified restored is named in the error.
                    let steps = rollback_plan(&applied);
                    let step_count = steps.len();
                    let mut unrestored: Vec<String> = Vec::new();
                    for step in steps {
                        match step {
                            RollbackStep::Delete { name } => {
                                let path =
                                    format!("/v1/namespaces/{namespace}/policies/{name}");
                                let _ = client.delete(&path).await;
                                match client.get_optional(&path).await {
                                    Ok(None) => {}
                                    Ok(Some(_)) => unrestored
                                        .push(format!("{name} (still present after delete)")),
                                    Err(e) => unrestored
                                        .push(format!("{name} (rollback verify failed: {e})")),
                                }
                            }
                            RollbackStep::Restore {
                                name,
                                previous_rules,
                            } => {
                                let path =
                                    format!("/v1/namespaces/{namespace}/policies/{name}");
                                let _ = client
                                    .put_json(&path, &json!({ "rules": previous_rules }))
                                    .await;
                                match client.get_optional(&path).await {
                                    Ok(Some(p))
                                        if p.get("rules") == Some(&previous_rules) => {}
                                    Ok(_) => unrestored.push(format!(
                                        "{name} (rules do not match pre-apply state)"
                                    )),
                                    Err(e) => unrestored
                                        .push(format!("{name} (rollback verify failed: {e})")),
                                }
                            }
                        }
                    }
                    if unrestored.is_empty() {
                        return Err(format!(
                            "{error}; apply rolled back and verified {step_count} changed policies restored to their pre-apply state"
                        ));
                    }
                    return Err(format!(
                        "{error}; rollback incomplete, could not restore: {}",
                        unrestored.join(", ")
                    ));
                }
                print_json(&json!({
                    "namespace": namespace,
                    "applied": true,
                    "plan_hash": plan_hash,
                    "policy_count": results.len(),
                    "policies": results,
                }))
            }
            PolicyCommand::Drift { file } => {
                let policies = read_policy_plan_file(&file)?;
                for policy in &policies {
                    client
                        .post_json(
                            &format!("/v1/namespaces/{namespace}/policies/validate"),
                            &json!({ "name": policy.name, "rules": policy.rules }),
                            true,
                        )
                        .await
                        .map_err(|e| {
                            format!("policy '{}' failed validation: {e}", policy.name)
                        })?;
                }
                let mut existing = std::collections::HashMap::new();
                let mut offset = 0u64;
                loop {
                    let page = client
                        .get_with_query(
                            &format!("/v1/namespaces/{namespace}/policies"),
                            &[
                                ("offset".into(), offset.to_string()),
                                ("limit".into(), "500".into()),
                            ],
                            true,
                        )
                        .await?;
                    let items = page
                        .get("items")
                        .and_then(Value::as_array)
                        .ok_or("policy list response missing items")?;
                    for item in items {
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .ok_or("policy list item missing name")?;
                        existing.insert(name.to_string(), item.clone());
                    }
                    match page.get("next_offset").and_then(Value::as_u64) {
                        Some(next) => offset = next,
                        None => break,
                    }
                }
                let entries = build_policy_drift(&policies, &existing)?;
                let drift = entries.iter().any(|e| e.action != "unchanged");
                print_json(&json!({
                    "namespace": namespace,
                    "drift": drift,
                    "policy_count": entries.len(),
                    "policies": entries.iter().map(|e| json!({
                        "name": e.name,
                        "action": e.action,
                    })).collect::<Vec<_>>(),
                }))
            }
            PolicyCommand::Update {
                name,
                rules_json,
                rules_file,
                effect,
                pattern,
                actions,
                algorithms,
            } => {
                let rules = resolve_policy_rules(
                    rules_json,
                    rules_file,
                    effect,
                    pattern,
                    actions,
                    algorithms,
                )?;
                let res = client
                    .put_json(
                        &format!("/v1/namespaces/{namespace}/policies/{name}"),
                        &json!({ "rules": rules }),
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::Get { name } => {
                let res = client
                    .get_with_query(
                        &format!("/v1/namespaces/{namespace}/policies/{name}"),
                        &[],
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::List { offset, limit } => {
                let params = pagination_query(offset, limit);
                let res = client
                    .get_with_query(
                        &format!("/v1/namespaces/{namespace}/policies"),
                        &params,
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::Bindings { name } => {
                let res = client
                    .get_with_query(
                        &format!("/v1/namespaces/{namespace}/policies/{name}/bindings"),
                        &[],
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::Delete { name } => {
                client
                    .delete(&format!("/v1/namespaces/{namespace}/policies/{name}"))
                    .await?;
                print_json(&json!({ "deleted": true, "name": name }))
            }
            PolicyCommand::Bind {
                policy_name,
                subject_type,
                subject_id,
            } => {
                let st: SubjectType = subject_type.into();
                let res = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/policies/{policy_name}/bindings"),
                        &json!({ "subject_type": st, "subject_id": subject_id }),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            PolicyCommand::Unbind {
                policy_name,
                binding_id,
            } => {
                client
                    .delete(&format!(
                        "/v1/namespaces/{namespace}/policies/{policy_name}/bindings/{binding_id}"
                    ))
                    .await?;
                print_json(&json!({ "unbound": true, "binding_id": binding_id }))
            }
        },
        Command::Token { cmd } => match cmd {
            TokenCommand::Create {
                name,
                policy_ids,
                ttl_secs,
            } => {
                let res = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/tokens"),
                        &json!({
                            "name": name,
                            "policy_ids": policy_ids,
                            "ttl_secs": ttl_secs,
                        }),
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            TokenCommand::List { offset, limit } => {
                let params = pagination_query(offset, limit);
                let res = client
                    .get_with_query(&format!("/v1/namespaces/{namespace}/tokens"), &params, true)
                    .await?;
                print_json(&res)
            }
            TokenCommand::Revoke { id } => {
                let res = client
                    .delete(&format!("/v1/namespaces/{namespace}/tokens/{id}"))
                    .await?
                    .unwrap_or_else(|| json!({ "revoked": true }));
                print_json(&res)
            }
        },
        Command::Encrypt(args) => {
            let plaintext_b64 = Zeroizing::new(
                match (args.plaintext.as_deref(), args.stdin, args.plaintext_b64) {
                    (Some(_), _, Some(_)) | (_, true, Some(_)) => {
                        return Err(
                            "specify only one of <PLAINTEXT>, --stdin, or --plaintext-b64".into(),
                        );
                    }
                    (Some("-"), _, None) | (None, true, None) => {
                        let bytes = read_stdin_bytes()?;
                        STANDARD.encode(bytes.as_slice())
                    }
                    (Some(s), false, None) => STANDARD.encode(s.as_bytes()),
                    (Some(_), true, None) => {
                        return Err("cannot specify both <PLAINTEXT> and --stdin".into())
                    }
                    (None, false, Some(b64)) => b64,
                    (None, false, None) => {
                        return Err(
                            "plaintext is required (pass <PLAINTEXT>, '-', --stdin, or --plaintext-b64)"
                                .into(),
                        );
                    }
                },
            );
            let aad = resolve_aad_b64(args.aad, args.aad_b64)?;
            let mut body = json!({ "plaintext": plaintext_b64.as_str() });
            if let Some(a) = aad {
                body["aad"] = json!(a);
            }
            let res = client
                .post_json(
                    &format!("/v1/namespaces/{namespace}/keys/{}/encrypt", args.key_spec),
                    &body,
                    true,
                )
                .await?;
            print_json(&res)
        }
        Command::Decrypt(args) => {
            let ciphertext = match (args.ciphertext.as_deref(), args.stdin) {
                (Some("-"), _) | (None, true) => read_stdin_trimmed_secret("ciphertext")?.to_string(),
                (Some(s), false) => s.trim().to_string(),
                (Some(_), true) => {
                    return Err("cannot specify both <CIPHERTEXT> and --stdin".into())
                }
                (None, false) => {
                    return Err("ciphertext is required (pass <CIPHERTEXT>, '-', or --stdin)".into())
                }
            };
            let aad = resolve_aad_b64(args.aad, args.aad_b64)?;
            let mut body = json!({ "ciphertext": ciphertext });
            if let Some(a) = aad {
                body["aad"] = json!(a);
            }
            if let Some(v) = args.key_version {
                body["key_version"] = json!(v);
            }
            let res = client
                .post_json(
                    &format!("/v1/namespaces/{namespace}/keys/{}/decrypt", args.key_spec),
                    &body,
                    true,
                )
                .await?;

            let b64 = res
                .get("plaintext")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "missing plaintext in decrypt response".to_string())?;
            let decoded = Zeroizing::new(
                STANDARD
                    .decode(b64)
                    .map_err(|e| format!("invalid base64 in decrypt response: {e}"))?,
            );

            if args.raw {
                let mut out = std::io::stdout().lock();
                out.write_all(&decoded)
                    .and_then(|()| out.flush())
                    .map_err(|e| format!("failed to write decrypted bytes: {e}"))?;
                return Ok(());
            }

            let key_version = res
                .get("key_version")
                .and_then(|v| v.as_u64())
                .unwrap_or(0);
            let mut out = json!({
                "plaintext_b64": b64,
                "key_version": key_version,
            });
            if let Ok(utf8) = std::str::from_utf8(&decoded) {
                out["plaintext"] = json!(utf8);
            }
            print_json(&out)
        }
        Command::Rewrap(args) => {
            let ciphertext = match (args.ciphertext.as_deref(), args.stdin) {
                (Some("-"), _) | (None, true) => read_stdin_trimmed_secret("ciphertext")?.to_string(),
                (Some(s), false) => s.trim().to_string(),
                (Some(_), true) => {
                    return Err("cannot specify both <CIPHERTEXT> and --stdin".into())
                }
                (None, false) => {
                    return Err("ciphertext is required (pass <CIPHERTEXT>, '-', or --stdin)".into())
                }
            };
            let aad = resolve_aad_b64(args.aad, args.aad_b64)?;
            let mut body = json!({ "ciphertext": ciphertext });
            if let Some(a) = aad {
                body["aad"] = json!(a);
            }
            if let Some(v) = args.key_version {
                body["key_version"] = json!(v);
            }
            let res = client
                .post_json(
                    &format!("/v1/namespaces/{namespace}/keys/{}/rewrap", args.key_spec),
                    &body,
                    true,
                )
                .await?;
            print_json(&res)
        }
        Command::Transform { cmd } => match cmd {
            TransformCommand::Json(args) => {
                let selectors = parse_json_selectors(&args.selector)?;
                let raw = read_bounded_input(&args.input, args.max_bytes)?;
                let mut document: Value = serde_json::from_str(&raw).map_err(|e| {
                    format!("invalid JSON in '{}': {e}", args.input.display())
                })?;
                // Validate every record of every selected field before
                // any transform call (MIG-006 coordinated pass).
                let mut groups = Vec::with_capacity(selectors.len());
                for (selector, raw_selector) in selectors.iter().zip(&args.selector) {
                    let targets = collect_json_targets(&document, selector, args.max_records)?;
                    if args.require_unique {
                        check_unique_targets(raw_selector, &targets)?;
                    }
                    groups.push(targets);
                }
                let records = groups.first().map_or(0, Vec::len);
                if args.dry_run {
                    let mut summary = json!({
                        "input": args.input.display().to_string(),
                        "selectors": args.selector,
                        "mode": if args.decrypt { "decrypt" } else { "encrypt" },
                        "dry_run": true,
                        "records": records,
                        "total_values": groups.iter().map(Vec::len).sum::<usize>(),
                    });
                    // Keep the pre-multi-field summary key for the
                    // common single-selector invocation.
                    if args.selector.len() == 1 {
                        summary["selector"] = json!(args.selector[0]);
                    }
                    return print_json(&summary);
                }
                let aad = resolve_aad_b64(args.aad, args.aad_b64)?;
                for (selector, targets) in selectors.iter().zip(&groups) {
                    let outputs = transform_values(
                        client,
                        namespace,
                        &args.key,
                        args.decrypt,
                        aad.as_deref(),
                        targets,
                        args.max_retries,
                    )
                    .await?;
                    apply_json_targets(&mut document, selector, &outputs, args.max_records)?;
                    reconcile_json_targets(&document, selector, &outputs, args.max_records)?;
                }
                let mut serialized = serde_json::to_string(&document)
                    .map_err(|e| format!("failed to serialize transformed document: {e}"))?;
                serialized.push('\n');
                write_file_atomic(&args.output, serialized.as_bytes())?;
                let mut summary = json!({
                    "input": args.input.display().to_string(),
                    "output": args.output.display().to_string(),
                    "selectors": args.selector,
                    "mode": if args.decrypt { "decrypt" } else { "encrypt" },
                    "records": records,
                    "total_values": groups.iter().map(Vec::len).sum::<usize>(),
                });
                if args.selector.len() == 1 {
                    summary["selector"] = json!(args.selector[0]);
                }
                print_json(&summary)
            }
            TransformCommand::Csv(args) => {
                let raw = read_bounded_input(&args.input, args.max_bytes)?;
                let mut rows = parse_csv(&raw)
                    .map_err(|e| format!("invalid CSV in '{}': {e}", args.input.display()))?;
                let columns = csv_column_indices(&rows[0], &args.column)?;
                if rows.len() - 1 > args.max_records {
                    return Err(format!(
                        "document has {} rows, exceeding --max-records {}",
                        rows.len() - 1,
                        args.max_records
                    ));
                }
                // Collect every selected column before any transform
                // call (MIG-006 coordinated pass).
                let mut groups = Vec::with_capacity(columns.len());
                for (column, name) in columns.iter().zip(&args.column) {
                    let targets: Vec<String> =
                        rows[1..].iter().map(|row| row[*column].clone()).collect();
                    if args.require_unique {
                        check_unique_targets(name, &targets)?;
                    }
                    groups.push(targets);
                }
                let records = groups.first().map_or(0, Vec::len);
                if args.dry_run {
                    let mut summary = json!({
                        "input": args.input.display().to_string(),
                        "columns": args.column,
                        "mode": if args.decrypt { "decrypt" } else { "encrypt" },
                        "dry_run": true,
                        "records": records,
                        "total_values": groups.iter().map(Vec::len).sum::<usize>(),
                    });
                    // Keep the pre-multi-column summary key for the
                    // common single-column invocation.
                    if args.column.len() == 1 {
                        summary["column"] = json!(args.column[0]);
                    }
                    return print_json(&summary);
                }
                let aad = resolve_aad_b64(args.aad, args.aad_b64)?;
                let mut all_outputs = Vec::with_capacity(columns.len());
                for (column, targets) in columns.iter().zip(&groups) {
                    let outputs = transform_values(
                        client,
                        namespace,
                        &args.key,
                        args.decrypt,
                        aad.as_deref(),
                        targets,
                        args.max_retries,
                    )
                    .await?;
                    for (row, output) in rows[1..].iter_mut().zip(outputs.iter()) {
                        row[*column] = output.clone();
                    }
                    all_outputs.push(outputs);
                }
                let serialized = reconcile_csv_rows(&rows, &columns, &all_outputs)?;
                write_file_atomic(&args.output, serialized.as_bytes())?;
                let mut summary = json!({
                    "input": args.input.display().to_string(),
                    "output": args.output.display().to_string(),
                    "columns": args.column,
                    "mode": if args.decrypt { "decrypt" } else { "encrypt" },
                    "records": records,
                    "total_values": all_outputs.iter().map(Vec::len).sum::<usize>(),
                });
                // Keep the pre-multi-column summary key for the
                // common single-column invocation.
                if args.column.len() == 1 {
                    summary["column"] = json!(args.column[0]);
                }
                print_json(&summary)
            }
        },
        Command::Datakey { cmd } => match cmd {
            DatakeyCommand::Generate {
                key_spec,
                aad,
                aad_b64,
                no_plaintext,
            } => {
                let aad = resolve_aad_b64(aad, aad_b64)?;
                let mut body = json!({ "return_plaintext": !no_plaintext });
                if let Some(a) = aad {
                    body["aad"] = json!(a);
                }
                let res = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/keys/{key_spec}/datakey"),
                        &body,
                        true,
                    )
                    .await?;
                print_json(&res)
            }
            DatakeyCommand::Decrypt {
                key_spec,
                wrapped_key,
                aad,
                aad_b64,
                key_version,
            } => {
                let aad = resolve_aad_b64(aad, aad_b64)?;
                let mut body = json!({ "wrapped_key": wrapped_key });
                if let Some(a) = aad {
                    body["aad"] = json!(a);
                }
                if let Some(v) = key_version {
                    body["key_version"] = json!(v);
                }
                let res = client
                    .post_json(
                        &format!("/v1/namespaces/{namespace}/keys/{key_spec}/datakey/decrypt"),
                        &body,
                        true,
                    )
                    .await?;
                print_json(&res)
            }
        },
        Command::Audit { cmd } => match cmd {
            AuditCommand::Query {
                action,
                key_spec,
                from,
                to,
                offset,
                limit,
            } => {
                let mut params = Vec::new();
                if let Some(a) = action {
                    params.push(("action".into(), a));
                }
                if let Some(k) = key_spec {
                    params.push(("key_spec".into(), k));
                }
                if let Some(f) = from {
                    params.push(("from".into(), f));
                }
                if let Some(t) = to {
                    params.push(("to".into(), t));
                }
                if let Some(o) = offset {
                    params.push(("offset".into(), o.to_string()));
                }
                if let Some(l) = limit {
                    params.push(("limit".into(), l.to_string()));
                }
                let res = client
                    .get_with_query(&format!("/v1/namespaces/{namespace}/audit"), &params, true)
                    .await?;
                print_json(&res)
            }
            AuditCommand::Inventory {
                stale_after_days,
                deprecated_algorithms,
                plan,
            } => {
                // Parse the plan before any server call so a malformed
                // plan fails closed with no partial report.
                let desired = match &plan {
                    Some(path) => Some(read_policy_plan_file(path)?),
                    None => None,
                };
                // Server-validate the plan, mirroring `policy drift`, so
                // an invalid rule errors instead of producing findings.
                if let Some(desired) = &desired {
                    for policy in desired {
                        client
                            .post_json(
                                &format!("/v1/namespaces/{namespace}/policies/validate"),
                                &json!({ "name": policy.name, "rules": policy.rules }),
                                true,
                            )
                            .await
                            .map_err(|e| {
                                format!("policy '{}' failed validation: {e}", policy.name)
                            })?;
                    }
                }
                let keys =
                    list_all_items(client, &format!("/v1/namespaces/{namespace}/keys")).await?;
                let policies =
                    list_all_items(client, &format!("/v1/namespaces/{namespace}/policies"))
                        .await?;
                let tokens =
                    list_all_items(client, &format!("/v1/namespaces/{namespace}/tokens")).await?;
                let deprecated: Vec<CipherAlgorithm> = deprecated_algorithms
                    .iter()
                    .map(|a| CipherAlgorithm::from(*a))
                    .collect();
                print_json(&build_encryption_inventory(
                    namespace,
                    &keys,
                    &policies,
                    &tokens,
                    time::OffsetDateTime::now_utc(),
                    stale_after_days,
                    &deprecated,
                    desired.as_deref(),
                )?)
            }
            AuditCommand::Report {
                from,
                to,
                max_events,
            } => {
                if max_events == 0 {
                    return Err("--max-events must be at least 1".into());
                }
                let mut events = Vec::new();
                let mut truncated = false;
                let mut offset = 0u64;
                loop {
                    let mut params = Vec::new();
                    if let Some(f) = &from {
                        params.push(("from".into(), f.clone()));
                    }
                    if let Some(t) = &to {
                        params.push(("to".into(), t.clone()));
                    }
                    params.push(("offset".into(), offset.to_string()));
                    params.push(("limit".into(), "500".into()));
                    let page = client
                        .get_with_query(
                            &format!("/v1/namespaces/{namespace}/audit"),
                            &params,
                            true,
                        )
                        .await?;
                    let items = page
                        .get("events")
                        .and_then(Value::as_array)
                        .ok_or("audit response missing events")?;
                    let total = page.get("total").and_then(Value::as_u64).unwrap_or(0);
                    events.extend(items.iter().cloned());
                    let next_offset = offset + items.len() as u64;
                    if next_offset < total {
                        if (events.len() as u64) < max_events {
                            offset = next_offset;
                        } else {
                            truncated = true;
                            break;
                        }
                    } else {
                        break;
                    }
                }
                events.truncate(max_events as usize);
                print_json(&build_access_review(
                    namespace,
                    &events,
                    from.as_deref(),
                    to.as_deref(),
                    truncated,
                ))
            }
            AuditCommand::Verify { pubkey, file } => run_offline_audit_verify(&pubkey, &file),
            AuditCommand::Bundle { pubkey, out, file } => {
                run_offline_audit_bundle(&pubkey, &file, &out)
            }
            AuditCommand::Timestamp {
                out,
                tsa_url,
                tsr_out,
                file,
            } => {
                run_audit_timestamp(&file, &out)?;
                if let Some(url) = tsa_url {
                    let tsr = tsr_out.ok_or("--tsr-out is required with --tsa-url")?;
                    submit_timestamp(&out, &url, &tsr).await?;
                }
                Ok(())
            }
            AuditCommand::AnchorS3 {
                endpoint,
                bucket,
                key,
                retain_days,
                region,
                file,
            } => {
                run_audit_anchor_s3(&file, &endpoint, &bucket, &key, retain_days, &region).await
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_aad_b64_handles_plain_b64_and_conflict() {
        assert_eq!(resolve_aad_b64(None, None).unwrap(), None);
        assert_eq!(
            resolve_aad_b64(Some("tenant=acme".into()), None).unwrap(),
            Some(STANDARD.encode(b"tenant=acme"))
        );
        assert_eq!(
            resolve_aad_b64(None, Some("dGVuYW50".into())).unwrap(),
            Some("dGVuYW50".into())
        );
        assert!(resolve_aad_b64(Some("a".into()), Some("b".into())).is_err());
    }

    #[test]
    fn policy_rules_carry_algorithm_restrictions() {
        // Plan files may carry POL-001 algorithm restrictions...
        let policies = parse_policy_plan_str(
            r#"{
                "policies": [{
                    "name": "aes-only",
                    "rules": [{
                        "effect": "Allow",
                        "key_spec_pattern": "app-*",
                        "actions": ["Encrypt"],
                        "algorithms": ["HkdfAes256Gcm", "Aes256GcmSiv"]
                    }]
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(
            policies[0].rules[0].algorithms,
            vec![CipherAlgorithm::HkdfAes256Gcm, CipherAlgorithm::Aes256GcmSiv]
        );
        // ...and plan files written before the field existed still
        // parse, with an unrestricted (empty) algorithm list.
        let legacy = parse_policy_plan_str(
            r#"{
                "policies": [{
                    "name": "legacy",
                    "rules": [{
                        "effect": "Allow",
                        "key_spec_pattern": "app-*",
                        "actions": ["Encrypt"]
                    }]
                }]
            }"#,
        )
        .unwrap();
        assert!(legacy[0].rules[0].algorithms.is_empty());

        // The inline --pattern/--actions form maps --algorithms
        // through the same algorithm names as key creation.
        let rules = resolve_policy_rules(
            None,
            None,
            EffectArg::Allow,
            Some("app-*".into()),
            vec!["Encrypt".into()],
            vec![AlgorithmArg::XChaCha20Poly1305],
        )
        .unwrap();
        assert_eq!(rules[0].algorithms, vec![CipherAlgorithm::XChaCha20Poly1305]);
    }

    #[test]
    fn policy_plan_parses_valid_document_and_rejects_duplicates_and_empty() {
        let policies = parse_policy_plan_str(
            r#"{
                "policies": [{
                    "name": "app",
                    "rules": [{
                        "effect": "Allow",
                        "key_spec_pattern": "app-*",
                        "actions": ["Encrypt"]
                    }]
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].name, "app");
        assert_eq!(policies[0].rules[0].actions, vec![Action::Encrypt]);

        assert!(parse_policy_plan_str(r#"{ "policies": [] }"#)
            .unwrap_err()
            .contains("at least one policy"));
        assert!(parse_policy_plan_str(
            r#"{
                "policies": [
                    {"name": "app", "rules": []},
                    {"name": "app", "rules": []}
                ]
            }"#,
        )
        .unwrap_err()
        .contains("duplicate policy name 'app'"));
        assert!(parse_policy_plan_str(
            r#"{ "policies": [{"name": " ", "rules": []}] }"#,
        )
        .unwrap_err()
        .contains("must not be empty"));
    }

    #[test]
    fn policy_plan_yaml_matches_json_and_fails_closed() {
        let json = r#"{
            "policies": [{
                "name": "aes-only",
                "rules": [{
                    "effect": "Allow",
                    "key_spec_pattern": "app-*",
                    "actions": ["Encrypt"],
                    "algorithms": ["HkdfAes256Gcm"]
                }]
            }]
        }"#;
        let yaml = "\
policies:
  - name: aes-only
    rules:
      - effect: Allow
        key_spec_pattern: app-*
        actions: [Encrypt]
        algorithms: [HkdfAes256Gcm]
";
        // The same plan in YAML parses to the same typed policies
        // and therefore to the same canonical plan hash, so an
        // approved hash binds either representation.
        let from_json = parse_policy_plan_str(json).unwrap();
        let from_yaml = parse_policy_plan_yaml_str(yaml).unwrap();
        assert_eq!(from_yaml, from_json);
        assert_eq!(
            policy_plan_hash(&from_yaml).unwrap(),
            policy_plan_hash(&from_json).unwrap()
        );
        assert_eq!(
            from_yaml[0].rules[0].algorithms,
            vec![CipherAlgorithm::HkdfAes256Gcm]
        );

        // The shared post-parse checks apply to YAML identically.
        assert!(parse_policy_plan_yaml_str("policies: []")
            .unwrap_err()
            .contains("at least one policy"));
        assert!(parse_policy_plan_yaml_str(
            "policies:\n  - {name: app, rules: []}\n  - {name: app, rules: []}\n"
        )
        .unwrap_err()
        .contains("duplicate policy name 'app'"));

        // Fail closed: malformed, empty, multi-document, and
        // unknown-enum YAML are all errors, never a partial plan.
        for bad in [
            "policies: [",
            "",
            "policies: []\n---\npolicies: []\n",
            "policies:\n  - name: app\n    rules:\n      - {effect: Allow, key_spec_pattern: 'x', actions: [Fly]}\n",
        ] {
            assert!(
                parse_policy_plan_yaml_str(bad).is_err(),
                "must reject: {bad:?}"
            );
        }

        // Extension routing: only .yaml/.yml (any case) select YAML.
        assert!(is_yaml_path(Path::new("plan.yaml")));
        assert!(is_yaml_path(Path::new("plan.YML")));
        assert!(!is_yaml_path(Path::new("plan.json")));
        assert!(!is_yaml_path(Path::new("plan")));

        // End to end through the file readers for both formats.
        let dir = std::env::temp_dir().join(format!("tc-yaml-plan-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let yaml_path = dir.join("plan.yaml");
        let json_path = dir.join("plan.json");
        std::fs::write(&yaml_path, yaml).unwrap();
        std::fs::write(&json_path, json).unwrap();
        assert_eq!(
            read_policy_plan_file(&yaml_path).unwrap(),
            read_policy_plan_file(&json_path).unwrap()
        );
        // A YAML rules file resolves through the same path as JSON.
        let rules_path = dir.join("rules.yml");
        std::fs::write(
            &rules_path,
            "- {effect: Deny, key_spec_pattern: 'secret-*', actions: [Decrypt]}\n",
        )
        .unwrap();
        let rules = resolve_policy_rules(
            None,
            Some(rules_path),
            EffectArg::Allow,
            None,
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(rules[0].effect, Effect::Deny);
        assert_eq!(rules[0].actions, vec![Action::Decrypt]);

        // A malformed YAML rules file fails closed too.
        let bad_rules_path = dir.join("bad.yml");
        std::fs::write(
            &bad_rules_path,
            "- {effect: Allow, key_spec_pattern: 'x', actions: [Fly]}\n",
        )
        .unwrap();
        assert!(resolve_policy_rules(
            None,
            Some(bad_rules_path),
            EffectArg::Allow,
            None,
            vec![],
            vec![],
        )
        .unwrap_err()
        .contains("invalid YAML"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn policy_plan_yaml_scalar_coercion_is_pinned() {
        // serde_yaml coerces any scalar into a string field as its
        // text form, where the JSON parser rejects non-string
        // scalars. The coerced string is exactly what the plan
        // hash binds and what gets applied, so this wider input is
        // safe — and pinned so a parser bump cannot change it
        // silently.
        let coerced =
            parse_policy_plan_yaml_str("policies:\n  - {name: 123, rules: []}\n").unwrap();
        assert_eq!(coerced[0].name, "123");
        assert!(parse_policy_plan_str(
            r#"{ "policies": [{ "name": 123, "rules": [] }] }"#
        )
        .is_err());
    }

    #[test]
    fn policy_apply_action_distinguishes_create_update_and_unchanged() {
        let rules = json!([{
            "effect": "Allow",
            "key_spec_pattern": "app-*",
            "actions": ["Encrypt"]
        }]);
        assert_eq!(policy_apply_action(None, &rules), PolicyApplyAction::Create);
        assert_eq!(
            policy_apply_action(Some(&json!({ "rules": rules })), &rules),
            PolicyApplyAction::Unchanged
        );
        assert_eq!(
            policy_apply_action(Some(&json!({ "rules": [] })), &rules),
            PolicyApplyAction::Update
        );

        // POL-001: a reordered algorithms set, or an absent field
        // versus an empty list, is unchanged — not an update.
        let restricted = json!([{
            "effect": "Allow",
            "key_spec_pattern": "app-*",
            "actions": ["Encrypt"],
            "algorithms": ["HkdfAes256Gcm", "Aes256GcmSiv"]
        }]);
        let reordered = json!([{
            "effect": "Allow",
            "key_spec_pattern": "app-*",
            "actions": ["Encrypt"],
            "algorithms": ["Aes256GcmSiv", "HkdfAes256Gcm"]
        }]);
        assert_eq!(
            policy_apply_action(Some(&json!({ "rules": reordered })), &restricted),
            PolicyApplyAction::Unchanged
        );
        let empty_list = json!([{
            "effect": "Allow",
            "key_spec_pattern": "app-*",
            "actions": ["Encrypt"],
            "algorithms": []
        }]);
        assert_eq!(
            policy_apply_action(Some(&json!({ "rules": rules })), &empty_list),
            PolicyApplyAction::Unchanged
        );
    }

    #[test]
    fn json_transform_collect_apply_and_bounds() {
        let selector = parse_json_selector("user.email").unwrap();
        assert!(parse_json_selector("").is_err());
        assert!(parse_json_selector("a..b").is_err());
        assert!(parse_json_selector("a[0]").is_err());
        let doc = json!([
            {"user": {"email": "a@example.com"}},
            {"user": {"email": "b@example.com"}}
        ]);
        assert_eq!(
            collect_json_targets(&doc, &selector, 10).unwrap(),
            vec!["a@example.com".to_string(), "b@example.com".to_string()]
        );
        let mut out = doc.clone();
        apply_json_targets(
            &mut out,
            &selector,
            &["tc:v1:x".into(), "tc:v1:y".into()],
            10,
        )
        .unwrap();
        assert_eq!(out[0]["user"]["email"], "tc:v1:x");
        assert_eq!(out[1]["user"]["email"], "tc:v1:y");
        // Single-object document and fail-closed record checks.
        let single = json!({"user": {"email": "a@example.com"}});
        assert_eq!(collect_json_targets(&single, &selector, 1).unwrap().len(), 1);
        assert!(collect_json_targets(&json!([{"user": {}}]), &selector, 10)
            .unwrap_err()
            .contains("record 0"));
        assert!(collect_json_targets(&json!([{"user": {"email": 3}}]), &selector, 10)
            .unwrap_err()
            .contains("not a string"));
        assert!(collect_json_targets(&doc, &selector, 1)
            .unwrap_err()
            .contains("max-records"));
        assert!(collect_json_targets(&json!(42), &selector, 10).is_err());
    }

    #[test]
    fn dek_bytes_accept_raw_or_base64_only() {
        assert_eq!(parse_dek_bytes(&[9u8; 32]).unwrap(), vec![9u8; 32]);
        let b64 = STANDARD.encode([9u8; 32]);
        assert_eq!(parse_dek_bytes(b64.as_bytes()).unwrap(), vec![9u8; 32]);
        assert_eq!(
            parse_dek_bytes(format!("  {b64}\n").as_bytes()).unwrap(),
            vec![9u8; 32]
        );
        assert!(parse_dek_bytes(&[9u8; 16]).is_err());
        assert!(parse_dek_bytes(b"not base64!!").is_err());
        assert!(parse_dek_bytes(STANDARD.encode([9u8; 16]).as_bytes()).is_err());
    }

    #[test]
    fn json_selectors_reject_duplicates_and_overlaps() {
        let parsed = parse_json_selectors(&["user.email".into(), "user.name".into()]).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(parse_json_selectors(&["user.email".into(), "user.email".into()])
            .unwrap_err()
            .contains("duplicate selector"));
        assert!(parse_json_selectors(&["user".into(), "user.email".into()])
            .unwrap_err()
            .contains("overlaps"));
        assert!(parse_json_selectors(&["user.email".into(), "user".into()])
            .unwrap_err()
            .contains("overlaps"));
        // Siblings sharing a prefix segment do not overlap.
        assert!(parse_json_selectors(&["a.b".into(), "a.c".into()]).is_ok());
        assert!(parse_json_selectors(&["".into()]).is_err());
        // Deeper prefix pairs overlap; string-prefix segments do not.
        assert!(parse_json_selectors(&["a.b".into(), "a.b.c.d".into()]).is_err());
        assert!(parse_json_selectors(&["a.b".into(), "a.bc".into()]).is_ok());
        assert!(parse_json_selectors(&[]).is_err());
    }

    #[test]
    fn unique_targets_reject_duplicate_values() {
        assert!(check_unique_targets("user.email", &["a".into(), "b".into()]).is_ok());
        let err = check_unique_targets("user.email", &["a".into(), "b".into(), "a".into()])
            .unwrap_err();
        assert!(err.contains("user.email") && err.contains("record 2"));
    }

    #[test]
    fn multi_selector_collect_apply_reconciles() {
        let selectors = parse_json_selectors(&["user.email".into(), "user.name".into()]).unwrap();
        let mut doc = json!([
            {"user": {"email": "a@example.com", "name": "Ada"}},
            {"user": {"email": "b@example.com", "name": "Bob"}},
        ]);
        let mut groups = Vec::new();
        for selector in &selectors {
            groups.push(collect_json_targets(&doc, selector, 10).unwrap());
        }
        assert_eq!(groups[0], ["a@example.com", "b@example.com"]);
        assert_eq!(groups[1], ["Ada", "Bob"]);
        for (selector, targets) in selectors.iter().zip(&groups) {
            let outputs: Vec<String> = targets.iter().map(|t| format!("enc:{t}")).collect();
            apply_json_targets(&mut doc, selector, &outputs, 10).unwrap();
            reconcile_json_targets(&doc, selector, &outputs, 10).unwrap();
        }
        assert_eq!(doc[0]["user"]["email"], "enc:a@example.com");
        assert_eq!(doc[0]["user"]["name"], "enc:Ada");
        assert_eq!(doc[1]["user"]["email"], "enc:b@example.com");
        assert_eq!(doc[1]["user"]["name"], "enc:Bob");
    }

    #[test]
    fn retryable_transform_errors_are_transient_only() {
        assert!(is_retryable_transform_error("record 0 encrypt failed: server error (503 Service Unavailable)"));
        assert!(is_retryable_transform_error("record 1 decrypt failed: server error (429 Too Many Requests)"));
        assert!(!is_retryable_transform_error("record 0 encrypt failed: server error (400 Bad Request)"));
        assert!(!is_retryable_transform_error("record 0 encrypt failed: server error (405 Method Not Allowed)"));
        assert!(!is_retryable_transform_error("record 0: missing ciphertext in encrypt response"));
    }

    #[test]
    fn reconcile_json_targets_detects_mismatch() {
        let selector = parse_json_selector("user.email").unwrap();
        let doc = json!([{"user": {"email": "tc:v1:x"}}]);
        assert!(reconcile_json_targets(&doc, &selector, &["tc:v1:x".into()], 10).is_ok());
        assert!(reconcile_json_targets(&doc, &selector, &["tc:v1:y".into()], 10)
            .unwrap_err()
            .contains("reconciliation failed"));
    }

    #[test]
    fn csv_column_indices_reject_duplicates_missing_and_ambiguous() {
        let header: Vec<String> = ["id", "email", "name"].iter().map(ToString::to_string).collect();
        assert_eq!(
            csv_column_indices(&header, &["email".into(), "name".into()]).unwrap(),
            [1, 2]
        );
        assert!(csv_column_indices(&header, &["email".into(), "email".into()])
            .unwrap_err()
            .contains("duplicate column"));
        assert!(csv_column_indices(&header, &["missing".into()])
            .unwrap_err()
            .contains("no column"));
        let ambiguous: Vec<String> = ["id", "id"].iter().map(ToString::to_string).collect();
        assert!(csv_column_indices(&ambiguous, &["id".into()])
            .unwrap_err()
            .contains("more than once"));
        assert!(csv_column_indices(&header, &[]).is_err());
    }

    #[test]
    fn csv_multi_column_apply_and_reconcile() {
        let mut rows = parse_csv("id,email,name\n1,a@example.com,Ada\n2,b@example.com,Bob\n").unwrap();
        let header: Vec<String> = rows[0].clone();
        let columns = csv_column_indices(&header, &["email".into(), "name".into()]).unwrap();
        let all_outputs: Vec<Vec<String>> = vec![
            vec!["enc:a".into(), "enc:b".into()],
            vec!["enc:Ada".into(), "enc:Bob".into()],
        ];
        for (column, outputs) in columns.iter().zip(&all_outputs) {
            for (row, output) in rows[1..].iter_mut().zip(outputs.iter()) {
                row[*column] = output.clone();
            }
        }
        let serialized = reconcile_csv_rows(&rows, &columns, &all_outputs).unwrap();
        assert!(serialized.contains("enc:a") && serialized.contains("enc:Bob"));
        // A tampered output set is rejected.
        let bad: Vec<Vec<String>> = vec![
            vec!["enc:a".into(), "enc:b".into()],
            vec!["enc:Ada".into(), "enc:Eve".into()],
        ];
        assert!(reconcile_csv_rows(&rows, &columns, &bad)
            .unwrap_err()
            .contains("reconciliation failed"));
    }

    #[test]
    fn csv_parse_serialize_round_trip_and_checks() {
        let text = "name,email,note\r\n\"Ada, A.\",a@example.com,\"said \"\"hi\"\"\nthen left\"\nBob,b@example.com,plain\n";
        let rows = parse_csv(text).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1][0], "Ada, A.");
        assert_eq!(rows[1][2], "said \"hi\"\nthen left");
        assert_eq!(rows[2][1], "b@example.com");
        // Normalized serialization round-trips through the parser.
        let serialized = serialize_csv(&rows);
        assert_eq!(parse_csv(&serialized).unwrap(), rows);
        assert!(serialized.contains("\"Ada, A.\""));
        // Column resolution and shape failures.
        assert_eq!(csv_column_index(&rows[0], "email").unwrap(), 1);
        assert!(csv_column_index(&rows[0], "missing").is_err());
        assert!(csv_column_index(&["a".into(), "a".into()], "a").is_err());
        assert!(parse_csv("a,b\nonly\n").unwrap_err().contains("row 1"));
        assert!(parse_csv("a,b\n\"unterminated").is_err());
        assert!(parse_csv("").is_err());
        // A trailing newline does not create a phantom row.
        assert_eq!(parse_csv("a\n1\n").unwrap().len(), 2);
    }

    #[test]
    fn write_file_atomic_replaces_and_preserves_permissions() {
        let dir = std::env::temp_dir().join(format!("tc-atomic-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out.json");
        std::fs::write(&out, b"old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        write_file_atomic(&out, b"new-contents").unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), b"new-contents");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "existing permissions must be preserved");
        }
        // No temp residue remains in the directory.
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["out.json".to_string()]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn key_posture_counts_and_flags_findings() {
        let now = time::OffsetDateTime::parse(
            "2026-06-01T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let keys = vec![
            json!({"name": "fresh", "algorithm": "HkdfAes256Gcm", "state": "Active",
                   "updated_at": "2026-05-20T00:00:00Z",
                   "rotation_policy": {"auto_rotate": true, "next_rotation_at": "2026-07-01T00:00:00Z"}}),
            json!({"name": "old-ff1", "algorithm": "FpeFf1", "state": "Active",
                   "updated_at": "2025-01-01T00:00:00Z",
                   "rotation_policy": {"auto_rotate": true, "next_rotation_at": "2026-01-01T00:00:00Z"}}),
            json!({"name": "going", "algorithm": "Aes256GcmSiv",
                   "state": {"PendingDeletion": {"delete_after": "2026-06-02T00:00:00Z"}},
                   "updated_at": "2026-05-01T00:00:00Z", "rotation_policy": {}}),
            json!({"name": "bad-ts", "algorithm": "HkdfAes256Gcm", "state": "Disabled",
                   "updated_at": "not-a-date", "rotation_policy": {}}),
        ];
        let report = build_key_posture("default", &keys, now, Some(90), &[]);
        assert_eq!(report["total_keys"], 4);
        assert_eq!(report["by_algorithm"]["HkdfAes256Gcm"], 2);
        assert_eq!(report["by_state"]["Active"], 2);
        assert_eq!(report["by_state"]["Disabled"], 1);
        assert_eq!(report["by_state"]["PendingDeletion"], 1);
        let kinds: Vec<&str> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["kind"].as_str().unwrap())
            .collect();
        assert_eq!(
            kinds,
            vec![
                "experimental_algorithm",
                "rotation_overdue",
                "stale_key",
                "pending_deletion",
                "malformed_metadata"
            ]
        );
        // Without a stale threshold, stale_key is not flagged.
        let report = build_key_posture("default", &keys, now, None, &[]);
        assert_eq!(report["finding_count"], 4);
        assert_eq!(
            build_key_posture("default", &[], now, Some(90), &[])["total_keys"],
            0
        );

        // Operator-declared deprecated algorithms flag exactly the
        // keys using them (here the two HkdfAes256Gcm keys), in key
        // order, and duplicates in the declaration change nothing.
        let report = build_key_posture(
            "default",
            &keys,
            now,
            None,
            &[
                CipherAlgorithm::HkdfAes256Gcm,
                CipherAlgorithm::HkdfAes256Gcm,
            ],
        );
        let deprecated_keys: Vec<&str> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["kind"] == "deprecated_algorithm")
            .map(|f| f["key"].as_str().unwrap())
            .collect();
        assert_eq!(deprecated_keys, vec!["fresh", "bad-ts"]);
        // Declaring FF1 deprecated adds to, not replaces, the
        // experimental finding for that key.
        let report = build_key_posture(
            "default",
            &keys,
            now,
            None,
            &[CipherAlgorithm::FpeFf1],
        );
        let ff1_kinds: Vec<&str> = report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["key"] == "old-ff1")
            .map(|f| f["kind"].as_str().unwrap())
            .collect();
        assert!(ff1_kinds.contains(&"experimental_algorithm"));
        assert!(ff1_kinds.contains(&"deprecated_algorithm"));

        // An algorithm this CLI doesn't know (a newer server) is
        // counted in by_algorithm but never deprecated-flagged: it
        // cannot match any declared value.
        let future = vec![json!({"name": "future", "algorithm": "FutureAlg2027",
                                 "state": "Active", "updated_at": "2026-05-01T00:00:00Z",
                                 "rotation_policy": {}})];
        let report = build_key_posture(
            "default",
            &future,
            now,
            None,
            &[CipherAlgorithm::HkdfAes256Gcm],
        );
        assert_eq!(report["by_algorithm"]["FutureAlg2027"], 1);
        assert_eq!(report["finding_count"], 0);
    }

    #[test]
    fn algorithm_wire_names_match_serde_names() {
        // `algorithm_wire_name` is a hand-written copy of the
        // CipherAlgorithm serde names used to match server key
        // metadata; pin them together so a serde rename fails here
        // instead of silently zeroing posture findings.
        for algorithm in [
            CipherAlgorithm::HkdfAes256Gcm,
            CipherAlgorithm::Aes256GcmSiv,
            CipherAlgorithm::XChaCha20Poly1305,
            CipherAlgorithm::FpeFf1,
        ] {
            let serde_name = serde_json::to_value(algorithm).unwrap();
            assert_eq!(
                algorithm_wire_name(algorithm),
                serde_name.as_str().unwrap()
            );
        }
    }

    #[test]
    fn encryption_inventory_counts_tokens_by_status() {
        let now = time::OffsetDateTime::parse(
            "2026-06-01T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let keys = vec![json!({"name": "k1", "algorithm": "HkdfAes256Gcm", "state": "Active",
                                "updated_at": "2026-05-01T00:00:00Z", "rotation_policy": {}})];
        let policies = vec![json!({"name": "zeta"}), json!({"name": "alpha"})];
        let tokens = vec![
            json!({"name": "live", "expires_at": "2027-01-01T00:00:00Z", "revoked_at": null}),
            json!({"name": "gone", "expires_at": "2027-01-01T00:00:00Z", "revoked_at": "2026-02-01T00:00:00Z"}),
            json!({"name": "old", "expires_at": "2026-01-01T00:00:00Z", "revoked_at": null}),
        ];
        let report =
            build_encryption_inventory("default", &keys, &policies, &tokens, now, None, &[], None)
                .unwrap();
        assert_eq!(report["keys"]["total_keys"], 1);
        assert_eq!(report["policies"]["total"], 2);
        assert_eq!(
            report["policies"]["names"],
            json!(["alpha", "zeta"])
        );
        assert_eq!(report["tokens"]["total"], 3);
        assert_eq!(report["tokens"]["active"], 1);
        assert_eq!(report["tokens"]["revoked"], 1);
        assert_eq!(report["tokens"]["expired"], 1);
        // The deprecated list is forwarded into the embedded
        // posture report.
        let report = build_encryption_inventory(
            "default",
            &keys,
            &policies,
            &tokens,
            now,
            None,
            &[CipherAlgorithm::HkdfAes256Gcm],
            None,
        )
        .unwrap();
        let kinds: Vec<&str> = report["keys"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["kind"].as_str().unwrap())
            .collect();
        assert_eq!(kinds, vec!["deprecated_algorithm"]);
        // Without a desired plan, no drift section is reported.
        assert!(report.get("policy_drift").is_none());
    }

    #[test]
    fn encryption_inventory_includes_policy_drift_with_plan() {
        let now = time::OffsetDateTime::parse(
            "2026-06-01T00:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let policies = vec![
            json!({"name": "same", "rules": [{"effect": "Allow", "key_spec_pattern": "app-*", "actions": ["Encrypt"]}]}),
            json!({"name": "changed", "rules": []}),
            json!({"name": "extra", "rules": []}),
        ];
        let desired = parse_policy_plan_str(
            r#"{
                "policies": [
                    {"name": "same", "rules": [{"effect": "Allow", "key_spec_pattern": "app-*", "actions": ["Encrypt"]}]},
                    {"name": "changed", "rules": [{"effect": "Allow", "key_spec_pattern": "app-*", "actions": ["Encrypt"]}]},
                    {"name": "missing", "rules": []}
                ]
            }"#,
        )
        .unwrap();
        let report = build_encryption_inventory(
            "default",
            &[],
            &policies,
            &[],
            now,
            None,
            &[],
            Some(&desired),
        )
        .unwrap();
        assert_eq!(
            report["policy_drift"],
            json!([
                {"name": "same", "action": "unchanged"},
                {"name": "changed", "action": "update"},
                {"name": "missing", "action": "create"},
                {"name": "extra", "action": "extra"},
            ])
        );
        // A nameless server policy cannot be drift-checked: fail closed
        // instead of silently dropping it from the findings.
        let nameless = vec![json!({"rules": []})];
        let err = build_encryption_inventory(
            "default",
            &[],
            &nameless,
            &[],
            now,
            None,
            &[],
            Some(&desired),
        )
        .unwrap_err();
        assert_eq!(err, "policy list item missing name");
    }

    #[test]
    fn policy_plan_hash_is_canonical_and_sensitive() {
        let parse = |text: &str| -> Vec<PolicyPlanPolicy> { parse_policy_plan_str(text).unwrap() };
        let a = parse(
            r#"{"policies":[
                {"name":"b","rules":[{"effect":"Allow","key_spec_pattern":"b-*","actions":["Decrypt"]}]},
                {"name":"a","rules":[{"effect":"Allow","key_spec_pattern":"a-*","actions":["Encrypt"]}]}
            ]}"#,
        );
        // Same plan, shuffled policy order and JSON key order.
        let b = parse(
            r#"{"policies":[
                {"rules":[{"actions":["Encrypt"],"key_spec_pattern":"a-*","effect":"Allow"}],"name":"a"},
                {"name":"b","rules":[{"effect":"Allow","key_spec_pattern":"b-*","actions":["Decrypt"]}]}
            ]}"#,
        );
        assert_eq!(policy_plan_hash(&a).unwrap(), policy_plan_hash(&b).unwrap());
        assert_eq!(policy_plan_hash(&a).unwrap().len(), 64);
        let changed = parse(
            r#"{"policies":[
                {"name":"a","rules":[{"effect":"Deny","key_spec_pattern":"a-*","actions":["Encrypt"]}]}
            ]}"#,
        );
        assert_ne!(
            policy_plan_hash(&a).unwrap(),
            policy_plan_hash(&changed).unwrap()
        );

        // POL-001: changing a rule's algorithms changes the hash,
        // but reordering the set — or writing an empty list instead
        // of omitting the field — does not.
        let restricted = parse(
            r#"{"policies":[
                {"name":"a","rules":[{"effect":"Allow","key_spec_pattern":"a-*","actions":["Encrypt"],"algorithms":["HkdfAes256Gcm","Aes256GcmSiv"]}]}
            ]}"#,
        );
        let reordered = parse(
            r#"{"policies":[
                {"name":"a","rules":[{"effect":"Allow","key_spec_pattern":"a-*","actions":["Encrypt"],"algorithms":["Aes256GcmSiv","HkdfAes256Gcm"]}]}
            ]}"#,
        );
        let unrestricted = parse(
            r#"{"policies":[
                {"name":"a","rules":[{"effect":"Allow","key_spec_pattern":"a-*","actions":["Encrypt"]}]}
            ]}"#,
        );
        let empty_list = parse(
            r#"{"policies":[
                {"name":"a","rules":[{"effect":"Allow","key_spec_pattern":"a-*","actions":["Encrypt"],"algorithms":[]}]}
            ]}"#,
        );
        assert_eq!(
            policy_plan_hash(&restricted).unwrap(),
            policy_plan_hash(&reordered).unwrap()
        );
        assert_ne!(
            policy_plan_hash(&restricted).unwrap(),
            policy_plan_hash(&unrestricted).unwrap()
        );
        assert_eq!(
            policy_plan_hash(&unrestricted).unwrap(),
            policy_plan_hash(&empty_list).unwrap()
        );
    }

    #[test]
    fn rollback_plan_reverses_and_skips_unchanged() {
        let old_rules = json!([{ "effect": "Allow", "key_spec_pattern": "old-*", "actions": ["Encrypt"] }]);
        let applied = vec![
            AppliedPolicy::Created { name: "a".into() },
            AppliedPolicy::Unchanged { name: "b".into() },
            AppliedPolicy::Updated {
                name: "c".into(),
                previous_rules: old_rules.clone(),
            },
        ];
        let plan = rollback_plan(&applied);
        assert_eq!(plan.len(), 2);
        assert_eq!(
            plan[0],
            RollbackStep::Restore {
                name: "c".into(),
                previous_rules: old_rules
            }
        );
        assert_eq!(plan[1], RollbackStep::Delete { name: "a".into() });
        assert!(rollback_plan(&[]).is_empty());
        assert!(rollback_plan(&[AppliedPolicy::Unchanged { name: "x".into() }]).is_empty());
    }

    #[test]
    fn policy_drift_reports_create_update_unchanged_and_extra() {
        let desired = parse_policy_plan_str(
            r#"{
                "policies": [
                    {"name": "same", "rules": [{"effect": "Allow", "key_spec_pattern": "app-*", "actions": ["Encrypt"]}]},
                    {"name": "changed", "rules": [{"effect": "Allow", "key_spec_pattern": "app-*", "actions": ["Encrypt"]}]},
                    {"name": "missing", "rules": []}
                ]
            }"#,
        )
        .unwrap();
        let existing = std::collections::HashMap::from([
            (
                "same".to_string(),
                json!({"rules": [{"effect": "Allow", "key_spec_pattern": "app-*", "actions": ["Encrypt"]}]}),
            ),
            ("changed".to_string(), json!({"rules": []})),
            ("extra".to_string(), json!({"rules": []})),
        ]);
        let entries = build_policy_drift(&desired, &existing).unwrap();
        assert_eq!(
            entries,
            vec![
                PolicyDriftEntry { name: "same".into(), action: "unchanged" },
                PolicyDriftEntry { name: "changed".into(), action: "update" },
                PolicyDriftEntry { name: "missing".into(), action: "create" },
                PolicyDriftEntry { name: "extra".into(), action: "extra" },
            ]
        );
    }

    #[test]
    fn access_review_aggregates_principals_actions_and_versions() {
        let events = vec![
            json!({
                "timestamp": "2026-12-21T02:00:00Z",
                "node_id": "node-a",
                "principal_id": "alice",
                "action": "crypto.encrypt",
                "resource_key_spec": "app",
                "resource_key_version": 2,
                "outcome": "Success",
                "chain_status": "Signed"
            }),
            json!({
                "timestamp": "2026-12-21T01:00:00Z",
                "node_id": "node-a",
                "principal_id": "alice",
                "action": "crypto.decrypt",
                "resource_key_spec": "app",
                "resource_key_version": 1,
                "outcome": "Denied",
                "chain_status": "Signed"
            }),
            json!({
                "timestamp": "2026-12-21T03:00:00Z",
                "node_id": "node-b",
                "principal_id": null,
                "action": "crypto.encrypt",
                "resource_key_spec": "app",
                "resource_key_version": 2,
                "outcome": "Error",
                "chain_status": "Signed"
            }),
        ];
        let report = build_access_review("default", &events, None, None, true);
        assert_eq!(report["kind"], "tirocrypt.access-review");
        assert_eq!(report["event_count"], 3);
        assert_eq!(report["truncated"], true);
        assert_eq!(report["first_timestamp"], "2026-12-21T01:00:00Z");
        assert_eq!(report["last_timestamp"], "2026-12-21T03:00:00Z");
        assert_eq!(report["principals"]["alice"]["total"], 2);
        assert_eq!(report["principals"]["alice"]["denied"], 1);
        assert_eq!(report["principals"]["anonymous"]["error"], 1);
        assert_eq!(report["key_specs"]["app"]["key_versions"], json!([1, 2]));
        assert_eq!(report["nodes"], json!(["node-a", "node-b"]));
    }

    #[test]
    fn offline_audit_verify_rejects_bad_pubkey_length() {
        let err = run_offline_audit_verify("AAAA", &PathBuf::from("nonexistent.jsonl")).unwrap_err();
        assert!(err.contains("32 bytes"));
    }

    #[test]
    fn parse_action_accepts_case_kebab_snake_and_pascal() {
        assert_eq!(parse_action("encrypt").unwrap(), Action::Encrypt);
        assert_eq!(parse_action("Encrypt").unwrap(), Action::Encrypt);
        assert_eq!(parse_action("ENCRYPT").unwrap(), Action::Encrypt);
        assert_eq!(parse_action("generate-data-key").unwrap(), Action::GenerateDataKey);
        assert_eq!(parse_action("generate_data_key").unwrap(), Action::GenerateDataKey);
        assert_eq!(parse_action("GenerateDataKey").unwrap(), Action::GenerateDataKey);
        assert_eq!(parse_action("decrypt-data-key").unwrap(), Action::DecryptDataKey);
        assert_eq!(parse_action("rewrap_data_key").unwrap(), Action::RewrapDataKey);
        assert_eq!(parse_action("key-read").unwrap(), Action::KeyRead);
        assert_eq!(parse_action("key_create").unwrap(), Action::KeyCreate);
        assert_eq!(parse_action("KeyUpdate").unwrap(), Action::KeyUpdate);
        assert_eq!(parse_action("key-rotate").unwrap(), Action::KeyRotate);
        assert_eq!(parse_action("key_delete").unwrap(), Action::KeyDelete);
        assert_eq!(parse_action("policy-admin").unwrap(), Action::PolicyAdmin);
        assert_eq!(parse_action("token_admin").unwrap(), Action::TokenAdmin);
        assert_eq!(parse_action("audit-read").unwrap(), Action::AuditRead);
        assert_eq!(parse_action("namespace_admin").unwrap(), Action::NamespaceAdmin);
        assert_eq!(parse_action("system-admin").unwrap(), Action::SystemAdmin);
        assert!(parse_action("not-a-real-action").is_err());
    }

    #[test]
    fn pagination_query_and_day2_subcommands_parse() {
        use clap::Parser;

        #[derive(Parser)]
        struct Harness {
            #[command(subcommand)]
            cmd: Command,
        }

        assert_eq!(pagination_query(None, None), Vec::<(String, String)>::new());
        assert_eq!(
            pagination_query(Some(10), Some(25)),
            vec![
                ("offset".into(), "10".into()),
                ("limit".into(), "25".into())
            ]
        );

        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "rekey",
            "init",
            "--new-shares",
            "5",
            "--new-threshold",
            "3"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "rekey",
            "update",
            "--nonce",
            "n1",
            "--stdin"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([vault_core::brand::CLI_NAME, "rekey", "status"]).is_ok());
        assert!(Harness::try_parse_from([vault_core::brand::CLI_NAME, "rekey", "cancel"]).is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "policy",
            "update",
            "app-policy",
            "--pattern",
            "card-*",
            "--actions",
            "encrypt,decrypt"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([vault_core::brand::CLI_NAME, "policy", "bindings", "app-policy"]).is_ok());
        assert!(Harness::try_parse_from([vault_core::brand::CLI_NAME, "key", "versions", "card-vault"]).is_ok());
        // POST-001: deprecated-algorithm flags parse in comma and
        // repeated forms on both surfaces.
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "key",
            "posture",
            "--deprecated-algorithms",
            "hkdf-aes256-gcm,ff1"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "key",
            "posture",
            "--deprecated-algorithms",
            "hkdf-aes256-gcm",
            "--deprecated-algorithms",
            "xchacha20-poly1305"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "audit",
            "inventory",
            "--deprecated-algorithms",
            "aes256-gcm-siv"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "key",
            "posture",
            "--deprecated-algorithms",
            "not-an-algorithm"
        ])
        .is_err());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "ns",
            "list",
            "--offset",
            "5",
            "--limit",
            "10"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "key",
            "list",
            "--offset",
            "0",
            "--limit",
            "50"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "policy",
            "list",
            "--offset",
            "1",
            "--limit",
            "20"
        ])
        .is_ok());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "token",
            "list",
            "--offset",
            "2",
            "--limit",
            "15"
        ])
        .is_ok());

        // Auto-unseal and backward-compatible seal / seal migrate parsing.
        match Harness::try_parse_from([vault_core::brand::CLI_NAME, "seal"])
            .unwrap()
            .cmd
        {
            Command::Seal(SealArgs { cmd: None }) => {}
            _ => panic!("expected bare 'seal' to parse with no subcommand"),
        }

        match Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "seal",
            "migrate",
            "--target",
            "auto",
            "--share",
            "c2hhcmUx",
            "--share",
            "c2hhcmUy",
        ])
        .unwrap()
        .cmd
        {
            Command::Seal(SealArgs {
                cmd:
                    Some(SealCommand::Migrate {
                        target: SealTargetArg::Auto,
                        shares,
                        stdin: false,
                    }),
            }) => {
                assert_eq!(shares, vec!["c2hhcmUx", "c2hhcmUy"]);
            }
            _ => panic!("expected 'seal migrate' to parse cleanly"),
        }

        match Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "seal",
            "migrate",
            "--target",
            "shamir",
            "--stdin",
        ])
        .unwrap()
        .cmd
        {
            Command::Seal(SealArgs {
                cmd:
                    Some(SealCommand::Migrate {
                        target: SealTargetArg::Shamir,
                        shares,
                        stdin: true,
                    }),
            }) => {
                assert!(shares.is_empty());
            }
            _ => panic!("expected 'seal migrate --stdin' to parse cleanly"),
        }

        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "seal",
            "migrate",
            "--target",
            "auto",
            "--share",
            "c2hhcmUx",
            "--stdin",
        ])
        .is_err());

        match Harness::try_parse_from([vault_core::brand::CLI_NAME, "unseal", "--auto"])
            .unwrap()
            .cmd
        {
            Command::Unseal(args) => {
                assert!(args.auto);
                assert!(args.share.is_none());
                assert!(!args.stdin);
            }
            _ => panic!("expected 'unseal --auto' to parse cleanly"),
        }

        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "unseal",
            "--auto",
            "c2hhcmUx",
        ])
        .is_err());
        assert!(Harness::try_parse_from([
            vault_core::brand::CLI_NAME,
            "unseal",
            "--auto",
            "--stdin",
        ])
        .is_err());
    }
}
