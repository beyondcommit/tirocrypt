// Exact TypeScript mirrors of crates/vault-core/src/types.rs,
// crates/vault-api/src/error.rs, and crates/vault-api/src/rest.rs DTOs.

export type SealState = 'Uninitialized' | 'Sealed' | 'Unsealed';

export type AuthMethod = 'ScopedToken' | 'OidcJwt' | 'Mtls';

export type Effect = 'Allow' | 'Deny';

export type Action =
  | 'Encrypt'
  | 'Decrypt'
  | 'Rewrap'
  | 'GenerateDataKey'
  | 'DecryptDataKey'
  | 'RewrapDataKey'
  | 'KeyRead'
  | 'KeyCreate'
  | 'KeyUpdate'
  | 'KeyRotate'
  | 'KeyDelete'
  | 'PolicyAdmin'
  | 'TokenAdmin'
  | 'AuditRead'
  | 'NamespaceAdmin'
  | 'SystemAdmin';

export const ALL_ACTIONS: readonly Action[] = [
  'Encrypt',
  'Decrypt',
  'Rewrap',
  'GenerateDataKey',
  'DecryptDataKey',
  'RewrapDataKey',
  'KeyRead',
  'KeyCreate',
  'KeyUpdate',
  'KeyRotate',
  'KeyDelete',
  'PolicyAdmin',
  'TokenAdmin',
  'AuditRead',
  'NamespaceAdmin',
  'SystemAdmin',
];

export type CipherAlgorithm =
  | 'HkdfAes256Gcm'
  | 'Aes256GcmSiv'
  | 'XChaCha20Poly1305'
  | 'FpeFf1';

export type AlgorithmParams = 'None' | { Ff1: { format: string } };

export const KeyUsageBit = {
  ENCRYPT: 1 << 0,
  DECRYPT: 1 << 1,
  REWRAP: 1 << 2,
  ENVELOPE: 1 << 3,
  ALL: (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3),
} as const;

export type KeyState =
  | 'Active'
  | 'DecryptOnly'
  | 'Disabled'
  | { PendingDeletion: { delete_after: string } };

export type VersionState = 'Active' | 'DecryptOnly' | 'Destroyed';

export type SubjectType = 'Principal' | 'Role';

export type ChainStatus = 'Signed' | 'UnsealedPending';

export type AuditOutcome = 'Success' | 'Denied' | 'Error';

export interface ErrorBody {
  code: string;
  message: string;
}

export interface ErrorEnvelope {
  error: ErrorBody;
}

export interface PaginationParams {
  offset?: number;
  limit?: number;
}

export interface Page<T> {
  items: T[];
  total: number;
  next_offset: number | null;
}

// ---------------------------------------------------------------------------
// System Plane
// ---------------------------------------------------------------------------

export interface HealthResponse {
  status: string;
  seal_state: SealState;
  initialized: boolean;
  sealed: boolean;
}

export interface LiveResponse {
  status: string;
}

export interface SealStatusResponse {
  state: SealState;
  seal_type: string;
  threshold: number | null;
  shares: number | null;
  progress: number;
  generation: number;
  auto_unseal_enabled?: boolean;
}

export interface AuditPubkeyResponse {
  algorithm: string;
  public_key: string;
  public_key_hex: string;
}

export interface InitRequest {
  threshold: number;
  shares: number;
}

export interface SealMetadata {
  seal_type: string;
  threshold: number;
  shares: number;
  generation: number;
  created_at: string;
}

export interface InitResponse {
  shares: string[];
  bootstrap_token: string;
  default_namespace_id: string;
  system_admin_policy_id: string;
  metadata: SealMetadata;
  auto_unseal_warning?: string | null;
}

export interface UnsealRequest {
  share: string;
}

export interface UnsealResponse {
  sealed: boolean;
  threshold: number;
  progress: number;
}

export interface SealResponse {
  sealed: boolean;
  audit_warning: string | null;
}

export type SealMigrationTarget = 'auto' | 'shamir';

export interface MigrateSealRequest {
  target: SealMigrationTarget;
  shares: string[];
}

export interface RekeyStatus {
  active: boolean;
  progress: number;
  required_threshold: number;
  new_shares: number;
  new_threshold: number;
  generation: number;
}

export interface RekeyInitRequest {
  new_shares: number;
  new_threshold: number;
}

export interface RekeyInitResponse {
  nonce: string;
  status: RekeyStatus;
}

export interface RekeyUpdateRequest {
  nonce: string;
  share: string;
}

export interface RekeyUpdateResponse {
  complete: boolean;
  status: RekeyStatus;
  shares: string[] | null;
  audit_warning: string | null;
}

// ---------------------------------------------------------------------------
// Namespaces
// ---------------------------------------------------------------------------

export interface Namespace {
  id: string;
  name: string;
  created_at: string;
  deleted_at: string | null;
}

export interface CreateNamespaceRequest {
  name: string;
}

// ---------------------------------------------------------------------------
// Key Specs & Versions
// ---------------------------------------------------------------------------

export interface RotationPolicy {
  auto_rotate: boolean;
  interval_secs: number | null;
  next_rotation_at: string | null;
}

export interface KeySpec {
  id: string;
  namespace_id: string;
  name: string;
  algorithm: CipherAlgorithm;
  algorithm_params: AlgorithmParams;
  allowed_ops: number;
  current_version: number;
  min_decryption_version: number;
  require_aad: boolean;
  max_payload_bytes: number;
  rotation_policy: RotationPolicy;
  state: KeyState;
  created_at: string;
  updated_at: string;
}

export interface KeyVersionMetadata {
  version: number;
  state: VersionState;
  created_at: string;
}

export interface CreateKeySpecRequest {
  name: string;
  algorithm?: CipherAlgorithm;
  ff1_format?: string;
  allowed_ops?: number;
  require_aad?: boolean;
  max_payload_bytes?: number;
  rotation_policy?: RotationPolicy;
}

export interface UpdateKeySpecPolicyRequest {
  allowed_ops?: number;
  min_decryption_version?: number;
  require_aad?: boolean;
  max_payload_bytes?: number;
  rotation_policy?: RotationPolicy;
  state?: KeyState;
}

export interface ScheduleDeleteRequest {
  grace_period_secs?: number;
}

export interface PurgeVersionsResponse {
  purged_versions: number;
}

// ---------------------------------------------------------------------------
// Policies & Bindings
// ---------------------------------------------------------------------------

export interface PolicyRule {
  effect: Effect;
  key_spec_pattern: string;
  actions: Action[];
}

export interface Policy {
  id: string;
  namespace_id: string;
  name: string;
  rules: PolicyRule[];
  created_at: string;
  updated_at: string;
}

export interface CreatePolicyRequest {
  name: string;
  rules: PolicyRule[];
}

export interface UpdatePolicyRequest {
  rules: PolicyRule[];
}

export interface PolicyBinding {
  id: string;
  namespace_id: string;
  policy_id: string;
  subject_type: SubjectType;
  subject_id: string;
  created_at: string;
}

export interface BindPolicyRequest {
  subject_type: SubjectType;
  subject_id: string;
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

export interface ServiceTokenMetadata {
  id: string;
  namespace_id: string;
  name: string;
  policy_ids: string[];
  created_by: string;
  created_at: string;
  expires_at: string;
  revoked_at: string | null;
}

export interface CreateTokenRequest {
  name: string;
  policy_ids: string[];
  ttl_secs: number;
}

export interface CreateTokenResponse {
  token: string;
  metadata: ServiceTokenMetadata;
}

export interface RevokeTokenResponse {
  revoked: boolean;
}

// ---------------------------------------------------------------------------
// Audit Logs
// ---------------------------------------------------------------------------

export interface AuditEvent {
  event_id: string;
  node_id: string;
  boot_id: string;
  seq: number;
  timestamp: string;
  request_id: string;
  namespace_id: string | null;
  principal_id: string | null;
  auth_method: AuthMethod | null;
  action: string;
  resource_key_spec: string | null;
  resource_key_version: number | null;
  outcome: AuditOutcome;
  error_code: string | null;
  aad_sha256: string | null;
  client_addr: string | null;
  details?: unknown;
  chain_status: ChainStatus;
  prev_hash: string;
  event_hash: string;
  signature: string | null;
}

export interface AuditQueryParams extends PaginationParams {
  action?: string;
  key_spec?: string;
  from?: string;
  to?: string;
}

export interface AuditPage {
  events: AuditEvent[];
  total: number;
  offset: number;
  limit: number;
}

// ---------------------------------------------------------------------------
// Data Plane
// ---------------------------------------------------------------------------

export interface EncryptRequest {
  plaintext: string;
  aad?: string | null;
}

export interface EncryptResponse {
  ciphertext: string;
  key_version: number;
}

export interface DecryptRequest {
  ciphertext: string;
  aad?: string | null;
  key_version?: number | null;
}

export interface DecryptResponse {
  plaintext: string;
  key_version: number;
}

export interface RewrapRequest {
  ciphertext: string;
  aad?: string | null;
  key_version?: number | null;
}

export interface RewrapResponse {
  ciphertext: string;
  key_version: number;
}

export type BatchItemResult<T> = { ok: T } | { error: ErrorBody };

export interface BatchResponse<T> {
  results: BatchItemResult<T>[];
}

export interface BatchEncryptRequest {
  items: EncryptRequest[];
}

export interface BatchDecryptRequest {
  items: DecryptRequest[];
}

export interface BatchRewrapRequest {
  items: RewrapRequest[];
}

export interface GenerateDataKeyRequest {
  key_bits?: number;
  aad?: string | null;
  return_plaintext?: boolean;
}

export interface GenerateDataKeyResponse {
  plaintext_key: string | null;
  wrapped_key: string;
  key_version: number;
}

export interface DecryptDataKeyRequest {
  wrapped_key: string;
  aad?: string | null;
  key_version?: number | null;
}

export interface DecryptDataKeyResponse {
  plaintext_key: string;
  key_version: number;
}
