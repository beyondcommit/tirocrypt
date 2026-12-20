import { getPortalConfig } from '../config/brand';
import type {
  AuditPage,
  AuditPubkeyResponse,
  AuditQueryParams,
  BatchDecryptRequest,
  BatchEncryptRequest,
  BatchResponse,
  BatchRewrapRequest,
  BindPolicyRequest,
  CreateKeySpecRequest,
  CreateNamespaceRequest,
  CreatePolicyRequest,
  CreateTokenRequest,
  CreateTokenResponse,
  DecryptDataKeyRequest,
  DecryptDataKeyResponse,
  DecryptRequest,
  DecryptResponse,
  EncryptRequest,
  EncryptResponse,
  ErrorEnvelope,
  GenerateDataKeyRequest,
  GenerateDataKeyResponse,
  HealthResponse,
  InitRequest,
  InitResponse,
  KeySpec,
  KeyVersionMetadata,
  MigrateSealRequest,
  Namespace,
  Page,
  PaginationParams,
  Policy,
  PolicyBinding,
  PurgeVersionsResponse,
  RekeyInitRequest,
  RekeyInitResponse,
  RekeyStatus,
  RekeyUpdateRequest,
  RekeyUpdateResponse,
  RevokeTokenResponse,
  RewrapRequest,
  RewrapResponse,
  ScheduleDeleteRequest,
  SealResponse,
  SealStatusResponse,
  ServiceTokenMetadata,
  UnsealRequest,
  UnsealResponse,
  UpdateKeySpecPolicyRequest,
  UpdatePolicyRequest,
} from './types';

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: unknown;
  readonly retryAfterSecs?: number;

  constructor(params: {
    status: number;
    code: string;
    message: string;
    details?: unknown;
    retryAfterSecs?: number;
  }) {
    super(params.message);
    this.name = 'ApiError';
    this.status = params.status;
    this.code = params.code;
    this.details = params.details;
    this.retryAfterSecs = params.retryAfterSecs;
  }
}

export interface ApiInterceptors {
  getToken?: () => string | null;
  onUnauthorized?: (error: ApiError, token: string | undefined) => void;
  onSealed?: (code: 'SEALED' | 'UNINITIALIZED', error: ApiError) => void;
  onRateLimited?: (error: ApiError) => void;
}

let interceptors: ApiInterceptors = {};

export function configureApiInterceptors(next: ApiInterceptors): void {
  interceptors = next;
}

export function resetApiInterceptors(): void {
  interceptors = {};
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | undefined | null>;
  token?: string | null;
  auth?: boolean;
  skipAuthInterceptor?: boolean;
  skipSealInterceptor?: boolean;
  signal?: AbortSignal;
  headers?: Record<string, string>;
}

/**
 * Parses an HTTP `Retry-After` header (either integer seconds or HTTP-date).
 */
export function parseRetryAfter(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  if (!trimmed) return undefined;
  if (/^\d+$/.test(trimmed)) {
    const secs = Number.parseInt(trimmed, 10);
    return Number.isFinite(secs) && secs >= 0 ? secs : undefined;
  }
  const targetMs = Date.parse(trimmed);
  if (!Number.isNaN(targetMs)) {
    const diffSecs = Math.ceil((targetMs - Date.now()) / 1000);
    return diffSecs > 0 ? diffSecs : 0;
  }
  return undefined;
}

function buildUrl(
  path: string,
  query?: Record<string, string | number | undefined | null>,
): string {
  const { apiBase } = getPortalConfig();
  const normalizedPath = path.startsWith('/') ? path : `/${path}`;
  let url = `${apiBase}${normalizedPath}`;
  if (query) {
    const params = new URLSearchParams();
    for (const [k, v] of Object.entries(query)) {
      if (v !== undefined && v !== null && v !== '') {
        params.set(k, String(v));
      }
    }
    const qs = params.toString();
    if (qs) url += `?${qs}`;
  }
  return url;
}

function isErrorEnvelope(value: unknown): value is ErrorEnvelope {
  if (typeof value !== 'object' || value === null) return false;
  const err = (value as { error?: unknown }).error;
  if (typeof err !== 'object' || err === null) return false;
  return (
    typeof (err as { code?: unknown }).code === 'string' &&
    typeof (err as { message?: unknown }).message === 'string'
  );
}

function extractApiError(
  status: number,
  payload: unknown,
  retryAfterHeader: string | null,
): ApiError {
  const retryAfterSecs = status === 429 ? parseRetryAfter(retryAfterHeader) : undefined;
  if (isErrorEnvelope(payload)) {
    return new ApiError({
      status,
      code: payload.error.code,
      message: payload.error.message,
      details: payload,
      retryAfterSecs,
    });
  }
  const fallbackCode =
    status === 401
      ? 'UNAUTHENTICATED'
      : status === 403
        ? 'PERMISSION_DENIED'
        : status === 429
          ? 'RATE_LIMITED'
          : status === 503
            ? 'SERVICE_UNAVAILABLE'
            : `HTTP_${status}`;
  let fallbackMessage =
    typeof payload === 'string' && payload.trim().length > 0
      ? payload.trim()
      : `Request failed with status ${status}`;
  if (status === 429 && retryAfterSecs !== undefined) {
    fallbackMessage =
      typeof payload === 'string' && payload.trim().length > 0
        ? `${payload.trim()} — retry after ${retryAfterSecs}s`
        : `Rate limited — retry after ${retryAfterSecs}s`;
  }
  return new ApiError({
    status,
    code: fallbackCode,
    message: fallbackMessage,
    retryAfterSecs,
  });
}

async function readResponsePayload(response: Response): Promise<unknown> {
  if (response.status === 204) return undefined;
  const contentType = response.headers.get('content-type') ?? '';
  if (contentType.includes('application/json')) {
    const text = await response.text();
    if (!text) return undefined;
    try {
      return JSON.parse(text) as unknown;
    } catch {
      return text;
    }
  }
  const text = await response.text();
  return text || undefined;
}

export async function apiFetch<T>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const {
    method = 'GET',
    body,
    query,
    token: explicitToken,
    auth = true,
    skipAuthInterceptor = false,
    skipSealInterceptor = false,
    signal,
    headers: extraHeaders,
  } = options;

  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...extraHeaders,
  };

  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  let activeToken: string | undefined;
  if (auth) {
    const resolved =
      explicitToken !== undefined ? explicitToken : interceptors.getToken?.() ?? null;
    if (resolved) {
      activeToken = resolved;
      headers.Authorization = `Bearer ${resolved}`;
    }
  }

  const response = await fetch(buildUrl(path, query), {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    signal,
    credentials: 'omit',
  });

  const payload = await readResponsePayload(response);

  if (!response.ok) {
    const error = extractApiError(
      response.status,
      payload,
      response.headers.get('retry-after'),
    );
    if (error.status === 401 && !skipAuthInterceptor) {
      interceptors.onUnauthorized?.(error, activeToken);
    } else if (
      error.status === 503 &&
      !skipSealInterceptor &&
      (error.code === 'SEALED' || error.code === 'UNINITIALIZED')
    ) {
      interceptors.onSealed?.(error.code, error);
    } else if (error.status === 429) {
      interceptors.onRateLimited?.(error);
    }
    throw error;
  }

  return payload as T;
}

const enc = encodeURIComponent;

function paginationQuery(
  pagination?: PaginationParams,
): Record<string, number | undefined> | undefined {
  if (!pagination) return undefined;
  return {
    offset: pagination.offset,
    limit: pagination.limit,
  };
}

export const api = {
  authSelf: (opts?: RequestOptions) =>
    apiFetch<{ id: string; auth_method: string; namespace_scope: string | null }>(
      '/v1/auth/self',
      opts,
    ),

  // System Plane
  getHealth: async (opts?: RequestOptions): Promise<HealthResponse> => {
    const url = buildUrl('/v1/sys/health');
    const response = await fetch(url, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: opts?.signal,
      credentials: 'omit',
    });
    const payload = await readResponsePayload(response);
    if (
      typeof payload === 'object' &&
      payload !== null &&
      'seal_state' in payload &&
      'status' in payload
    ) {
      return payload as HealthResponse;
    }
    if (!response.ok) {
      const error = extractApiError(
        response.status,
        payload,
        response.headers.get('retry-after'),
      );
      if (error.status === 429) {
        interceptors.onRateLimited?.(error);
      }
      throw error;
    }
    return payload as HealthResponse;
  },

  getSealStatus: (opts?: RequestOptions) =>
    apiFetch<SealStatusResponse>('/v1/sys/seal-status', {
      ...opts,
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  getAuditPubkey: (opts?: RequestOptions) =>
    apiFetch<AuditPubkeyResponse>('/v1/sys/audit-pubkey', {
      ...opts,
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  initCluster: (body: InitRequest, opts?: RequestOptions) =>
    apiFetch<InitResponse>('/v1/sys/init', {
      ...opts,
      method: 'POST',
      body,
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  unsealCluster: (body: UnsealRequest, opts?: RequestOptions) =>
    apiFetch<UnsealResponse>('/v1/sys/unseal', {
      ...opts,
      method: 'POST',
      body,
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  autoUnseal: (opts?: RequestOptions) =>
    apiFetch<SealStatusResponse>('/v1/sys/unseal/auto', {
      ...opts,
      method: 'POST',
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  sealCluster: (opts?: RequestOptions) =>
    apiFetch<SealResponse>('/v1/sys/seal', {
      ...opts,
      method: 'POST',
    }),

  migrateSeal: (body: MigrateSealRequest, opts?: RequestOptions) =>
    apiFetch<SealStatusResponse>('/v1/sys/seal/migrate', {
      ...opts,
      method: 'POST',
      body,
    }),

  getRekeyStatus: (opts?: RequestOptions) =>
    apiFetch<RekeyStatus>('/v1/sys/rekey/status', {
      ...opts,
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  initRekey: (body: RekeyInitRequest, opts?: RequestOptions) =>
    apiFetch<RekeyInitResponse>('/v1/sys/rekey/init', {
      ...opts,
      method: 'POST',
      body,
    }),

  updateRekey: (body: RekeyUpdateRequest, opts?: RequestOptions) =>
    apiFetch<RekeyUpdateResponse>('/v1/sys/rekey/update', {
      ...opts,
      method: 'POST',
      body,
      auth: false,
      skipAuthInterceptor: true,
      skipSealInterceptor: true,
    }),

  cancelRekey: (opts?: RequestOptions) =>
    apiFetch<RekeyStatus>('/v1/sys/rekey', {
      ...opts,
      method: 'DELETE',
    }),

  getMetricsText: async (opts?: RequestOptions): Promise<string> => {
    const response = await fetch(buildUrl('/metrics'), {
      method: 'GET',
      headers: { Accept: 'text/plain' },
      signal: opts?.signal,
      credentials: 'omit',
    });
    const text = await response.text();
    if (!response.ok) {
      const error = extractApiError(
        response.status,
        text,
        response.headers.get('retry-after'),
      );
      if (error.status === 429) {
        interceptors.onRateLimited?.(error);
      }
      throw error;
    }
    return text;
  },

  // Namespaces
  listNamespaces: (pagination?: PaginationParams, opts?: RequestOptions) =>
    apiFetch<Page<Namespace>>('/v1/namespaces', {
      ...opts,
      query: paginationQuery(pagination),
    }),

  createNamespace: (body: CreateNamespaceRequest, opts?: RequestOptions) =>
    apiFetch<Namespace>('/v1/namespaces', {
      ...opts,
      method: 'POST',
      body,
    }),

  getNamespace: (ns: string, opts?: RequestOptions) =>
    apiFetch<Namespace>(`/v1/namespaces/${enc(ns)}`, opts),

  // Key Specs & Versions
  listKeySpecs: (
    ns: string,
    pagination?: PaginationParams,
    opts?: RequestOptions,
  ) =>
    apiFetch<Page<KeySpec>>(`/v1/namespaces/${enc(ns)}/keys`, {
      ...opts,
      query: paginationQuery(pagination),
    }),

  createKeySpec: (
    ns: string,
    body: CreateKeySpecRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<KeySpec>(`/v1/namespaces/${enc(ns)}/keys`, {
      ...opts,
      method: 'POST',
      body,
    }),

  getKeySpec: (ns: string, key: string, opts?: RequestOptions) =>
    apiFetch<KeySpec>(`/v1/namespaces/${enc(ns)}/keys/${enc(key)}`, opts),

  updateKeySpecPolicy: (
    ns: string,
    key: string,
    body: UpdateKeySpecPolicyRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<KeySpec>(`/v1/namespaces/${enc(ns)}/keys/${enc(key)}`, {
      ...opts,
      method: 'PATCH',
      body,
    }),

  listKeyVersions: (ns: string, key: string, opts?: RequestOptions) =>
    apiFetch<KeyVersionMetadata[]>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/versions`,
      opts,
    ),

  rotateKeySpec: (ns: string, key: string, opts?: RequestOptions) =>
    apiFetch<KeySpec>(`/v1/namespaces/${enc(ns)}/keys/${enc(key)}/rotate`, {
      ...opts,
      method: 'POST',
    }),

  scheduleKeyDeletion: (
    ns: string,
    key: string,
    body?: ScheduleDeleteRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<KeySpec>(`/v1/namespaces/${enc(ns)}/keys/${enc(key)}/delete`, {
      ...opts,
      method: 'POST',
      body: body ?? {},
    }),

  cancelKeyDeletion: (ns: string, key: string, opts?: RequestOptions) =>
    apiFetch<KeySpec>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/cancel-delete`,
      { ...opts, method: 'POST' },
    ),

  purgeOldVersions: (ns: string, key: string, opts?: RequestOptions) =>
    apiFetch<PurgeVersionsResponse>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/purge-versions`,
      { ...opts, method: 'POST' },
    ),

  // Policies & Bindings
  listPolicies: (
    ns: string,
    pagination?: PaginationParams,
    opts?: RequestOptions,
  ) =>
    apiFetch<Page<Policy>>(`/v1/namespaces/${enc(ns)}/policies`, {
      ...opts,
      query: paginationQuery(pagination),
    }),

  createPolicy: (ns: string, body: CreatePolicyRequest, opts?: RequestOptions) =>
    apiFetch<Policy>(`/v1/namespaces/${enc(ns)}/policies`, {
      ...opts,
      method: 'POST',
      body,
    }),

  getPolicy: (ns: string, name: string, opts?: RequestOptions) =>
    apiFetch<Policy>(`/v1/namespaces/${enc(ns)}/policies/${enc(name)}`, opts),

  updatePolicy: (
    ns: string,
    name: string,
    body: UpdatePolicyRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<Policy>(`/v1/namespaces/${enc(ns)}/policies/${enc(name)}`, {
      ...opts,
      method: 'PUT',
      body,
    }),

  deletePolicy: (ns: string, name: string, opts?: RequestOptions) =>
    apiFetch<void>(`/v1/namespaces/${enc(ns)}/policies/${enc(name)}`, {
      ...opts,
      method: 'DELETE',
    }),

  listPolicyBindings: (ns: string, name: string, opts?: RequestOptions) =>
    apiFetch<PolicyBinding[]>(
      `/v1/namespaces/${enc(ns)}/policies/${enc(name)}/bindings`,
      opts,
    ),

  bindPolicy: (
    ns: string,
    name: string,
    body: BindPolicyRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<PolicyBinding>(
      `/v1/namespaces/${enc(ns)}/policies/${enc(name)}/bindings`,
      { ...opts, method: 'POST', body },
    ),

  unbindPolicy: (
    ns: string,
    name: string,
    bindingId: string,
    opts?: RequestOptions,
  ) =>
    apiFetch<void>(
      `/v1/namespaces/${enc(ns)}/policies/${enc(name)}/bindings/${enc(bindingId)}`,
      { ...opts, method: 'DELETE' },
    ),

  // Tokens
  listTokens: (
    ns: string,
    pagination?: PaginationParams,
    opts?: RequestOptions,
  ) =>
    apiFetch<Page<ServiceTokenMetadata>>(`/v1/namespaces/${enc(ns)}/tokens`, {
      ...opts,
      query: paginationQuery(pagination),
    }),

  createToken: (ns: string, body: CreateTokenRequest, opts?: RequestOptions) =>
    apiFetch<CreateTokenResponse>(`/v1/namespaces/${enc(ns)}/tokens`, {
      ...opts,
      method: 'POST',
      body,
    }),

  revokeToken: (ns: string, id: string, opts?: RequestOptions) =>
    apiFetch<RevokeTokenResponse>(
      `/v1/namespaces/${enc(ns)}/tokens/${enc(id)}`,
      { ...opts, method: 'DELETE' },
    ),

  // Audit
  queryAudit: (ns: string, params?: AuditQueryParams, opts?: RequestOptions) =>
    apiFetch<AuditPage>(`/v1/namespaces/${enc(ns)}/audit`, {
      ...opts,
      query: params
        ? {
            action: params.action,
            key_spec: params.key_spec,
            from: params.from,
            to: params.to,
            offset: params.offset,
            limit: params.limit,
          }
        : undefined,
    }),

  // Data Plane
  encrypt: (
    ns: string,
    key: string,
    body: EncryptRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<EncryptResponse>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/encrypt`,
      { ...opts, method: 'POST', body },
    ),

  decrypt: (
    ns: string,
    key: string,
    body: DecryptRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<DecryptResponse>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/decrypt`,
      { ...opts, method: 'POST', body },
    ),

  rewrap: (
    ns: string,
    key: string,
    body: RewrapRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<RewrapResponse>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/rewrap`,
      { ...opts, method: 'POST', body },
    ),

  batchEncrypt: (
    ns: string,
    key: string,
    body: BatchEncryptRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<BatchResponse<EncryptResponse>>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/batch-encrypt`,
      { ...opts, method: 'POST', body },
    ),

  batchDecrypt: (
    ns: string,
    key: string,
    body: BatchDecryptRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<BatchResponse<DecryptResponse>>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/batch-decrypt`,
      { ...opts, method: 'POST', body },
    ),

  batchRewrap: (
    ns: string,
    key: string,
    body: BatchRewrapRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<BatchResponse<RewrapResponse>>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/batch-rewrap`,
      { ...opts, method: 'POST', body },
    ),

  generateDataKey: (
    ns: string,
    key: string,
    body: GenerateDataKeyRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<GenerateDataKeyResponse>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/datakey`,
      { ...opts, method: 'POST', body },
    ),

  decryptDataKey: (
    ns: string,
    key: string,
    body: DecryptDataKeyRequest,
    opts?: RequestOptions,
  ) =>
    apiFetch<DecryptDataKeyResponse>(
      `/v1/namespaces/${enc(ns)}/keys/${enc(key)}/datakey/decrypt`,
      { ...opts, method: 'POST', body },
    ),
};
