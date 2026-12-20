export type OidcTokenField = 'access_token' | 'id_token';

export interface RawPortalConfig {
  brandName?: string;
  brandTagline?: string;
  ciphertextPrefix?: string;
  tokenPrefix?: string;
  metricPrefix?: string;
  cliName?: string;
  apiBase?: string;
  enablePlayground?: boolean | string;
  oidcEnabled?: boolean | string;
  oidcIssuer?: string;
  oidcClientId?: string;
  oidcAudience?: string;
  oidcTokenField?: string;
  oidcConnectOrigins?: string | string[];
  oidcRedirectUri?: string;
  oidcScopes?: string;
}

export interface PortalConfig {
  brandName: string;
  brandTagline: string;
  ciphertextPrefix: string;
  tokenPrefix: string;
  metricPrefix: string;
  cliName: string;
  apiBase: string;
  enablePlayground: boolean;
  oidcEnabled: boolean;
  oidcIssuer: string;
  oidcClientId: string;
  oidcAudience: string;
  oidcTokenField: OidcTokenField;
  oidcConnectOrigins: string[];
  oidcRedirectUri: string;
  oidcScopes: string;
}

declare global {
  interface Window {
    __PORTAL_CONFIG__?: Partial<RawPortalConfig>;
  }
}

export const DEFAULT_PORTAL_CONFIG: Readonly<PortalConfig> = Object.freeze({
  brandName: 'TiroCrypt',
  brandTagline: 'Enterprise Encryption Console',
  ciphertextPrefix: 'tc:v1:',
  tokenPrefix: 'tc_tok_',
  metricPrefix: 'tirocrypt',
  cliName: 'tirocrypt-cli',
  apiBase: '/api',
  enablePlayground: false,
  oidcEnabled: false,
  oidcIssuer: '',
  oidcClientId: '',
  oidcAudience: '',
  oidcTokenField: 'access_token',
  oidcConnectOrigins: [],
  oidcRedirectUri: '',
  oidcScopes: 'openid profile email',
});

function parseBool(value: unknown, fallback: boolean): boolean {
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    const normalized = value.trim().toLowerCase();
    if (normalized === 'true') return true;
    if (normalized === 'false') return false;
  }
  return fallback;
}

function parseNonEmptyString(value: unknown, fallback: string): string {
  if (typeof value === 'string' && value.trim().length > 0) {
    return value.trim();
  }
  return fallback;
}

function parseString(value: unknown, fallback: string): string {
  if (typeof value === 'string') {
    return value.trim();
  }
  return fallback;
}

function normalizeApiBase(value: unknown): string {
  const raw = parseNonEmptyString(value, DEFAULT_PORTAL_CONFIG.apiBase);
  if (raw === '/') return '';
  return raw.replace(/\/+$/, '');
}

function parseTokenField(value: unknown): OidcTokenField {
  if (value === 'id_token') return 'id_token';
  return 'access_token';
}

function parseOrigins(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(/\s+/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return [];
}

/**
 * Loads runtime portal configuration from `window.__PORTAL_CONFIG__` merged
 * with safe TiroCrypt defaults.
 */
export function getPortalConfig(): PortalConfig {
  const raw: Partial<RawPortalConfig> =
    typeof window !== 'undefined' && window.__PORTAL_CONFIG__
      ? window.__PORTAL_CONFIG__
      : {};

  return {
    brandName: parseNonEmptyString(raw.brandName, DEFAULT_PORTAL_CONFIG.brandName),
    brandTagline: parseNonEmptyString(
      raw.brandTagline,
      DEFAULT_PORTAL_CONFIG.brandTagline,
    ),
    ciphertextPrefix: parseNonEmptyString(
      raw.ciphertextPrefix,
      DEFAULT_PORTAL_CONFIG.ciphertextPrefix,
    ),
    tokenPrefix: parseNonEmptyString(
      raw.tokenPrefix,
      DEFAULT_PORTAL_CONFIG.tokenPrefix,
    ),
    metricPrefix: parseNonEmptyString(
      raw.metricPrefix,
      DEFAULT_PORTAL_CONFIG.metricPrefix,
    ),
    cliName: parseNonEmptyString(raw.cliName, DEFAULT_PORTAL_CONFIG.cliName),
    apiBase: normalizeApiBase(raw.apiBase),
    enablePlayground: parseBool(
      raw.enablePlayground,
      DEFAULT_PORTAL_CONFIG.enablePlayground,
    ),
    oidcEnabled: parseBool(raw.oidcEnabled, DEFAULT_PORTAL_CONFIG.oidcEnabled),
    oidcIssuer: parseString(raw.oidcIssuer, DEFAULT_PORTAL_CONFIG.oidcIssuer).replace(
      /\/+$/,
      '',
    ),
    oidcClientId: parseString(raw.oidcClientId, DEFAULT_PORTAL_CONFIG.oidcClientId),
    oidcAudience: parseString(raw.oidcAudience, DEFAULT_PORTAL_CONFIG.oidcAudience),
    oidcTokenField: parseTokenField(raw.oidcTokenField),
    oidcConnectOrigins: parseOrigins(raw.oidcConnectOrigins),
    oidcRedirectUri: parseString(
      raw.oidcRedirectUri,
      DEFAULT_PORTAL_CONFIG.oidcRedirectUri,
    ),
    oidcScopes: parseNonEmptyString(raw.oidcScopes, DEFAULT_PORTAL_CONFIG.oidcScopes),
  };
}

export function isPlaygroundEnabled(): boolean {
  return getPortalConfig().enablePlayground;
}
