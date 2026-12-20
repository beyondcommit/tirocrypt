import { afterEach, describe, expect, it } from 'vitest';
import {
  DEFAULT_PORTAL_CONFIG,
  getPortalConfig,
  isPlaygroundEnabled,
} from '../config/brand';

describe('brand config', () => {
  afterEach(() => {
    delete window.__PORTAL_CONFIG__;
  });

  it('returns safe TiroCrypt defaults when window.__PORTAL_CONFIG__ is unset', () => {
    const cfg = getPortalConfig();
    expect(cfg).toEqual(DEFAULT_PORTAL_CONFIG);
    expect(cfg.brandName).toBe('TiroCrypt');
    expect(cfg.ciphertextPrefix).toBe('tc:v1:');
    expect(cfg.tokenPrefix).toBe('tc_tok_');
    expect(cfg.metricPrefix).toBe('tirocrypt');
    expect(cfg.cliName).toBe('tirocrypt-cli');
    expect(cfg.apiBase).toBe('/api');
    expect(cfg.enablePlayground).toBe(false);
    expect(cfg.oidcEnabled).toBe(false);
    expect(cfg.oidcTokenField).toBe('access_token');
    expect(cfg.oidcScopes).toBe('openid profile email');
    expect(isPlaygroundEnabled()).toBe(false);
  });

  it('applies runtime overrides and normalizes apiBase, booleans, and origins', () => {
    window.__PORTAL_CONFIG__ = {
      brandName: 'AcmeVault',
      brandTagline: 'Zero-Trust KMS',
      ciphertextPrefix: 'av:v2:',
      tokenPrefix: 'av_tok_',
      metricPrefix: 'acmevault',
      cliName: 'acme-cli',
      apiBase: '/vault-api///',
      enablePlayground: 'true',
      oidcEnabled: true,
      oidcIssuer: 'https://idp.acme.test///',
      oidcClientId: 'acme-portal',
      oidcAudience: 'https://api.acme.test',
      oidcTokenField: 'id_token',
      oidcConnectOrigins: 'https://login.acme.test   https://token.acme.test',
      oidcRedirectUri: 'https://portal.acme.test/cb',
      oidcScopes: 'openid email groups',
    };

    const cfg = getPortalConfig();
    expect(cfg.brandName).toBe('AcmeVault');
    expect(cfg.brandTagline).toBe('Zero-Trust KMS');
    expect(cfg.ciphertextPrefix).toBe('av:v2:');
    expect(cfg.tokenPrefix).toBe('av_tok_');
    expect(cfg.metricPrefix).toBe('acmevault');
    expect(cfg.cliName).toBe('acme-cli');
    expect(cfg.apiBase).toBe('/vault-api');
    expect(cfg.enablePlayground).toBe(true);
    expect(isPlaygroundEnabled()).toBe(true);
    expect(cfg.oidcEnabled).toBe(true);
    expect(cfg.oidcIssuer).toBe('https://idp.acme.test');
    expect(cfg.oidcClientId).toBe('acme-portal');
    expect(cfg.oidcAudience).toBe('https://api.acme.test');
    expect(cfg.oidcTokenField).toBe('id_token');
    expect(cfg.oidcConnectOrigins).toEqual([
      'https://login.acme.test',
      'https://token.acme.test',
    ]);
    expect(cfg.oidcRedirectUri).toBe('https://portal.acme.test/cb');
    expect(cfg.oidcScopes).toBe('openid email groups');
  });

  it('falls back safely on invalid tokenField, blank strings, and unknown booleans', () => {
    window.__PORTAL_CONFIG__ = {
      brandName: '   ',
      apiBase: '/',
      enablePlayground: 'yes-maybe',
      oidcTokenField: 'refresh_token',
      oidcConnectOrigins: ['https://a.test', '  ', 'https://b.test'],
    };

    const cfg = getPortalConfig();
    expect(cfg.brandName).toBe('TiroCrypt');
    expect(cfg.apiBase).toBe('');
    expect(cfg.enablePlayground).toBe(false);
    expect(cfg.oidcTokenField).toBe('access_token');
    expect(cfg.oidcConnectOrigins).toEqual(['https://a.test', 'https://b.test']);
  });
});
