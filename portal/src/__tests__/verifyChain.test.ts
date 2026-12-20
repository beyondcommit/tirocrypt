import { describe, expect, it, vi } from 'vitest';
import fixtureJsonl from './fixtures/audit-sample.jsonl?raw';
import fixturePubkey from './fixtures/audit-pubkey.txt?raw';
import {
  GENESIS_HASH_HEX,
  canonicalEventJson,
  canonicalizeJsonValue,
  computeEventHashBytes,
  encodeHex32,
  isEd25519Supported,
  resetEd25519SupportCache,
  verifyAuditJsonl,
} from '../audit/verifyChain';
import type { AuditEvent } from '../api/types';

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

describe('Ed25519 audit chain verifier', () => {
  it('supports native Web Crypto Ed25519 in this test environment', async () => {
    resetEd25519SupportCache();
    expect(await isEd25519Supported()).toBe(true);
  });

  it('verifies the real Rust tirocryptd JSONL fixture including UnsealedPending, details, and cross-boot continuation', async () => {
    const result = await verifyAuditJsonl(fixtureJsonl, fixturePubkey.trim());
    expect(result).toEqual({
      status: 'valid',
      valid: true,
      totalLines: 10, // 9 JSONL lines + trailing newline
      totalEvents: 9,
      verifiedCount: 6,
      unsealedPendingCount: 3,
      crossBootContinuations: 1,
      nodesVerified: 1,
    });
  });

  it('fails with exact 1-based line number on tampered payload field', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    const tampered = JSON.parse(lines[3]) as AuditEvent;
    tampered.action = 'policy.delete';
    lines[3] = JSON.stringify(tampered);

    const result = await verifyAuditJsonl(lines.join('\n'), fixturePubkey.trim());
    expect(result.valid).toBe(false);
    expect(result.status).toBe('invalid');
    expect(result.error?.line).toBe(4);
    expect(result.error?.eventId).toBe(tampered.event_id);
  });

  it('fails with exact 1-based line number on tampered details field', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    const tampered = JSON.parse(lines[4]) as AuditEvent;
    tampered.details = { ...(tampered.details as Record<string, unknown>), ttl_secs: 99999 };
    lines[4] = JSON.stringify(tampered);

    const result = await verifyAuditJsonl(lines.join('\n'), fixturePubkey.trim());
    expect(result.valid).toBe(false);
    expect(result.error?.line).toBe(5);
    expect(result.error?.eventId).toBe(tampered.event_id);
  });

  it('fails at the first signed event when verified against the wrong public key', async () => {
    const otherKeyPair = (await globalThis.crypto.subtle.generateKey(
      { name: 'Ed25519' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const rawOtherPub = new Uint8Array(
      await globalThis.crypto.subtle.exportKey('raw', otherKeyPair.publicKey),
    );

    const result = await verifyAuditJsonl(
      fixtureJsonl,
      bytesToBase64(rawOtherPub),
    );
    expect(result.valid).toBe(false);
    expect(result.error?.line).toBe(3);
    expect(result.error?.reason).toMatch(/signature/i);
  });

  it('fails with exact 1-based line number when a signed line is deleted', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    // Remove line 4 (index 3, policy.create seq=2); original line 5 becomes line 4
    lines.splice(3, 1);

    const result = await verifyAuditJsonl(lines.join('\n'), fixturePubkey.trim());
    expect(result.valid).toBe(false);
    expect(result.error?.line).toBe(4);
    expect(result.error?.reason).toMatch(/non-contiguous|sequence/i);
  });

  it('rejects UnsealedPending events that carry a non-null signature', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    const pending = JSON.parse(lines[0]) as AuditEvent;
    pending.signature = bytesToBase64(new Uint8Array(64));
    lines[0] = JSON.stringify(pending);

    const result = await verifyAuditJsonl(lines.join('\n'), fixturePubkey.trim());
    expect(result.valid).toBe(false);
    expect(result.error?.line).toBe(1);
    expect(result.error?.reason).toMatch(/UnsealedPending.*signature/i);
  });

  it('rejects broken cross-boot sequence continuity', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    const crossBoot = JSON.parse(lines[7]) as AuditEvent;
    crossBoot.seq = 9;
    lines[7] = JSON.stringify(crossBoot);

    const result = await verifyAuditJsonl(lines.join('\n'), fixturePubkey.trim());
    expect(result.valid).toBe(false);
    expect(result.error?.line).toBe(8);
    expect(result.error?.reason).toMatch(/cross-boot|sequence/i);
  });

  it('orders details before chain_status/prev_hash, omits null details, and sorts "10" before "2" like Rust BTreeMap', () => {
    expect(
      canonicalizeJsonValue({
        '2': 'second',
        '10': 'first',
        nested: { '9': 'z', '100': 'a' },
      }),
    ).toBe('{"10":"first","2":"second","nested":{"100":"a","9":"z"}}');

    const base: AuditEvent = {
      event_id: '01950000-0000-7000-8000-000000000001',
      node_id: 'node-1',
      boot_id: 'boot-1',
      seq: 1,
      timestamp: '2026-12-20T00:00:00Z',
      request_id: 'req-1',
      namespace_id: null,
      principal_id: null,
      auth_method: null,
      action: 'test.op',
      resource_key_spec: null,
      resource_key_version: null,
      outcome: 'Success',
      error_code: null,
      aad_sha256: null,
      client_addr: null,
      details: null,
      chain_status: 'Signed',
      prev_hash: GENESIS_HASH_HEX,
      event_hash: GENESIS_HASH_HEX,
      signature: null,
    };

    const withoutDetails = canonicalEventJson(base);
    expect(withoutDetails).not.toContain('"details"');
    expect(withoutDetails).not.toContain('"event_hash"');
    expect(withoutDetails).not.toContain('"signature"');

    const withDetails = canonicalEventJson({
      ...base,
      details: { '2': 'b', '10': 'a' },
    });
    const detailsIdx = withDetails.indexOf('"details"');
    const chainStatusIdx = withDetails.indexOf('"chain_status"');
    const prevHashIdx = withDetails.indexOf('"prev_hash"');
    expect(detailsIdx).toBeGreaterThan(-1);
    expect(detailsIdx).toBeLessThan(chainStatusIdx);
    expect(chainStatusIdx).toBeLessThan(prevHashIdx);
    expect(withDetails).toContain('"details":{"10":"a","2":"b"}');
  });

  it('verifies a Web Crypto signed event with integer-like details keys ("10" vs "2") regardless of input JSON key order', async () => {
    // Supplementary test: real tirocryptd events currently emit only non-numeric detail keys,
    // so we also verify BTreeMap integer-key sorting end-to-end with a Web Crypto Ed25519 keypair.
    const kp = (await globalThis.crypto.subtle.generateKey(
      { name: 'Ed25519' },
      true,
      ['sign', 'verify'],
    )) as CryptoKeyPair;
    const rawPub = new Uint8Array(
      await globalThis.crypto.subtle.exportKey('raw', kp.publicKey),
    );

    const event: AuditEvent = {
      event_id: '01950000-0000-7000-8000-000000000099',
      node_id: 'node-wc',
      boot_id: 'boot-wc-1',
      seq: 1,
      timestamp: '2026-12-20T12:00:00.123456Z',
      request_id: 'req-wc-1',
      namespace_id: null,
      principal_id: 'token:test',
      auth_method: 'ScopedToken',
      action: 'batch.test',
      resource_key_spec: 'k1',
      resource_key_version: 2,
      outcome: 'Success',
      error_code: null,
      aad_sha256: null,
      client_addr: '127.0.0.1:1234',
      details: { '2': 'two', '10': 'ten' },
      chain_status: 'Signed',
      prev_hash: GENESIS_HASH_HEX,
      event_hash: '',
      signature: null,
    };

    const hashBytes = await computeEventHashBytes(new Uint8Array(32), event);
    event.event_hash = encodeHex32(hashBytes);
    const sigBytes = new Uint8Array(
      await globalThis.crypto.subtle.sign('Ed25519', kp.privateKey, hashBytes),
    );
    event.signature = bytesToBase64(sigBytes);

    // JS JSON.stringify puts "2" before "10" in the input line; verifier must still match BTreeMap order.
    const line = JSON.stringify(event);
    expect(line).toContain('"details":{"2":"two","10":"ten"}');

    const result = await verifyAuditJsonl(line, bytesToBase64(rawPub));
    expect(result.valid).toBe(true);
    expect(result.verifiedCount).toBe(1);
  });

  it('returns unsupported status gracefully when Web Crypto Ed25519 is unavailable', async () => {
    resetEd25519SupportCache();
    const importSpy = vi
      .spyOn(globalThis.crypto.subtle, 'importKey')
      .mockRejectedValueOnce(new DOMException('Unsupported algorithm', 'NotSupportedError'));

    try {
      const result = await verifyAuditJsonl(fixtureJsonl, fixturePubkey.trim(), {
        cliName: 'acme-cli',
      });
      expect(result.status).toBe('unsupported');
      expect(result.valid).toBe(false);
      expect(result.message).toMatch(/acme-cli audit verify/i);
    } finally {
      importSpy.mockRestore();
      resetEd25519SupportCache();
    }
  });

  it('rejects whitespace-padded and non-canonical base64 signatures', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    const ev = JSON.parse(lines[2]) as AuditEvent;
    const origSig = ev.signature as string;

    // Whitespace around signature must be rejected strictly
    const padded = [...lines];
    padded[2] = JSON.stringify({ ...ev, signature: ` ${origSig} ` });
    const paddedRes = await verifyAuditJsonl(padded.join('\n'), fixturePubkey.trim());
    expect(paddedRes.valid).toBe(false);
    expect(paddedRes.error?.line).toBe(3);
    expect(paddedRes.error?.reason).toMatch(/signature encoding/i);

    // Flip trailing unused padding bit before "==" so atob decodes identical bytes but btoa differs
    expect(origSig.endsWith('A==')).toBe(true);
    const nonCanonicalSig = `${origSig.slice(0, -3)}B==`;
    expect(atob(nonCanonicalSig)).toBe(atob(origSig));
    const nonCanonical = [...lines];
    nonCanonical[2] = JSON.stringify({ ...ev, signature: nonCanonicalSig });
    const ncRes = await verifyAuditJsonl(nonCanonical.join('\n'), fixturePubkey.trim());
    expect(ncRes.valid).toBe(false);
    expect(ncRes.error?.line).toBe(3);
    expect(ncRes.error?.reason).toMatch(/signature encoding/i);
  });

  it('handles blank lines and rejects duplicate sequence numbers with exact 1-based line numbers', async () => {
    const lines = fixtureJsonl.trim().split('\n');
    // Insert blank lines and confirm valid fixture still passes
    const withBlanks = ['', lines[0], '   ', ...lines.slice(1), ''].join('\n');
    const okRes = await verifyAuditJsonl(withBlanks, fixturePubkey.trim());
    expect(okRes.valid).toBe(true);
    expect(okRes.totalEvents).toBe(9);
    expect(okRes.verifiedCount).toBe(6);

    // Duplicate line 4 (seq=2) at line 5
    const duplicated = [...lines.slice(0, 4), lines[3], ...lines.slice(4)].join('\n');
    const dupRes = await verifyAuditJsonl(duplicated, fixturePubkey.trim());
    expect(dupRes.valid).toBe(false);
    expect(dupRes.error?.line).toBe(5);
    expect(dupRes.error?.reason).toMatch(/non-contiguous|sequence/i);
  });

  it('returns unsupported status cleanly when subtle.verify throws NotSupportedError', async () => {
    resetEd25519SupportCache();
    const verifySpy = vi
      .spyOn(globalThis.crypto.subtle, 'verify')
      .mockRejectedValueOnce(new DOMException('Ed25519 verify unsupported', 'NotSupportedError'));

    try {
      const result = await verifyAuditJsonl(fixtureJsonl, fixturePubkey.trim(), {
        cliName: 'acme-cli',
      });
      expect(result.status).toBe('unsupported');
      expect(result.valid).toBe(false);
      expect(result.message).toMatch(/acme-cli audit verify/i);
    } finally {
      verifySpy.mockRestore();
      resetEd25519SupportCache();
    }
  });
});
