// Native Web Crypto Ed25519 + SHA-256 offline JSONL audit chain verifier.
// Matches crates/vault-crypto/src/audit_signer.rs and crates/vault-audit/src/verify.rs byte-for-byte.

import type { AuditEvent } from '../api/types';
import { getPortalConfig } from '../config/brand';

export const GENESIS_HASH_HEX = '0'.repeat(64);
const GENESIS_HASH_BYTES = new Uint8Array(32);
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const UTF8_ENCODER = new TextEncoder();

// RFC 8032 test vector 1 public key used purely to probe Web Crypto Ed25519 support.
const ED25519_PROBE_PUBKEY = new Uint8Array([
  0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9,
  0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02,
  0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
]);

let ed25519SupportCache: boolean | null = null;

export interface AuditVerificationError {
  line: number;
  eventId?: string;
  reason: string;
}

export interface AuditVerificationResult {
  status: 'valid' | 'invalid' | 'unsupported';
  valid: boolean;
  totalLines: number;
  totalEvents: number;
  verifiedCount: number;
  unsealedPendingCount: number;
  crossBootContinuations: number;
  nodesVerified: number;
  error?: AuditVerificationError;
  message?: string;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function decodeHex32Strict(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || !LOWER_HEX_64_RE.test(hex)) {
    return null;
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function encodeHex32(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function decodeBase64Strict(
  b64: string,
  expectedLength: number,
): Uint8Array | null {
  if (typeof b64 !== 'string') return null;
  if (!b64 || b64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
    return null;
  }
  let binary: string;
  try {
    binary = atob(b64);
  } catch {
    return null;
  }
  // Reject non-canonical trailing padding bits (matches Rust base64::STANDARD.decode).
  if (btoa(binary) !== b64 || binary.length !== expectedLength) {
    return null;
  }
  const out = new Uint8Array(expectedLength);
  for (let i = 0; i < expectedLength; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Compares two strings lexicographically by UTF-8 byte order, matching Rust's
 * `String::cmp` / `serde_json`'s `BTreeMap` ordering (including `"10"` before `"2"`).
 */
export function compareUtf8(a: string, b: string): number {
  const ab = UTF8_ENCODER.encode(a);
  const bb = UTF8_ENCODER.encode(b);
  const minLen = Math.min(ab.length, bb.length);
  for (let i = 0; i < minLen; i++) {
    if (ab[i] !== bb[i]) return ab[i] - bb[i];
  }
  return ab.length - bb.length;
}

/**
 * Recursively serializes a JSON value with compact formatting and object keys
 * sorted lexicographically by UTF-8 byte order (matching Rust `BTreeMap`).
 */
export function canonicalizeJsonValue(value: unknown): string {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error('non-finite number in audit JSON');
    }
    return JSON.stringify(value);
  }
  if (kind === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJsonValue(item)).join(',')}]`;
  }
  if (kind === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort(compareUtf8);
    const entries = keys.map(
      (k) => `${JSON.stringify(k)}:${canonicalizeJsonValue(obj[k])}`,
    );
    return `{${entries.join(',')}}`;
  }
  throw new Error(`unsupported value type in audit JSON: ${kind}`);
}

/**
 * Serializes `event` into the exact canonical JSON byte layout used by
 * `CanonicalAuditEvent` in `crates/vault-crypto/src/audit_signer.rs`.
 *
 * Notice:
 * - `details` precedes `chain_status` and `prev_hash`.
 * - `details` is omitted when `null` or `undefined` (`skip_serializing_if = "Option::is_none"`).
 * - `event_hash` and `signature` are excluded.
 */
export function canonicalEventJson(event: AuditEvent): string {
  const fields: Array<[string, string]> = [
    ['event_id', JSON.stringify(event.event_id)],
    ['node_id', JSON.stringify(event.node_id)],
    ['boot_id', JSON.stringify(event.boot_id)],
    ['seq', canonicalizeJsonValue(event.seq)],
    ['timestamp', JSON.stringify(event.timestamp)],
    ['request_id', JSON.stringify(event.request_id)],
    ['namespace_id', JSON.stringify(event.namespace_id ?? null)],
    ['principal_id', JSON.stringify(event.principal_id ?? null)],
    ['auth_method', JSON.stringify(event.auth_method ?? null)],
    ['action', JSON.stringify(event.action)],
    ['resource_key_spec', JSON.stringify(event.resource_key_spec ?? null)],
    ['resource_key_version', JSON.stringify(event.resource_key_version ?? null)],
    ['outcome', JSON.stringify(event.outcome)],
    ['error_code', JSON.stringify(event.error_code ?? null)],
    ['aad_sha256', JSON.stringify(event.aad_sha256 ?? null)],
    ['client_addr', JSON.stringify(event.client_addr ?? null)],
  ];

  if (event.details !== undefined && event.details !== null) {
    fields.push(['details', canonicalizeJsonValue(event.details)]);
  }

  fields.push(['chain_status', JSON.stringify(event.chain_status)]);
  fields.push(['prev_hash', JSON.stringify(event.prev_hash)]);

  return `{${fields.map(([k, v]) => `${JSON.stringify(k)}:${v}`).join(',')}}`;
}

export async function computeEventHashBytes(
  prevHashBytes: Uint8Array,
  event: AuditEvent,
): Promise<Uint8Array<ArrayBuffer>> {
  const canonicalBytes = UTF8_ENCODER.encode(canonicalEventJson(event));
  const combined = new Uint8Array(prevHashBytes.length + canonicalBytes.length);
  combined.set(prevHashBytes, 0);
  combined.set(canonicalBytes, prevHashBytes.length);
  const digest = await globalThis.crypto.subtle.digest(
    'SHA-256',
    toArrayBuffer(combined),
  );
  return new Uint8Array(digest);
}

/**
 * Detects whether the current runtime supports native Web Crypto Ed25519 verification.
 */
export async function isEd25519Supported(): Promise<boolean> {
  if (ed25519SupportCache !== null) return ed25519SupportCache;
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.importKey !== 'function' || typeof subtle.verify !== 'function') {
    ed25519SupportCache = false;
    return false;
  }
  try {
    await subtle.importKey(
      'raw',
      toArrayBuffer(ED25519_PROBE_PUBKEY),
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
    ed25519SupportCache = true;
  } catch {
    ed25519SupportCache = false;
  }
  return ed25519SupportCache;
}

export function resetEd25519SupportCache(): void {
  ed25519SupportCache = null;
}

function validateEventShape(value: unknown): value is AuditEvent {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const e = value as Record<string, unknown>;
  return (
    typeof e.event_id === 'string' &&
    typeof e.node_id === 'string' &&
    typeof e.boot_id === 'string' &&
    typeof e.seq === 'number' &&
    Number.isInteger(e.seq) &&
    e.seq >= 0 &&
    typeof e.timestamp === 'string' &&
    typeof e.request_id === 'string' &&
    typeof e.action === 'string' &&
    typeof e.outcome === 'string' &&
    typeof e.chain_status === 'string' &&
    typeof e.prev_hash === 'string' &&
    typeof e.event_hash === 'string'
  );
}

interface ChainState {
  seq: number;
  hashHex: string;
  hashBytes: Uint8Array;
}

export interface VerifyAuditOptions {
  cliName?: string;
}

/**
 * Streams through JSONL audit log text and verifies hash-chain linkage,
 * cross-boot `node_last_signed` continuity, `UnsealedPending` unsigned rules,
 * SHA-256 event hashes, and Ed25519 signatures using native Web Crypto.
 */
export async function verifyAuditJsonl(
  jsonlText: string,
  pubkeyBase64: string,
  options?: VerifyAuditOptions,
): Promise<AuditVerificationResult> {
  const cliName = options?.cliName?.trim() || getPortalConfig().cliName;
  const emptyResult = {
    totalLines: 0,
    totalEvents: 0,
    verifiedCount: 0,
    unsealedPendingCount: 0,
    crossBootContinuations: 0,
    nodesVerified: 0,
  };

  if (!(await isEd25519Supported())) {
    return {
      status: 'unsupported',
      valid: false,
      ...emptyResult,
      message:
        `This browser does not support native Web Crypto Ed25519 verification. Please verify offline using \`${cliName} audit verify\`.`,
    };
  }

  const pubkeyBytes = decodeBase64Strict(pubkeyBase64.trim(), 32);
  if (!pubkeyBytes) {
    return {
      status: 'invalid',
      valid: false,
      ...emptyResult,
      error: {
        line: 0,
        reason: 'Invalid Ed25519 public key (expected 32-byte standard base64).',
      },
    };
  }

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await globalThis.crypto.subtle.importKey(
      'raw',
      toArrayBuffer(pubkeyBytes),
      { name: 'Ed25519' },
      false,
      ['verify'],
    );
  } catch {
    return {
      status: 'invalid',
      valid: false,
      ...emptyResult,
      error: {
        line: 0,
        reason: 'Failed to import Ed25519 public key.',
      },
    };
  }

  const bootChains = new Map<string, Map<string, ChainState>>();
  const nodeLastSigned = new Map<string, ChainState>();
  const nodesSeen = new Set<string>();

  const trimmedTrailing = jsonlText.replace(/\r?\n$/, '');
  const lines = trimmedTrailing.length === 0 ? [] : trimmedTrailing.split(/\r?\n/);
  let totalEvents = 0;
  let verifiedCount = 0;
  let unsealedPendingCount = 0;
  let crossBootContinuations = 0;

  const fail = (
    line: number,
    reason: string,
    eventId?: string,
  ): AuditVerificationResult => ({
    status: 'invalid',
    valid: false,
    totalLines: lines.length,
    totalEvents,
    verifiedCount,
    unsealedPendingCount,
    crossBootContinuations,
    nodesVerified: nodesSeen.size,
    error: { line, eventId, reason },
  });

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    const trimmed = lines[idx].trim();
    if (!trimmed) continue;

    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed) as unknown;
    } catch {
      return fail(lineNum, `Invalid JSON at line ${lineNum}.`);
    }

    if (!validateEventShape(parsed)) {
      return fail(
        lineNum,
        `Invalid audit event schema at line ${lineNum}.`,
      );
    }

    const event = parsed;
    totalEvents += 1;
    nodesSeen.add(event.node_id);

    if (event.chain_status === 'UnsealedPending') {
      if (event.signature !== null && event.signature !== undefined) {
        return fail(
          lineNum,
          'UnsealedPending audit event must not carry a signature.',
          event.event_id,
        );
      }
      unsealedPendingCount += 1;
      continue;
    }

    if (event.chain_status !== 'Signed') {
      return fail(
        lineNum,
        `Unknown chain_status "${String(event.chain_status)}".`,
        event.event_id,
      );
    }

    const eventPrevBytes = decodeHex32Strict(event.prev_hash);
    if (!eventPrevBytes) {
      return fail(
        lineNum,
        'Invalid prev_hash (expected 64 lowercase hex characters).',
        event.event_id,
      );
    }

    const nodeBoots = bootChains.get(event.node_id);
    const existingBoot = nodeBoots?.get(event.boot_id);
    let expectedPrevBytes: Uint8Array;

    if (existingBoot) {
      const expectedSeq = existingBoot.seq + 1;
      if (event.seq !== expectedSeq) {
        return fail(
          lineNum,
          `Non-contiguous audit sequence: expected ${expectedSeq}, got ${event.seq}.`,
          event.event_id,
        );
      }
      if (!bytesEqual(eventPrevBytes, existingBoot.hashBytes)) {
        return fail(
          lineNum,
          'Audit event prev_hash mismatch within boot chain.',
          event.event_id,
        );
      }
      expectedPrevBytes = existingBoot.hashBytes;
    } else if (event.prev_hash === GENESIS_HASH_HEX) {
      expectedPrevBytes = GENESIS_HASH_BYTES;
    } else {
      const lastSigned = nodeLastSigned.get(event.node_id);
      if (!lastSigned) {
        return fail(
          lineNum,
          'First signed audit event must anchor at genesis hash.',
          event.event_id,
        );
      }
      if (!bytesEqual(eventPrevBytes, lastSigned.hashBytes)) {
        return fail(
          lineNum,
          'Audit event prev_hash does not match genesis or prior boot tail.',
          event.event_id,
        );
      }
      const expectedSeq = lastSigned.seq + 1;
      if (event.seq !== expectedSeq) {
        return fail(
          lineNum,
          `Non-contiguous cross-boot audit sequence: expected ${expectedSeq}, got ${event.seq}.`,
          event.event_id,
        );
      }
      expectedPrevBytes = lastSigned.hashBytes;
      crossBootContinuations += 1;
    }

    let expectedHashBytes: Uint8Array;
    try {
      expectedHashBytes = await computeEventHashBytes(expectedPrevBytes, event);
    } catch (err) {
      return fail(
        lineNum,
        err instanceof Error ? err.message : 'Failed to serialize canonical event.',
        event.event_id,
      );
    }

    const actualHashBytes = decodeHex32Strict(event.event_hash);
    if (!actualHashBytes) {
      return fail(
        lineNum,
        'Invalid event_hash (expected 64 lowercase hex characters).',
        event.event_id,
      );
    }

    if (!bytesEqual(expectedHashBytes, actualHashBytes)) {
      return fail(
        lineNum,
        'Audit event hash mismatch (event payload was tampered with or canonicalization differed).',
        event.event_id,
      );
    }

    if (typeof event.signature !== 'string') {
      return fail(
        lineNum,
        'Missing audit event signature.',
        event.event_id,
      );
    }

    const sigBytes = decodeBase64Strict(event.signature, 64);
    if (!sigBytes) {
      return fail(
        lineNum,
        'Invalid audit signature encoding (expected 64-byte standard base64).',
        event.event_id,
      );
    }

    let sigValid: boolean;
    try {
      sigValid = await globalThis.crypto.subtle.verify(
        'Ed25519',
        cryptoKey,
        toArrayBuffer(sigBytes),
        toArrayBuffer(expectedHashBytes),
      );
    } catch (err) {
      if (err instanceof DOMException && err.name === 'NotSupportedError') {
        ed25519SupportCache = false;
        return {
          status: 'unsupported',
          valid: false,
          totalLines: lines.length,
          totalEvents,
          verifiedCount,
          unsealedPendingCount,
          crossBootContinuations,
          nodesVerified: nodesSeen.size,
          message:
            `This browser does not support native Web Crypto Ed25519 verification. Please verify offline using \`${cliName} audit verify\`.`,
        };
      }
      return fail(
        lineNum,
        err instanceof Error ? err.message : 'Ed25519 signature verification failed.',
        event.event_id,
      );
    }
    if (!sigValid) {
      return fail(
        lineNum,
        'Ed25519 signature verification failed.',
        event.event_id,
      );
    }

    const state: ChainState = {
      seq: event.seq,
      hashHex: event.event_hash,
      hashBytes: actualHashBytes,
    };
    let nextNodeBoots = bootChains.get(event.node_id);
    if (!nextNodeBoots) {
      nextNodeBoots = new Map<string, ChainState>();
      bootChains.set(event.node_id, nextNodeBoots);
    }
    nextNodeBoots.set(event.boot_id, state);
    nodeLastSigned.set(event.node_id, state);
    verifiedCount += 1;
  }

  return {
    status: 'valid',
    valid: true,
    totalLines: lines.length,
    totalEvents,
    verifiedCount,
    unsealedPendingCount,
    crossBootContinuations,
    nodesVerified: nodesSeen.size,
  };
}
