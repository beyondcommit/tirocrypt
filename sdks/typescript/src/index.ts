/** TiroCrypt TypeScript SDK: remote crypto over REST plus local envelope
 * encryption with a TTL-bounded DEK cache. Byte-compatible with tcsdk:v1:. */

export const LOCAL_ENVELOPE_PREFIX = "tcsdk:v1:";
export const PSEUDONYM_PREFIX = "tcpseudo:v1:";
export const TOKEN_PREFIX = "tctok:v1:";
export const EXPIRING_TOKEN_PREFIX = "tctokexp:v1:";
export const BLIND_INDEX_PREFIX = "tcidx:v1:";
const DOMAIN = new TextEncoder().encode("tirocrypt-sdk:v1");
const PSEUDONYM_DOMAIN = new TextEncoder().encode("tirocrypt-pseudonym:v1");
const BLIND_INDEX_DOMAIN = new TextEncoder().encode("tirocrypt-blind-index:v1");

export function redact(_value: string): string {
  return "***";
}

export function maskLast(value: string, visible: number): string {
  const chars = Array.from(value);
  const count = Math.max(0, Math.floor(visible));
  if (chars.length <= count) return "*".repeat(chars.length);
  return "*".repeat(chars.length - count) + chars.slice(chars.length - count).join("");
}

export async function pseudonymize(key: Uint8Array, context: string, value: string): Promise<string> {
  if (key.length < 32) throw new Error("pseudonym key must be at least 32 bytes");
  if (!context.trim()) throw new Error("pseudonym context must not be empty");
  const cryptoKey = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const enc = new TextEncoder();
  const parts = [PSEUDONYM_DOMAIN, Uint8Array.of(0), enc.encode(context), Uint8Array.of(0), enc.encode(value)];
  const msg = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { msg.set(p, off); off += p.length; }
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, msg as BufferSource));
  return `${PSEUDONYM_PREFIX}${b64url(mac)}`;
}

/** Scoped HMAC-SHA256 blind index for exact-match lookup over encrypted
 * values. Determinism leaks equality and frequency, and low-entropy
 * values can be dictionary-attacked by key holders or oracle callers.
 * Use a dedicated index key separate from encryption and pseudonym keys,
 * and scope context by tenant, field, and purpose: indexes compare only
 * within the same key and context. Not encryption or anonymization;
 * exact match only — never range, ordering, or substring search. */
export async function blindIndex(key: Uint8Array, context: string, value: string): Promise<string> {
  if (key.length < 32) throw new Error("blind index key must be at least 32 bytes");
  if (!context.trim()) throw new Error("blind index context must not be empty");
  const cryptoKey = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const enc = new TextEncoder();
  const parts = [BLIND_INDEX_DOMAIN, Uint8Array.of(0), enc.encode(context), Uint8Array.of(0), enc.encode(value)];
  const msg = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { msg.set(p, off); off += p.length; }
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", cryptoKey, msg as BufferSource));
  return `${BLIND_INDEX_PREFIX}${b64url(mac)}`;
}

export interface ClientConfig {
  baseUrl: string;
  token?: string;
  dekCacheTtlMs?: number;
  dekCacheMaxEntries?: number;
}

interface CachedDek {
  plaintext: Uint8Array;
  wrapped: string;
  keyVersion: number;
  expiresAt: number;
}

const b64 = (b: Uint8Array): string => Buffer.from(b).toString("base64");
const b64url = (b: Uint8Array): string => Buffer.from(b).toString("base64url");
const unb64 = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64"));
const unb64url = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "base64url"));

function cacheId(ns: string, key: string, aad: Uint8Array): string {
  return `${ns}\0${key}\0${b64(aad)}`;
}

function localAad(ns: string, key: string, aad: Uint8Array): Uint8Array {
  const enc = new TextEncoder();
  const parts = [DOMAIN, Uint8Array.of(0), enc.encode(ns), Uint8Array.of(0), enc.encode(key), Uint8Array.of(0), aad];
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

async function importKey(dek: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", dek as BufferSource, "AES-GCM", false, ["encrypt", "decrypt"]);
}

export async function sealLocal(dek: Uint8Array, ns: string, key: string, plaintext: Uint8Array, aad: Uint8Array, wrapped: string, keyVersion: number): Promise<string> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce as BufferSource, additionalData: localAad(ns, key, aad) as BufferSource },
    await importKey(dek), plaintext as BufferSource));
  const sealed = new Uint8Array(nonce.length + ct.length);
  sealed.set(nonce); sealed.set(ct, nonce.length);
  return `${LOCAL_ENVELOPE_PREFIX}${keyVersion}:${b64url(new TextEncoder().encode(wrapped))}:${b64url(sealed)}`;
}

export async function openLocal(dek: Uint8Array, ns: string, key: string, sealed: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  if (sealed.length < 12 + 16) throw new Error("sealed payload too short");
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: sealed.slice(0, 12) as BufferSource, additionalData: localAad(ns, key, aad) as BufferSource },
    await importKey(dek), sealed.slice(12) as BufferSource);
  return new Uint8Array(pt);
}

const SYNTHETIC_FIRST = ["Ada", "Alan", "Grace", "Edsger", "Radia", "Donald", "Barbara", "Linus"];
const SYNTHETIC_LAST = ["Lovelace", "Turing", "Hopper", "Dijkstra", "Perlman", "Knuth", "Liskov", "Torvalds"];
const MASK64 = (1n << 64n) - 1n;

const PRODUCTION_ENV_TOKENS = new Set(["live", "prd", "prod", "production"]);

/** Deterministic synthetic fixture generator for non-production tests. */
export class SyntheticData {
  private state: bigint;

  constructor(seed: bigint | number) {
    this.state = (BigInt(seed) ^ 0x9e3779b97f4a7c15n) & MASK64;
  }

  /** Create a generator only for a declared non-production environment.
   * The name is lowercased and split on non-alphanumeric characters; any
   * prod/production/live/prd token is rejected, so `prod-eu-1` fails
   * while `nonprod` passes. */
  static forEnvironment(seed: bigint | number, environment: string): SyntheticData {
    if (!environment.trim()) throw new Error("environment must be declared for synthetic data");
    const tokens = environment.toLowerCase().split(/[^a-z0-9]+/);
    if (tokens.some((token) => PRODUCTION_ENV_TOKENS.has(token))) {
      throw new Error("synthetic data is not allowed in production environments");
    }
    return new SyntheticData(seed);
  }

  private next(): bigint {
    this.state = (this.state + 0x9e3779b97f4a7c15n) & MASK64;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
    return (z ^ (z >> 31n)) & MASK64;
  }

  email(): string {
    return `user${this.next() % 1_000_000n}@example.invalid`;
  }

  personName(): string {
    return `${SYNTHETIC_FIRST[Number(this.next() % 8n)]} ${SYNTHETIC_LAST[Number(this.next() % 8n)]}`;
  }

  testCard(): string {
    const digits = Array.from("411111", Number);
    for (let i = 0; i < 9; i++) digits.push(Number(this.next() % 10n));
    let sum = 0;
    for (const [i, d] of [...digits].reverse().entries()) {
      let v = d;
      if (i % 2 === 0) {
        v *= 2;
        if (v > 9) v -= 9;
      }
      sum += v;
    }
    digits.push((10 - (sum % 10)) % 10);
    return digits.join("");
  }

  token(): string {
    return this.next().toString(16).padStart(16, "0") + this.next().toString(16).padStart(16, "0");
  }

  record(): Record<string, string> {
    return { name: this.personName(), email: this.email(), card: this.testCard(), token: this.token() };
  }
}

export type TransformMethod =
  | { type: "encrypt" }
  | { type: "redact" }
  | { type: "maskLast"; visible: number }
  | { type: "pseudonymize"; context: string }
  | { type: "tokenize" };

export type TransformOutput =
  | { type: "ciphertext"; value: string; keyVersion: number; reversible: true }
  | { type: "masked"; value: string; reversible: false }
  | { type: "pseudonym"; value: string; reversible: false }
  | { type: "token"; value: string; reversible: true };

export function transformReversible(method: TransformMethod): boolean {
  return method.type === "encrypt" || method.type === "tokenize";
}

export function envelopeToToken(envelope: string): string {
  if (!envelope.startsWith(LOCAL_ENVELOPE_PREFIX)) throw new Error("not a tcsdk:v1 envelope");
  return `${TOKEN_PREFIX}${envelope.slice(LOCAL_ENVELOPE_PREFIX.length)}`;
}

export function envelopeToExpiringToken(envelope: string): string {
  if (!envelope.startsWith(LOCAL_ENVELOPE_PREFIX)) throw new Error("not a tcsdk:v1 envelope");
  return `${EXPIRING_TOKEN_PREFIX}${envelope.slice(LOCAL_ENVELOPE_PREFIX.length)}`;
}

export function tokenToEnvelope(token: string): string {
  if (token.startsWith(TOKEN_PREFIX)) return `${LOCAL_ENVELOPE_PREFIX}${token.slice(TOKEN_PREFIX.length)}`;
  if (token.startsWith(EXPIRING_TOKEN_PREFIX)) {
    return `${LOCAL_ENVELOPE_PREFIX}${token.slice(EXPIRING_TOKEN_PREFIX.length)}`;
  }
  throw new Error("not a tctok:v1 token");
}

export interface TokenInfo {
  keyVersion: number;
  expiring: boolean;
}

/** Expiry-aware view of a token (TOK-002). Never carries the token's
 * value. `expiresAtUnix` is `null` for non-expiring tokens. */
export interface TokenInspection {
  keyVersion: number;
  expiring: boolean;
  expiresAtUnix: number | null;
  expired: boolean;
}

/** Parse and validate a tctok:v1: or tctokexp:v1: token. The expiry
 * instant is inside the authenticated payload, so this only reports
 * whether the token carries one. */
export function parseToken(token: string): TokenInfo {
  let rest: string;
  let expiring = false;
  if (token.startsWith(EXPIRING_TOKEN_PREFIX)) {
    rest = token.slice(EXPIRING_TOKEN_PREFIX.length);
    expiring = true;
  } else if (token.startsWith(TOKEN_PREFIX)) {
    rest = token.slice(TOKEN_PREFIX.length);
  } else {
    throw new Error("not a tctok:v1 token");
  }
  const parts = rest.split(":");
  if (parts.length !== 3) throw new Error("malformed tctok:v1 token");
  const keyVersion = Number(parts[0]);
  if (!Number.isInteger(keyVersion) || keyVersion < 0) throw new Error("bad key_version in token");
  for (const segment of parts.slice(1)) {
    if (!/^[A-Za-z0-9_-]+$/.test(segment) || unb64url(segment).length === 0) {
      throw new Error("malformed segment in token");
    }
  }
  return { keyVersion, expiring };
}

export function expiryPayload(expiresAtUnix: number, value: string): string {
  return `exp:${Math.trunc(expiresAtUnix)}\n${value}`;
}

function expiryInstant(payload: string): number {
  const cut = payload.indexOf("\n");
  if (cut < 0) throw new Error("malformed expiring token");
  const header = payload.slice(0, cut);
  if (!header.startsWith("exp:") || !/^\d+$/.test(header.slice(4))) {
    throw new Error("malformed expiring token");
  }
  return Number(header.slice(4));
}

export function checkExpiryPayload(payload: string, nowUnix: number): string {
  if (nowUnix > expiryInstant(payload)) throw new Error("token has expired");
  return payload.slice(payload.indexOf("\n") + 1);
}

function schemaNonNegInt(obj: Record<string, unknown>, key: string, path: string): number | undefined {
  if (!(key in obj)) return undefined;
  const raw = obj[key];
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0) {
    throw new Error(`schema ${key} at ${path} must be a non-negative integer`);
  }
  return raw;
}

function schemaNumberValue(obj: Record<string, unknown>, key: string, path: string): number | undefined {
  if (!(key in obj)) return undefined;
  const raw = obj[key];
  if (typeof raw !== "number") throw new Error(`schema ${key} at ${path} must be a number`);
  return raw;
}

function jsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((item, i) => jsonEqual(item, b[i]));
  }
  if (a && b && typeof a === "object" && typeof b === "object") {
    const aKeys = Object.keys(a as Record<string, unknown>);
    const bKeys = Object.keys(b as Record<string, unknown>);
    return aKeys.length === bKeys.length
      && aKeys.every((k) => k in (b as Record<string, unknown>) && jsonEqual((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
  }
  return false;
}

function isSchemaObject(candidate: unknown): candidate is Record<string, unknown> {
  return !!candidate && typeof candidate === "object" && !Array.isArray(candidate);
}

function resolveLocalRef(ref: string, rootSchema: unknown, path: string): Record<string, unknown> {
  if (ref === "#") {
    if (!isSchemaObject(rootSchema)) {
      throw new Error(`schema $ref '${ref}' at ${path} must resolve to an object schema`);
    }
    return rootSchema;
  }
  const parts = ref.slice(2).split("/").map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"));
  let current: unknown = rootSchema;
  for (const part of parts) {
    if (Array.isArray(current)) {
      if (!/^\d+$/.test(part)) {
        throw new Error(`schema $ref '${ref}' at ${path} cannot be resolved`);
      }
      const index = Number.parseInt(part, 10);
      if (index >= current.length) {
        throw new Error(`schema $ref '${ref}' at ${path} cannot be resolved`);
      }
      current = current[index];
    } else if (isSchemaObject(current)) {
      if (!(part in current)) {
        throw new Error(`schema $ref '${ref}' at ${path} cannot be resolved`);
      }
      current = current[part];
    } else {
      throw new Error(`schema $ref '${ref}' at ${path} cannot be resolved`);
    }
  }
  if (!isSchemaObject(current)) {
    throw new Error(`schema $ref '${ref}' at ${path} must resolve to an object schema`);
  }
  return current;
}

function validateJsonSchemaInternal(
  value: unknown,
  schema: unknown,
  path: string,
  rootSchema: unknown,
  expandingRefs: readonly string[],
): void {
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) {
    throw new Error(`schema at ${path} must be an object`);
  }
  const obj = schema as Record<string, unknown>;
  // Form checks for combinators and $ref fail closed regardless of value type.
  for (const key of ["allOf", "anyOf", "oneOf"]) {
    if (key in obj) {
      const branches = obj[key];
      if (!Array.isArray(branches) || branches.length === 0 || !branches.every((branch) => isSchemaObject(branch))) {
        throw new Error(`schema ${key} at ${path} must be a non-empty array of objects`);
      }
    }
  }
  if ("not" in obj && !isSchemaObject(obj.not)) {
    throw new Error(`schema not at ${path} must be an object`);
  }
  if ("$ref" in obj) {
    const ref = obj.$ref;
    if (typeof ref !== "string" || !(ref === "#" || ref.startsWith("#/"))) {
      throw new Error(`schema $ref at ${path} must be a local reference starting with '#'`);
    }
  }
  if ("$ref" in obj) {
    const ref = obj.$ref as string;
    if (expandingRefs.includes(ref)) {
      throw new Error(`schema $ref '${ref}' at ${path} is circular`);
    }
    const resolved = resolveLocalRef(ref, rootSchema, path);
    validateJsonSchemaInternal(value, resolved, path, rootSchema, [...expandingRefs, ref]);
  }
  if ("allOf" in obj) {
    for (const branch of obj.allOf as Record<string, unknown>[]) {
      validateJsonSchemaInternal(value, branch, path, rootSchema, expandingRefs);
    }
  }
  if ("anyOf" in obj) {
    let matched = false;
    for (const branch of obj.anyOf as Record<string, unknown>[]) {
      try {
        validateJsonSchemaInternal(value, branch, path, rootSchema, expandingRefs);
        matched = true;
        break;
      } catch {
        // A branch that throws counts as not passing.
      }
    }
    if (!matched) throw new Error(`value at ${path} does not match any schema in anyOf`);
  }
  if ("oneOf" in obj) {
    let matches = 0;
    for (const branch of obj.oneOf as Record<string, unknown>[]) {
      try {
        validateJsonSchemaInternal(value, branch, path, rootSchema, expandingRefs);
        matches++;
      } catch {
        // A branch that throws counts as not passing.
      }
    }
    if (matches !== 1) {
      throw new Error(`value at ${path} must match exactly one schema in oneOf but matched ${matches}`);
    }
  }
  if ("not" in obj) {
    let matched = false;
    try {
      validateJsonSchemaInternal(value, obj.not, path, rootSchema, expandingRefs);
      matched = true;
    } catch {
      // A branch that throws counts as not passing.
    }
    if (matched) throw new Error(`value at ${path} must not match schema in not`);
  }
  if ("type" in obj) {
    const kind = obj.type;
    if (typeof kind !== "string") throw new Error(`schema type at ${path} must be a string`);
    let matches: boolean;
    switch (kind) {
      case "object": matches = !!value && typeof value === "object" && !Array.isArray(value); break;
      case "string": matches = typeof value === "string"; break;
      case "number": matches = typeof value === "number"; break;
      case "integer": matches = typeof value === "number" && Number.isInteger(value); break;
      case "boolean": matches = typeof value === "boolean"; break;
      case "array": matches = Array.isArray(value); break;
      case "null": matches = value === null; break;
      default: throw new Error(`unsupported JSON Schema type '${kind}' at ${path}`);
    }
    if (!matches) throw new Error(`value at ${path} does not match schema type '${kind}'`);
  }
  // Keyword forms fail closed even when not applicable to this type.
  for (const key of ["minLength", "maxLength", "minItems", "maxItems", "minProperties", "maxProperties"]) {
    schemaNonNegInt(obj, key, path);
  }
  for (const key of ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"]) {
    schemaNumberValue(obj, key, path);
  }
  // `pattern` form is validated fail-closed (string, compilable)
  // even when the value is not a string.
  let pattern: RegExp | undefined;
  if ("pattern" in obj) {
    if (typeof obj.pattern !== "string") {
      throw new Error(`schema pattern at ${path} must be a string`);
    }
    try {
      pattern = new RegExp(obj.pattern);
    } catch (err) {
      throw new Error(`schema pattern at ${path} is invalid: ${(err as Error).message}`);
    }
  }
  if ("items" in obj && (!obj.items || typeof obj.items !== "object" || Array.isArray(obj.items))) {
    throw new Error(`schema items at ${path} must be an object`);
  }
  if ("additionalProperties" in obj && typeof obj.additionalProperties !== "boolean"
      && (!obj.additionalProperties || typeof obj.additionalProperties !== "object" || Array.isArray(obj.additionalProperties))) {
    throw new Error(`schema additionalProperties at ${path} must be a boolean or object`);
  }
  if ("enum" in obj) {
    if (!Array.isArray(obj.enum) || obj.enum.length === 0) {
      throw new Error(`schema enum at ${path} must be a non-empty array`);
    }
    if (!obj.enum.some((candidate) => jsonEqual(candidate, value))) {
      throw new Error(`value at ${path} is not one of the schema enum values`);
    }
  }
  if ("const" in obj && !jsonEqual(obj.const, value)) {
    throw new Error(`value at ${path} does not match schema const`);
  }
  if (typeof value === "string") {
    const length = Array.from(value).length;
    const min = schemaNonNegInt(obj, "minLength", path);
    if (min !== undefined && length < min) throw new Error(`value at ${path} is shorter than schema minLength ${min}`);
    const max = schemaNonNegInt(obj, "maxLength", path);
    if (max !== undefined && length > max) throw new Error(`value at ${path} is longer than schema maxLength ${max}`);
    // JSON Schema `pattern` is an unanchored search.
    if (pattern !== undefined && !pattern.test(value)) {
      throw new Error(`value at ${path} does not match schema pattern`);
    }
  }
  if (typeof value === "number") {
    const minimum = schemaNumberValue(obj, "minimum", path);
    if (minimum !== undefined && value < minimum) throw new Error(`value at ${path} is below schema minimum ${minimum}`);
    const maximum = schemaNumberValue(obj, "maximum", path);
    if (maximum !== undefined && value > maximum) throw new Error(`value at ${path} is above schema maximum ${maximum}`);
    const exclusiveMinimum = schemaNumberValue(obj, "exclusiveMinimum", path);
    if (exclusiveMinimum !== undefined && value <= exclusiveMinimum) {
      throw new Error(`value at ${path} is not above schema exclusiveMinimum ${exclusiveMinimum}`);
    }
    const exclusiveMaximum = schemaNumberValue(obj, "exclusiveMaximum", path);
    if (exclusiveMaximum !== undefined && value >= exclusiveMaximum) {
      throw new Error(`value at ${path} is not below schema exclusiveMaximum ${exclusiveMaximum}`);
    }
  }
  if (Array.isArray(value)) {
    const minItems = schemaNonNegInt(obj, "minItems", path);
    if (minItems !== undefined && value.length < minItems) {
      throw new Error(`value at ${path} has fewer than schema minItems ${minItems}`);
    }
    const maxItems = schemaNonNegInt(obj, "maxItems", path);
    if (maxItems !== undefined && value.length > maxItems) {
      throw new Error(`value at ${path} has more than schema maxItems ${maxItems}`);
    }
    if ("items" in obj) {
      value.forEach((item, i) => validateJsonSchemaInternal(item, obj.items, `${path}[${i}]`, rootSchema, []));
    }
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) return;
  const record = value as Record<string, unknown>;
  const minProperties = schemaNonNegInt(obj, "minProperties", path);
  if (minProperties !== undefined && Object.keys(record).length < minProperties) {
    throw new Error(`value at ${path} has fewer than schema minProperties ${minProperties}`);
  }
  const maxProperties = schemaNonNegInt(obj, "maxProperties", path);
  if (maxProperties !== undefined && Object.keys(record).length > maxProperties) {
    throw new Error(`value at ${path} has more than schema maxProperties ${maxProperties}`);
  }
  if ("required" in obj) {
    if (!Array.isArray(obj.required)) throw new Error(`schema required at ${path} must be an array`);
    for (const name of obj.required) {
      if (typeof name !== "string") throw new Error(`schema required entry at ${path} must be a string`);
      if (!(name in record)) throw new Error(`value at ${path} is missing required property '${name}'`);
    }
  }
  let declared: Record<string, unknown> | undefined;
  if ("properties" in obj) {
    const props = obj.properties;
    if (!props || typeof props !== "object" || Array.isArray(props)) {
      throw new Error(`schema properties at ${path} must be an object`);
    }
    declared = props as Record<string, unknown>;
    for (const [name, subSchema] of Object.entries(declared)) {
      if (name in record) validateJsonSchemaInternal(record[name], subSchema, `${path}.${name}`, rootSchema, []);
    }
  }
  if ("additionalProperties" in obj) {
    const additional = obj.additionalProperties;
    if (additional === false) {
      for (const name of Object.keys(record)) {
        if (!declared || !(name in declared)) {
          throw new Error(`value at ${path} has additional property '${name}' not allowed by schema`);
        }
      }
    } else if (additional && typeof additional === "object") {
      for (const [name, subValue] of Object.entries(record)) {
        if (!declared || !(name in declared)) validateJsonSchemaInternal(subValue, additional, `${path}.${name}`, rootSchema, []);
      }
    }
  }
}

/** Validate the supported JSON Schema subset: type, required, properties,
 * additionalProperties, min/maxProperties, enum, const, min/maxLength,
 * pattern (unanchored; native RegExp accepts backreferences and
 * look-around that the Rust/Go RE2 engines reject, and \d/\w/\s,
 * $ anchor, and . newline handling diverge across engines —
 * portable schemas should use explicit ASCII classes such as
 * [0-9] and [a-z]), minimum, maximum, numeric
 * exclusiveMinimum/exclusiveMaximum,
 * min/maxItems, items, allOf, anyOf, oneOf, not, and $ref (local refs
 * only). Unsupported types and malformed keyword values fail closed. */
export function validateJsonSchema(value: unknown, schema: unknown, path = "$"): void {
  validateJsonSchemaInternal(value, schema, path, schema, []);
}

export type PiiKind = "email" | "credit_card" | "ssn" | "phone";

export interface PiiFinding {
  kind: PiiKind;
  start: number;
  end: number;
  confidence: number;
}

export interface PiiFieldFinding extends PiiFinding {
  path: string;
}

const ALL_PII_KINDS: PiiKind[] = ["email", "credit_card", "ssn", "phone"];

export function classifyFieldName(name: string): PiiKind | null {
  let spaced = "";
  for (let i = 0; i < name.length; i++) {
    const ch = name[i];
    if (i > 0 && ch >= "A" && ch <= "Z") {
      const prev = name[i - 1];
      if ((prev >= "a" && prev <= "z") || (prev >= "0" && prev <= "9")) spaced += " ";
    }
    spaced += ch;
  }
  const tokens = spaced.replace(/[^A-Za-z0-9]/g, " ").toLowerCase().split(/\s+/).filter((t) => t.length > 0);
  const compact = tokens.join("");
  if (compact.includes("ssn") || compact.includes("socialsecurity")) return "ssn";
  if (compact.includes("email") || tokens.includes("mail")) return "email";
  if (compact.includes("creditcard") || compact.includes("cardnumber") || tokens.includes("card") || tokens.includes("pan") || tokens.includes("cc")) return "credit_card";
  if (compact.includes("phone") || tokens.includes("phone") || tokens.includes("mobile") || tokens.includes("telephone") || tokens.includes("tel") || tokens.includes("msisdn")) return "phone";
  return null;
}

export interface SchemaClassification {
  path: string;
  kind: PiiKind;
  confidence: number;
  basis: string;
}

function isPlainObject(candidate: unknown): candidate is Record<string, unknown> {
  return !!candidate && typeof candidate === "object" && !Array.isArray(candidate);
}

/** DISC-001 schema-based classification, advisory, dry-run: never inspects
 * data, name-only confidence lower than content recognizers, and
 * unsupported shapes skipped not errors (they are skipped, not errors). */
export function classifySchema(schema: unknown): SchemaClassification[] {
  if (!isPlainObject(schema)) return [];
  const out: SchemaClassification[] = [];
  const walk = (node: unknown, path: string): void => {
    if (!isPlainObject(node)) return;
    if (isPlainObject(node.properties)) {
      for (const [name, subschema] of Object.entries(node.properties)) {
        const fieldPath = path === "" ? name : `${path}.${name}`;
        const formatKind: PiiKind | null = isPlainObject(subschema) && subschema.format === "email" ? "email" : null;
        const nameKind = classifyFieldName(name);
        if (formatKind !== null && nameKind !== null) {
          if (formatKind === nameKind) {
            out.push({ path: fieldPath, kind: formatKind, confidence: 0.95, basis: "format+name" });
          } else {
            out.push({ path: fieldPath, kind: formatKind, confidence: 0.9, basis: "format" });
          }
        } else if (formatKind !== null) {
          out.push({ path: fieldPath, kind: formatKind, confidence: 0.9, basis: "format" });
        } else if (nameKind !== null) {
          out.push({ path: fieldPath, kind: nameKind, confidence: 0.7, basis: "name" });
        }
        walk(subschema, fieldPath);
      }
    }
    if (isPlainObject(node.items)) {
      walk(node.items, path === "" ? "[]" : `${path}[]`);
    }
  };
  walk(schema, "");
  out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return out;
}

/** DISC-002 database field inventory from caller-supplied database schema
 * metadata, shaped like `{"tables":[{"name":"users","columns":[{"name":"email_address","type":"varchar"}]}]}`.
 * Metadata only — reads no database and no values. Each column name is
 * classified with `classifyFieldName` and emitted as
 * `{path: table + "." + column, kind, confidence: 0.7, basis: "name"}`,
 * sorted by path. These are advisory 0.7 name hints, weaker than content
 * evidence, so verify with content scanning before acting. Malformed
 * shapes are skipped, never errors. */
export function inventoryDatabaseSchema(document: unknown): SchemaClassification[] {
  if (!isPlainObject(document)) return [];
  if (!Array.isArray(document.tables)) return [];
  const out: SchemaClassification[] = [];
  for (const table of document.tables) {
    if (!isPlainObject(table)) continue;
    if (typeof table.name !== "string") continue;
    if (!Array.isArray(table.columns)) continue;
    for (const column of table.columns) {
      if (!isPlainObject(column)) continue;
      if (typeof column.name !== "string") continue;
      const kind = classifyFieldName(column.name);
      if (kind !== null) {
        out.push({ path: `${table.name}.${column.name}`, kind, confidence: 0.7, basis: "name" });
      }
    }
  }
  out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return out;
}

interface ScanChar { ch: string; byte: number }

function scanChars(text: string): ScanChar[] {
  const encoder = new TextEncoder();
  const chars: ScanChar[] = [];
  let byte = 0;
  for (const ch of text) {
    chars.push({ ch, byte });
    byte += encoder.encode(ch).length;
  }
  return chars;
}

function luhnValid(digits: number[]): boolean {
  if (!digits.length) return false;
  let sum = 0;
  [...digits].reverse().forEach((d, i) => {
    let v = d;
    if (i % 2 === 1) {
      v *= 2;
      if (v > 9) v -= 9;
    }
    sum += v;
  });
  return sum % 10 === 0;
}

const isDigit = (c: string) => c >= "0" && c <= "9";
const isAlpha = (c: string) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");
const isAlnum = (c: string) => isDigit(c) || isAlpha(c);

function scanEmails(chars: ScanChar[], out: PiiFinding[]): void {
  const isLocal = (c: string) => isAlnum(c) || ".%_+-".includes(c);
  const isDomain = (c: string) => isAlnum(c) || c === "." || c === "-";
  chars.forEach(({ ch }, at) => {
    if (ch !== "@") return;
    let start = at;
    while (start > 0 && isLocal(chars[start - 1].ch)) start--;
    let end = at + 1;
    while (end < chars.length && isDomain(chars[end].ch)) end++;
    while (end > at + 1 && chars[end - 1].ch === ".") end--;
    const local = chars.slice(start, at).map((c) => c.ch).join("");
    const domain = chars.slice(at + 1, end).map((c) => c.ch).join("");
    const labels = domain.split(".");
    const valid = local.length > 0 && !local.startsWith(".") && !local.endsWith(".")
      && !local.includes("..") && labels.length >= 2
      && labels.every((label) => label.length > 0 && !label.startsWith("-") && !label.endsWith("-")
        && [...label].every((c) => isAlnum(c) || c === "-"))
      && labels[labels.length - 1].length >= 2
      && [...labels[labels.length - 1]].every(isAlpha);
    if (valid) {
      const endByte = end < chars.length
        ? chars[end].byte
        : chars[chars.length - 1].byte + new TextEncoder().encode(chars[chars.length - 1].ch).length;
      out.push({ kind: "email", start: chars[start].byte, end: endByte, confidence: 0.95 });
    }
  });
}

function classifyDigitRun(run: string, digits: number[]): { kind: PiiKind; confidence: number } | undefined {
  if (run.length === 11 && run[3] === "-" && run[6] === "-" && digits.length === 9) {
    const area = digits[0] * 100 + digits[1] * 10 + digits[2];
    const group = digits.slice(3, 5).join("");
    const serial = digits.slice(5, 9).join("");
    if (area !== 0 && area !== 666 && area < 900 && group !== "00" && serial !== "0000") {
      return { kind: "ssn", confidence: 0.85 };
    }
    return undefined;
  }
  if (digits.length >= 13 && digits.length <= 19
      && [...run].every((c) => isDigit(c) || c === " " || c === "-") && luhnValid(digits)) {
    return { kind: "credit_card", confidence: 0.95 };
  }
  const formatted = [...run].some((c) => " -().".includes(c));
  if (formatted && (digits.length === 10 || (digits.length === 11 && digits[0] === 1))) {
    return { kind: "phone", confidence: 0.6 };
  }
  return undefined;
}

function scanDigitRuns(chars: ScanChar[]): PiiFinding[] {
  const isRunChar = (c: string) => isDigit(c) || " -().".includes(c);
  const out: PiiFinding[] = [];
  let i = 0;
  while (i < chars.length) {
    if (!isDigit(chars[i].ch) && chars[i].ch !== "(") { i++; continue; }
    let j = i;
    let lastDigit = -1;
    while (j < chars.length && isRunChar(chars[j].ch)) {
      if (isDigit(chars[j].ch)) lastDigit = j;
      j++;
    }
    if (lastDigit >= 0) {
      let first = i;
      while (first <= lastDigit && !isDigit(chars[first].ch)) first++;
      if (first <= lastDigit) {
        const slice = chars.slice(first, lastDigit + 1);
        const run = slice.map((c) => c.ch).join("");
        const digits = [...run].filter(isDigit).map(Number);
        if (digits.length >= 7) {
          const hit = classifyDigitRun(run, digits);
          if (hit) {
            out.push({ kind: hit.kind, start: chars[first].byte, end: chars[lastDigit].byte + 1, confidence: hit.confidence });
          }
        }
      }
    }
    i = Math.max(j, i + 1);
  }
  return out;
}

/** Scan free text. Dry-run only: findings never include matched values
 * and nothing is transformed. Defaults to every recognizer. */
export function scanText(text: string, kinds: PiiKind[] = ALL_PII_KINDS): PiiFinding[] {
  return scanTextKinds(text, kinds);
}

/** Scan free text with a configured subset of recognizers. Dry-run only:
 * findings never include matched values and nothing is transformed.
 * Findings are restricted to the given kinds; an empty `kinds` array
 * returns no findings. Use this subset configuration when only some
 * recognizers are relevant, instead of scanning with the full set. */
export function scanTextKinds(text: string, kinds: PiiKind[]): PiiFinding[] {
  const chars = scanChars(text);
  const out: PiiFinding[] = [];
  if (kinds.includes("email")) scanEmails(chars, out);
  if (kinds.some((k) => k === "credit_card" || k === "ssn" || k === "phone")) {
    out.push(...scanDigitRuns(chars).filter((f) => kinds.includes(f.kind)));
  }
  return out.sort((a, b) => a.start - b.start || a.end - b.end);
}

/** Inventory PII-bearing string fields in a JSON document. The document
 * is never modified. Defaults to every recognizer. */
export function scanJson(value: unknown, kinds: PiiKind[] = ALL_PII_KINDS): PiiFieldFinding[] {
  return scanJsonKinds(value, kinds);
}

/** Inventory PII-bearing string fields in a JSON document with a
 * configured subset of recognizers. The document is never modified.
 * Findings are restricted to the given kinds; an empty `kinds` array
 * returns no findings. Use this subset configuration when only some
 * recognizers are relevant, instead of scanning with the full set. */
export function scanJsonKinds(value: unknown, kinds: PiiKind[]): PiiFieldFinding[] {
  const out: PiiFieldFinding[] = [];
  const walk = (node: unknown, path: string): void => {
    if (Array.isArray(node)) {
      node.forEach((item, i) => walk(item, `${path}[${i}]`));
    } else if (node && typeof node === "object") {
      for (const [key, sub] of Object.entries(node as Record<string, unknown>)) {
        walk(sub, path ? `${path}.${key}` : key);
      }
    } else if (typeof node === "string") {
      for (const f of scanTextKinds(node, kinds)) out.push({ path, ...f });
    }
  };
  walk(value, "");
  return out;
}

export interface ScanCase {
  text: string;
  expected: PiiKind[];
}

export interface ScanEvaluation {
  cases: number;
  truePositives: number;
  falsePositives: number;
  falseNegatives: number;
  precision: number;
  recall: number;
}

/** Evaluate scanText against labeled cases (synthetic or authorized
 * fixtures only, never real customer data). Counts are per-kind
 * multisets; precision and recall are vacuously 1 when their
 * denominator is 0. This measures the shipped recognizers on the
 * caller's fixtures, not general detection quality. */
export function evaluateScan(cases: ScanCase[]): ScanEvaluation {
  let tp = 0;
  let fp = 0;
  let fn = 0;
  for (const c of cases) {
    const detected = scanText(c.text);
    for (const kind of ALL_PII_KINDS) {
      const detectedCount = detected.filter((f) => f.kind === kind).length;
      const expectedCount = c.expected.filter((k) => k === kind).length;
      tp += Math.min(detectedCount, expectedCount);
      fp += Math.max(0, detectedCount - expectedCount);
      fn += Math.max(0, expectedCount - detectedCount);
    }
  }
  return {
    cases: cases.length,
    truePositives: tp,
    falsePositives: fp,
    falseNegatives: fn,
    precision: tp + fp === 0 ? 1 : tp / (tp + fp),
    recall: tp + fn === 0 ? 1 : tp / (tp + fn),
  };
}

export type ReviewDecision = "confirm" | "reject" | "pending";

export interface ScanReview {
  confirmed: PiiFieldFinding[];
  rejected: number;
  pending: number;
}

/** Apply human review decisions to scan findings (DISC-003 human
 * review). `decisions` is parallel to `findings` — one decision per
 * finding — and a length mismatch fails closed. Only confirmed findings
 * are returned, in their original order, so only confirmed findings
 * should flow to remediation. This records and applies human decisions;
 * it makes none, and it transforms nothing. */
export function reviewScanFindings(findings: PiiFieldFinding[], decisions: ReviewDecision[]): ScanReview {
  if (findings.length !== decisions.length) {
    throw new Error(`review decisions (${decisions.length}) must match findings (${findings.length}) one-to-one`);
  }
  const confirmed: PiiFieldFinding[] = [];
  let rejected = 0;
  let pending = 0;
  for (let i = 0; i < findings.length; i++) {
    const decision = decisions[i];
    switch (decision) {
      case "confirm":
        confirmed.push(findings[i]);
        break;
      case "reject":
        rejected++;
        break;
      case "pending":
        pending++;
        break;
      default:
        throw new Error(`unknown review decision '${String(decision)}'`);
    }
  }
  return { confirmed, rejected, pending };
}

const PROTECTED_PREFIXES = [
  "tc:v1:", LOCAL_ENVELOPE_PREFIX, TOKEN_PREFIX, EXPIRING_TOKEN_PREFIX,
  PSEUDONYM_PREFIX, BLIND_INDEX_PREFIX,
];

function isProtectedValue(text: string): boolean {
  return PROTECTED_PREFIXES.some((prefix) => text.startsWith(prefix));
}

export interface PostureReport {
  stringFields: number;
  protectedFields: number;
  unprotectedPii: PiiFieldFinding[];
  protectedRatio: number;
}

/** Data posture over a caller-supplied JSON document: string field
 * count, already-protected count and ratio, and plaintext PII findings
 * (paths and kinds only, never values). Protected-form fields are not
 * scanned, so ciphertext is never mistaken for plaintext PII.
 * Server-side key/policy posture is out of scope here. */
export function postureJson(value: unknown): PostureReport {
  let stringFields = 0;
  let protectedFields = 0;
  const unprotectedPii: PiiFieldFinding[] = [];
  const walk = (node: unknown, path: string): void => {
    if (Array.isArray(node)) {
      node.forEach((item, i) => walk(item, `${path}[${i}]`));
    } else if (node && typeof node === "object") {
      for (const [key, sub] of Object.entries(node as Record<string, unknown>)) {
        walk(sub, path ? `${path}.${key}` : key);
      }
    } else if (typeof node === "string") {
      stringFields++;
      if (isProtectedValue(node)) {
        protectedFields++;
      } else {
        for (const f of scanText(node)) unprotectedPii.push({ path, ...f });
      }
    }
  };
  walk(value, "");
  return {
    stringFields,
    protectedFields,
    unprotectedPii,
    protectedRatio: stringFields === 0 ? 1 : protectedFields / stringFields,
  };
}

export interface RemediationAction {
  path: string;
  kind: PiiKind;
  action: string;
  reversible: boolean;
}

function recommendedAction(kind: PiiKind): { action: string; reversible: boolean } {
  switch (kind) {
    case "credit_card": return { action: "tokenize", reversible: true };
    case "ssn": return { action: "encrypt", reversible: true };
    case "email": return { action: "pseudonymize", reversible: false };
    case "phone": return { action: "mask", reversible: false };
  }
}

/** Auditable remediation plan from a document's posture. Recommended
 * defaults: cards tokenized, SSNs encrypted, emails pseudonymized,
 * phones masked. Callers own the final policy decision; this is a
 * plan, never an applied change. */
export function remediationPlan(value: unknown): RemediationAction[] {
  return postureJson(value).unprotectedPii.map((finding) => ({
    path: finding.path, kind: finding.kind, ...recommendedAction(finding.kind),
  }));
}

export interface LineageEntry {
  path: string;
  kind: PiiKind;
  basis: string;
  action: string;
  reversible: boolean;
}

/** POST-002 data lineage: field-policy mapping from document metadata
 * (paths, kinds, and field names only, never values), one entry per
 * (path, kind), sorted by path then kind. Content findings from
 * `scanJson` (basis `"content"`) outrank field-name classification
 * (basis `"name"`), so a leaf with any content kind gets no name
 * entry. Protected-form string values are omitted entirely. Action
 * and reversibility reuse `remediationPlan`'s recommended mapping.
 * Server-side mapping is out of scope. */
export function dataLineage(document: unknown): LineageEntry[] {
  const entries = new Map<string, LineageEntry>();
  const add = (path: string, kind: PiiKind, basis: string): void => {
    const key = `${path}\0${kind}`;
    if (!entries.has(key)) {
      entries.set(key, { path, kind, basis, ...recommendedAction(kind) });
    }
  };
  const contentKinds = new Map<string, Set<PiiKind>>();
  for (const finding of scanJson(document)) {
    let kinds = contentKinds.get(finding.path);
    if (!kinds) {
      kinds = new Set();
      contentKinds.set(finding.path, kinds);
    }
    if (!kinds.has(finding.kind)) {
      kinds.add(finding.kind);
      add(finding.path, finding.kind, "content");
    }
  }
  const walk = (node: unknown, path: string): void => {
    if (Array.isArray(node)) {
      node.forEach((item, i) => walk(item, `${path}[${i}]`));
    } else if (node && typeof node === "object") {
      for (const [key, sub] of Object.entries(node as Record<string, unknown>)) {
        walk(sub, path ? `${path}.${key}` : key);
      }
    } else {
      if (typeof node === "string" && isProtectedValue(node)) {
        for (const kind of contentKinds.get(path) ?? []) {
          entries.delete(`${path}\0${kind}`);
        }
        return;
      }
      if (contentKinds.has(path)) return;
      const leafName = path.slice(path.lastIndexOf(".") + 1).replace(/(\[\d+\])+$/, "");
      const kind = classifyFieldName(leafName);
      if (kind !== null) add(path, kind, "name");
    }
  };
  walk(document, "");
  return [...entries.values()].sort((a, b) => (
    a.path < b.path ? -1 : a.path > b.path ? 1 : a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0
  ));
}

export type PromptAction = "leave" | "redact" | "mask" | "pseudonymize";

export interface PromptPolicy {
  email: PromptAction;
  creditCard: PromptAction;
  ssn: PromptAction;
  phone: PromptAction;
}

/** Default policy: pseudonymize emails, redact cards and SSNs, mask phones. */
export function defaultPromptPolicy(): PromptPolicy {
  return { email: "pseudonymize", creditCard: "redact", ssn: "redact", phone: "mask" };
}

function promptActionFor(policy: PromptPolicy, kind: PiiKind): PromptAction {
  switch (kind) {
    case "email": return policy.email;
    case "credit_card": return policy.creditCard;
    case "ssn": return policy.ssn;
    case "phone": return policy.phone;
  }
}

export interface ProtectedText {
  text: string;
  findings: PiiFinding[];
}

/** Inspect prompt text and apply policy transformations. Pseudonyms
 * are scoped `{context}:{kind}`, so a conversation ID as context
 * yields conversation-scoped pseudonyms. This reduces exposure but
 * cannot guarantee a prompt is free of sensitive data: recognizers
 * miss unformatted values and free-form secrets. */
export async function protectText(
  text: string,
  policy: PromptPolicy,
  pseudonymKey?: Uint8Array,
  context = "",
): Promise<ProtectedText> {
  const findings = scanText(text);
  const bytes = new TextEncoder().encode(text);
  let output = text;
  // Findings carry byte offsets; rebuild via byte slices converted
  // back per segment to keep splicing correct on multibyte text.
  const segments: { start: number; end: number; replacement?: string }[] = [];
  let appliedFrom = Number.POSITIVE_INFINITY;
  for (const finding of [...findings].reverse()) {
    if (finding.end > appliedFrom) continue;
    const span = new TextDecoder().decode(bytes.slice(finding.start, finding.end));
    let replacement: string;
    switch (promptActionFor(policy, finding.kind)) {
      case "leave":
        continue;
      case "redact":
        replacement = redact(span);
        break;
      case "mask":
        replacement = maskLast(span, 4);
        break;
      case "pseudonymize":
        if (!pseudonymKey) {
          throw new Error("pseudonymize prompt action requires a dedicated pseudonym key");
        }
        replacement = await pseudonymize(pseudonymKey, `${context}:${finding.kind}`, span);
        break;
    }
    segments.push({ start: finding.start, end: finding.end, replacement });
    appliedFrom = finding.start;
  }
  if (segments.length) {
    const decoder = new TextDecoder();
    const parts: string[] = [];
    let cursor = 0;
    for (const segment of [...segments].reverse()) {
      parts.push(decoder.decode(bytes.slice(cursor, segment.start)));
      parts.push(segment.replacement!);
      cursor = segment.end;
    }
    parts.push(decoder.decode(bytes.slice(cursor)));
    output = parts.join("");
  }
  return { text: output, findings };
}

export interface ProtectionEvaluation {
  cases: number;
  expected: number;
  missed: number;
  leftExposed: number;
  recall: number;
}

/** AI-007 missed-entity evaluation of `protectText` on caller-labeled
 * synthetic fixtures (never real customer data). `expected` counts every
 * labeled entity; `missed` counts, per kind, labeled entities the
 * recognizers did not detect (`max(0, expectedCount - detectedCount)`);
 * `leftExposed` counts detected findings whose policy action is
 * `"leave"`. `recall` is `(expected - missed) / expected`, vacuously 1
 * when `expected` is 0. This measures the shipped recognizers and the
 * caller's policy on the caller's fixtures only; it is not a general
 * privacy claim. A shipped adversarial corpus (malicious prompts and
 * documents, compromised-agent output, and model-generated text) is
 * asserted through this helper by every SDK's conformance suite; see
 * `docs/protection-benchmark.md`. Errors from `protectText` propagate
 * to the caller. */
export async function evaluateProtection(
  cases: ScanCase[],
  policy: PromptPolicy,
  pseudonymKey?: Uint8Array | null,
  context = "",
): Promise<ProtectionEvaluation> {
  let expected = 0;
  let missed = 0;
  let leftExposed = 0;
  for (const c of cases) {
    const { findings } = await protectText(c.text, policy, pseudonymKey ?? undefined, context);
    expected += c.expected.length;
    for (const kind of ALL_PII_KINDS) {
      const expectedCount = c.expected.filter((k) => k === kind).length;
      const detectedCount = findings.filter((f) => f.kind === kind).length;
      missed += Math.max(0, expectedCount - detectedCount);
    }
    leftExposed += findings.filter((f) => promptActionFor(policy, f.kind) === "leave").length;
  }
  return {
    cases: cases.length,
    expected,
    missed,
    leftExposed,
    recall: expected === 0 ? 1 : (expected - missed) / expected,
  };
}

/** One redacted protection event (AI-007): how many findings of one
 * kind a policy action was applied to. Counts only — an event never
 * carries a value, span, path, or text, so event summaries are safe
 * to log and export where the protected content itself is not. */
export interface ProtectionEvent {
  kind: PiiKind;
  action: PromptAction;
  count: number;
}

/** Summarize findings as redacted protection events (AI-007 event
 * tracking): one entry per kind present in `kinds`, in canonical
 * kind order, with the policy's action for that kind and the count.
 * Callers pass the kinds of their `protectText` or
 * `protectJsonDataset` findings; nothing about the findings beyond
 * kind is read, so no value can leak into the summary. This tracks
 * what the policy did; it does not evaluate detection quality (see
 * `evaluateProtection`). */
export function protectionEvents(kinds: PiiKind[], policy: PromptPolicy): ProtectionEvent[] {
  const events: ProtectionEvent[] = [];
  for (const kind of ALL_PII_KINDS) {
    const count = kinds.filter((k) => k === kind).length;
    if (count > 0) {
      events.push({ kind, action: promptActionFor(policy, kind), count });
    }
  }
  return events;
}

export interface ProtectedJsonDataset {
  document: unknown;
  findings: PiiFieldFinding[];
}

/** AI-006 training-dataset masking/pseudonymization: return a deep copy
 * of a JSON dataset with every string field transformed by `protectText`
 * under `policy`, plus the findings (paths in `scanJson` style, never
 * values beyond what `protectText` reports). The input is never mutated.
 * Reusing the same `context` (and key) gives consistent pseudonyms for
 * the same value across records, so joins and deduplication still work;
 * a different context yields different pseudonyms. Detection cannot
 * guarantee complete privacy: recognizers miss unformatted phones,
 * free-form secrets, and other unrecognized sensitive data, so a clean
 * result is not proof the dataset is anonymous. This transforms data;
 * it does not approve export or any other use of the result. */
export async function protectJsonDataset(
  document: unknown,
  policy: PromptPolicy,
  pseudonymKey: Uint8Array | null = null,
  context = "",
): Promise<ProtectedJsonDataset> {
  const findings: PiiFieldFinding[] = [];
  const walk = async (node: unknown, path: string): Promise<unknown> => {
    if (Array.isArray(node)) {
      const copy: unknown[] = [];
      for (const [i, item] of node.entries()) {
        copy.push(await walk(item, `${path}[${i}]`));
      }
      return copy;
    }
    if (node && typeof node === "object") {
      const copy: Record<string, unknown> = {};
      for (const [key, sub] of Object.entries(node as Record<string, unknown>)) {
        copy[key] = await walk(sub, path ? `${path}.${key}` : key);
      }
      return copy;
    }
    if (typeof node === "string") {
      const protectedText = await protectText(node, policy, pseudonymKey ?? undefined, context);
      for (const f of protectedText.findings) findings.push({ path, ...f });
      return protectedText.text;
    }
    return node;
  };
  return { document: await walk(document, ""), findings };
}

/** Protect tool-call inputs and outputs (AI-004): applies the
 * `protectJsonDataset` policy pipeline to a tool-call payload,
 * whose inputs and outputs mix structured JSON (for example
 * Anthropic-style `input`) with JSON-encoded argument strings (for
 * example OpenAI-style `arguments`) and plain-text results.
 * Stringified arguments are protected as text: every replacement
 * the policy produces (pseudonym tokens, masks, redactions) is
 * free of characters that would need JSON escaping, so the string
 * stays valid JSON and every byte outside the replaced spans —
 * including numeric literals — is preserved exactly. Findings for
 * a stringified field are reported at the field's path with spans
 * in the raw string. The input is never mutated. This transforms
 * data in the client; it does not enforce anything at a gateway,
 * and recognizers miss values (unformatted phone numbers,
 * free-form secrets), so review findings before use. */
export async function protectToolCalls(
  document: unknown,
  policy: PromptPolicy,
  pseudonymKey: Uint8Array | null = null,
  context = "",
): Promise<ProtectedJsonDataset> {
  return protectJsonDataset(document, policy, pseudonymKey, context);
}

/** Controlled re-identification for model output: restore only the
 * caller-supplied [pseudonym, original] pairs in `text`. The caller
 * holds the mapping only where re-identification is authorized.
 * Pseudonyms are one-way HMAC outputs, so this is pure text
 * substitution; it does not decrypt or derive originals. Pseudonyms
 * absent from the mapping are left unchanged, so unknown pseudonyms
 * stay pseudonymous. Pairs with an empty pseudonym are ignored, and
 * longer pseudonyms are applied first so a pseudonym that prefixes
 * another cannot partially replace it. */
export function reidentifyText(
  text: string,
  mapping: ReadonlyArray<readonly [string, string]>,
): string {
  const pairs = mapping
    .filter(([pseudonym]) => pseudonym.length > 0)
    .slice()
    .sort((a, b) => b[0].length - a[0].length);
  let result = text;
  for (const [pseudonym, original] of pairs) {
    result = result.split(pseudonym).join(original);
  }
  return result;
}

export class Client {
  private baseUrl: string;
  private token?: string;
  private ttlMs: number;
  private maxEntries: number;
  private cache = new Map<string, CachedDek>();

  constructor(cfg: ClientConfig) {
    this.baseUrl = cfg.baseUrl.replace(/\/$/, "");
    this.token = cfg.token;
    this.ttlMs = cfg.dekCacheTtlMs ?? 300_000;
    this.maxEntries = cfg.dekCacheMaxEntries ?? 128;
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(this.token ? { authorization: `Bearer ${this.token}` } : {}),
      },
      body: JSON.stringify(body),
    });
    const text = await resp.text();
    if (!resp.ok) throw new Error(`api error ${resp.status}: ${text.slice(0, 300)}`);
    return JSON.parse(text) as T;
  }

  private nsKey(ns: string, key: string, suffix: string): string {
    return `/v1/namespaces/${ns}/keys/${key}${suffix}`;
  }

  async encrypt(ns: string, key: string, plaintext: Uint8Array, aad: Uint8Array): Promise<{ ciphertext: string; keyVersion: number }> {
    const r = await this.post<{ ciphertext: string; key_version: number }>(
      this.nsKey(ns, key, "/encrypt"),
      { plaintext: b64(plaintext), aad: aad.length ? b64(aad) : null });
    return { ciphertext: r.ciphertext, keyVersion: r.key_version };
  }

  async decrypt(ns: string, key: string, ciphertext: string, aad: Uint8Array, keyVersion?: number): Promise<Uint8Array> {
    const r = await this.post<{ plaintext: string }>(
      this.nsKey(ns, key, "/decrypt"),
      { ciphertext, aad: aad.length ? b64(aad) : null, key_version: keyVersion ?? null });
    return unb64(r.plaintext);
  }

  async transform(ns: string, key: string, plaintext: Uint8Array, aad: Uint8Array, method: TransformMethod, pseudonymKey?: Uint8Array): Promise<TransformOutput> {
    switch (method.type) {
      case "encrypt": {
        const r = await this.encrypt(ns, key, plaintext, aad);
        return { type: "ciphertext", value: r.ciphertext, keyVersion: r.keyVersion, reversible: true };
      }
      case "redact":
        return { type: "masked", value: redact(new TextDecoder("utf-8", { fatal: true }).decode(plaintext)), reversible: false };
      case "maskLast":
        return { type: "masked", value: maskLast(new TextDecoder("utf-8", { fatal: true }).decode(plaintext), method.visible), reversible: false };
      case "pseudonymize": {
        if (!pseudonymKey) throw new Error("pseudonymize transform requires a dedicated pseudonym key");
        const value = await pseudonymize(pseudonymKey, method.context, new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
        return { type: "pseudonym", value, reversible: false };
      }
      case "tokenize": {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
        const value = await this.tokenize(ns, key, text, aad);
        return { type: "token", value, reversible: true };
      }
    }
  }

  async transformJson(document: Record<string, unknown>, path: string, ns: string, key: string, aad: Uint8Array, method: TransformMethod, pseudonymKey?: Uint8Array): Promise<TransformOutput> {
    const segments = path.split(".");
    if (segments.length < 1 || segments.length > 16) throw new Error("JSON selector must contain 1 to 16 segments");
    for (const segment of segments) {
      if (!segment || /[*[\]$]/.test(segment) || /[\u0000-\u001f\u007f]/.test(segment)) {
        throw new Error(`unsafe JSON selector segment '${segment}'`);
      }
    }
    let current: unknown = document;
    for (const segment of segments.slice(0, -1)) {
      if (!current || typeof current !== "object" || Array.isArray(current) || !(segment in current)) {
        throw new Error(`JSON selector segment '${segment}' does not select an object field`);
      }
      current = (current as Record<string, unknown>)[segment];
    }
    if (!current || typeof current !== "object" || Array.isArray(current)) {
      throw new Error("JSON selector does not select an object field");
    }
    const leaf = segments[segments.length - 1];
    const parent = current as Record<string, unknown>;
    if (!(leaf in parent)) throw new Error(`JSON selector field '${leaf}' not found`);
    const plaintext = parent[leaf];
    if (typeof plaintext !== "string") throw new Error(`JSON selector field '${leaf}' is not a string`);
    const output = await this.transform(ns, key, new TextEncoder().encode(plaintext), aad, method, pseudonymKey);
    parent[leaf] = output.value;
    return output;
  }

  async transformJsonWithSchema(document: Record<string, unknown>, schema: Record<string, unknown>, path: string, ns: string, key: string, aad: Uint8Array, method: TransformMethod, pseudonymKey?: Uint8Array): Promise<TransformOutput> {
    validateJsonSchema(document, schema);
    return this.transformJson(document, path, ns, key, aad, method, pseudonymKey);
  }

  private cacheGet(id: string): CachedDek | undefined {
    const e = this.cache.get(id);
    if (!e) return undefined;
    if (Date.now() > e.expiresAt) { e.plaintext.fill(0); this.cache.delete(id); return undefined; }
    return e;
  }

  private cachePut(id: string, e: CachedDek): void {
    if (this.cache.size >= this.maxEntries && !this.cache.has(id)) {
      let oldestK: string | undefined; let oldest = Infinity;
      for (const [k, v] of this.cache) if (v.expiresAt < oldest) { oldest = v.expiresAt; oldestK = k; }
      if (oldestK) { this.cache.get(oldestK)!.plaintext.fill(0); this.cache.delete(oldestK); }
    }
    this.cache.set(id, e);
  }

  private async dataKey(ns: string, key: string, aad: Uint8Array): Promise<CachedDek> {
    const id = cacheId(ns, key, aad);
    const hit = this.cacheGet(id);
    if (hit) return hit;
    const r = await this.post<{ plaintext_key: string | null; wrapped_key: string; key_version: number }>(
      this.nsKey(ns, key, "/datakey"),
      { key_bits: 256, aad: aad.length ? b64(aad) : null, return_plaintext: true });
    if (!r.plaintext_key) throw new Error("vault withheld plaintext data key");
    const dek = unb64(r.plaintext_key);
    if (dek.length !== 32) throw new Error("data key is not 32 bytes");
    const e: CachedDek = { plaintext: dek, wrapped: r.wrapped_key, keyVersion: r.key_version, expiresAt: Date.now() + this.ttlMs };
    this.cachePut(id, e);
    return e;
  }

  private async unwrap(ns: string, key: string, wrapped: string, aad: Uint8Array, keyVersion: number): Promise<Uint8Array> {
    const r = await this.post<{ plaintext_key: string }>(
      this.nsKey(ns, key, "/datakey/decrypt"),
      { wrapped_key: wrapped, aad: aad.length ? b64(aad) : null, key_version: keyVersion });
    return unb64(r.plaintext_key);
  }

  /** Tokenize into a tctok:v1: token backed by local envelope encryption. */
  async tokenize(ns: string, key: string, value: string, aad: Uint8Array): Promise<string> {
    return envelopeToToken(await this.encryptLocal(ns, key, new TextEncoder().encode(value), aad));
  }

  /** Tokenize with an authenticated expiry (Unix seconds) inside the
   * encrypted payload; it cannot be extended by tampering. */
  async tokenizeWithExpiry(ns: string, key: string, value: string, aad: Uint8Array, expiresAtUnix: number): Promise<string> {
    const envelope = await this.encryptLocal(ns, key, new TextEncoder().encode(expiryPayload(expiresAtUnix, value)), aad);
    return envelopeToExpiringToken(envelope);
  }

  /** Reverse tokenize/tokenizeWithExpiry. Gate it like decrypt;
   * tokens are not anonymous. */
  async detokenize(ns: string, key: string, token: string, aad: Uint8Array): Promise<string> {
    const info = parseToken(token);
    const plaintext = await this.decryptLocal(ns, key, tokenToEnvelope(token), aad);
    const text = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
    return info.expiring ? checkExpiryPayload(text, Math.floor(Date.now() / 1000)) : text;
  }

  /** Inspect a token's version and expiry without returning its
   * value (TOK-002 expiry-aware listing/inspection). Expired tokens
   * are reported with `expired: true`, not rejected; only expiring
   * tokens are decrypted, to read the authenticated expiry header,
   * and that decryption does not throw on expiry. A malformed
   * expiry header still throws. */
  async inspectToken(ns: string, key: string, token: string, aad: Uint8Array = new Uint8Array()): Promise<TokenInspection> {
    const info = parseToken(token);
    if (!info.expiring) {
      return { keyVersion: info.keyVersion, expiring: false, expiresAtUnix: null, expired: false };
    }
    const plaintext = await this.decryptLocal(ns, key, tokenToEnvelope(token), aad);
    const text = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
    const expiresAtUnix = expiryInstant(text);
    return {
      keyVersion: info.keyVersion,
      expiring: true,
      expiresAtUnix,
      expired: Math.floor(Date.now() / 1000) > expiresAtUnix,
    };
  }

  /** Inspect a list of tokens in order (TOK-002 expiry-aware token
   * listing). The first inspection error aborts the listing. Like
   * `inspectToken`, this never returns token values, and expired
   * tokens are reported, not rejected. */
  async inspectTokens(ns: string, key: string, tokens: string[], aad: Uint8Array = new Uint8Array()): Promise<TokenInspection[]> {
    const out: TokenInspection[] = [];
    for (const token of tokens) {
      out.push(await this.inspectToken(ns, key, token, aad));
    }
    return out;
  }

  async encryptLocal(ns: string, key: string, plaintext: Uint8Array, aad: Uint8Array): Promise<string> {
    const dek = await this.dataKey(ns, key, aad);
    return sealLocal(dek.plaintext, ns, key, plaintext, aad, dek.wrapped, dek.keyVersion);
  }

  async decryptLocal(ns: string, key: string, envelope: string, aad: Uint8Array): Promise<Uint8Array> {
    if (!envelope.startsWith(LOCAL_ENVELOPE_PREFIX)) throw new Error("not a tcsdk:v1 envelope");
    const parts = envelope.slice(LOCAL_ENVELOPE_PREFIX.length).split(":");
    if (parts.length !== 3) throw new Error("malformed tcsdk:v1 envelope");
    const keyVersion = Number(parts[0]);
    if (!Number.isInteger(keyVersion)) throw new Error("bad key_version in envelope");
    const wrapped = new TextDecoder().decode(unb64url(parts[1]));
    const sealed = unb64url(parts[2]);
    const id = cacheId(ns, key, aad);
    const hit = this.cacheGet(id);
    if (hit && hit.wrapped === wrapped) return openLocal(hit.plaintext, ns, key, sealed, aad);
    const dek = await this.unwrap(ns, key, wrapped, aad, keyVersion);
    if (dek.length !== 32) throw new Error("unwrapped key is not 32 bytes");
    this.cachePut(id, { plaintext: dek, wrapped, keyVersion, expiresAt: Date.now() + this.ttlMs });
    return openLocal(dek, ns, key, sealed, aad);
  }

  // Test hooks (not part of the stable surface).
  _cachePutForTest(id: string, e: CachedDek): void { this.cachePut(id, e); }
  _cacheGetForTest(id: string): CachedDek | undefined { return this.cacheGet(id); }
  static _cacheId(ns: string, key: string, aad: Uint8Array): string { return cacheId(ns, key, aad); }
}
