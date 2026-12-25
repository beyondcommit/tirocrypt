import assert from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Client, EXPIRING_TOKEN_PREFIX, LOCAL_ENVELOPE_PREFIX, TOKEN_PREFIX, SyntheticData, blindIndex, checkExpiryPayload, classifyFieldName, classifySchema, dataLineage, defaultPromptPolicy, envelopeToToken, evaluateProtection, evaluateScan, expiryPayload, inventoryDatabaseSchema, maskLast, openLocal, parseToken, postureJson, protectJsonDataset, protectText, protectToolCalls, protectionEvents, pseudonymize, redact, reidentifyText, remediationPlan, reviewScanFindings, scanJson, scanJsonKinds, scanText, scanTextKinds, sealLocal, tokenToEnvelope, transformReversible, validateJsonSchema } from "./index.ts";
import type { PiiKind } from "./index.ts";

const unb64url = (s: string) => new Uint8Array(Buffer.from(s, "base64url"));

test("seal/open round-trip and AAD binding", async () => {
  const dek = new Uint8Array(32).fill(7);
  const env = await sealLocal(dek, "ns", "k", new TextEncoder().encode("hello"), new TextEncoder().encode("ctx"), "tc:v1:fake", 3);
  assert.ok(env.startsWith("tcsdk:v1:3:"));
  const parts = env.slice(LOCAL_ENVELOPE_PREFIX.length).split(":");
  assert.equal(parts.length, 3);
  const sealed = unb64url(parts[2]);
  const pt = await openLocal(dek, "ns", "k", sealed, new TextEncoder().encode("ctx"));
  assert.equal(new TextDecoder().decode(pt), "hello");
  await assert.rejects(() => openLocal(dek, "ns", "other", sealed, new TextEncoder().encode("ctx")));
  await assert.rejects(() => openLocal(dek, "ns", "k", sealed, new TextEncoder().encode("wrong")));
  await assert.rejects(() => openLocal(new Uint8Array(32).fill(9), "ns", "k", sealed, new TextEncoder().encode("ctx")));
});

test("masking and shared pseudonym vector", async () => {
  assert.equal(redact("secret"), "***");
  assert.equal(maskLast("4111111111111111", 4), "************1111");
  assert.equal(maskLast("abc", 4), "***");
  const key = new Uint8Array(32).fill(3);
  assert.equal(
    await pseudonymize(key, "customer.email", "a@example.com"),
    "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU",
  );
  await assert.rejects(() => pseudonymize(new Uint8Array(31), "ctx", "value"), /32 bytes/);
});

test("reidentifyText restores only caller-supplied pseudonyms", () => {
  const pseudo = "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU";
  assert.equal(
    reidentifyText(`reply to ${pseudo} or tcpseudo:v1:unknown`, [[pseudo, "a@example.com"]]),
    "reply to a@example.com or tcpseudo:v1:unknown",
  );
  // Repeated occurrence is replaced twice.
  assert.equal(
    reidentifyText(`${pseudo} and ${pseudo}`, [[pseudo, "a@example.com"]]),
    "a@example.com and a@example.com",
  );
  // Empty pseudonym is ignored.
  assert.equal(
    reidentifyText("reply to someone", [["", "a@example.com"]]),
    "reply to someone",
  );
  assert.equal(
    reidentifyText(`${pseudo}`, [["", "ignored"], [pseudo, "a@example.com"]]),
    "a@example.com",
  );
  // Longest pseudonym first: a prefixing pseudonym must not partially replace a longer one.
  assert.equal(
    reidentifyText("tcpseudo:v1:abc", [["tcpseudo:v1:ab", "X"], ["tcpseudo:v1:abc", "Y"]]),
    "Y",
  );
});

test("transform local methods and reversibility", async () => {
  assert.equal(transformReversible({ type: "encrypt" }), true);
  assert.equal(transformReversible({ type: "redact" }), false);
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  const masked = await c.transform("ns", "k", new TextEncoder().encode("4111111111111111"), new Uint8Array(), { type: "maskLast", visible: 4 });
  assert.deepEqual(masked, { type: "masked", value: "************1111", reversible: false });
  const pseudo = await c.transform("ns", "k", new TextEncoder().encode("a@example.com"), new Uint8Array(), { type: "pseudonymize", context: "customer.email" }, new Uint8Array(32).fill(3));
  assert.equal(pseudo.type, "pseudonym");
  assert.equal(pseudo.value, "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU");
  await assert.rejects(
    () => c.transform("ns", "k", new TextEncoder().encode("a@example.com"), new Uint8Array(), { type: "pseudonymize", context: "customer.email" }),
    /pseudonym key/,
  );
});

test("transformJson protects selected field and rejects unsafe selectors", async () => {
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  const document: Record<string, unknown> = {
    customer: { contact: { email: "a@example.com", name: "Ada" } },
    amount: 42,
  };
  const output = await c.transformJson(document, "customer.contact.email", "ns", "k", new Uint8Array(), { type: "pseudonymize", context: "customer.email" }, new Uint8Array(32).fill(3));
  const customer = document.customer as { contact: { email: string; name: string } };
  assert.equal(customer.contact.email, "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU");
  assert.equal(customer.contact.name, "Ada");
  assert.equal(output.value, customer.contact.email);
  for (const path of ["customer.*.email", "customer..email", "customer.contact[0]", "customer.missing.email", "amount", ""]) {
    await assert.rejects(() => c.transformJson(document, path, "ns", "k", new Uint8Array(), { type: "redact" }));
  }
});

test("synthetic data shared record", () => {
  assert.deepEqual(new SyntheticData(42).record(), {
    name: "Edsger Hopper",
    email: "user255764@example.invalid",
    card: "4111110258547681",
    token: "851f977347ed6db7aa47e31c02e78edc",
  });
});

test("transformJsonWithSchema validates before transform", async () => {
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  const schema = {
    type: "object",
    required: ["customer"],
    properties: {
      customer: {
        type: "object",
        required: ["email"],
        properties: { email: { type: "string" } },
      },
      amount: { type: "integer" },
    },
  } as Record<string, unknown>;
  const document: Record<string, unknown> = { customer: { email: "a@example.com" }, amount: 42 };
  await c.transformJsonWithSchema(document, schema, "customer.email", "ns", "k", new Uint8Array(), { type: "redact" });
  assert.equal((document.customer as { email: string }).email, "***");
  await assert.rejects(
    () => c.transformJsonWithSchema({ customer: {}, amount: 42 }, schema, "customer.email", "ns", "k", new Uint8Array(), { type: "redact" }),
    /missing required/,
  );
  await assert.rejects(
    () => c.transformJsonWithSchema(document, { type: "date-time" }, "customer.email", "ns", "k", new Uint8Array(), { type: "redact" }),
    /unsupported/,
  );
});

test("PII scan text and JSON with synthetic fixtures", () => {
  const text = "Contact Ada at ada@example.com or call (415) 555-0132. "
    + "Card 4111 1111 1111 1111, backup 4111-1111-1111-1112, "
    + "SSN 078-05-1120, noted 2026-12-20.";
  const findings = scanText(text);
  assert.deepEqual(findings.map((f) => f.kind), ["email", "phone", "credit_card", "ssn"]);
  const bytes = new TextEncoder().encode(text);
  const slice = (f: { start: number; end: number }) => new TextDecoder().decode(bytes.slice(f.start, f.end));
  assert.equal(slice(findings[0]), "ada@example.com");
  assert.equal(slice(findings[2]), "4111 1111 1111 1111");
  assert.equal(slice(findings[3]), "078-05-1120");
  assert.ok(findings.every((f) => f.confidence > 0 && f.confidence <= 1));
  assert.equal(findings.filter((f) => f.kind === "credit_card").length, 1);
  assert.deepEqual(scanText(text, ["email"]).map((f) => f.kind), ["email"]);
  assert.deepEqual(scanText(text, []), []);
  assert.deepEqual(scanText("bad@x, a@b.c, plain"), []);

  const document = {
    customer: { contact: { email: "ada@example.com", name: "Ada" } },
    cards: ["4111111111111111"],
    amount: 42,
  };
  const before = JSON.stringify(document);
  const fields = scanJson(document);
  assert.equal(JSON.stringify(document), before);
  assert.deepEqual(fields.map((f) => [f.path, f.kind]), [
    ["customer.contact.email", "email"],
    ["cards[0]", "credit_card"],
  ]);
  assert.deepEqual(scanJson(document, ["credit_card"]).map((f) => f.path), ["cards[0]"]);
});

test("protect text applies prompt policy", async () => {
  const text = "Email ada@example.com, card 4111 1111 1111 1111, SSN 078-05-1120, call (415) 555-0132.";
  const key = new Uint8Array(32).fill(3);
  const protectedText = await protectText(text, defaultPromptPolicy(), key, "conversation-42");
  assert.equal(protectedText.findings.length, 4);
  for (const leaked of ["ada@example.com", "4111", "078-05-1120", "555-0132"]) {
    assert.ok(!protectedText.text.includes(leaked), `leaked ${leaked}`);
  }
  assert.ok(protectedText.text.includes("0132"));
  assert.ok(protectedText.text.includes("card ***, SSN ***"));
  const expected = await pseudonymize(key, "conversation-42:email", "ada@example.com");
  assert.ok(protectedText.text.includes(expected));
  const again = await protectText(text, defaultPromptPolicy(), key, "conversation-42");
  assert.equal(again.text, protectedText.text);
  const other = await protectText(text, defaultPromptPolicy(), key, "conversation-43");
  assert.notEqual(other.text, protectedText.text);
  await assert.rejects(() => protectText(text, defaultPromptPolicy(), undefined, "conversation-42"), /pseudonym key/);
  const left = await protectText(text, { email: "leave", creditCard: "leave", ssn: "leave", phone: "leave" }, undefined, "conversation-42");
  assert.equal(left.text, text);
  assert.equal(left.findings.length, 4);
  const clean = await protectText("nothing sensitive", defaultPromptPolicy(), undefined, "c");
  assert.equal(clean.text, "nothing sensitive");
  assert.deepEqual(clean.findings, []);
});

test("protectJsonDataset AI-006 training dataset", async () => {
  const records = [
    { email: "a@example.com", note: "call 212-555-0147" },
    { email: "a@example.com" },
  ];
  const original = [
    { email: "a@example.com", note: "call 212-555-0147" },
    { email: "a@example.com" },
  ];
  const key = new Uint8Array(32).fill(3);
  const { document: protectedDoc, findings } = await protectJsonDataset(
    records, defaultPromptPolicy(), key, "training-dataset-v1",
  );
  const out = protectedDoc as [{ email: string; note: string }, { email: string }];
  assert.notEqual(out[0].email, "a@example.com");
  assert.equal(out[0].email, out[1].email);
  assert.equal(out[0].email, await pseudonymize(key, "training-dataset-v1:email", "a@example.com"));
  assert.deepEqual(
    findings.filter((f) => f.kind === "email").map((f) => f.path),
    ["[0].email", "[1].email"],
  );
  assert.ok(findings.some((f) => f.path === "[0].note" && f.kind === "phone"));
  assert.equal(out[0].note, "call ********0147");
  assert.ok(!out[0].note.includes("212-555"));
  assert.deepEqual(records, original);
  assert.notEqual(protectedDoc, records);
  assert.notEqual(out[0], records[0]);
});

test("protectToolCalls handles structured and stringified arguments", async () => {
  const key = new Uint8Array(32).fill(7);
  const policy = defaultPromptPolicy();
  // OpenAI-style tool call: arguments are a JSON-encoded string;
  // Anthropic-style: input is a structured object; tool output is
  // plain text. All three surfaces are protected in one pass.
  const calls = [
    { name: "send_email", arguments: "{\"email\": \"ada@example.com\", \"note\": \"call 555-123-4567\", \"amount\": 1.10}" },
    { name: "lookup", input: { email: "bob@example.com" } },
    { name: "fetch", output: "contact ada@example.com" },
  ];
  const original = [
    { name: "send_email", arguments: "{\"email\": \"ada@example.com\", \"note\": \"call 555-123-4567\", \"amount\": 1.10}" },
    { name: "lookup", input: { email: "bob@example.com" } },
    { name: "fetch", output: "contact ada@example.com" },
  ];
  const protectedResult = await protectToolCalls(calls, policy, key, "conv-1");
  assert.deepEqual(calls, original, "input must not be mutated");
  assert.notEqual(protectedResult.document, calls);
  const doc = protectedResult.document as [
    { name: string; arguments: string },
    { name: string; input: { email: string } },
    { name: string; output: string },
  ];
  // Structured input: email pseudonymized in place.
  assert.ok(doc[1].input.email.startsWith("tcpseudo:v1:"), `got: ${doc[1].input.email}`);
  // Plain-text output protected as text.
  assert.ok(doc[2].output.startsWith("contact tcpseudo:v1:"), `got: ${doc[2].output}`);
  // Stringified arguments: still valid JSON, email pseudonymized,
  // phone masked inside, and numeric literals preserved exactly
  // (no re-serialization normalization).
  assert.ok(doc[0].arguments.includes("1.10"), `raw arguments: ${doc[0].arguments}`);
  const args = JSON.parse(doc[0].arguments) as { email: string; note: string };
  assert.ok(args.email.startsWith("tcpseudo:v1:"), `got: ${args.email}`);
  assert.equal(args.note, "call ********4567");
  // Findings cover all three surfaces; stringified findings are
  // reported at the field path with spans in the raw string.
  const paths = protectedResult.findings.map((f) => f.path);
  assert.equal(
    paths.filter((p) => p === "[0].arguments").length,
    2,
    `paths: ${JSON.stringify(paths)}`,
  );
  for (const expected of ["[1].input.email", "[2].output"]) {
    assert.ok(paths.includes(expected), `paths: ${JSON.stringify(paths)}`);
  }
  // A string that is JSON but not an object/array is treated as text.
  const scalar = { arguments: "42" };
  const protectedScalar = await protectToolCalls(scalar, policy, key, "conv-1");
  assert.equal((protectedScalar.document as { arguments: string }).arguments, "42");
  assert.deepEqual(protectedScalar.findings, []);
  assert.deepEqual(scalar, { arguments: "42" });
});

test("posture and remediation plan shared fixture", () => {
  const document = {
    amount: 42,
    card: "4111111111111111",
    customer: { email: "ada@example.com" },
    name: "Ada",
    note: "call (415) 555-0132",
    token: "tctok:v1:3:dGVzdA:c2VhbGVk",
    wrapped: "tcsdk:v1:3:dGVzdA:c2VhbGVk",
  };
  const report = postureJson(document);
  assert.equal(report.stringFields, 6);
  assert.equal(report.protectedFields, 2);
  assert.ok(Math.abs(report.protectedRatio - 2 / 6) < 1e-9);
  assert.deepEqual(report.unprotectedPii.map((f) => [f.path, f.kind]), [
    ["card", "credit_card"],
    ["customer.email", "email"],
    ["note", "phone"],
  ]);
  assert.deepEqual(remediationPlan(document), [
    { path: "card", kind: "credit_card", action: "tokenize", reversible: true },
    { path: "customer.email", kind: "email", action: "pseudonymize", reversible: false },
    { path: "note", kind: "phone", action: "mask", reversible: false },
  ]);
  const empty = postureJson({ amount: 42 });
  assert.equal(empty.stringFields, 0);
  assert.equal(empty.protectedRatio, 1);
  assert.deepEqual(remediationPlan({ amount: 42 }), []);
});

test("dataLineage POST-002 lineage from content and name", () => {
  const document = {
    user: {
      email_address: "a@example.com",
      contact_email: "not-an-email",
      backup_email: "tctok:v1:x",
      id: 7,
    },
  };
  assert.deepEqual(dataLineage(document), [
    { path: "user.contact_email", kind: "email", basis: "name", action: "pseudonymize", reversible: false },
    { path: "user.email_address", kind: "email", basis: "content", action: "pseudonymize", reversible: false },
  ]);
  assert.deepEqual(dataLineage({}), []);
});

test("evaluateProtection AI-007 missed-entity evaluation", async () => {
  const key = new Uint8Array(32).fill(3);
  // Email case under the default policy is detected and protected.
  const email = await evaluateProtection(
    [{ text: "Contact ada@example.com", expected: ["email"] }],
    defaultPromptPolicy(), key, "eval",
  );
  assert.deepEqual(email, { cases: 1, expected: 1, missed: 0, leftExposed: 0, recall: 1 });
  // Unformatted phone is a known recognizer miss.
  const phone = await evaluateProtection(
    [{ text: "call 2125550147", expected: ["phone"] }],
    defaultPromptPolicy(), key, "eval",
  );
  assert.deepEqual(phone, { cases: 1, expected: 1, missed: 1, leftExposed: 0, recall: 0 });
  // All-leave policy detects but leaves the finding exposed.
  const left = await evaluateProtection(
    [{ text: "Contact ada@example.com", expected: ["email"] }],
    { email: "leave", creditCard: "leave", ssn: "leave", phone: "leave" }, key, "eval",
  );
  assert.deepEqual(left, { cases: 1, expected: 1, missed: 0, leftExposed: 1, recall: 1 });
  // Combined: two of three labeled entities detected, recall 2/3.
  const combined = await evaluateProtection(
    [
      { text: "Contact ada@example.com", expected: ["email"] },
      { text: "call (415) 555-0132", expected: ["phone"] },
      { text: "call 2125550147", expected: ["phone"] },
    ],
    defaultPromptPolicy(), key, "eval",
  );
  assert.equal(combined.cases, 3);
  assert.equal(combined.expected, 3);
  assert.equal(combined.missed, 1);
  assert.equal(combined.leftExposed, 0);
  assert.ok(Math.abs(combined.recall - 2 / 3) < 1e-9);
  // No labeled entities: recall is vacuously 1.
  const empty = await evaluateProtection([], defaultPromptPolicy(), key, "eval");
  assert.deepEqual(empty, { cases: 0, expected: 0, missed: 0, leftExposed: 0, recall: 1 });
  // protectText errors propagate (pseudonymize without a key).
  await assert.rejects(
    () => evaluateProtection(
      [{ text: "Contact ada@example.com", expected: ["email"] }],
      defaultPromptPolicy(), undefined, "eval",
    ),
    /pseudonym key/,
  );
});

test("protectionEvents AI-007 redacted event summary", () => {
  const policy = defaultPromptPolicy();
  // Canonical kind order, one entry per present kind, counts only:
  // no values, spans, or paths are carried.
  assert.deepEqual(protectionEvents(["email", "credit_card", "email", "phone"], policy), [
    { kind: "email", action: "pseudonymize", count: 2 },
    { kind: "credit_card", action: "redact", count: 1 },
    { kind: "phone", action: "mask", count: 1 },
  ]);
  // Kinds absent from the input produce no entry; empty input is empty.
  assert.deepEqual(protectionEvents([], policy), []);
  // A Leave policy still reports the kind, with the leave action.
  assert.deepEqual(
    protectionEvents(["ssn"], { email: "leave", creditCard: "leave", ssn: "leave", phone: "leave" }),
    [{ kind: "ssn", action: "leave", count: 1 }],
  );
});

test("blind index shared vector and scoping", async () => {
  const key = new Uint8Array(32).fill(3);
  const index = await blindIndex(key, "tenant-a:customer.email", "a@example.com");
  assert.equal(index, "tcidx:v1:hb-ptRcgyMTQCEbYnIQA061P83XXqEyDBsK-JqSfr34");
  assert.equal(await blindIndex(key, "tenant-a:customer.email", "a@example.com"), index);
  assert.notEqual(await blindIndex(key, "tenant-b:customer.email", "a@example.com"), index);
  assert.notEqual(await blindIndex(key, "tenant-a:customer.email", "b@example.com"), index);
  assert.notEqual(await blindIndex(new Uint8Array(32).fill(4), "tenant-a:customer.email", "a@example.com"), index);
  assert.notEqual(await pseudonymize(key, "tenant-a:customer.email", "a@example.com"), index);
  await assert.rejects(() => blindIndex(new Uint8Array(31), "tenant-a:customer.email", "a@example.com"), /32 bytes/);
  await assert.rejects(() => blindIndex(key, "  ", "a@example.com"), /context/);
});

test("synthetic data environment policy", () => {
  const want = {
    name: "Edsger Hopper",
    email: "user255764@example.invalid",
    card: "4111110258547681",
    token: "851f977347ed6db7aa47e31c02e78edc",
  };
  for (const env of ["dev", "test", "staging", "qa-eu", "nonprod"]) {
    assert.deepEqual(SyntheticData.forEnvironment(42, env).record(), want);
  }
  for (const env of ["", "   ", "prod", "Production", "prod-eu-1", "live", "prd", "env.production", "PROD"]) {
    assert.throws(() => SyntheticData.forEnvironment(42, env));
  }
});

test("JSON Schema subset v2 keywords", () => {
  const schema = {
    type: "object", required: ["customer", "tags"], minProperties: 2, maxProperties: 3,
    additionalProperties: false,
    properties: {
      customer: {
        type: "object", required: ["email", "plan"], additionalProperties: false,
        properties: {
          email: { type: "string", minLength: 3, maxLength: 30 },
          plan: { enum: ["free", "pro"] },
          age: { type: "integer", minimum: 18, maximum: 130 },
          score: { type: "number", exclusiveMinimum: 0, exclusiveMaximum: 100 },
        },
      },
      tags: { type: "array", minItems: 1, maxItems: 3, items: { type: "string", minLength: 2 } },
      amount: { const: 42 },
    },
  } as Record<string, unknown>;
  const valid = () => ({
    customer: { email: "a@example.com", plan: "pro", age: 33, score: 50.5 },
    tags: ["ok"], amount: 42,
  });
  validateJsonSchema(valid(), schema);
  const violations: Record<string, unknown>[] = [];
  const mutate = (fn: (doc: ReturnType<typeof valid>) => void) => {
    const doc = valid(); fn(doc); violations.push(doc);
  };
  mutate((d) => { d.customer.email = "ab"; });
  mutate((d) => { d.customer.plan = "enterprise"; });
  mutate((d) => { d.customer.age = 17; });
  mutate((d) => { d.customer.age = 131; });
  mutate((d) => { d.customer.score = 0; });
  mutate((d) => { d.customer.score = 100; });
  mutate((d) => { (d.customer as Record<string, unknown>).extra = 1; });
  mutate((d) => { d.tags = [] as unknown as string[]; });
  mutate((d) => { d.tags = ["a"]; });
  mutate((d) => { d.amount = 41; });
  mutate((d) => { (d as Record<string, unknown>).extra = 1; });
  for (const bad of violations) assert.throws(() => validateJsonSchema(bad, schema));
  for (const badSchema of [
    { minLength: -1 }, { minimum: "0" }, { enum: [] }, { exclusiveMinimum: true },
    { items: [{ type: "string" }] }, { additionalProperties: "no" },
  ]) {
    assert.throws(() => validateJsonSchema(valid(), badSchema));
  }
});

test("JSON Schema pattern engine divergence (per-SDK pin)", () => {
  // Shared conformance fixtures stay within the common RE2 subset.
  // This engine (native RegExp) accepts backreferences, which the
  // Rust/Go RE2 engines reject as schema errors — pinned here so
  // the divergence is explicit, not discovered by users.
  validateJsonSchema("aa", { pattern: "^(a)\\1$" });
  assert.throws(() => validateJsonSchema("aaa", { pattern: "^(a)\\1$" }));
  validateJsonSchema("a", { pattern: "^(?=a)a$" });
  assert.throws(() => validateJsonSchema("b", { pattern: "^(?=a)a$" }));
});

test("JSON Schema combinators allOf anyOf oneOf not", () => {
  // allOf pass + fail
  validateJsonSchema("abc", { allOf: [{ type: "string" }, { minLength: 3 }] });
  assert.throws(() => validateJsonSchema("ab", { allOf: [{ type: "string" }, { minLength: 3 }] }));
  assert.throws(() => validateJsonSchema(42, { allOf: [{ type: "string" }, { minLength: 3 }] }));
  // anyOf pass + fail
  validateJsonSchema("ok", { anyOf: [{ type: "string" }, { type: "number" }] });
  validateJsonSchema(42, { anyOf: [{ type: "string" }, { type: "number" }] });
  assert.throws(() => validateJsonSchema(true, { anyOf: [{ type: "string" }, { type: "number" }] }), /\$/);
  // oneOf exactly-one: pass on 1, fail on 0 and on 2 matches
  validateJsonSchema(5.5, { oneOf: [{ type: "number" }, { type: "integer" }] });
  assert.throws(() => validateJsonSchema("x", { oneOf: [{ type: "number" }, { type: "integer" }] }));
  assert.throws(() => validateJsonSchema(5, { oneOf: [{ type: "number" }, { type: "integer" }] }));
  // not pass + fail
  validateJsonSchema(42, { not: { type: "string" } });
  assert.throws(() => validateJsonSchema("x", { not: { type: "string" } }));
});

test("JSON Schema $ref local references", () => {
  const schema = {
    definitions: { positive: { type: "number", minimum: 1 } },
    $ref: "#/definitions/positive",
  } as Record<string, unknown>;
  validateJsonSchema(5, schema);
  assert.throws(() => validateJsonSchema(0, schema));
  assert.throws(() => validateJsonSchema("x", schema));
  // Recursive $ref "#" through a nested property passes on a nested value.
  const recursive = {
    type: "object",
    required: ["value"],
    properties: {
      value: { type: "integer" },
      child: { $ref: "#" },
    },
  } as Record<string, unknown>;
  validateJsonSchema({ value: 1, child: { value: 2, child: { value: 3 } } }, recursive);
  assert.throws(() => validateJsonSchema({ value: 1, child: { value: "x" } }, recursive));
  // External refs are rejected.
  for (const bad of ["https://example.com/schema.json", "other.json#/x", "definitions/positive", "#definitions"]) {
    assert.throws(() => validateJsonSchema(42, { $ref: bad }));
  }
  assert.throws(() => validateJsonSchema(42, { $ref: 42 }));
  // Missing pointer is rejected.
  assert.throws(() => validateJsonSchema(42, { definitions: {}, $ref: "#/definitions/missing" }));
  assert.throws(() => validateJsonSchema(42, { $ref: "#/nope" }));
  assert.throws(() => validateJsonSchema(42, { definitions: { x: 42 }, $ref: "#/definitions/x" }));
  // Self-cycle as the whole root schema must throw, not hang.
  assert.throws(() => validateJsonSchema(42, { $ref: "#" }));
  assert.throws(() => validateJsonSchema("x", { $ref: "#" }));
});

test("JSON Schema malformed combinators fail closed", () => {
  assert.throws(() => validateJsonSchema("abc", { allOf: [] }));
  assert.throws(() => validateJsonSchema("abc", { allOf: { type: "string" } }));
  assert.throws(() => validateJsonSchema("abc", { allOf: "nope" }));
  assert.throws(() => validateJsonSchema("abc", { allOf: [42] }));
  assert.throws(() => validateJsonSchema("abc", { allOf: [null] }));
  assert.throws(() => validateJsonSchema("abc", { allOf: [[{ type: "string" }]] }));
  assert.throws(() => validateJsonSchema(42, { anyOf: [] }));
  assert.throws(() => validateJsonSchema(42, { oneOf: [{ type: "string" }, 42] }));
  assert.throws(() => validateJsonSchema(42, { not: "nope" }));
  assert.throws(() => validateJsonSchema(42, { not: [{ type: "string" }] }));
});

test("tokenize/detokenize round-trip via cached DEK", async () => {
  assert.equal(envelopeToToken("tcsdk:v1:1:dGVzdA:c2VhbGVk"), "tctok:v1:1:dGVzdA:c2VhbGVk");
  assert.equal(tokenToEnvelope("tctok:v1:1:dGVzdA:c2VhbGVk"), "tcsdk:v1:1:dGVzdA:c2VhbGVk");
  assert.throws(() => envelopeToToken("tctok:v1:x"), /tcsdk:v1/);
  assert.equal(transformReversible({ type: "tokenize" }), true);
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  const aad = new TextEncoder().encode("ctx");
  c._cachePutForTest(Client._cacheId("ns", "k", aad), {
    plaintext: new Uint8Array(32).fill(7), wrapped: "tc:v1:fake", keyVersion: 3, expiresAt: Date.now() + 60_000,
  });
  const token = await c.tokenize("ns", "k", "4111111111111111", aad);
  assert.ok(token.startsWith(`${TOKEN_PREFIX}3:`));
  const other = await c.tokenize("ns", "k", "4111111111111111", aad);
  assert.notEqual(other, token);
  assert.equal(await c.detokenize("ns", "k", token, aad), "4111111111111111");
  await assert.rejects(() => c.detokenize("ns", "k", token, new TextEncoder().encode("wrong")));
  const out = await c.transform("ns", "k", new TextEncoder().encode("4111111111111111"), aad, { type: "tokenize" });
  assert.equal(out.type, "token");
  assert.equal(out.reversible, true);
  await assert.rejects(() => c.detokenize("ns", "k", "tcsdk:v1:1:dGVzdA:c2VhbGVk", aad), /tctok:v1/);
});

test("parse token and expiring round-trip via cached DEK", async () => {
  assert.deepEqual(parseToken("tctok:v1:1:dGVzdA:c2VhbGVk"), { keyVersion: 1, expiring: false });
  assert.deepEqual(parseToken("tctokexp:v1:7:dGVzdA:c2VhbGVk"), { keyVersion: 7, expiring: true });
  for (const bad of [
    "tcsdk:v1:1:dGVzdA:c2VhbGVk", "tctok:v1:only-one", "tctok:v1:x:dGVzdA:c2VhbGVk",
    "tctok:v1:1::c2VhbGVk", "tctok:v1:1:dGVzdA:not base64!!",
  ]) {
    assert.throws(() => parseToken(bad));
  }
  assert.equal(checkExpiryPayload(expiryPayload(2_000_000_000, "line1\nline2"), 1_999_999_999), "line1\nline2");
  assert.throws(() => checkExpiryPayload(expiryPayload(2_000_000_000, "v"), 2_000_000_001), /expired/);

  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  const aad = new TextEncoder().encode("ctx");
  c._cachePutForTest(Client._cacheId("ns", "k", aad), {
    plaintext: new Uint8Array(32).fill(7), wrapped: "tc:v1:fake", keyVersion: 3, expiresAt: Date.now() + 60_000,
  });
  const token = await c.tokenizeWithExpiry("ns", "k", "4111111111111111", aad, 4_102_444_800);
  assert.ok(token.startsWith(EXPIRING_TOKEN_PREFIX));
  assert.equal(parseToken(token).keyVersion, 3);
  assert.equal(await c.detokenize("ns", "k", token, aad), "4111111111111111");
  const expired = await c.tokenizeWithExpiry("ns", "k", "4111111111111111", aad, 1);
  await assert.rejects(() => c.detokenize("ns", "k", expired, aad), /expired/);
});

test("inspect token expiry-aware TOK-002 via cached DEK", async () => {
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  const aad = new TextEncoder().encode("ctx");
  c._cachePutForTest(Client._cacheId("ns", "k", aad), {
    plaintext: new Uint8Array(32).fill(7), wrapped: "tc:v1:fake", keyVersion: 3, expiresAt: Date.now() + 60_000,
  });
  const future = await c.tokenizeWithExpiry("ns", "k", "4111111111111111", aad, 4_102_444_800);
  const past = await c.tokenizeWithExpiry("ns", "k", "4111111111111111", aad, 1);
  const plain = await c.tokenize("ns", "k", "4111111111111111", aad);

  assert.deepEqual(await c.inspectToken("ns", "k", future, aad), {
    keyVersion: 3, expiring: true, expiresAtUnix: 4102444800, expired: false,
  });
  // Expired tokens are reported, not rejected (detokenize rejects).
  assert.deepEqual(await c.inspectToken("ns", "k", past, aad), {
    keyVersion: 3, expiring: true, expiresAtUnix: 1, expired: true,
  });
  await assert.rejects(() => c.detokenize("ns", "k", past, aad), /expired/);
  assert.deepEqual(await c.inspectToken("ns", "k", plain, aad), {
    keyVersion: 3, expiring: false, expiresAtUnix: null, expired: false,
  });
  // Non-expiring tokens are not decrypted, so a wrong AAD still inspects.
  assert.deepEqual(await c.inspectToken("ns", "k", plain, new TextEncoder().encode("wrong")), {
    keyVersion: 3, expiring: false, expiresAtUnix: null, expired: false,
  });

  const listed = await c.inspectTokens("ns", "k", [future, past, plain], aad);
  assert.equal(listed.length, 3);
  assert.deepEqual(listed[0], { keyVersion: 3, expiring: true, expiresAtUnix: 4102444800, expired: false });
  assert.ok(listed[1].expired && !listed[0].expired);
  assert.deepEqual(listed[2], { keyVersion: 3, expiring: false, expiresAtUnix: null, expired: false });
  // The first inspection error aborts the listing.
  await assert.rejects(() => c.inspectTokens("ns", "k", [future, "not-a-token"], aad));
});

test("cache expiry and eviction", () => {
  const c = new Client({ baseUrl: "http://127.0.0.1:1", dekCacheMaxEntries: 1 });
  const mk = (b: number, w: string, ttl: number) => ({ plaintext: new Uint8Array(32).fill(b), wrapped: w, keyVersion: 1, expiresAt: Date.now() + ttl });
  c._cachePutForTest("a", mk(1, "w-a", 60_000));
  assert.ok(c._cacheGetForTest("a"));
  c._cachePutForTest("b", mk(2, "w-b", 60_000));
  assert.equal(c._cacheGetForTest("a"), undefined);
  c._cachePutForTest("c", mk(3, "w-c", -1));
  assert.equal(c._cacheGetForTest("c"), undefined);
});

test("classifyFieldName vectors", () => {
  assert.equal(classifyFieldName("email_address"), "email");
  assert.equal(classifyFieldName("customerEmail"), "email");
  assert.equal(classifyFieldName("card_number"), "credit_card");
  assert.equal(classifyFieldName("creditCard"), "credit_card");
  assert.equal(classifyFieldName("ssn"), "ssn");
  assert.equal(classifyFieldName("social_security_number"), "ssn");
  assert.equal(classifyFieldName("phone_number"), "phone");
  assert.equal(classifyFieldName("mobilePhone"), "phone");
  assert.equal(classifyFieldName("mailing_address"), null);
  assert.equal(classifyFieldName("cardholder_name"), null);
  assert.equal(classifyFieldName("address"), null);
});

test("classifySchema DISC-001", () => {
  const schema = {
    type: "object",
    properties: {
      contact: {
        type: "object",
        properties: {
          email_address: { type: "string" },
        },
      },
      card_number: { type: "string", format: "email" },
      tags: {
        type: "array",
        items: {
          type: "object",
          properties: {
            phone: { type: "string" },
          },
        },
      },
    },
  };
  assert.deepEqual(classifySchema(schema), [
    { path: "card_number", kind: "email", confidence: 0.9, basis: "format" },
    { path: "contact.email_address", kind: "email", confidence: 0.7, basis: "name" },
    { path: "tags[].phone", kind: "phone", confidence: 0.7, basis: "name" },
  ]);
  assert.deepEqual(
    classifySchema({
      type: "object",
      properties: {
        email_address: { type: "string", format: "email" },
      },
    }),
    [{ path: "email_address", kind: "email", confidence: 0.95, basis: "format+name" }],
  );
  assert.deepEqual(classifySchema("not an object"), []);
  assert.deepEqual(classifySchema(null), []);
  assert.deepEqual(classifySchema([]), []);
  assert.deepEqual(classifySchema(42), []);
});

test("inventoryDatabaseSchema DISC-002", () => {
  const document = {
    tables: [
      {
        name: "users",
        columns: [
          { name: "email_address", type: "varchar" },
          { name: "id", type: "bigint" },
          { name: "card_number", type: "varchar" },
        ],
      },
      {
        name: "orders",
        columns: [
          { name: "phone", type: "text" },
          { name: "total", type: "numeric" },
        ],
      },
    ],
  };
  assert.deepEqual(inventoryDatabaseSchema(document), [
    { path: "orders.phone", kind: "phone", confidence: 0.7, basis: "name" },
    { path: "users.card_number", kind: "credit_card", confidence: 0.7, basis: "name" },
    { path: "users.email_address", kind: "email", confidence: 0.7, basis: "name" },
  ]);
  assert.deepEqual(inventoryDatabaseSchema(null), []);
  assert.deepEqual(inventoryDatabaseSchema({ tables: {} }), []);
  assert.deepEqual(
    inventoryDatabaseSchema({
      tables: [{ name: "users", columns: [{ type: "varchar" }] }],
    }),
    [],
  );
  // Malformed entries are skipped while valid columns are still reported.
  assert.deepEqual(
    inventoryDatabaseSchema({
      tables: [
        { name: "users", columns: [{ name: "email_address" }, "bad", {}] },
        "junk",
        { name: "orders", columns: [{ name: "phone" }] },
      ],
    }),
    [
      { path: "orders.phone", kind: "phone", confidence: 0.7, basis: "name" },
      { path: "users.email_address", kind: "email", confidence: 0.7, basis: "name" },
    ],
  );
});

test("decryptLocal rejects foreign and malformed envelopes without network", async () => {
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  await assert.rejects(() => c.decryptLocal("ns", "k", "tc:v1:nope", new Uint8Array()), /tcsdk:v1/);
  await assert.rejects(() => c.decryptLocal("ns", "k", "tcsdk:v1:only-one", new Uint8Array()), /malformed/);
});

test("reviewScanFindings DISC-003 human review", () => {
  const findings = [
    { path: "a", kind: "email" as const, start: 0, end: 5, confidence: 0.95 },
    { path: "b", kind: "email" as const, start: 0, end: 5, confidence: 0.95 },
    { path: "c", kind: "email" as const, start: 0, end: 5, confidence: 0.95 },
  ];
  const decisions = ["confirm", "reject", "pending"] as const;
  const review = reviewScanFindings(findings, [...decisions]);
  assert.deepEqual(review, { confirmed: [findings[0]], rejected: 1, pending: 1 });
  assert.equal(findings.length, 3);
  assert.throws(() => reviewScanFindings(findings, ["confirm"]));
  assert.throws(() => reviewScanFindings(findings, ["confirm", "reject", "bogus" as any]));
  assert.deepEqual(reviewScanFindings([], []), { confirmed: [], rejected: 0, pending: 0 });
});

test("cross-SDK conformance fixtures (INT-001)", async () => {
  // Path is relative to this test file (sdks/typescript/src/), not cwd:
  // `npm test` runs `node --test src/*.test.ts` from sdks/typescript, so
  // process.cwd()-relative ../../conformance would miss. import.meta.url
  // resolves ../../conformance/fixtures.json to sdks/conformance/fixtures.json.
  const fixtures = JSON.parse(
    readFileSync(new URL("../../conformance/fixtures.json", import.meta.url), "utf8"),
  ) as {
    key_hex: string;
    pseudonymize: { context: string; value: string; expected: string }[];
    blind_index: { context: string; value: string; expected: string }[];
    mask_last: { value: string; visible: number; expected: string }[];
    synthetic_record: { seed: number; expected: Record<string, string> };
    scan_text: { text: string; kinds: string[] }[];
    scan_kinds: (
      | { text: string; kinds: PiiKind[]; expected_kinds: PiiKind[] }
      | { document: unknown; kinds: PiiKind[]; expected_paths: string[] }
    )[];
    classify_field_name: { name: string; kind: string | null }[];
    validate_schema: { value: unknown; schema: unknown; valid: boolean }[];
    parse_token: { token: string; key_version: number; expiring: boolean }[];
    parse_token_invalid: string[];
    protect_tool_calls: {
      context: string;
      document: unknown;
      expected_paths: string[];
    };
    protection_events: {
      kinds: PiiKind[];
      expected: { kind: PiiKind; action: string; count: number }[];
    };
    protection_adversarial: {
      context: string;
      cases: { name: string; category: string; text: string; kinds: PiiKind[] }[];
    };
    evaluate_scan: {
      cases: { text: string; kinds: PiiKind[] }[];
      expected: {
        cases: number; true_positives: number; false_positives: number;
        false_negatives: number; precision: number; recall: number;
      };
    };
    local_envelope: {
      dek_hex: string; namespace: string; key: string; aad: string;
      envelope: string; plaintext: string;
    };
  };
  const key = new Uint8Array(Buffer.from(fixtures.key_hex, "hex"));
  assert.equal(key.length, 32);

  for (const c of fixtures.pseudonymize) {
    assert.equal(await pseudonymize(key, c.context, c.value), c.expected, `pseudonymize ${c.context}`);
  }
  for (const c of fixtures.blind_index) {
    assert.equal(await blindIndex(key, c.context, c.value), c.expected, `blindIndex ${c.context}`);
  }
  for (const c of fixtures.mask_last) {
    assert.equal(maskLast(c.value, c.visible), c.expected, `maskLast ${c.value}`);
  }
  assert.deepEqual(new SyntheticData(fixtures.synthetic_record.seed).record(), fixtures.synthetic_record.expected);
  for (const c of fixtures.scan_text) {
    assert.deepEqual(scanText(c.text).map((f) => f.kind), c.kinds, `scanText ${c.text}`);
  }
  for (const c of fixtures.scan_kinds) {
    if ("text" in c) {
      assert.deepEqual(scanTextKinds(c.text, c.kinds).map((f) => f.kind), c.expected_kinds, `scanTextKinds ${c.text}`);
    } else {
      assert.deepEqual(scanJsonKinds(c.document, c.kinds).map((f) => f.path), c.expected_paths, `scanJsonKinds ${JSON.stringify(c.document)}`);
    }
  }
  for (const c of fixtures.classify_field_name) {
    assert.equal(classifyFieldName(c.name), c.kind, `classifyFieldName ${c.name}`);
  }
  for (const c of fixtures.validate_schema) {
    if (c.valid) {
      validateJsonSchema(c.value, c.schema);
    } else {
      assert.throws(() => validateJsonSchema(c.value, c.schema), undefined, `validateJsonSchema ${JSON.stringify(c.value)}`);
    }
  }
  for (const c of fixtures.parse_token) {
    assert.deepEqual(parseToken(c.token), { keyVersion: c.key_version, expiring: c.expiring }, `parseToken ${c.token}`);
  }
  for (const bad of fixtures.parse_token_invalid) {
    assert.throws(() => parseToken(bad), undefined, `parseToken invalid ${bad}`);
  }
  assert.deepEqual(
    protectionEvents(fixtures.protection_events.kinds, defaultPromptPolicy()),
    fixtures.protection_events.expected,
    "protectionEvents fixture",
  );

  // AI-007 adversarial corpus: hostile wrappers must not defeat
  // protection; nothing labeled may be missed or left exposed.
  const adversarial = fixtures.protection_adversarial;
  // Pin the corpus size so a deleted case fails here instead of
  // silently shrinking coverage.
  assert.equal(adversarial.cases.length, 12, "adversarial corpus case count changed");
  const knownKinds = new Set(["email", "credit_card", "ssn", "phone"]);
  for (const c of adversarial.cases) {
    for (const kind of c.kinds) {
      assert.ok(knownKinds.has(kind), `case ${c.name}: unknown kind ${kind}`);
    }
    // Verify labels directly against the scanner, per case:
    // evaluateProtection has no false-positive term, so without
    // this the no-PII controls could not fail.
    assert.deepEqual(
      scanText(c.text).map((f) => f.kind).sort(),
      [...c.kinds].sort(),
      `scan labels for case ${c.name}`,
    );
  }
  const categories = new Set(adversarial.cases.map((c) => c.category));
  assert.deepEqual(
    [...categories].sort(),
    ["compromised_agent", "malicious_document", "malicious_prompt", "model_generated"],
    "adversarial corpus categories",
  );
  const adversarialEvaluation = await evaluateProtection(
    adversarial.cases.map((c) => ({ text: c.text, expected: c.kinds })),
    defaultPromptPolicy(),
    key,
    adversarial.context,
  );
  // DISC-003 scanner evaluation corpus: one labeled miss and one
  // labeled false positive pin precision/recall at 0.8.
  const scanEval = fixtures.evaluate_scan;
  // Pin the corpus size so a deleted case fails here instead of
  // silently shrinking the below-1.0 pin.
  assert.equal(scanEval.cases.length, 6, "evaluate_scan corpus size changed");
  const scanKinds = new Set(["email", "credit_card", "ssn", "phone"]);
  for (const c of scanEval.cases) {
    for (const kind of c.kinds) {
      assert.ok(scanKinds.has(kind), `evaluate_scan case: unknown kind ${kind}`);
    }
  }
  const scanEvaluation = evaluateScan(
    scanEval.cases.map((c) => ({ text: c.text, expected: c.kinds })),
  );
  assert.deepEqual(scanEvaluation, {
    cases: scanEval.expected.cases,
    truePositives: scanEval.expected.true_positives,
    falsePositives: scanEval.expected.false_positives,
    falseNegatives: scanEval.expected.false_negatives,
    precision: scanEval.expected.precision,
    recall: scanEval.expected.recall,
  });
  const emptyScan = evaluateScan([]);
  assert.equal(emptyScan.cases, 0);
  assert.equal(emptyScan.precision, 1);
  assert.equal(emptyScan.recall, 1);

  assert.equal(adversarialEvaluation.cases, adversarial.cases.length);
  assert.equal(adversarialEvaluation.expected, 17, "adversarial corpus label total changed");
  assert.equal(adversarialEvaluation.missed, 0, "adversarial cases must not be missed");
  assert.equal(adversarialEvaluation.leftExposed, 0, "default policy must not leave adversarial entities exposed");
  assert.equal(adversarialEvaluation.recall, 1);

  const toolCase = fixtures.protect_tool_calls;
  const protectedToolCalls = await protectToolCalls(
    toolCase.document, defaultPromptPolicy(), key, toolCase.context,
  );
  assert.deepEqual(
    protectedToolCalls.findings.map((f) => f.path),
    toolCase.expected_paths,
    "protectToolCalls expected_paths fixture",
  );
  // The stringified arguments remain valid JSON with the email
  // pseudonymized to the shared-vector value for this context.
  const toolDoc = protectedToolCalls.document as { arguments: string }[];
  const parsedArgs = JSON.parse(toolDoc[0].arguments) as { email: string; zip: string };
  assert.equal(
    parsedArgs.email,
    await pseudonymize(key, "conv-1:email", "ada@example.com"),
    "protectToolCalls arguments email fixture",
  );
  assert.equal(parsedArgs.zip, "12345", "protectToolCalls arguments zip fixture");

  // local_envelope: fixed envelope generated by the Python SDK, opened
  // via the client's cached-DEK decryptLocal path (inspectToken pattern).
  const le = fixtures.local_envelope;
  const dek = new Uint8Array(Buffer.from(le.dek_hex, "hex"));
  assert.equal(dek.length, 32, "local_envelope dek_hex must decode to 32 bytes");
  const aad = new TextEncoder().encode(le.aad);
  const envParts = le.envelope.slice(LOCAL_ENVELOPE_PREFIX.length).split(":");
  assert.equal(envParts.length, 3, "local_envelope envelope must have 3 segments");
  const keyVersion = Number(envParts[0]);
  const wrapped = new TextDecoder().decode(unb64url(envParts[1]));
  const client = new Client({ baseUrl: "http://127.0.0.1:1" });
  client._cachePutForTest(Client._cacheId(le.namespace, le.key, aad), {
    plaintext: dek, wrapped, keyVersion, expiresAt: Date.now() + 60_000,
  });
  const opened = await client.decryptLocal(le.namespace, le.key, le.envelope, aad);
  assert.equal(new TextDecoder().decode(opened), le.plaintext, "local_envelope plaintext");
  // Wrong AAD must reject: seed the wrong-AAD cache id with the same DEK
  // and wrapped key so decryptLocal attempts AES-GCM open (not a network
  // unwrap) and the authenticated AAD binding fails.
  const wrongAad = new TextEncoder().encode(`${le.aad}-wrong`);
  client._cachePutForTest(Client._cacheId(le.namespace, le.key, wrongAad), {
    plaintext: dek, wrapped, keyVersion, expiresAt: Date.now() + 60_000,
  });
  await assert.rejects(
    () => client.decryptLocal(le.namespace, le.key, le.envelope, wrongAad),
    undefined,
    "local_envelope wrong AAD must reject",
  );
});
