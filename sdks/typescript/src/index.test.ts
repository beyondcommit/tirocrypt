import assert from "node:assert";
import { test } from "node:test";
import { Client, LOCAL_ENVELOPE_PREFIX, SyntheticData, maskLast, openLocal, pseudonymize, redact, sealLocal, transformReversible } from "./index.ts";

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

test("decryptLocal rejects foreign and malformed envelopes without network", async () => {
  const c = new Client({ baseUrl: "http://127.0.0.1:1" });
  await assert.rejects(() => c.decryptLocal("ns", "k", "tc:v1:nope", new Uint8Array()), /tcsdk:v1/);
  await assert.rejects(() => c.decryptLocal("ns", "k", "tcsdk:v1:only-one", new Uint8Array()), /malformed/);
});
