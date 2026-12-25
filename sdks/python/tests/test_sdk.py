import base64
import json
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tirocrypt import Client, LineageEntry, PiiFieldFinding, PiiKind, PromptAction, PromptPolicy, ProtectionEvaluation, ProtectionEvent, ReviewDecision, ScanCase, ScanReview, SchemaClassification, SyntheticData, TokenInfo, TokenInspection, TransformKind, TransformMethod, _CachedDek, blind_index, check_expiry_payload, classify_field_name, classify_schema, data_lineage, envelope_to_expiring_token, envelope_to_token, evaluate_protection, evaluate_scan, expiry_payload, inventory_database_schema, mask_last, open_local, parse_token, posture_json, protect_json_dataset, protect_text, protect_tool_calls, ProtectedDataset, protection_events, pseudonymize, redact, reidentify_text, remediation_plan, review_scan_findings, scan_json, scan_json_kinds, scan_text, scan_text_kinds, seal_local, token_to_envelope, validate_json_schema  # noqa: E402


def unb64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class EnvelopeTests(unittest.TestCase):
    def test_round_trip_and_aad_binding(self):
        dek = bytes([7]) * 32
        env = seal_local(dek, "ns", "k", b"hello", b"ctx", "tc:v1:fake", 3)
        self.assertTrue(env.startswith("tcsdk:v1:3:"))
        parts = env[len("tcsdk:v1:"):].split(":")
        self.assertEqual(len(parts), 3)
        sealed = unb64url(parts[2])
        self.assertEqual(open_local(dek, "ns", "k", sealed, b"ctx"), b"hello")
        with self.assertRaises(Exception):
            open_local(dek, "ns", "other", sealed, b"ctx")
        with self.assertRaises(Exception):
            open_local(dek, "ns", "k", sealed, b"wrong")
        with self.assertRaises(Exception):
            open_local(bytes([9]) * 32, "ns", "k", sealed, b"ctx")

    def test_masking_and_shared_pseudonym_vector(self):
        self.assertEqual(redact("secret"), "***")
        self.assertEqual(mask_last("4111111111111111", 4), "************1111")
        self.assertEqual(mask_last("abc", 4), "***")
        self.assertEqual(mask_last("ab", 0), "**")
        self.assertEqual(
            pseudonymize(bytes([3]) * 32, "customer.email", "a@example.com"),
            "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU",
        )
        with self.assertRaises(ValueError):
            pseudonymize(bytes([3]) * 31, "ctx", "value")

    def test_reidentify_text_controlled(self):
        vector = "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU"
        self.assertEqual(
            pseudonymize(bytes([3]) * 32, "customer.email", "a@example.com"), vector)
        self.assertEqual(
            reidentify_text(
                "reply to tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU "
                "or tcpseudo:v1:unknown",
                [(vector, "a@example.com")]),
            "reply to a@example.com or tcpseudo:v1:unknown",
        )
        self.assertEqual(
            reidentify_text(f"{vector} and {vector}", [(vector, "a@example.com")]),
            "a@example.com and a@example.com",
        )
        self.assertEqual(reidentify_text("unchanged", [("", "X")]), "unchanged")
        self.assertEqual(
            reidentify_text(
                "tcpseudo:v1:abc",
                [("tcpseudo:v1:ab", "X"), ("tcpseudo:v1:abc", "Y")]),
            "Y",
        )

    def test_transform_local_methods_and_reversibility(self):
        self.assertTrue(TransformMethod(TransformKind.ENCRYPT).reversible)
        self.assertFalse(TransformMethod(TransformKind.REDACT).reversible)
        c = Client(base_url="http://127.0.0.1:1")
        masked = c.transform("ns", "k", b"4111111111111111",
                             method=TransformMethod(TransformKind.MASK_LAST, visible=4))
        self.assertEqual(masked.value, "************1111")
        self.assertFalse(masked.reversible)
        pseudo = c.transform("ns", "k", b"a@example.com",
                             method=TransformMethod(TransformKind.PSEUDONYMIZE, context="customer.email"),
                             pseudonym_key=bytes([3]) * 32)
        self.assertEqual(pseudo.value, "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU")
        with self.assertRaises(ValueError):
            c.transform("ns", "k", b"a@example.com",
                        method=TransformMethod(TransformKind.PSEUDONYMIZE, context="customer.email"))

    def test_transform_json_protects_field_and_rejects_unsafe_selectors(self):
        c = Client(base_url="http://127.0.0.1:1")
        document = {"customer": {"contact": {"email": "a@example.com", "name": "Ada"}}, "amount": 42}
        output = c.transform_json(
            document, "customer.contact.email", "ns", "k",
            method=TransformMethod(TransformKind.PSEUDONYMIZE, context="customer.email"),
            pseudonym_key=bytes([3]) * 32,
        )
        self.assertEqual(document["customer"]["contact"]["email"],
                         "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU")
        self.assertEqual(document["customer"]["contact"]["name"], "Ada")
        self.assertEqual(output.value, document["customer"]["contact"]["email"])
        for path in ["customer.*.email", "customer..email", "customer.contact[0]",
                     "customer.missing.email", "amount", ""]:
            with self.assertRaises((ValueError, UnicodeDecodeError)):
                c.transform_json(document, path, "ns", "k",
                                 method=TransformMethod(TransformKind.REDACT))

    def test_synthetic_data_shared_record(self):
        self.assertEqual(SyntheticData(42).record(), {
            "name": "Edsger Hopper",
            "email": "user255764@example.invalid",
            "card": "4111110258547681",
            "token": "851f977347ed6db7aa47e31c02e78edc",
        })

    def test_transform_json_with_schema_validates_first(self):
        c = Client(base_url="http://127.0.0.1:1")
        schema = {
            "type": "object",
            "required": ["customer"],
            "properties": {
                "customer": {
                    "type": "object",
                    "required": ["email"],
                    "properties": {"email": {"type": "string"}},
                },
                "amount": {"type": "integer"},
            },
        }
        document = {"customer": {"email": "a@example.com"}, "amount": 42}
        c.transform_json_with_schema(document, schema, "customer.email", "ns", "k",
                                     method=TransformMethod(TransformKind.REDACT))
        self.assertEqual(document["customer"]["email"], "***")
        with self.assertRaisesRegex(ValueError, "missing required"):
            c.transform_json_with_schema({"customer": {}, "amount": 42}, schema,
                                         "customer.email", "ns", "k",
                                         method=TransformMethod(TransformKind.REDACT))
        with self.assertRaisesRegex(ValueError, "unsupported"):
            c.transform_json_with_schema(document, {"type": "date-time"},
                                         "customer.email", "ns", "k",
                                         method=TransformMethod(TransformKind.REDACT))

    def test_pii_scan_text_and_json(self):
        text = ("Contact Ada at ada@example.com or call (415) 555-0132. "
                "Card 4111 1111 1111 1111, backup 4111-1111-1111-1112, "
                "SSN 078-05-1120, noted 2026-12-20.")
        findings = scan_text(text)
        self.assertEqual([f.kind for f in findings],
                         [PiiKind.EMAIL, PiiKind.PHONE, PiiKind.CREDIT_CARD, PiiKind.SSN])
        raw = text.encode()
        self.assertEqual(raw[findings[0].start:findings[0].end], b"ada@example.com")
        self.assertEqual(raw[findings[2].start:findings[2].end], b"4111 1111 1111 1111")
        self.assertEqual(raw[findings[3].start:findings[3].end], b"078-05-1120")
        self.assertTrue(all(0 < f.confidence <= 1 for f in findings))
        self.assertEqual(len([f for f in findings if f.kind == PiiKind.CREDIT_CARD]), 1)
        self.assertEqual([f.kind for f in scan_text(text, [PiiKind.EMAIL])], [PiiKind.EMAIL])
        self.assertEqual(scan_text(text, []), [])
        self.assertEqual(scan_text("bad@x, a@b.c, plain"), [])

        document = {"customer": {"contact": {"email": "ada@example.com", "name": "Ada"}},
                    "cards": ["4111111111111111"], "amount": 42}
        before = repr(document)
        fields = scan_json(document)
        self.assertEqual(repr(document), before)
        self.assertEqual([(f.path, f.kind) for f in fields],
                         [("customer.contact.email", PiiKind.EMAIL),
                          ("cards[0]", PiiKind.CREDIT_CARD)])
        self.assertEqual([f.path for f in scan_json(document, [PiiKind.CREDIT_CARD])],
                         ["cards[0]"])

    def test_classify_field_name_vector(self):
        cases = [
            ("email_address", PiiKind.EMAIL),
            ("customerEmail", PiiKind.EMAIL),
            ("card_number", PiiKind.CREDIT_CARD),
            ("creditCard", PiiKind.CREDIT_CARD),
            ("ssn", PiiKind.SSN),
            ("social_security_number", PiiKind.SSN),
            ("phone_number", PiiKind.PHONE),
            ("mobilePhone", PiiKind.PHONE),
            ("mailing_address", None),
            ("cardholder_name", None),
            ("address", None),
        ]
        for name, expected in cases:
            self.assertEqual(classify_field_name(name), expected, msg=name)

    def test_classify_schema(self):
        schema = {"type": "object", "properties": {
            "contact": {"type": "object", "properties": {
                "email_address": {"type": "string"}}},
            "card_number": {"type": "string", "format": "email"},
            "tags": {"type": "array", "items": {"type": "object", "properties": {
                "phone": {"type": "string"}}}},
        }}
        got = classify_schema(schema)
        self.assertEqual(got, [
            SchemaClassification("card_number", PiiKind.EMAIL, 0.9, "format"),
            SchemaClassification("contact.email_address", PiiKind.EMAIL, 0.7, "name"),
            SchemaClassification("tags[].phone", PiiKind.PHONE, 0.7, "name"),
        ])
        self.assertEqual([(c.path, c.kind, c.confidence, c.basis) for c in got], [
            ("card_number", PiiKind.EMAIL, 0.9, "format"),
            ("contact.email_address", PiiKind.EMAIL, 0.7, "name"),
            ("tags[].phone", PiiKind.PHONE, 0.7, "name"),
        ])

    def test_classify_schema_format_and_name_agree_and_non_dict(self):
        schema = {"type": "object", "properties": {
            "email_address": {"type": "string", "format": "email"}}}
        self.assertEqual(classify_schema(schema), [
            SchemaClassification("email_address", PiiKind.EMAIL, 0.95, "format+name"),
        ])
        self.assertEqual(classify_schema("not a schema"), [])
        self.assertEqual(classify_schema(None), [])
        self.assertEqual(classify_schema([]), [])

    def test_inventory_database_schema(self):
        document = {"tables": [
            {"name": "users", "columns": [
                {"name": "email_address", "type": "varchar"},
                {"name": "id", "type": "integer"},
                {"name": "card_number", "type": "varchar"},
            ]},
            {"name": "orders", "columns": [
                {"name": "phone", "type": "varchar"},
                {"name": "total", "type": "numeric"},
            ]},
        ]}
        got = inventory_database_schema(document)
        self.assertEqual(got, [
            SchemaClassification("orders.phone", PiiKind.PHONE, 0.7, "name"),
            SchemaClassification("users.card_number", PiiKind.CREDIT_CARD, 0.7, "name"),
            SchemaClassification("users.email_address", PiiKind.EMAIL, 0.7, "name"),
        ])
        self.assertEqual([(c.path, c.kind, c.confidence, c.basis) for c in got], [
            ("orders.phone", PiiKind.PHONE, 0.7, "name"),
            ("users.card_number", PiiKind.CREDIT_CARD, 0.7, "name"),
            ("users.email_address", PiiKind.EMAIL, 0.7, "name"),
        ])

    def test_inventory_database_schema_malformed(self):
        malformed = [
            None, [], "schema", 42, {},
            {"tables": None},
            {"tables": {}},
            {"tables": "users"},
            {"tables": [None, "x", [], {"name": 1, "columns": []},
                        {"name": "t"}, {"name": "t", "columns": {}},
                        {"name": "t", "columns": [
                            None, "x", {}, {"name": 1}, {"name": None}]}]},
        ]
        for bad in malformed:
            self.assertEqual(inventory_database_schema(bad), [], msg=repr(bad))
        mixed = {"tables": [
            {"name": "users", "columns": [
                {"name": "email_address"}, "bad", {}]},
            "junk",
            {"name": "orders", "columns": [{"name": "phone"}]},
        ]}
        self.assertEqual(inventory_database_schema(mixed), [
            SchemaClassification("orders.phone", PiiKind.PHONE, 0.7, "name"),
            SchemaClassification("users.email_address", PiiKind.EMAIL, 0.7, "name"),
        ])

    def test_protect_text_prompt_policy(self):
        text = ("Email ada@example.com, card 4111 1111 1111 1111, "
                "SSN 078-05-1120, call (415) 555-0132.")
        key = bytes([3]) * 32
        protected = protect_text(text, pseudonym_key=key, context="conversation-42")
        self.assertEqual(len(protected.findings), 4)
        for leaked in ["ada@example.com", "4111", "078-05-1120", "555-0132"]:
            self.assertNotIn(leaked, protected.text)
        self.assertIn("0132", protected.text)
        self.assertIn("card ***, SSN ***", protected.text)
        expected = pseudonymize(key, "conversation-42:email", "ada@example.com")
        self.assertIn(expected, protected.text)
        again = protect_text(text, pseudonym_key=key, context="conversation-42")
        self.assertEqual(again.text, protected.text)
        other = protect_text(text, pseudonym_key=key, context="conversation-43")
        self.assertNotEqual(other.text, protected.text)
        with self.assertRaisesRegex(ValueError, "pseudonym key"):
            protect_text(text, context="conversation-42")
        leave_all = PromptPolicy(email=PromptAction.LEAVE, credit_card=PromptAction.LEAVE,
                                 ssn=PromptAction.LEAVE, phone=PromptAction.LEAVE)
        left = protect_text(text, leave_all, context="conversation-42")
        self.assertEqual(left.text, text)
        self.assertEqual(len(left.findings), 4)
        clean = protect_text("nothing sensitive", context="c")
        self.assertEqual(clean.text, "nothing sensitive")
        self.assertEqual(clean.findings, [])

    def test_protect_json_dataset_training_records(self):
        import copy

        records = [{"email": "a@example.com", "note": "call 212-555-0147"},
                   {"email": "a@example.com"}]
        before = copy.deepcopy(records)
        key = bytes([3]) * 32
        result = protect_json_dataset(records, PromptPolicy(), key, "training-v1")
        self.assertIsInstance(result, ProtectedDataset)
        self.assertEqual(records, before)
        self.assertIsNot(result.document, records)
        self.assertIsNot(result.document[0], records[0])
        first_email = result.document[0]["email"]
        self.assertNotEqual(first_email, "a@example.com")
        self.assertEqual(first_email, result.document[1]["email"])
        self.assertEqual(
            first_email,
            pseudonymize(key, "training-v1:email", "a@example.com"))
        self.assertNotIn("212-555-0147", result.document[0]["note"])
        self.assertEqual(result.document[0]["note"], "call ********0147")
        email_findings = [f for f in result.findings if f.kind == PiiKind.EMAIL]
        self.assertEqual([f.path for f in email_findings],
                         ["[0].email", "[1].email"])
        self.assertEqual([(f.start, f.end) for f in email_findings],
                         [(0, len("a@example.com"))] * 2)
        phone_findings = [f for f in result.findings if f.kind == PiiKind.PHONE]
        self.assertEqual([(f.path, f.start, f.end) for f in phone_findings],
                         [("[0].note", 5, len("call 212-555-0147"))])

    def test_protect_tool_calls_structured_and_stringified_arguments(self):
        import copy

        key = bytes([7]) * 32
        # OpenAI-style tool call: arguments are a JSON-encoded string;
        # Anthropic-style: input is a structured object; tool output is
        # plain text. All three surfaces are protected in one pass.
        calls = [
            {"name": "send_email",
             "arguments": '{"email": "ada@example.com", "note": "call 555-123-4567", "amount": 1.10}'},
            {"name": "lookup", "input": {"email": "bob@example.com"}},
            {"name": "fetch", "output": "contact ada@example.com"},
        ]
        before = copy.deepcopy(calls)
        result = protect_tool_calls(calls, PromptPolicy(), key, "conv-1")
        self.assertIsInstance(result, ProtectedDataset)
        self.assertEqual(calls, before)
        doc = result.document
        # Structured input: email pseudonymized in place.
        self.assertTrue(doc[1]["input"]["email"].startswith("tcpseudo:v1:"))
        # Plain-text output protected as text.
        self.assertTrue(doc[2]["output"].startswith("contact tcpseudo:v1:"))
        # Stringified arguments: still valid JSON, email pseudonymized,
        # phone masked inside, and numeric literals preserved exactly
        # (no re-serialization normalization).
        self.assertIn("1.10", doc[0]["arguments"])
        args = json.loads(doc[0]["arguments"])
        self.assertTrue(args["email"].startswith("tcpseudo:v1:"))
        self.assertEqual(args["note"], "call ********4567")
        # Findings cover all three surfaces; stringified findings are
        # reported at the field path with spans in the raw string.
        paths = [f.path for f in result.findings]
        self.assertEqual(paths.count("[0].arguments"), 2)
        for expected in ["[1].input.email", "[2].output"]:
            self.assertIn(expected, paths)
        # A string that is JSON but not an object/array is treated as text.
        scalar = {"arguments": "42"}
        protected_scalar = protect_tool_calls(scalar, PromptPolicy(), key, "conv-1")
        self.assertEqual(protected_scalar.document["arguments"], "42")
        self.assertEqual(protected_scalar.findings, [])
        self.assertEqual(scalar, {"arguments": "42"})

    def test_posture_and_remediation_plan(self):
        document = {
            "amount": 42,
            "card": "4111111111111111",
            "customer": {"email": "ada@example.com"},
            "name": "Ada",
            "note": "call (415) 555-0132",
            "token": "tctok:v1:3:dGVzdA:c2VhbGVk",
            "wrapped": "tcsdk:v1:3:dGVzdA:c2VhbGVk",
        }
        report = posture_json(document)
        self.assertEqual((report.string_fields, report.protected_fields), (6, 2))
        self.assertAlmostEqual(report.protected_ratio, 2 / 6)
        self.assertEqual([(f.path, f.kind) for f in report.unprotected_pii],
                         [("card", PiiKind.CREDIT_CARD), ("customer.email", PiiKind.EMAIL),
                          ("note", PiiKind.PHONE)])
        self.assertEqual(
            [(a.path, a.kind, a.action, a.reversible) for a in remediation_plan(document)],
            [("card", PiiKind.CREDIT_CARD, "tokenize", True),
             ("customer.email", PiiKind.EMAIL, "pseudonymize", False),
             ("note", PiiKind.PHONE, "mask", False)])
        empty = posture_json({"amount": 42})
        self.assertEqual((empty.string_fields, empty.protected_ratio), (0, 1.0))
        self.assertEqual(remediation_plan({"amount": 42}), [])

    def test_data_lineage(self):
        document = {"user": {
            "email_address": "a@example.com",
            "contact_email": "not-an-email",
            "backup_email": "tctok:v1:x",
            "id": 7,
        }}
        got = data_lineage(document)
        self.assertEqual(got, [
            LineageEntry("user.contact_email", PiiKind.EMAIL, "name", "pseudonymize", False),
            LineageEntry("user.email_address", PiiKind.EMAIL, "content", "pseudonymize", False),
        ])
        self.assertEqual(
            [(e.path, e.kind, e.basis, e.action, e.reversible) for e in got],
            [("user.contact_email", PiiKind.EMAIL, "name", "pseudonymize", False),
             ("user.email_address", PiiKind.EMAIL, "content", "pseudonymize", False)])
        self.assertNotIn("user.backup_email", [e.path for e in got])
        self.assertEqual(data_lineage({}), [])

    def test_review_scan_findings(self):
        findings = [
            PiiFieldFinding("a", PiiKind.EMAIL, 0, 5, 0.95),
            PiiFieldFinding("b", PiiKind.PHONE, 0, 5, 0.6),
            PiiFieldFinding("c", PiiKind.SSN, 0, 5, 0.85),
        ]
        review = review_scan_findings(
            findings,
            [ReviewDecision.CONFIRM, ReviewDecision.REJECT, ReviewDecision.PENDING])
        self.assertEqual(review, ScanReview([findings[0]], 1, 1))
        self.assertEqual(review.confirmed, [findings[0]])
        self.assertIs(review.confirmed[0], findings[0])
        self.assertEqual((review.rejected, review.pending), (1, 1))
        with self.assertRaises(ValueError):
            review_scan_findings(findings, [ReviewDecision.CONFIRM])
        with self.assertRaises(ValueError):
            review_scan_findings(findings, [ReviewDecision.CONFIRM, "reject", ReviewDecision.PENDING])
        self.assertEqual(review_scan_findings([], []), ScanReview([], 0, 0))

    def test_evaluate_protection_missed_and_left_exposed(self):
        key = bytes([3]) * 32
        cases = [
            ScanCase("mail a@example.com", (PiiKind.EMAIL,)),
            ScanCase("call 2125550147", (PiiKind.PHONE,)),
            ScanCase("mail b@example.com", (PiiKind.EMAIL,)),
        ]
        got = evaluate_protection(cases, pseudonym_key=key, context="eval")
        self.assertIsInstance(got, ProtectionEvaluation)
        self.assertEqual((got.cases, got.expected, got.missed, got.left_exposed),
                         (3, 3, 1, 0))
        self.assertAlmostEqual(got.recall, 2 / 3)
        email_only = evaluate_protection(cases[:1], pseudonym_key=key, context="eval")
        self.assertEqual(email_only.missed, 0)
        phone_only = evaluate_protection(cases[1:2], pseudonym_key=key, context="eval")
        self.assertEqual(phone_only.missed, 1)
        leave_all = PromptPolicy(email=PromptAction.LEAVE, credit_card=PromptAction.LEAVE,
                                 ssn=PromptAction.LEAVE, phone=PromptAction.LEAVE)
        left = evaluate_protection(cases[:1], leave_all, context="eval")
        self.assertEqual((left.missed, left.left_exposed), (0, 1))
        with self.assertRaisesRegex(ValueError, "pseudonym"):
            evaluate_protection(cases[:1], context="eval")
        empty = evaluate_protection([], pseudonym_key=key, context="eval")
        self.assertEqual((empty.cases, empty.expected, empty.recall), (0, 0, 1.0))

    def test_protection_events_summarize_counts_only(self):
        policy = PromptPolicy()
        kinds = [PiiKind.EMAIL, PiiKind.CREDIT_CARD, PiiKind.EMAIL, PiiKind.PHONE]
        events = protection_events(kinds, policy)
        # Canonical kind order, one entry per present kind, counts only:
        # no values, spans, or paths are carried.
        self.assertEqual(events, [
            ProtectionEvent(PiiKind.EMAIL, PromptAction.PSEUDONYMIZE, 2),
            ProtectionEvent(PiiKind.CREDIT_CARD, PromptAction.REDACT, 1),
            ProtectionEvent(PiiKind.PHONE, PromptAction.MASK, 1),
        ])
        self.assertEqual(events[0].kind, PiiKind.EMAIL)
        self.assertEqual(events[0].action, PromptAction.PSEUDONYMIZE)
        self.assertEqual(events[0].count, 2)
        self.assertEqual(events[1].kind, PiiKind.CREDIT_CARD)
        self.assertEqual(events[1].action, PromptAction.REDACT)
        self.assertEqual(events[1].count, 1)
        self.assertEqual(events[2].kind, PiiKind.PHONE)
        self.assertEqual(events[2].action, PromptAction.MASK)
        self.assertEqual(events[2].count, 1)
        # Kinds absent from the input produce no entry; empty input is empty.
        self.assertEqual(protection_events([], policy), [])
        # A Leave policy still reports the kind, with the leave action.
        leave_all = PromptPolicy(email=PromptAction.LEAVE, credit_card=PromptAction.LEAVE,
                                 ssn=PromptAction.LEAVE, phone=PromptAction.LEAVE)
        leave = protection_events([PiiKind.SSN], leave_all)
        self.assertEqual(leave, [ProtectionEvent(PiiKind.SSN, PromptAction.LEAVE, 1)])
        self.assertEqual(leave[0].action, PromptAction.LEAVE)

    def test_blind_index_shared_vector_and_scoping(self):
        key = bytes([3]) * 32
        index = blind_index(key, "tenant-a:customer.email", "a@example.com")
        self.assertEqual(index, "tcidx:v1:hb-ptRcgyMTQCEbYnIQA061P83XXqEyDBsK-JqSfr34")
        self.assertEqual(blind_index(key, "tenant-a:customer.email", "a@example.com"), index)
        self.assertNotEqual(blind_index(key, "tenant-b:customer.email", "a@example.com"), index)
        self.assertNotEqual(blind_index(key, "tenant-a:customer.email", "b@example.com"), index)
        self.assertNotEqual(
            blind_index(bytes([4]) * 32, "tenant-a:customer.email", "a@example.com"), index)
        self.assertNotEqual(pseudonymize(key, "tenant-a:customer.email", "a@example.com"), index)
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            blind_index(bytes([3]) * 31, "tenant-a:customer.email", "a@example.com")
        with self.assertRaisesRegex(ValueError, "context"):
            blind_index(key, "  ", "a@example.com")

    def test_synthetic_data_environment_policy(self):
        want = {
            "name": "Edsger Hopper",
            "email": "user255764@example.invalid",
            "card": "4111110258547681",
            "token": "851f977347ed6db7aa47e31c02e78edc",
        }
        for env in ["dev", "test", "staging", "qa-eu", "nonprod"]:
            self.assertEqual(SyntheticData.for_environment(42, env).record(), want)
        for env in ["", "   ", "prod", "Production", "prod-eu-1", "live", "prd",
                    "env.production", "PROD"]:
            with self.assertRaises(ValueError, msg=f"env {env!r} must fail"):
                SyntheticData.for_environment(42, env)

    def test_json_schema_subset_v2_keywords(self):
        import copy

        schema = {
            "type": "object", "required": ["customer", "tags"],
            "minProperties": 2, "maxProperties": 3, "additionalProperties": False,
            "properties": {
                "customer": {
                    "type": "object", "required": ["email", "plan"],
                    "additionalProperties": False,
                    "properties": {
                        "email": {"type": "string", "minLength": 3, "maxLength": 30},
                        "plan": {"enum": ["free", "pro"]},
                        "age": {"type": "integer", "minimum": 18, "maximum": 130},
                        "score": {"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 100},
                    },
                },
                "tags": {"type": "array", "minItems": 1, "maxItems": 3,
                         "items": {"type": "string", "minLength": 2}},
                "amount": {"const": 42},
            },
        }
        valid = {"customer": {"email": "a@example.com", "plan": "pro", "age": 33, "score": 50.5},
                 "tags": ["ok"], "amount": 42}
        validate_json_schema(valid, schema)

        def mutated(fn):
            doc = copy.deepcopy(valid)
            fn(doc)
            return doc

        violations = [
            mutated(lambda d: d["customer"].update(email="ab")),
            mutated(lambda d: d["customer"].update(plan="enterprise")),
            mutated(lambda d: d["customer"].update(age=17)),
            mutated(lambda d: d["customer"].update(age=131)),
            mutated(lambda d: d["customer"].update(score=0)),
            mutated(lambda d: d["customer"].update(score=100)),
            mutated(lambda d: d["customer"].update(extra=1)),
            mutated(lambda d: d.update(tags=[])),
            mutated(lambda d: d.update(tags=["a"])),
            mutated(lambda d: d.update(amount=41)),
            mutated(lambda d: d.update(extra=1)),
        ]
        for bad in violations:
            with self.assertRaises(ValueError, msg=f"must reject {bad}"):
                validate_json_schema(bad, schema)
        for bad_schema in [{"minLength": -1}, {"minimum": "0"}, {"enum": []},
                           {"exclusiveMinimum": True}, {"items": [{"type": "string"}]},
                           {"additionalProperties": "no"}]:
            with self.assertRaises(ValueError, msg=f"must fail closed {bad_schema}"):
                validate_json_schema(valid, bad_schema)

    def test_json_schema_pattern_engine_divergence(self):
        # Shared conformance fixtures stay within the common RE2
        # subset. This engine (Python re) accepts backreferences,
        # which the Rust/Go RE2 engines reject as schema errors —
        # pinned here so the divergence is explicit, not discovered
        # by users.
        validate_json_schema("aa", {"pattern": r"^(a)\1$"})
        with self.assertRaises(ValueError):
            validate_json_schema("aaa", {"pattern": r"^(a)\1$"})
        validate_json_schema("a", {"pattern": r"^(?=a)a$"})
        with self.assertRaises(ValueError):
            validate_json_schema("b", {"pattern": r"^(?=a)a$"})

    def test_json_schema_combinators_and_refs(self):
        # allOf: pass and fail
        all_of = {"allOf": [{"type": "integer"}, {"minimum": 10}]}
        validate_json_schema(15, all_of)
        with self.assertRaises(ValueError):
            validate_json_schema(5, all_of)
        with self.assertRaises(ValueError):
            validate_json_schema("15", all_of)

        # anyOf: pass and fail
        any_of = {"anyOf": [{"type": "string"}, {"type": "integer", "minimum": 10}]}
        validate_json_schema("ok", any_of)
        validate_json_schema(15, any_of)
        with self.assertRaises(ValueError):
            validate_json_schema(5, any_of)

        # oneOf: exactly one; fail on 0 and on 2 matches
        one_of = {"oneOf": [{"type": "integer", "minimum": 0},
                            {"type": "integer", "minimum": 10}]}
        validate_json_schema(5, one_of)
        with self.assertRaises(ValueError):
            validate_json_schema(-1, one_of)
        with self.assertRaises(ValueError):
            validate_json_schema(15, one_of)

        # not: pass and fail
        not_schema = {"not": {"type": "string"}}
        validate_json_schema(42, not_schema)
        with self.assertRaises(ValueError):
            validate_json_schema("nope", not_schema)

        # $ref to a "#/definitions/..." target: pass and fail
        ref_schema = {
            "definitions": {"positive": {"type": "integer", "minimum": 1}},
            "$ref": "#/definitions/positive",
        }
        validate_json_schema(3, ref_schema)
        with self.assertRaises(ValueError):
            validate_json_schema(0, ref_schema)
        with self.assertRaises(ValueError):
            validate_json_schema("3", ref_schema)

        # Recursive $ref "#" through a nested property
        recursive = {
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "child": {"$ref": "#"},
            },
        }
        validate_json_schema(
            {"name": "a", "child": {"name": "b", "child": {"name": "c"}}},
            recursive,
        )
        with self.assertRaises(ValueError):
            validate_json_schema({"name": "a", "child": {"name": 1}}, recursive)

        # External $ref rejected
        for external in ["https://example.com/schema.json",
                         "other.json#/definitions/x", "definitions/positive"]:
            with self.assertRaises(ValueError, msg=f"external $ref {external!r}"):
                validate_json_schema(1, {"$ref": external})
        with self.assertRaises(ValueError):
            validate_json_schema(1, {"$ref": 42})

        # Missing pointer rejected
        with self.assertRaises(ValueError):
            validate_json_schema(
                1, {"definitions": {}, "$ref": "#/definitions/missing"})
        with self.assertRaises(ValueError):
            validate_json_schema(1, {"$ref": "#/definitions/missing"})

        # Self-cycle as whole root schema must raise, not hang
        with self.assertRaises(ValueError):
            validate_json_schema(1, {"$ref": "#"})

        # Malformed allOf rejected (also regardless of value type)
        for bad in [{"allOf": []}, {"allOf": {"type": "string"}},
                    {"allOf": "nope"}, {"allOf": [{"type": "string"}, "nope"]},
                    {"allOf": [42]}]:
            with self.assertRaises(ValueError, msg=f"malformed {bad}"):
                validate_json_schema(1, bad)
            with self.assertRaises(ValueError, msg=f"malformed {bad}"):
                validate_json_schema("x", bad)

    def test_tokenize_detokenize_round_trip(self):
        self.assertEqual(envelope_to_token("tcsdk:v1:1:dGVzdA:c2VhbGVk"),
                         "tctok:v1:1:dGVzdA:c2VhbGVk")
        self.assertEqual(token_to_envelope("tctok:v1:1:dGVzdA:c2VhbGVk"),
                         "tcsdk:v1:1:dGVzdA:c2VhbGVk")
        with self.assertRaisesRegex(ValueError, "tcsdk:v1"):
            envelope_to_token("tctok:v1:x")
        self.assertTrue(TransformMethod(TransformKind.TOKENIZE).reversible)
        c = Client(base_url="http://127.0.0.1:1")
        c._cache_put(c._cache_id("ns", "k", b"ctx"),
                     _CachedDek(bytearray([7]) * 32, "tc:v1:fake", 3, time.time() + 60))
        token = c.tokenize("ns", "k", "4111111111111111", b"ctx")
        self.assertTrue(token.startswith("tctok:v1:3:"))
        self.assertNotEqual(c.tokenize("ns", "k", "4111111111111111", b"ctx"), token)
        self.assertEqual(c.detokenize("ns", "k", token, b"ctx"), "4111111111111111")
        with self.assertRaises(Exception):
            c.detokenize("ns", "k", token, b"wrong")
        out = c.transform("ns", "k", b"4111111111111111", b"ctx",
                          method=TransformMethod(TransformKind.TOKENIZE))
        self.assertTrue(out.reversible)
        self.assertTrue(out.value.startswith("tctok:v1:"))
        with self.assertRaisesRegex(ValueError, "tctok:v1"):
            c.detokenize("ns", "k", "tcsdk:v1:1:dGVzdA:c2VhbGVk")

    def test_parse_token_and_expiring_round_trip(self):
        self.assertEqual(parse_token("tctok:v1:1:dGVzdA:c2VhbGVk"), TokenInfo(1, False))
        self.assertEqual(parse_token("tctokexp:v1:7:dGVzdA:c2VhbGVk"), TokenInfo(7, True))
        for bad in ["tcsdk:v1:1:dGVzdA:c2VhbGVk", "tctok:v1:only-one",
                    "tctok:v1:x:dGVzdA:c2VhbGVk", "tctok:v1:1::c2VhbGVk",
                    "tctok:v1:1:dGVzdA:not base64!!"]:
            with self.assertRaises(ValueError, msg=f"must reject {bad}"):
                parse_token(bad)
        payload = expiry_payload(2_000_000_000, "line1\nline2")
        self.assertEqual(check_expiry_payload(payload, 1_999_999_999), "line1\nline2")
        with self.assertRaisesRegex(ValueError, "expired"):
            check_expiry_payload(payload, 2_000_000_001)

        c = Client(base_url="http://127.0.0.1:1")
        c._cache_put(c._cache_id("ns", "k", b"ctx"),
                     _CachedDek(bytearray([7]) * 32, "tc:v1:fake", 3, time.time() + 60))
        token = c.tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx",
                                       expires_at_unix=4_102_444_800)
        self.assertTrue(token.startswith("tctokexp:v1:"))
        self.assertEqual(parse_token(token).key_version, 3)
        self.assertEqual(c.detokenize("ns", "k", token, b"ctx"), "4111111111111111")
        expired = c.tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx",
                                         expires_at_unix=1)
        with self.assertRaisesRegex(ValueError, "expired"):
            c.detokenize("ns", "k", expired, b"ctx")

    def test_inspect_token_expiry_aware(self):
        c = Client(base_url="http://127.0.0.1:1")
        c._cache_put(c._cache_id("ns", "k", b"ctx"),
                     _CachedDek(bytearray([7]) * 32, "tc:v1:fake", 3, time.time() + 60))
        future = c.tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx",
                                        expires_at_unix=4102444800)
        future_inspection = c.inspect_token("ns", "k", future, b"ctx")
        self.assertEqual(future_inspection, TokenInspection(3, True, 4102444800, False))
        self.assertEqual(future_inspection.expires_at_unix, 4102444800)
        self.assertFalse(future_inspection.expired)

        expired = c.tokenize_with_expiry("ns", "k", "4111111111111111", b"ctx",
                                         expires_at_unix=1)
        expired_inspection = c.inspect_token("ns", "k", expired, b"ctx")
        self.assertEqual(expired_inspection, TokenInspection(3, True, 1, True))
        self.assertTrue(expired_inspection.expired)
        with self.assertRaisesRegex(ValueError, "expired"):
            c.detokenize("ns", "k", expired, b"ctx")

        plain = c.tokenize("ns", "k", "4111111111111111", b"ctx")
        plain_inspection = c.inspect_token("ns", "k", plain, b"ctx")
        self.assertEqual(plain_inspection, TokenInspection(3, False, None, False))
        self.assertFalse(plain_inspection.expiring)
        # Non-expiring inspection does not decrypt, so a wrong AAD still works.
        self.assertEqual(c.inspect_token("ns", "k", plain, b"wrong"), plain_inspection)

        self.assertEqual(
            c.inspect_tokens("ns", "k", [future, expired, plain], b"ctx"),
            [future_inspection, expired_inspection, plain_inspection],
        )
        with self.assertRaises(ValueError):
            c.inspect_tokens("ns", "k", [plain, "not-a-token", future], b"ctx")

        malformed = envelope_to_expiring_token(
            c.encrypt_local("ns", "k", b"no expiry header", b"ctx"))
        with self.assertRaisesRegex(ValueError, "malformed expiring token"):
            c.inspect_token("ns", "k", malformed, b"ctx")

    def test_cache_expiry_and_eviction(self):
        c = Client(base_url="http://127.0.0.1:1", dek_cache_max_entries=1)
        mk = lambda b, w, ttl: _CachedDek(bytearray([b]) * 32, w, 1, time.time() + ttl)
        c._cache_put("a", mk(1, "w-a", 60))
        self.assertIsNotNone(c._cache_get("a"))
        c._cache_put("b", mk(2, "w-b", 60))
        self.assertIsNone(c._cache_get("a"))
        c._cache_put("c", mk(3, "w-c", -1))
        self.assertIsNone(c._cache_get("c"))

    def test_rejects_foreign_and_malformed(self):
        c = Client(base_url="http://127.0.0.1:1")
        with self.assertRaisesRegex(ValueError, "tcsdk:v1"):
            c.decrypt_local("ns", "k", "tc:v1:nope")
        with self.assertRaisesRegex(ValueError, "malformed"):
            c.decrypt_local("ns", "k", "tcsdk:v1:only-one")


class ConformanceTests(unittest.TestCase):
    """Cross-SDK conformance vectors from sdks/conformance/fixtures.json."""

    @classmethod
    def setUpClass(cls):
        fixtures_path = Path(__file__).resolve().parents[2] / "conformance" / "fixtures.json"
        cls.fixtures = json.loads(fixtures_path.read_text(encoding="utf-8"))
        cls.key = bytes.fromhex(cls.fixtures["key_hex"])

    @staticmethod
    def _kind_name(kind):
        # PiiKind members are plain strings in this module; support enum-style kinds too.
        return getattr(kind, "value", kind)

    def test_conformance_pseudonymize(self):
        for case in self.fixtures["pseudonymize"]:
            with self.subTest(case=case):
                self.assertEqual(
                    pseudonymize(self.key, case["context"], case["value"]),
                    case["expected"],
                )

    def test_conformance_blind_index(self):
        for case in self.fixtures["blind_index"]:
            with self.subTest(case=case):
                self.assertEqual(
                    blind_index(self.key, case["context"], case["value"]),
                    case["expected"],
                )

    def test_conformance_mask_last(self):
        for case in self.fixtures["mask_last"]:
            with self.subTest(case=case):
                self.assertEqual(
                    mask_last(case["value"], case["visible"]),
                    case["expected"],
                )

    def test_conformance_synthetic_record(self):
        section = self.fixtures["synthetic_record"]
        self.assertEqual(SyntheticData(section["seed"]).record(), section["expected"])

    def test_conformance_scan_text(self):
        for case in self.fixtures["scan_text"]:
            with self.subTest(case=case):
                self.assertEqual(
                    [self._kind_name(f.kind) for f in scan_text(case["text"])],
                    case["kinds"],
                )

    def test_conformance_scan_kinds(self):
        for case in self.fixtures["scan_kinds"]:
            with self.subTest(case=case):
                if "text" in case:
                    self.assertEqual(
                        [self._kind_name(f.kind) for f in scan_text_kinds(case["text"], case["kinds"])],
                        case["expected_kinds"],
                    )
                else:
                    self.assertEqual(
                        [f.path for f in scan_json_kinds(case["document"], case["kinds"])],
                        case["expected_paths"],
                    )

    def test_conformance_classify_field_name(self):
        for case in self.fixtures["classify_field_name"]:
            with self.subTest(case=case):
                result = classify_field_name(case["name"])
                actual = None if result is None else self._kind_name(result)
                self.assertEqual(actual, case["kind"])

    def test_conformance_validate_schema(self):
        for case in self.fixtures["validate_schema"]:
            with self.subTest(case=case):
                if case["valid"]:
                    validate_json_schema(case["value"], case["schema"])
                else:
                    with self.assertRaises(ValueError):
                        validate_json_schema(case["value"], case["schema"])

    def test_conformance_parse_token(self):
        for case in self.fixtures["parse_token"]:
            with self.subTest(case=case):
                info = parse_token(case["token"])
                self.assertEqual(info, TokenInfo(case["key_version"], case["expiring"]))
                self.assertEqual(info.key_version, case["key_version"])
                self.assertEqual(info.expiring, case["expiring"])

    def test_conformance_parse_token_invalid(self):
        for token in self.fixtures["parse_token_invalid"]:
            with self.subTest(token=token):
                with self.assertRaises(ValueError):
                    parse_token(token)

    def test_conformance_protect_tool_calls(self):
        section = self.fixtures["protect_tool_calls"]
        result = protect_tool_calls(
            section["document"], PromptPolicy(), self.key, section["context"])
        self.assertIsInstance(result, ProtectedDataset)
        self.assertEqual([f.path for f in result.findings], section["expected_paths"])
        # The stringified arguments remain valid JSON with the email
        # pseudonymized to the shared-vector value for this context.
        args = json.loads(result.document[0]["arguments"])
        self.assertEqual(
            args["email"],
            pseudonymize(self.key, "conv-1:email", "ada@example.com"),
        )
        self.assertEqual(args["zip"], "12345")

    def test_conformance_protection_events(self):
        section = self.fixtures["protection_events"]
        events = protection_events(section["kinds"], PromptPolicy())
        got = [
            {"kind": self._kind_name(event.kind),
             "action": self._kind_name(event.action),
             "count": event.count}
            for event in events
        ]
        self.assertEqual(got, section["expected"])

    def test_conformance_evaluate_scan(self):
        # DISC-003 scanner evaluation corpus: one labeled miss and
        # one labeled false positive pin precision/recall at 0.8.
        section = self.fixtures["evaluate_scan"]
        # Pin the corpus size so a deleted case fails here instead
        # of silently shrinking the below-1.0 pin.
        self.assertEqual(len(section["cases"]), 6)
        kind_by_name = {
            "email": PiiKind.EMAIL,
            "credit_card": PiiKind.CREDIT_CARD,
            "ssn": PiiKind.SSN,
            "phone": PiiKind.PHONE,
        }
        cases = [
            ScanCase(case["text"],
                     tuple(kind_by_name[kind] for kind in case["kinds"]))
            for case in section["cases"]
        ]
        got = evaluate_scan(cases)
        want = section["expected"]
        self.assertEqual(got.cases, want["cases"])
        self.assertEqual(got.true_positives, want["true_positives"])
        self.assertEqual(got.false_positives, want["false_positives"])
        self.assertEqual(got.false_negatives, want["false_negatives"])
        self.assertAlmostEqual(got.precision, want["precision"])
        self.assertAlmostEqual(got.recall, want["recall"])
        empty = evaluate_scan([])
        self.assertEqual((empty.cases, empty.precision, empty.recall), (0, 1.0, 1.0))

    def test_conformance_protection_adversarial(self):
        # AI-007 adversarial corpus: hostile wrappers must not defeat
        # protection; nothing labeled may be missed or left exposed.
        section = self.fixtures["protection_adversarial"]
        categories = {case["category"] for case in section["cases"]}
        self.assertEqual(
            categories,
            {"malicious_prompt", "malicious_document",
             "compromised_agent", "model_generated"},
        )
        # Pin the corpus size so a deleted case fails here instead
        # of silently shrinking coverage.
        self.assertEqual(len(section["cases"]), 12)
        kind_by_name = {
            "email": PiiKind.EMAIL,
            "credit_card": PiiKind.CREDIT_CARD,
            "ssn": PiiKind.SSN,
            "phone": PiiKind.PHONE,
        }
        cases = []
        for case in section["cases"]:
            # Verify labels directly against the scanner, per case:
            # evaluate_protection has no false-positive term, so
            # without this the no-PII controls could not fail.
            detected = sorted(
                self._kind_name(f.kind) for f in scan_text(case["text"]))
            self.assertEqual(detected, sorted(case["kinds"]),
                             f"scan labels for case {case['name']}")
            cases.append(ScanCase(
                case["text"],
                tuple(kind_by_name[kind] for kind in case["kinds"])))
        evaluation = evaluate_protection(
            cases, PromptPolicy(), self.key, section["context"])
        self.assertEqual(evaluation.cases, len(section["cases"]))
        self.assertEqual(evaluation.expected, 17)
        self.assertEqual(evaluation.missed, 0)
        self.assertEqual(evaluation.left_exposed, 0)
        self.assertEqual(evaluation.recall, 1.0)

    def test_conformance_local_envelope(self):
        section = self.fixtures["local_envelope"]
        dek = bytes.fromhex(section["dek_hex"])
        aad = section["aad"].encode()
        envelope = section["envelope"]
        parts = envelope[len("tcsdk:v1:"):].split(":")
        key_version = int(parts[0])
        wrapped = unb64url(parts[1]).decode()
        c = Client(base_url="http://127.0.0.1:1")
        c._cache_put(c._cache_id(section["namespace"], section["key"], aad),
                     _CachedDek(bytearray(dek), wrapped, key_version, time.time() + 60))
        self.assertEqual(
            c.decrypt_local(section["namespace"], section["key"], envelope, aad),
            section["plaintext"].encode(),
        )
        wrong_aad = b"wrong"
        c._cache_put(c._cache_id(section["namespace"], section["key"], wrong_aad),
                     _CachedDek(bytearray(dek), wrapped, key_version, time.time() + 60))
        with self.assertRaises(Exception):
            c.decrypt_local(section["namespace"], section["key"], envelope, wrong_aad)


if __name__ == "__main__":
    unittest.main()
