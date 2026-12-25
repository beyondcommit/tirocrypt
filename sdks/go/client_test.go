package tirocrypt

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

func decodeB64URL(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(s)
}

func TestSealOpenRoundTripAndAADBinding(t *testing.T) {
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = 7
	}
	env, err := sealLocal(dek, "ns", "k", []byte("hello"), []byte("ctx"), "tc:v1:fake", 3)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(env, "tcsdk:v1:3:") {
		t.Fatalf("bad envelope: %s", env)
	}
	rest := strings.TrimPrefix(env, LocalEnvelopePrefix)
	parts := strings.Split(rest, ":")
	if len(parts) != 3 {
		t.Fatalf("parts=%d", len(parts))
	}
	sealed, err := decodeB64URL(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	pt, err := openLocal(dek, "ns", "k", sealed, []byte("ctx"))
	if err != nil || string(pt) != "hello" {
		t.Fatalf("round trip: %q %v", pt, err)
	}
	if _, err := openLocal(dek, "ns", "other", sealed, []byte("ctx")); err == nil {
		t.Fatal("cross-key transplant must fail")
	}
	if _, err := openLocal(dek, "ns", "k", sealed, []byte("wrong")); err == nil {
		t.Fatal("wrong aad must fail")
	}
}

func TestMaskingAndPseudonymVector(t *testing.T) {
	if Redact("secret") != "***" || MaskLast("4111111111111111", 4) != "************1111" {
		t.Fatal("masking mismatch")
	}
	if MaskLast("abc", 4) != "***" || MaskLast("ab", 0) != "**" {
		t.Fatal("short masking mismatch")
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	got, err := Pseudonymize(key, "customer.email", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got != "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU" {
		t.Fatalf("vector mismatch: %s", got)
	}
	if _, err := Pseudonymize(make([]byte, 31), "ctx", "value"); err == nil {
		t.Fatal("short key must fail")
	}
}

func TestReidentifyTextSharedVector(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	pseudo, err := Pseudonymize(key, "customer.email", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if pseudo != "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU" {
		t.Fatalf("vector mismatch: %s", pseudo)
	}
	mapping := [][2]string{{pseudo, "a@example.com"}}
	got := ReidentifyText("reply to tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU or tcpseudo:v1:unknown", mapping)
	if got != "reply to a@example.com or tcpseudo:v1:unknown" {
		t.Fatalf("reidentify: %q", got)
	}
	repeated := ReidentifyText(pseudo+" and "+pseudo, mapping)
	if repeated != "a@example.com and a@example.com" {
		t.Fatalf("repeated: %q", repeated)
	}
	if got := ReidentifyText("unchanged", [][2]string{{"", "should-not-appear"}}); got != "unchanged" {
		t.Fatalf("empty pseudonym must be ignored: %q", got)
	}
	if got := ReidentifyText("unchanged", nil); got != "unchanged" {
		t.Fatalf("nil mapping: %q", got)
	}
	overlap := ReidentifyText("tcpseudo:v1:abc", [][2]string{
		{"tcpseudo:v1:ab", "X"},
		{"tcpseudo:v1:abc", "Y"},
	})
	if overlap != "Y" {
		t.Fatalf("prefix overlap must prefer longest pseudonym: %q", overlap)
	}
}

func TestTransformLocalMethodsAndReversibility(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	if !(TransformMethod{Kind: TransformEncrypt}).Reversible() || (TransformMethod{Kind: TransformRedact}).Reversible() {
		t.Fatal("reversibility mismatch")
	}
	out, err := c.Transform("ns", "k", []byte("4111111111111111"), nil, TransformMethod{Kind: TransformMaskLast, Visible: 4}, nil)
	if err != nil || out.Value != "************1111" || out.Reversible() {
		t.Fatalf("mask: %+v %v", out, err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	out, err = c.Transform("ns", "k", []byte("a@example.com"), nil, TransformMethod{Kind: TransformPseudonymize, Context: "customer.email"}, key)
	if err != nil || out.Value != "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU" {
		t.Fatalf("pseudonym: %+v %v", out, err)
	}
	if _, err := c.Transform("ns", "k", []byte("a@example.com"), nil, TransformMethod{Kind: TransformPseudonymize, Context: "customer.email"}, nil); err == nil {
		t.Fatal("missing pseudonym key must fail")
	}
}

func TestTransformJSONProtectsFieldAndRejectsUnsafeSelectors(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	doc := map[string]any{"customer": map[string]any{"contact": map[string]any{"email": "a@example.com", "name": "Ada"}}, "amount": 42}
	out, err := c.TransformJSON("ns", "k", doc, "customer.contact.email", nil, TransformMethod{Kind: TransformPseudonymize, Context: "customer.email"}, key)
	if err != nil {
		t.Fatal(err)
	}
	contact := doc["customer"].(map[string]any)["contact"].(map[string]any)
	if contact["email"] != "tcpseudo:v1:mLU91JYDzeJXIWIwCHWQ8NPYbi3DD2GKZ7xxvV0n9IU" || out.Value != contact["email"] {
		t.Fatalf("doc=%v out=%+v", doc, out)
	}
	for _, path := range []string{"customer.*.email", "customer..email", "customer.contact[0]", "customer.missing.email", "amount", ""} {
		if _, err := c.TransformJSON("ns", "k", doc, path, nil, TransformMethod{Kind: TransformRedact}, nil); err == nil {
			t.Fatalf("selector %q must fail", path)
		}
	}
}

func TestSyntheticDataSharedRecord(t *testing.T) {
	got := NewSyntheticData(42).Record()
	want := map[string]string{
		"name":  "Edsger Hopper",
		"email": "user255764@example.invalid",
		"card":  "4111110258547681",
		"token": "851f977347ed6db7aa47e31c02e78edc",
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: got %q want %q (record %v)", k, got[k], v, got)
		}
	}
}

func TestTransformJSONWithSchemaValidatesFirst(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	schema := map[string]any{
		"type":     "object",
		"required": []any{"customer"},
		"properties": map[string]any{
			"customer": map[string]any{
				"type":     "object",
				"required": []any{"email"},
				"properties": map[string]any{
					"email": map[string]any{"type": "string"},
				},
			},
			"amount": map[string]any{"type": "integer"},
		},
	}
	doc := map[string]any{"customer": map[string]any{"email": "a@example.com"}, "amount": 42}
	if _, err := c.TransformJSONWithSchema("ns", "k", doc, schema, "customer.email", nil, TransformMethod{Kind: TransformRedact}, nil); err != nil {
		t.Fatal(err)
	}
	if doc["customer"].(map[string]any)["email"] != "***" {
		t.Fatalf("doc=%v", doc)
	}
	bad := map[string]any{"customer": map[string]any{}, "amount": 42}
	if _, err := c.TransformJSONWithSchema("ns", "k", bad, schema, "customer.email", nil, TransformMethod{Kind: TransformRedact}, nil); err == nil {
		t.Fatal("missing required must fail")
	}
	if _, err := c.TransformJSONWithSchema("ns", "k", doc, map[string]any{"type": "date-time"}, "customer.email", nil, TransformMethod{Kind: TransformRedact}, nil); err == nil {
		t.Fatal("unsupported type must fail")
	}
}

func TestPiiScanTextAndJSON(t *testing.T) {
	text := "Contact Ada at ada@example.com or call (415) 555-0132. " +
		"Card 4111 1111 1111 1111, backup 4111-1111-1111-1112, " +
		"SSN 078-05-1120, noted 2026-12-20."
	findings := ScanText(text)
	wantKinds := []PiiKind{PiiEmail, PiiPhone, PiiCreditCard, PiiSSN}
	if len(findings) != len(wantKinds) {
		t.Fatalf("findings: %+v", findings)
	}
	for i, want := range wantKinds {
		if findings[i].Kind != want {
			t.Fatalf("finding %d: got %s want %s (%+v)", i, findings[i].Kind, want, findings)
		}
		if findings[i].Confidence <= 0 || findings[i].Confidence > 1 {
			t.Fatalf("confidence out of range: %+v", findings[i])
		}
	}
	if text[findings[0].Start:findings[0].End] != "ada@example.com" ||
		text[findings[2].Start:findings[2].End] != "4111 1111 1111 1111" ||
		text[findings[3].Start:findings[3].End] != "078-05-1120" {
		t.Fatalf("spans: %+v", findings)
	}
	cards := 0
	for _, f := range findings {
		if f.Kind == PiiCreditCard {
			cards++
		}
	}
	if cards != 1 {
		t.Fatalf("Luhn-invalid card must not fire: %+v", findings)
	}
	if got := ScanTextKinds(text, []PiiKind{PiiEmail}); len(got) != 1 || got[0].Kind != PiiEmail {
		t.Fatalf("subset: %+v", got)
	}
	if got := ScanTextKinds(text, nil); len(got) != 0 {
		t.Fatalf("empty subset: %+v", got)
	}
	if got := ScanText("bad@x, a@b.c, plain"); len(got) != 0 {
		t.Fatalf("invalid emails: %+v", got)
	}

	doc := map[string]any{
		"customer": map[string]any{"contact": map[string]any{"email": "ada@example.com", "name": "Ada"}},
		"cards":    []any{"4111111111111111"},
		"amount":   42,
	}
	fields := ScanJSON(doc, allPiiKinds)
	if len(fields) != 2 || fields[0].Path != "cards[0]" || fields[0].Kind != PiiCreditCard ||
		fields[1].Path != "customer.contact.email" || fields[1].Kind != PiiEmail {
		t.Fatalf("json findings: %+v", fields)
	}
	if got := ScanJSON(doc, []PiiKind{PiiCreditCard}); len(got) != 1 || got[0].Path != "cards[0]" {
		t.Fatalf("json subset: %+v", got)
	}
}

func TestClassifyFieldNameSharedVector(t *testing.T) {
	cases := []struct {
		name string
		kind PiiKind
		ok   bool
	}{
		{"email_address", PiiEmail, true},
		{"customerEmail", PiiEmail, true},
		{"card_number", PiiCreditCard, true},
		{"creditCard", PiiCreditCard, true},
		{"ssn", PiiSSN, true},
		{"social_security_number", PiiSSN, true},
		{"phone_number", PiiPhone, true},
		{"mobilePhone", PiiPhone, true},
		{"mailing_address", "", false},
		{"cardholder_name", "", false},
		{"address", "", false},
	}
	for _, tc := range cases {
		kind, ok := ClassifyFieldName(tc.name)
		if ok != tc.ok || kind != tc.kind {
			t.Fatalf("ClassifyFieldName(%q): got (%q, %v) want (%q, %v)", tc.name, kind, ok, tc.kind, tc.ok)
		}
	}
}

func TestClassifySchema(t *testing.T) {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"contact": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"email_address": map[string]any{"type": "string"},
				},
			},
			"card_number": map[string]any{"type": "string", "format": "email"},
			"tags": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "object",
					"properties": map[string]any{
						"phone": map[string]any{"type": "string"},
					},
				},
			},
		},
	}
	got := ClassifySchema(schema)
	want := []SchemaClassification{
		{Path: "card_number", Kind: PiiEmail, Confidence: 0.9, Basis: "format"},
		{Path: "contact.email_address", Kind: PiiEmail, Confidence: 0.7, Basis: "name"},
		{Path: "tags[].phone", Kind: PiiPhone, Confidence: 0.7, Basis: "name"},
	}
	if len(got) != len(want) {
		t.Fatalf("ClassifySchema: got %+v want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d: got %+v want %+v", i, got[i], want[i])
		}
	}
	agree := ClassifySchema(map[string]any{
		"type": "object",
		"properties": map[string]any{
			"email_address": map[string]any{"type": "string", "format": "email"},
		},
	})
	if len(agree) != 1 || agree[0] != (SchemaClassification{Path: "email_address", Kind: PiiEmail, Confidence: 0.95, Basis: "format+name"}) {
		t.Fatalf("both-agree: %+v", agree)
	}
	if got := ClassifySchema("not a schema"); len(got) != 0 {
		t.Fatalf("non-map schema must return empty: %+v", got)
	}
	if got := ClassifySchema(nil); len(got) != 0 {
		t.Fatalf("nil schema must return empty: %+v", got)
	}
}

func TestInventoryDatabaseSchema(t *testing.T) {
	document := map[string]any{
		"tables": []any{
			map[string]any{
				"name": "users",
				"columns": []any{
					map[string]any{"name": "email_address", "type": "varchar"},
					map[string]any{"name": "id", "type": "bigint"},
					map[string]any{"name": "card_number", "type": "varchar"},
				},
			},
			map[string]any{
				"name": "orders",
				"columns": []any{
					map[string]any{"name": "phone", "type": "varchar"},
					map[string]any{"name": "total", "type": "numeric"},
				},
			},
		},
	}
	got := InventoryDatabaseSchema(document)
	want := []SchemaClassification{
		{Path: "orders.phone", Kind: PiiPhone, Confidence: 0.7, Basis: "name"},
		{Path: "users.card_number", Kind: PiiCreditCard, Confidence: 0.7, Basis: "name"},
		{Path: "users.email_address", Kind: PiiEmail, Confidence: 0.7, Basis: "name"},
	}
	if len(got) != len(want) {
		t.Fatalf("InventoryDatabaseSchema: got %+v want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d: got %+v want %+v", i, got[i], want[i])
		}
	}
	if got := InventoryDatabaseSchema(nil); len(got) != 0 {
		t.Fatalf("nil document must return empty: %+v", got)
	}
	if got := InventoryDatabaseSchema(map[string]any{"tables": map[string]any{}}); len(got) != 0 {
		t.Fatalf("non-array tables must return empty: %+v", got)
	}
	withoutName := map[string]any{
		"tables": []any{
			map[string]any{
				"name": "users",
				"columns": []any{
					map[string]any{"type": "varchar"},
				},
			},
		},
	}
	if got := InventoryDatabaseSchema(withoutName); len(got) != 0 {
		t.Fatalf("column without name must be skipped: %+v", got)
	}
}

func TestProtectTextPromptPolicy(t *testing.T) {
	text := "Email ada@example.com, card 4111 1111 1111 1111, SSN 078-05-1120, call (415) 555-0132."
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	protected, err := ProtectText(text, DefaultPromptPolicy(), key, "conversation-42")
	if err != nil {
		t.Fatal(err)
	}
	if len(protected.Findings) != 4 {
		t.Fatalf("findings: %+v", protected.Findings)
	}
	for _, leaked := range []string{"ada@example.com", "4111", "078-05-1120", "555-0132"} {
		if strings.Contains(protected.Text, leaked) {
			t.Fatalf("leaked %q in %q", leaked, protected.Text)
		}
	}
	if !strings.Contains(protected.Text, "0132") || !strings.Contains(protected.Text, "tcpseudo:v1:") ||
		!strings.Contains(protected.Text, "card ***, SSN ***") {
		t.Fatalf("protected: %q", protected.Text)
	}
	expected, _ := Pseudonymize(key, "conversation-42:email", "ada@example.com")
	if !strings.Contains(protected.Text, expected) {
		t.Fatalf("scoped pseudonym missing: %q", protected.Text)
	}
	again, _ := ProtectText(text, DefaultPromptPolicy(), key, "conversation-42")
	if again.Text != protected.Text {
		t.Fatal("same conversation must repeat pseudonyms")
	}
	other, _ := ProtectText(text, DefaultPromptPolicy(), key, "conversation-43")
	if other.Text == protected.Text {
		t.Fatal("different conversation must differ")
	}
	if _, err := ProtectText(text, DefaultPromptPolicy(), nil, "conversation-42"); err == nil {
		t.Fatal("missing pseudonym key must fail")
	}
	leaveAll := PromptPolicy{Email: PromptLeave, CreditCard: PromptLeave, SSN: PromptLeave, Phone: PromptLeave}
	left, err := ProtectText(text, leaveAll, nil, "conversation-42")
	if err != nil || left.Text != text || len(left.Findings) != 4 {
		t.Fatalf("leave: %q %+v %v", left.Text, left.Findings, err)
	}
	clean, _ := ProtectText("nothing sensitive", DefaultPromptPolicy(), nil, "c")
	if clean.Text != "nothing sensitive" || len(clean.Findings) != 0 {
		t.Fatalf("clean: %+v", clean)
	}
}

func TestEvaluateProtection(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	emailCase := ScanCase{Text: "mail a@example.com", Expected: []PiiKind{PiiEmail}}
	phoneCase := ScanCase{Text: "call 2125550147 now", Expected: []PiiKind{PiiPhone}}

	got, err := EvaluateProtection([]ScanCase{emailCase}, DefaultPromptPolicy(), key, "conversation-42")
	if err != nil {
		t.Fatal(err)
	}
	if got != (ProtectionEvaluation{Cases: 1, Expected: 1, Missed: 0, LeftExposed: 0, Recall: 1.0}) {
		t.Fatalf("email: %+v", got)
	}

	got, err = EvaluateProtection([]ScanCase{phoneCase}, DefaultPromptPolicy(), key, "conversation-42")
	if err != nil {
		t.Fatal(err)
	}
	if got.Expected != 1 || got.Missed != 1 || got.Recall != 0 {
		t.Fatalf("unformatted phone must be missed: %+v", got)
	}

	leaveAll := PromptPolicy{Email: PromptLeave, CreditCard: PromptLeave, SSN: PromptLeave, Phone: PromptLeave}
	got, err = EvaluateProtection([]ScanCase{emailCase}, leaveAll, nil, "conversation-42")
	if err != nil {
		t.Fatal(err)
	}
	if got.Expected != 1 || got.Missed != 0 || got.LeftExposed != 1 || got.Recall != 1.0 {
		t.Fatalf("leave-all: %+v", got)
	}

	combined, err := EvaluateProtection([]ScanCase{
		emailCase,
		phoneCase,
		{Text: "Card 4111 1111 1111 1111", Expected: []PiiKind{PiiCreditCard}},
	}, DefaultPromptPolicy(), key, "conversation-42")
	if err != nil {
		t.Fatal(err)
	}
	if combined.Cases != 3 || combined.Expected != 3 || combined.Missed != 1 || combined.LeftExposed != 0 {
		t.Fatalf("combined: %+v", combined)
	}
	if diff := combined.Recall - 2.0/3.0; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("combined recall: got %v want %v", combined.Recall, 2.0/3.0)
	}

	empty, err := EvaluateProtection(nil, DefaultPromptPolicy(), key, "conversation-42")
	if err != nil {
		t.Fatal(err)
	}
	if empty != (ProtectionEvaluation{Cases: 0, Expected: 0, Missed: 0, LeftExposed: 0, Recall: 1.0}) {
		t.Fatalf("empty: %+v", empty)
	}

	if _, err := EvaluateProtection([]ScanCase{emailCase}, DefaultPromptPolicy(), nil, "conversation-42"); err == nil {
		t.Fatal("pseudonymize without key must fail")
	}
}

func TestProtectionEventsSummarizeCountsOnly(t *testing.T) {
	policy := DefaultPromptPolicy()
	kinds := []PiiKind{PiiEmail, PiiCreditCard, PiiEmail, PiiPhone}
	events := ProtectionEvents(kinds, policy)
	// Canonical kind order, one entry per present kind, counts only:
	// no values, spans, or paths are carried.
	want := []ProtectionEvent{
		{Kind: PiiEmail, Action: PromptPseudonymize, Count: 2},
		{Kind: PiiCreditCard, Action: PromptRedact, Count: 1},
		{Kind: PiiPhone, Action: PromptMask, Count: 1},
	}
	if len(events) != len(want) {
		t.Fatalf("ProtectionEvents: got %+v want %+v", events, want)
	}
	for i := range want {
		if events[i] != want[i] {
			t.Fatalf("event %d: got %+v want %+v", i, events[i], want[i])
		}
	}
	// Kinds absent from the input produce no entry; empty input is empty.
	if got := ProtectionEvents(nil, policy); len(got) != 0 {
		t.Fatalf("empty input must return empty: %+v", got)
	}
	if got := ProtectionEvents([]PiiKind{}, policy); len(got) != 0 {
		t.Fatalf("empty input must return empty: %+v", got)
	}
	// A Leave policy still reports the kind, with the leave action.
	leaveAll := PromptPolicy{Email: PromptLeave, CreditCard: PromptLeave, SSN: PromptLeave, Phone: PromptLeave}
	leave := ProtectionEvents([]PiiKind{PiiSSN}, leaveAll)
	if len(leave) != 1 || leave[0] != (ProtectionEvent{Kind: PiiSSN, Action: PromptLeave, Count: 1}) {
		t.Fatalf("leave: %+v", leave)
	}
}

func TestProtectJSONDatasetTrainingRecords(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	records := []any{
		map[string]any{"email": "a@example.com", "note": "call 212-555-0147"},
		map[string]any{"email": "a@example.com"},
	}
	out, err := ProtectJSONDataset(records, DefaultPromptPolicy(), key, "training")
	if err != nil {
		t.Fatal(err)
	}
	// The input document is never mutated.
	if records[0].(map[string]any)["email"] != "a@example.com" ||
		records[0].(map[string]any)["note"] != "call 212-555-0147" ||
		records[1].(map[string]any)["email"] != "a@example.com" {
		t.Fatalf("input mutated: %v", records)
	}
	transformed, ok := out.Document.([]any)
	if !ok || len(transformed) != 2 {
		t.Fatalf("document: %T %v", out.Document, out.Document)
	}
	firstEmail := transformed[0].(map[string]any)["email"].(string)
	secondEmail := transformed[1].(map[string]any)["email"].(string)
	if firstEmail == "a@example.com" {
		t.Fatalf("email not transformed: %q", firstEmail)
	}
	if !strings.HasPrefix(firstEmail, PseudonymPrefix) {
		t.Fatalf("email not pseudonymized: %q", firstEmail)
	}
	if firstEmail != secondEmail {
		t.Fatalf("same value must share one pseudonym: %q vs %q", firstEmail, secondEmail)
	}
	// ProtectText scopes pseudonyms "{context}:{kind}", so the shared
	// pseudonym is the "training:email" one, not the "customer.email"
	// vector asserted for Pseudonymize directly.
	if expected, _ := Pseudonymize(key, "training:email", "a@example.com"); firstEmail != expected {
		t.Fatalf("scoped pseudonym: got %q want %q", firstEmail, expected)
	}
	if got := transformed[0].(map[string]any)["note"]; got != "call ********0147" {
		t.Fatalf("note: %q", got)
	}
	wantFindings := []struct {
		path string
		kind PiiKind
	}{
		{"[0].email", PiiEmail},
		{"[0].note", PiiPhone},
		{"[1].email", PiiEmail},
	}
	if len(out.Findings) != len(wantFindings) {
		t.Fatalf("findings: %+v", out.Findings)
	}
	for i, want := range wantFindings {
		if out.Findings[i].Path != want.path || out.Findings[i].Kind != want.kind {
			t.Fatalf("finding %d: got %+v want %s/%s", i, out.Findings[i], want.path, want.kind)
		}
	}
	// Spans are relative to the string the finding came from.
	if f := out.Findings[0]; f.Start != 0 || f.End != len("a@example.com") {
		t.Fatalf("email span: %+v", f)
	}
	// Pseudonymizing without a key fails closed.
	if _, err := ProtectJSONDataset(records, DefaultPromptPolicy(), nil, "training"); err == nil {
		t.Fatal("missing pseudonym key must fail")
	}
	// A Leave policy leaves text unchanged but still reports findings,
	// mirroring ProtectText.
	leaveAll := PromptPolicy{Email: PromptLeave, CreditCard: PromptLeave, SSN: PromptLeave, Phone: PromptLeave}
	left, err := ProtectJSONDataset(records, leaveAll, nil, "training")
	if err != nil {
		t.Fatal(err)
	}
	leftDoc := left.Document.([]any)
	if leftDoc[0].(map[string]any)["email"] != "a@example.com" ||
		leftDoc[0].(map[string]any)["note"] != "call 212-555-0147" ||
		leftDoc[1].(map[string]any)["email"] != "a@example.com" {
		t.Fatalf("leave must not transform: %v", leftDoc)
	}
	if len(left.Findings) != len(wantFindings) {
		t.Fatalf("leave findings: %+v", left.Findings)
	}
	for i, want := range wantFindings {
		if left.Findings[i].Path != want.path || left.Findings[i].Kind != want.kind {
			t.Fatalf("leave finding %d: got %+v want %s/%s", i, left.Findings[i], want.path, want.kind)
		}
	}
}

func TestProtectToolCallsHandlesStructuredAndStringifiedArguments(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 7
	}
	// OpenAI-style tool call: arguments are a JSON-encoded string;
	// Anthropic-style: input is a structured object; tool output is
	// plain text. All three surfaces are protected in one pass.
	calls := []any{
		map[string]any{"name": "send_email", "arguments": `{"email": "ada@example.com", "note": "call 555-123-4567", "amount": 1.10}`},
		map[string]any{"name": "lookup", "input": map[string]any{"email": "bob@example.com"}},
		map[string]any{"name": "fetch", "output": "contact ada@example.com"},
	}
	out, err := ProtectToolCalls(calls, DefaultPromptPolicy(), key, "conv-1")
	if err != nil {
		t.Fatal(err)
	}
	// The input document is never mutated.
	if calls[0].(map[string]any)["arguments"] != `{"email": "ada@example.com", "note": "call 555-123-4567", "amount": 1.10}` ||
		calls[1].(map[string]any)["input"].(map[string]any)["email"] != "bob@example.com" ||
		calls[2].(map[string]any)["output"] != "contact ada@example.com" {
		t.Fatalf("input mutated: %v", calls)
	}
	doc, ok := out.Document.([]any)
	if !ok || len(doc) != 3 {
		t.Fatalf("document: %T %v", out.Document, out.Document)
	}
	// Structured input: email pseudonymized in place.
	structured := doc[1].(map[string]any)["input"].(map[string]any)["email"].(string)
	if !strings.HasPrefix(structured, PseudonymPrefix) {
		t.Fatalf("structured email not pseudonymized: %q", structured)
	}
	// Plain-text output protected as text.
	plain := doc[2].(map[string]any)["output"].(string)
	if !strings.HasPrefix(plain, "contact "+PseudonymPrefix) {
		t.Fatalf("plain output not protected: %q", plain)
	}
	// Stringified arguments: still valid JSON, email pseudonymized,
	// phone masked inside, and numeric literals preserved exactly
	// (no re-serialization normalization).
	rawArgs := doc[0].(map[string]any)["arguments"].(string)
	if !strings.Contains(rawArgs, "1.10") {
		t.Fatalf("raw arguments must preserve 1.10: %q", rawArgs)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		t.Fatalf("arguments must stay valid JSON: %v", err)
	}
	if email, _ := args["email"].(string); !strings.HasPrefix(email, PseudonymPrefix) {
		t.Fatalf("arguments email not pseudonymized: %q", email)
	}
	if args["note"] != "call ********4567" {
		t.Fatalf("arguments note: %q", args["note"])
	}
	// Findings cover all three surfaces; stringified findings are
	// reported at the field path with spans in the raw string.
	paths := make([]string, len(out.Findings))
	for i, f := range out.Findings {
		paths[i] = f.Path
	}
	argumentsCount := 0
	for _, path := range paths {
		if path == "[0].arguments" {
			argumentsCount++
		}
	}
	if argumentsCount != 2 {
		t.Fatalf("findings paths %v: got %d at [0].arguments, want 2 (email+phone)", paths, argumentsCount)
	}
	for _, want := range []string{"[1].input.email", "[2].output"} {
		found := false
		for _, path := range paths {
			if path == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("findings paths %v missing %q", paths, want)
		}
	}
	// A string that is JSON but not an object/array is treated as text.
	scalar := map[string]any{"arguments": "42"}
	scalarOut, err := ProtectToolCalls(scalar, DefaultPromptPolicy(), key, "conv-1")
	if err != nil {
		t.Fatal(err)
	}
	if got := scalarOut.Document.(map[string]any)["arguments"]; got != "42" {
		t.Fatalf("scalar arguments: %q", got)
	}
	if len(scalarOut.Findings) != 0 {
		t.Fatalf("scalar findings: %+v", scalarOut.Findings)
	}
}

func TestPostureAndRemediationPlan(t *testing.T) {
	doc := map[string]any{
		"amount":   42,
		"card":     "4111111111111111",
		"customer": map[string]any{"email": "ada@example.com"},
		"name":     "Ada",
		"note":     "call (415) 555-0132",
		"token":    "tctok:v1:3:dGVzdA:c2VhbGVk",
		"wrapped":  "tcsdk:v1:3:dGVzdA:c2VhbGVk",
	}
	report := PostureJSON(doc)
	if report.StringFields != 6 || report.ProtectedFields != 2 {
		t.Fatalf("report: %+v", report)
	}
	if diff := report.ProtectedRatio() - 2.0/6.0; diff > 1e-9 || diff < -1e-9 {
		t.Fatalf("ratio: %v", report.ProtectedRatio())
	}
	wantPaths := []struct {
		path string
		kind PiiKind
	}{
		{"card", PiiCreditCard},
		{"customer.email", PiiEmail},
		{"note", PiiPhone},
	}
	if len(report.UnprotectedPII) != len(wantPaths) {
		t.Fatalf("unprotected: %+v", report.UnprotectedPII)
	}
	for i, want := range wantPaths {
		if report.UnprotectedPII[i].Path != want.path || report.UnprotectedPII[i].Kind != want.kind {
			t.Fatalf("unprotected %d: %+v", i, report.UnprotectedPII[i])
		}
	}
	plan := RemediationPlan(doc)
	wantPlan := []RemediationAction{
		{Path: "card", Kind: PiiCreditCard, Action: "tokenize", Reversible: true},
		{Path: "customer.email", Kind: PiiEmail, Action: "pseudonymize", Reversible: false},
		{Path: "note", Kind: PiiPhone, Action: "mask", Reversible: false},
	}
	if len(plan) != len(wantPlan) {
		t.Fatalf("plan: %+v", plan)
	}
	for i, want := range wantPlan {
		if plan[i] != want {
			t.Fatalf("plan %d: got %+v want %+v", i, plan[i], want)
		}
	}
	empty := PostureJSON(map[string]any{"amount": 42})
	if empty.StringFields != 0 || empty.ProtectedRatio() != 1 || len(RemediationPlan(map[string]any{"amount": 42})) != 0 {
		t.Fatalf("empty: %+v", empty)
	}
}

func TestDataLineageCombinesContentAndNameEvidence(t *testing.T) {
	doc := map[string]any{
		"user": map[string]any{
			"email_address": "a@example.com",
			"contact_email": "not-an-email",
			"backup_email":  "tctok:v1:x",
			"token":         "tcpseudo:v1:abc",
			"id":            7,
		},
	}
	got := DataLineage(doc)
	want := []LineageEntry{
		{Path: "user.contact_email", Kind: PiiEmail, Basis: "name", Action: "pseudonymize", Reversible: false},
		{Path: "user.email_address", Kind: PiiEmail, Basis: "content", Action: "pseudonymize", Reversible: false},
	}
	if len(got) != len(want) {
		t.Fatalf("DataLineage: got %+v want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("entry %d: got %+v want %+v", i, got[i], want[i])
		}
	}
	if got := DataLineage(map[string]any{}); len(got) != 0 {
		t.Fatalf("empty doc must return empty: %+v", got)
	}
	if got := DataLineage(nil); len(got) != 0 {
		t.Fatalf("nil doc must return empty: %+v", got)
	}
}

func TestBlindIndexSharedVectorAndScoping(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 3
	}
	index, err := BlindIndex(key, "tenant-a:customer.email", "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if index != "tcidx:v1:hb-ptRcgyMTQCEbYnIQA061P83XXqEyDBsK-JqSfr34" {
		t.Fatalf("vector mismatch: %s", index)
	}
	again, _ := BlindIndex(key, "tenant-a:customer.email", "a@example.com")
	if again != index {
		t.Fatal("blind index must be deterministic within scope")
	}
	for _, other := range []struct {
		key     []byte
		context string
		value   string
	}{
		{key, "tenant-b:customer.email", "a@example.com"},
		{key, "tenant-a:customer.email", "b@example.com"},
	} {
		got, err := BlindIndex(other.key, other.context, other.value)
		if err != nil || got == index {
			t.Fatalf("scope separation failed: %q %v", got, err)
		}
	}
	otherKey := make([]byte, 32)
	for i := range otherKey {
		otherKey[i] = 4
	}
	if got, _ := BlindIndex(otherKey, "tenant-a:customer.email", "a@example.com"); got == index {
		t.Fatal("different key must produce a different index")
	}
	if pseudo, _ := Pseudonymize(key, "tenant-a:customer.email", "a@example.com"); pseudo == index {
		t.Fatal("blind index must be domain-separated from pseudonyms")
	}
	if _, err := BlindIndex(make([]byte, 31), "tenant-a:customer.email", "a@example.com"); err == nil {
		t.Fatal("short key must fail")
	}
	if _, err := BlindIndex(key, "  ", "a@example.com"); err == nil {
		t.Fatal("empty context must fail")
	}
}

func TestSyntheticDataEnvironmentPolicy(t *testing.T) {
	want := map[string]string{
		"name":  "Edsger Hopper",
		"email": "user255764@example.invalid",
		"card":  "4111110258547681",
		"token": "851f977347ed6db7aa47e31c02e78edc",
	}
	for _, env := range []string{"dev", "test", "staging", "qa-eu", "nonprod"} {
		g, err := NewSyntheticDataForEnvironment(42, env)
		if err != nil {
			t.Fatalf("env %q: %v", env, err)
		}
		got := g.Record()
		for k, v := range want {
			if got[k] != v {
				t.Fatalf("env %q %s: got %q want %q", env, k, got[k], v)
			}
		}
	}
	for _, env := range []string{"", "   ", "prod", "Production", "prod-eu-1", "live", "prd", "env.production", "PROD"} {
		if _, err := NewSyntheticDataForEnvironment(42, env); err == nil {
			t.Fatalf("env %q must fail", env)
		}
	}
}

func TestJSONSchemaSubsetV2Keywords(t *testing.T) {
	schema := map[string]any{
		"type": "object", "required": []any{"customer", "tags"},
		"minProperties": 2, "maxProperties": 3, "additionalProperties": false,
		"properties": map[string]any{
			"customer": map[string]any{
				"type": "object", "required": []any{"email", "plan"}, "additionalProperties": false,
				"properties": map[string]any{
					"email": map[string]any{"type": "string", "minLength": 3, "maxLength": 30},
					"plan":  map[string]any{"enum": []any{"free", "pro"}},
					"age":   map[string]any{"type": "integer", "minimum": 18, "maximum": 130},
					"score": map[string]any{"type": "number", "exclusiveMinimum": 0, "exclusiveMaximum": 100},
				},
			},
			"tags":   map[string]any{"type": "array", "minItems": 1, "maxItems": 3, "items": map[string]any{"type": "string", "minLength": 2}},
			"amount": map[string]any{"const": 42},
		},
	}
	valid := func() map[string]any {
		return map[string]any{
			"customer": map[string]any{"email": "a@example.com", "plan": "pro", "age": 33, "score": 50.5},
			"tags":     []any{"ok"},
			"amount":   42,
		}
	}
	if err := ValidateJSONSchema(valid(), schema, "$"); err != nil {
		t.Fatal(err)
	}
	customer := func(doc map[string]any) map[string]any { return doc["customer"].(map[string]any) }
	violations := []map[string]any{}
	mutate := func(fn func(map[string]any)) {
		doc := valid()
		fn(doc)
		violations = append(violations, doc)
	}
	mutate(func(d map[string]any) { customer(d)["email"] = "ab" })
	mutate(func(d map[string]any) { customer(d)["plan"] = "enterprise" })
	mutate(func(d map[string]any) { customer(d)["age"] = 17 })
	mutate(func(d map[string]any) { customer(d)["age"] = 131 })
	mutate(func(d map[string]any) { customer(d)["score"] = 0 })
	mutate(func(d map[string]any) { customer(d)["score"] = 100 })
	mutate(func(d map[string]any) { customer(d)["extra"] = 1 })
	mutate(func(d map[string]any) { d["tags"] = []any{} })
	mutate(func(d map[string]any) { d["tags"] = []any{"a"} })
	mutate(func(d map[string]any) { d["amount"] = 41 })
	mutate(func(d map[string]any) { d["extra"] = 1 })
	for i, bad := range violations {
		if err := ValidateJSONSchema(bad, schema, "$"); err == nil {
			t.Fatalf("violation %d must fail: %v", i, bad)
		}
	}
	for _, badSchema := range []map[string]any{
		{"minLength": -1},
		{"minimum": "0"},
		{"enum": []any{}},
		{"exclusiveMinimum": true},
		{"items": []any{map[string]any{"type": "string"}}},
		{"additionalProperties": "no"},
	} {
		if err := ValidateJSONSchema(valid(), badSchema, "$"); err == nil {
			t.Fatalf("malformed schema must fail closed: %v", badSchema)
		}
	}
}

func TestJSONSchemaPatternEngineDivergence(t *testing.T) {
	// Shared conformance fixtures stay within the common RE2
	// subset. Engine-divergent constructs (backreferences,
	// look-around) are schema errors here, fail-closed; the
	// TypeScript/Python engines accept some of them, pinned in
	// their own suites so the divergence is explicit.
	for _, divergent := range []string{`^(a)\1$`, `^(?=a)a$`} {
		schema := map[string]any{"pattern": divergent}
		if err := ValidateJSONSchema("aa", schema, "$"); err == nil {
			t.Fatalf("engine-divergent pattern must be a schema error: %s", divergent)
		}
	}
	portable := map[string]any{"pattern": "[a-z]+-[0-9]+"}
	if err := ValidateJSONSchema("x abc-123 y", portable, "$"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateJSONSchema(42, portable, "$"); err != nil {
		t.Fatal(err)
	}
}

func TestJSONSchemaCombinatorsAndRefs(t *testing.T) {
	// allOf: pass and fail.
	allOf := map[string]any{"allOf": []any{
		map[string]any{"type": "string", "minLength": 2},
		map[string]any{"maxLength": 4},
	}}
	if err := ValidateJSONSchema("abc", allOf, "$"); err != nil {
		t.Fatalf("allOf pass: %v", err)
	}
	for _, v := range []any{"a", "abcde", 42} {
		if err := ValidateJSONSchema(v, allOf, "$"); err == nil {
			t.Fatalf("allOf value %v must fail", v)
		}
	}
	// anyOf: pass and fail.
	anyOf := map[string]any{"anyOf": []any{
		map[string]any{"type": "string"},
		map[string]any{"type": "integer"},
	}}
	for _, v := range []any{"x", 42} {
		if err := ValidateJSONSchema(v, anyOf, "$"); err != nil {
			t.Fatalf("anyOf pass %v: %v", v, err)
		}
	}
	if err := ValidateJSONSchema(true, anyOf, "$"); err == nil {
		t.Fatal("anyOf value true must fail")
	}
	// oneOf: exactly one; fail on 0 and on 2 matches.
	oneOf := map[string]any{"oneOf": []any{
		map[string]any{"type": "number", "minimum": 0},
		map[string]any{"type": "number", "maximum": 10},
	}}
	if err := ValidateJSONSchema(15, oneOf, "$"); err != nil {
		t.Fatalf("oneOf exactly-one pass: %v", err)
	}
	if err := ValidateJSONSchema(-5, oneOf, "$"); err != nil {
		t.Fatalf("oneOf exactly-one (second branch) pass: %v", err)
	}
	if err := ValidateJSONSchema(5, oneOf, "$"); err == nil {
		t.Fatal("oneOf value 5 matches 2 branches and must fail")
	}
	if err := ValidateJSONSchema("x", oneOf, "$"); err == nil {
		t.Fatal("oneOf value \"x\" matches 0 branches and must fail")
	}
	// not: pass and fail.
	notSchema := map[string]any{"not": map[string]any{"type": "string"}}
	if err := ValidateJSONSchema(42, notSchema, "$"); err != nil {
		t.Fatalf("not pass: %v", err)
	}
	if err := ValidateJSONSchema("x", notSchema, "$"); err == nil {
		t.Fatal("not value \"x\" must fail")
	}
	// $ref to a definitions target: pass and fail.
	refSchema := map[string]any{
		"definitions": map[string]any{
			"positive": map[string]any{"type": "integer", "minimum": 1},
		},
		"type": "object",
		"properties": map[string]any{
			"count": map[string]any{"$ref": "#/definitions/positive"},
		},
	}
	if err := ValidateJSONSchema(map[string]any{"count": 5}, refSchema, "$"); err != nil {
		t.Fatalf("$ref pass: %v", err)
	}
	for _, bad := range []map[string]any{{"count": 0}, {"count": "x"}} {
		if err := ValidateJSONSchema(bad, refSchema, "$"); err == nil {
			t.Fatalf("$ref value %v must fail", bad)
		}
	}
	// Recursive $ref "#" through a nested property (tree node).
	treeSchema := map[string]any{
		"type":     "object",
		"required": []any{"value"},
		"properties": map[string]any{
			"value": map[string]any{"type": "string"},
			"left":  map[string]any{"$ref": "#"},
			"right": map[string]any{"$ref": "#"},
		},
	}
	tree := map[string]any{
		"value": "root",
		"left":  map[string]any{"value": "l", "left": map[string]any{"value": "ll"}},
		"right": map[string]any{"value": "r"},
	}
	if err := ValidateJSONSchema(tree, treeSchema, "$"); err != nil {
		t.Fatalf("recursive $ref pass: %v", err)
	}
	badTree := map[string]any{"value": "root", "left": map[string]any{"value": 42}}
	if err := ValidateJSONSchema(badTree, treeSchema, "$"); err == nil {
		t.Fatal("recursive $ref nested bad value must fail")
	}
	// External and otherwise non-local $refs are rejected.
	for _, badRef := range []any{"https://example.com/schema.json", "other.json#/x", "definitions/positive", 42} {
		schema := map[string]any{"$ref": badRef}
		if err := ValidateJSONSchema(42, schema, "$"); err == nil {
			t.Fatalf("non-local $ref %v must fail", badRef)
		}
	}
	// Missing pointer target is rejected.
	missing := map[string]any{
		"definitions": map[string]any{"present": map[string]any{"type": "string"}},
		"$ref":        "#/definitions/missing",
	}
	if err := ValidateJSONSchema("x", missing, "$"); err == nil {
		t.Fatal("missing $ref pointer must fail")
	}
	// Self-cycle as the whole root schema must error, not hang.
	if err := ValidateJSONSchema(42, map[string]any{"$ref": "#"}, "$"); err == nil {
		t.Fatal("self-referential $ref cycle must fail")
	}
	// Malformed allOf forms are rejected regardless of value.
	for _, badSchema := range []map[string]any{
		{"allOf": []any{}},
		{"allOf": "nope"},
		{"allOf": []any{map[string]any{"type": "string"}, "nope"}},
		{"anyOf": []any{}},
		{"oneOf": []any{42}},
		{"not": "nope"},
		{"not": []any{map[string]any{"type": "string"}}},
	} {
		if err := ValidateJSONSchema(42, badSchema, "$"); err == nil {
			t.Fatalf("malformed schema must fail closed: %v", badSchema)
		}
	}
}

func TestTokenizeDetokenizeRoundTrip(t *testing.T) {
	if got, err := envelopeToToken("tcsdk:v1:1:dGVzdA:c2VhbGVk"); err != nil || got != "tctok:v1:1:dGVzdA:c2VhbGVk" {
		t.Fatalf("conversion: %q %v", got, err)
	}
	if _, err := envelopeToToken("tctok:v1:x"); err == nil {
		t.Fatal("foreign envelope must fail")
	}
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = 7
	}
	c.cachePut(cacheID("ns", "k", []byte("ctx")), cachedDEK{plaintext: dek, wrapped: "tc:v1:fake", version: 3, expiresAt: time.Now().Add(time.Minute)})
	token, err := c.Tokenize("ns", "k", "4111111111111111", []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, TokenPrefix+"3:") {
		t.Fatalf("bad token: %s", token)
	}
	other, err := c.Tokenize("ns", "k", "4111111111111111", []byte("ctx"))
	if err != nil || other == token {
		t.Fatalf("repeated tokenization must be distinct: %q %q %v", token, other, err)
	}
	back, err := c.Detokenize("ns", "k", token, []byte("ctx"))
	if err != nil || back != "4111111111111111" {
		t.Fatalf("detokenize: %q %v", back, err)
	}
	if _, err := c.Detokenize("ns", "k", token, []byte("wrong")); err == nil {
		t.Fatal("wrong aad must fail")
	}
	out, err := c.Transform("ns", "k", []byte("4111111111111111"), []byte("ctx"), TransformMethod{Kind: TransformTokenize}, nil)
	if err != nil || !out.Reversible() || !strings.HasPrefix(out.Value, TokenPrefix) {
		t.Fatalf("transform tokenize: %+v %v", out, err)
	}
	if !(TransformMethod{Kind: TransformTokenize}).Reversible() {
		t.Fatal("tokenize method must be reversible")
	}
}

func TestParseTokenAndExpiringRoundTrip(t *testing.T) {
	info, err := ParseToken("tctok:v1:1:dGVzdA:c2VhbGVk")
	if err != nil || info != (TokenInfo{KeyVersion: 1, Expiring: false}) {
		t.Fatalf("parse: %+v %v", info, err)
	}
	info, err = ParseToken("tctokexp:v1:7:dGVzdA:c2VhbGVk")
	if err != nil || info != (TokenInfo{KeyVersion: 7, Expiring: true}) {
		t.Fatalf("parse expiring: %+v %v", info, err)
	}
	for _, bad := range []string{
		"tcsdk:v1:1:dGVzdA:c2VhbGVk", "tctok:v1:only-one", "tctok:v1:x:dGVzdA:c2VhbGVk",
		"tctok:v1:1::c2VhbGVk", "tctok:v1:1:dGVzdA:not base64!!",
	} {
		if _, err := ParseToken(bad); err == nil {
			t.Fatalf("must reject %q", bad)
		}
	}
	payload := expiryPayload(2000000000, "line1\nline2")
	if got, err := checkExpiryPayload(payload, 1999999999); err != nil || got != "line1\nline2" {
		t.Fatalf("expiry payload: %q %v", got, err)
	}
	if _, err := checkExpiryPayload(payload, 2000000001); err == nil {
		t.Fatal("expired payload must fail")
	}

	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = 7
	}
	c.cachePut(cacheID("ns", "k", []byte("ctx")), cachedDEK{plaintext: dek, wrapped: "tc:v1:fake", version: 3, expiresAt: time.Now().Add(time.Minute)})
	token, err := c.TokenizeWithExpiry("ns", "k", "4111111111111111", []byte("ctx"), 4102444800)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, ExpiringTokenPrefix) {
		t.Fatalf("bad expiring token: %s", token)
	}
	if info, err := ParseToken(token); err != nil || info.KeyVersion != 3 || !info.Expiring {
		t.Fatalf("parse created token: %+v %v", info, err)
	}
	back, err := c.Detokenize("ns", "k", token, []byte("ctx"))
	if err != nil || back != "4111111111111111" {
		t.Fatalf("detokenize: %q %v", back, err)
	}
	expired, err := c.TokenizeWithExpiry("ns", "k", "4111111111111111", []byte("ctx"), 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Detokenize("ns", "k", expired, []byte("ctx")); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired must fail: %v", err)
	}
}

func TestInspectTokenExpiryAware(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	dek := make([]byte, 32)
	for i := range dek {
		dek[i] = 7
	}
	c.cachePut(cacheID("ns", "k", []byte("ctx")), cachedDEK{plaintext: dek, wrapped: "tc:v1:fake", version: 3, expiresAt: time.Now().Add(time.Minute)})

	future, err := c.TokenizeWithExpiry("ns", "k", "4111111111111111", []byte("ctx"), 4102444800)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.InspectToken("ns", "k", future, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyVersion != 3 || !got.Expiring || got.Expired || got.ExpiresAtUnix == nil || *got.ExpiresAtUnix != 4102444800 {
		t.Fatalf("future inspection: %+v", got)
	}

	expired, err := c.TokenizeWithExpiry("ns", "k", "4111111111111111", []byte("ctx"), 1)
	if err != nil {
		t.Fatal(err)
	}
	got, err = c.InspectToken("ns", "k", expired, []byte("ctx"))
	if err != nil {
		t.Fatalf("InspectToken must not error on expired tokens: %v", err)
	}
	if got.KeyVersion != 3 || !got.Expiring || !got.Expired || got.ExpiresAtUnix == nil || *got.ExpiresAtUnix != 1 {
		t.Fatalf("expired inspection: %+v", got)
	}
	if _, err := c.Detokenize("ns", "k", expired, []byte("ctx")); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("Detokenize must reject expired tokens: %v", err)
	}

	plain, err := c.Tokenize("ns", "k", "4111111111111111", []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	got, err = c.InspectToken("ns", "k", plain, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyVersion != 3 || got.Expiring || got.Expired || got.ExpiresAtUnix != nil {
		t.Fatalf("plain inspection: %+v", got)
	}
	// Plain tokens are not decrypted, so a wrong AAD does not fail.
	if got, err := c.InspectToken("ns", "k", plain, []byte("wrong")); err != nil || got.Expiring || got.ExpiresAtUnix != nil {
		t.Fatalf("plain inspection must not decrypt: %+v %v", got, err)
	}
	// An expiring-prefixed token whose payload has no exp: header is malformed.
	plainEnvelope, err := tokenToEnvelope(plain)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := envelopeToExpiringToken(plainEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.InspectToken("ns", "k", forged, []byte("ctx")); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("malformed expiry header must fail: %v", err)
	}
	if _, err := c.InspectToken("ns", "k", "tcsdk:v1:1:dGVzdA:c2VhbGVk", []byte("ctx")); err == nil {
		t.Fatal("foreign token must fail inspection")
	}

	// Batch: both kinds, in order, expired reported not rejected.
	batch, err := c.InspectTokens("ns", "k", []string{future, plain, expired}, []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if len(batch) != 3 {
		t.Fatalf("batch: %+v", batch)
	}
	if !batch[0].Expiring || batch[0].Expired || batch[0].ExpiresAtUnix == nil || *batch[0].ExpiresAtUnix != 4102444800 {
		t.Fatalf("batch[0]: %+v", batch[0])
	}
	if batch[1].Expiring || batch[1].Expired || batch[1].ExpiresAtUnix != nil {
		t.Fatalf("batch[1]: %+v", batch[1])
	}
	if !batch[2].Expiring || !batch[2].Expired || batch[2].ExpiresAtUnix == nil || *batch[2].ExpiresAtUnix != 1 {
		t.Fatalf("batch[2]: %+v", batch[2])
	}
	if _, err := c.InspectTokens("ns", "k", []string{future, "tctok:v1:only-one"}, []byte("ctx")); err == nil {
		t.Fatal("first batch error must abort")
	}
}

func TestDetokenizeRejectsForeignWithoutNetwork(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	if _, err := c.Detokenize("ns", "k", "tcsdk:v1:1:dGVzdA:c2VhbGVk", nil); err == nil || !strings.Contains(err.Error(), "tctok:v1") {
		t.Fatalf("got %v", err)
	}
}

func TestCacheExpiryAndEviction(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1", DEKCacheMaxItems: 1})
	c.cachePut("a", cachedDEK{plaintext: make([]byte, 32), wrapped: "w-a", expiresAt: time.Now().Add(time.Minute)})
	if _, ok := c.cacheGet("a"); !ok {
		t.Fatal("expected hit")
	}
	c.cachePut("b", cachedDEK{plaintext: make([]byte, 32), wrapped: "w-b", expiresAt: time.Now().Add(time.Minute)})
	if _, ok := c.cacheGet("a"); ok {
		t.Fatal("oldest must be evicted")
	}
	c.cachePut("c", cachedDEK{plaintext: make([]byte, 32), wrapped: "w-c", expiresAt: time.Now()})
	if _, ok := c.cacheGet("c"); ok {
		t.Fatal("expired must miss")
	}
}

func TestDecryptLocalRejectsForeign(t *testing.T) {
	c := New(Config{BaseURL: "http://127.0.0.1:1"})
	if _, err := c.DecryptLocal("ns", "k", "tc:v1:nope", nil); err == nil || !strings.Contains(err.Error(), "tcsdk:v1") {
		t.Fatalf("got %v", err)
	}
	if _, err := c.DecryptLocal("ns", "k", "tcsdk:v1:only-one", nil); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("got %v", err)
	}
}

func TestReviewScanFindings(t *testing.T) {
	findings := []PiiFieldFinding{
		{Path: "customer.email", Kind: PiiEmail, Start: 0, End: 15, Confidence: 0.9},
		{Path: "customer.card_number", Kind: PiiCreditCard, Start: 0, End: 16, Confidence: 0.9},
		{Path: "customer.phone", Kind: PiiPhone, Start: 0, End: 10, Confidence: 0.8},
	}
	decisions := []ReviewDecision{ReviewConfirm, ReviewReject, ReviewPending}
	review, err := ReviewScanFindings(findings, decisions)
	if err != nil {
		t.Fatal(err)
	}
	if len(review.Confirmed) != 1 || review.Confirmed[0] != findings[0] {
		t.Fatalf("confirmed: %+v", review.Confirmed)
	}
	if review.Rejected != 1 || review.Pending != 1 {
		t.Fatalf("counts: %+v", review)
	}
	// Inputs must not be mutated.
	if findings[0].Path != "customer.email" || decisions[0] != ReviewConfirm {
		t.Fatalf("inputs mutated: %+v %+v", findings, decisions)
	}

	if _, err := ReviewScanFindings(findings, decisions[:2]); err == nil {
		t.Fatal("length mismatch must fail")
	}
	if _, err := ReviewScanFindings(findings, []ReviewDecision{ReviewConfirm, ReviewDecision(99), ReviewPending}); err == nil {
		t.Fatal("invalid decision must fail")
	}

	empty, err := ReviewScanFindings(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(empty.Confirmed) != 0 || empty.Rejected != 0 || empty.Pending != 0 {
		t.Fatalf("empty: %+v", empty)
	}
}

// TestConformanceFixtures asserts every section of the cross-SDK
// conformance vectors in sdks/conformance/fixtures.json (INT-001)
// against the Go SDK.
func TestConformanceFixtures(t *testing.T) {
	type pseudonymCase struct {
		Context  string `json:"context"`
		Value    string `json:"value"`
		Expected string `json:"expected"`
	}
	type maskCase struct {
		Value    string `json:"value"`
		Visible  int    `json:"visible"`
		Expected string `json:"expected"`
	}
	type scanCase struct {
		Text  string   `json:"text"`
		Kinds []string `json:"kinds"`
	}
	type scanKindsCase struct {
		Text          *string  `json:"text"`
		Document      any      `json:"document"`
		Kinds         []string `json:"kinds"`
		ExpectedKinds []string `json:"expected_kinds"`
		ExpectedPaths []string `json:"expected_paths"`
	}
	type classifyCase struct {
		Name string  `json:"name"`
		Kind *string `json:"kind"`
	}
	type schemaCase struct {
		Value  any  `json:"value"`
		Schema any  `json:"schema"`
		Valid  bool `json:"valid"`
	}
	type tokenCase struct {
		Token      string `json:"token"`
		KeyVersion uint32 `json:"key_version"`
		Expiring   bool   `json:"expiring"`
	}
	type protectionEvent struct {
		Kind   string `json:"kind"`
		Action string `json:"action"`
		Count  int    `json:"count"`
	}
	type protectionEventsCase struct {
		Kinds    []string          `json:"kinds"`
		Expected []protectionEvent `json:"expected"`
	}
	type protectToolCallsCase struct {
		Context       string   `json:"context"`
		Document      any      `json:"document"`
		ExpectedPaths []string `json:"expected_paths"`
	}
	type localEnvelopeCase struct {
		DEKHex    string `json:"dek_hex"`
		Namespace string `json:"namespace"`
		Key       string `json:"key"`
		AAD       string `json:"aad"`
		Envelope  string `json:"envelope"`
		Plaintext string `json:"plaintext"`
	}
	var fixtures struct {
		KeyHex          string          `json:"key_hex"`
		Pseudonymize    []pseudonymCase `json:"pseudonymize"`
		BlindIndex      []pseudonymCase `json:"blind_index"`
		MaskLast        []maskCase      `json:"mask_last"`
		SyntheticRecord struct {
			Seed     uint64            `json:"seed"`
			Expected map[string]string `json:"expected"`
		} `json:"synthetic_record"`
		ScanText          []scanCase           `json:"scan_text"`
		ScanKinds         []scanKindsCase      `json:"scan_kinds"`
		ClassifyFieldName []classifyCase       `json:"classify_field_name"`
		ValidateSchema    []schemaCase         `json:"validate_schema"`
		ParseToken        []tokenCase          `json:"parse_token"`
		ParseTokenInvalid []string             `json:"parse_token_invalid"`
		LocalEnvelope     localEnvelopeCase    `json:"local_envelope"`
		ProtectionEvents  protectionEventsCase `json:"protection_events"`
		ProtectToolCalls  protectToolCallsCase `json:"protect_tool_calls"`
		EvaluateScan      struct {
			Cases    []scanCase `json:"cases"`
			Expected struct {
				Cases          int     `json:"cases"`
				TruePositives  int     `json:"true_positives"`
				FalsePositives int     `json:"false_positives"`
				FalseNegatives int     `json:"false_negatives"`
				Precision      float64 `json:"precision"`
				Recall         float64 `json:"recall"`
			} `json:"expected"`
		} `json:"evaluate_scan"`
		ProtectionAdversarial struct {
			Context string `json:"context"`
			Cases   []struct {
				Name     string   `json:"name"`
				Category string   `json:"category"`
				Text     string   `json:"text"`
				Kinds    []string `json:"kinds"`
			} `json:"cases"`
		} `json:"protection_adversarial"`
	}

	// Resolve fixtures relative to this source file (sdks/go/) so the
	// test passes regardless of the working directory: the file lives
	// at sdks/conformance/fixtures.json, i.e. ../conformance from here.
	// Also try ../../conformance (the path relative to the repo root
	// layout used by the other SDKs) and cwd-relative fallbacks.
	_, thisFile, _, _ := runtime.Caller(0)
	srcDir := filepath.Dir(thisFile)
	candidates := []string{
		filepath.Join(srcDir, "..", "conformance", "fixtures.json"),
		filepath.Join(srcDir, "..", "..", "conformance", "fixtures.json"),
		filepath.Join("..", "conformance", "fixtures.json"),
		filepath.Join("..", "..", "conformance", "fixtures.json"),
	}
	var raw []byte
	var readErr error
	for _, candidate := range candidates {
		raw, readErr = os.ReadFile(candidate)
		if readErr == nil {
			break
		}
	}
	if readErr != nil {
		t.Fatalf("load conformance fixtures: %v", readErr)
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil {
		t.Fatalf("parse conformance fixtures: %v", err)
	}

	key, err := hex.DecodeString(fixtures.KeyHex)
	if err != nil {
		t.Fatalf("decode key_hex: %v", err)
	}
	if len(key) != 32 {
		t.Fatalf("key_hex: got %d bytes, want 32", len(key))
	}

	t.Run("pseudonymize", func(t *testing.T) {
		for _, c := range fixtures.Pseudonymize {
			got, err := Pseudonymize(key, c.Context, c.Value)
			if err != nil {
				t.Fatalf("Pseudonymize(%q, %q): %v", c.Context, c.Value, err)
			}
			if got != c.Expected {
				t.Errorf("Pseudonymize(%q, %q): got %q, want %q", c.Context, c.Value, got, c.Expected)
			}
		}
	})

	t.Run("blind_index", func(t *testing.T) {
		for _, c := range fixtures.BlindIndex {
			got, err := BlindIndex(key, c.Context, c.Value)
			if err != nil {
				t.Fatalf("BlindIndex(%q, %q): %v", c.Context, c.Value, err)
			}
			if got != c.Expected {
				t.Errorf("BlindIndex(%q, %q): got %q, want %q", c.Context, c.Value, got, c.Expected)
			}
		}
	})

	t.Run("mask_last", func(t *testing.T) {
		for _, c := range fixtures.MaskLast {
			if got := MaskLast(c.Value, c.Visible); got != c.Expected {
				t.Errorf("MaskLast(%q, %d): got %q, want %q", c.Value, c.Visible, got, c.Expected)
			}
		}
	})

	t.Run("synthetic_record", func(t *testing.T) {
		got := NewSyntheticData(fixtures.SyntheticRecord.Seed).Record()
		if !reflect.DeepEqual(got, fixtures.SyntheticRecord.Expected) {
			t.Errorf("SyntheticData(%d).Record(): got %v, want %v", fixtures.SyntheticRecord.Seed, got, fixtures.SyntheticRecord.Expected)
		}
	})

	t.Run("scan_text", func(t *testing.T) {
		for _, c := range fixtures.ScanText {
			findings := ScanText(c.Text)
			got := make([]string, len(findings))
			for i, f := range findings {
				got[i] = string(f.Kind)
			}
			want := c.Kinds
			if want == nil {
				want = []string{}
			}
			if got == nil {
				got = []string{}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("ScanText(%q): got kinds %v, want %v", c.Text, got, want)
			}
		}
	})

	t.Run("scan_kinds", func(t *testing.T) {
		for _, c := range fixtures.ScanKinds {
			kinds := make([]PiiKind, len(c.Kinds))
			for i, k := range c.Kinds {
				kinds[i] = PiiKind(k)
			}
			if c.Document != nil {
				findings := ScanJSONKinds(c.Document, kinds)
				got := make([]string, len(findings))
				for i, f := range findings {
					got[i] = f.Path
				}
				want := c.ExpectedPaths
				if want == nil {
					want = []string{}
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("ScanJSONKinds(%v, %v): got paths %v, want %v", c.Document, c.Kinds, got, want)
				}
				continue
			}
			if c.Text == nil {
				t.Errorf("scan_kinds case has neither text nor document: %+v", c)
				continue
			}
			findings := ScanTextKinds(*c.Text, kinds)
			got := make([]string, len(findings))
			for i, f := range findings {
				got[i] = string(f.Kind)
			}
			want := c.ExpectedKinds
			if want == nil {
				want = []string{}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("ScanTextKinds(%q, %v): got kinds %v, want %v", *c.Text, c.Kinds, got, want)
			}
		}
	})

	t.Run("classify_field_name", func(t *testing.T) {
		for _, c := range fixtures.ClassifyFieldName {
			kind, ok := ClassifyFieldName(c.Name)
			if c.Kind == nil {
				if ok {
					t.Errorf("ClassifyFieldName(%q): got (%q, true), want not ok", c.Name, kind)
				}
				continue
			}
			if !ok {
				t.Errorf("ClassifyFieldName(%q): got not ok, want %q", c.Name, *c.Kind)
			} else if string(kind) != *c.Kind {
				t.Errorf("ClassifyFieldName(%q): got %q, want %q", c.Name, kind, *c.Kind)
			}
		}
	})

	t.Run("validate_schema", func(t *testing.T) {
		for _, c := range fixtures.ValidateSchema {
			err := ValidateJSONSchema(c.Value, c.Schema, "$")
			if c.Valid && err != nil {
				t.Errorf("ValidateJSONSchema(%v): got error %v, want valid", c.Value, err)
			}
			if !c.Valid && err == nil {
				t.Errorf("ValidateJSONSchema(%v): got valid, want error", c.Value)
			}
		}
	})

	t.Run("parse_token", func(t *testing.T) {
		for _, c := range fixtures.ParseToken {
			info, err := ParseToken(c.Token)
			if err != nil {
				t.Fatalf("ParseToken(%q): %v", c.Token, err)
			}
			if info.KeyVersion != c.KeyVersion || info.Expiring != c.Expiring {
				t.Errorf("ParseToken(%q): got %+v, want key_version=%d expiring=%v", c.Token, info, c.KeyVersion, c.Expiring)
			}
		}
	})

	t.Run("parse_token_invalid", func(t *testing.T) {
		for _, token := range fixtures.ParseTokenInvalid {
			if _, err := ParseToken(token); err == nil {
				t.Errorf("ParseToken(%q): got no error, want error", token)
			}
		}
	})

	t.Run("protect_tool_calls", func(t *testing.T) {
		tc := fixtures.ProtectToolCalls
		if tc.Document == nil || len(tc.ExpectedPaths) == 0 {
			t.Fatalf("protect_tool_calls fixture missing: %+v", tc)
		}
		protected, err := ProtectToolCalls(tc.Document, DefaultPromptPolicy(), key, tc.Context)
		if err != nil {
			t.Fatalf("ProtectToolCalls: %v", err)
		}
		gotPaths := make([]string, len(protected.Findings))
		for i, f := range protected.Findings {
			gotPaths[i] = f.Path
		}
		if !reflect.DeepEqual(gotPaths, tc.ExpectedPaths) {
			t.Errorf("ProtectToolCalls paths: got %v, want %v", gotPaths, tc.ExpectedPaths)
		}
		// The stringified arguments remain valid JSON with the email
		// pseudonymized to the shared-vector value for this context
		// and the zip left unchanged.
		doc, ok := protected.Document.([]any)
		if !ok || len(doc) == 0 {
			t.Fatalf("ProtectToolCalls document: %T %v", protected.Document, protected.Document)
		}
		arguments, _ := doc[0].(map[string]any)["arguments"].(string)
		var args map[string]any
		if err := json.Unmarshal([]byte(arguments), &args); err != nil {
			t.Fatalf("re-parse arguments %q: %v", arguments, err)
		}
		expectedEmail, err := Pseudonymize(key, "conv-1:email", "ada@example.com")
		if err != nil {
			t.Fatalf("Pseudonymize(conv-1:email): %v", err)
		}
		if args["email"] != expectedEmail {
			t.Errorf("arguments email: got %q, want %q", args["email"], expectedEmail)
		}
		if args["zip"] != "12345" {
			t.Errorf("arguments zip: got %q, want %q", args["zip"], "12345")
		}
	})

	t.Run("protection_events", func(t *testing.T) {
		c := fixtures.ProtectionEvents
		kinds := make([]PiiKind, len(c.Kinds))
		for i, k := range c.Kinds {
			kinds[i] = PiiKind(k)
		}
		got := ProtectionEvents(kinds, DefaultPromptPolicy())
		if len(got) != len(c.Expected) {
			t.Fatalf("ProtectionEvents(%v): got %+v, want %+v", c.Kinds, got, c.Expected)
		}
		for i, want := range c.Expected {
			if string(got[i].Kind) != want.Kind || string(got[i].Action) != want.Action || got[i].Count != want.Count {
				t.Errorf("event %d: got %+v, want %+v", i, got[i], want)
			}
		}
	})

	// DISC-003 scanner evaluation corpus: one labeled miss and one
	// labeled false positive pin precision/recall at 0.8.
	t.Run("evaluate_scan", func(t *testing.T) {
		es := fixtures.EvaluateScan
		// Pin the corpus size so a deleted case fails here instead
		// of silently shrinking the below-1.0 pin.
		if len(es.Cases) != 6 {
			t.Fatalf("evaluate_scan corpus: got %d cases, want 6", len(es.Cases))
		}
		knownKinds := map[string]bool{"email": true, "credit_card": true, "ssn": true, "phone": true}
		cases := make([]ScanCase, len(es.Cases))
		for i, c := range es.Cases {
			kinds := make([]PiiKind, len(c.Kinds))
			for j, k := range c.Kinds {
				if !knownKinds[k] {
					t.Fatalf("evaluate_scan case %d: unknown kind %q", i, k)
				}
				kinds[j] = PiiKind(k)
			}
			cases[i] = ScanCase{Text: c.Text, Expected: kinds}
		}
		got := EvaluateScan(cases)
		want := ScanEvaluation{
			Cases: es.Expected.Cases, TruePositives: es.Expected.TruePositives,
			FalsePositives: es.Expected.FalsePositives, FalseNegatives: es.Expected.FalseNegatives,
			Precision: es.Expected.Precision, Recall: es.Expected.Recall,
		}
		if got != want {
			t.Fatalf("EvaluateScan: got %+v want %+v", got, want)
		}
		if empty := EvaluateScan(nil); empty.Cases != 0 || empty.Precision != 1 || empty.Recall != 1 {
			t.Fatalf("empty: %+v", empty)
		}
	})

	// AI-007 adversarial corpus: hostile wrappers must not defeat
	// protection; nothing labeled may be missed or left exposed.
	t.Run("protection_adversarial", func(t *testing.T) {
		adv := fixtures.ProtectionAdversarial
		// Pin the corpus size so a deleted case fails here instead
		// of silently shrinking coverage.
		if len(adv.Cases) != 12 {
			t.Fatalf("adversarial corpus: got %d cases, want 12", len(adv.Cases))
		}
		knownKinds := map[string]bool{"email": true, "credit_card": true, "ssn": true, "phone": true}
		cases := make([]ScanCase, len(adv.Cases))
		categories := map[string]bool{}
		for i, c := range adv.Cases {
			categories[c.Category] = true
			kinds := make([]PiiKind, len(c.Kinds))
			for j, k := range c.Kinds {
				if !knownKinds[k] {
					t.Fatalf("case %q: unknown kind %q", c.Name, k)
				}
				kinds[j] = PiiKind(k)
			}
			cases[i] = ScanCase{Text: c.Text, Expected: kinds}
			// Verify labels directly against the scanner, per case:
			// EvaluateProtection has no false-positive term, so
			// without this the no-PII controls could not fail.
			detected := ScanText(c.Text)
			detectedKinds := make([]string, len(detected))
			for j, f := range detected {
				detectedKinds[j] = string(f.Kind)
			}
			sortedDetected := append([]string(nil), detectedKinds...)
			sort.Strings(sortedDetected)
			sortedLabeled := append([]string(nil), c.Kinds...)
			sort.Strings(sortedLabeled)
			if !reflect.DeepEqual(sortedDetected, sortedLabeled) {
				t.Errorf("case %q: scan kinds %v, want labels %v", c.Name, sortedDetected, sortedLabeled)
			}
		}
		for _, want := range []string{"malicious_prompt", "malicious_document", "compromised_agent", "model_generated"} {
			if !categories[want] {
				t.Errorf("adversarial corpus missing category %q", want)
			}
		}
		got, err := EvaluateProtection(cases, DefaultPromptPolicy(), key, adv.Context)
		if err != nil {
			t.Fatal(err)
		}
		if got.Cases != len(adv.Cases) || got.Expected != 17 || got.Missed != 0 || got.LeftExposed != 0 || got.Recall != 1.0 {
			t.Fatalf("adversarial evaluation: got %+v, want %d cases, 17 expected, 0 missed, 0 left exposed, recall 1.0", got, len(adv.Cases))
		}
	})

	t.Run("local_envelope", func(t *testing.T) {
		le := fixtures.LocalEnvelope
		if le.Envelope == "" || le.DEKHex == "" {
			t.Fatalf("local_envelope fixture missing: %+v", le)
		}
		dek, err := hex.DecodeString(le.DEKHex)
		if err != nil {
			t.Fatalf("decode dek_hex: %v", err)
		}
		if len(dek) != 32 {
			t.Fatalf("dek_hex: got %d bytes, want 32", len(dek))
		}
		// Parse the envelope's version and wrapped DEK so the cache
		// entry below matches what DecryptLocal looks up, mirroring
		// how DecryptLocal itself parses the envelope.
		rest, ok := strings.CutPrefix(le.Envelope, LocalEnvelopePrefix)
		if !ok {
			t.Fatalf("local_envelope envelope %q lacks %q prefix", le.Envelope, LocalEnvelopePrefix)
		}
		parts := strings.Split(rest, ":")
		if len(parts) != 3 {
			t.Fatalf("local_envelope envelope malformed: %q", le.Envelope)
		}
		version64, err := strconv.ParseUint(parts[0], 10, 32)
		if err != nil {
			t.Fatalf("local_envelope key_version: %v", err)
		}
		wrappedRaw, err := decodeB64URL(parts[1])
		if err != nil {
			t.Fatalf("local_envelope wrapped DEK: %v", err)
		}
		wrapped := string(wrappedRaw)

		aad := []byte(le.AAD)
		c := New(Config{BaseURL: "http://127.0.0.1:1"})
		// Prime the DEK cache in-package, as the InspectToken/token
		// tests do, so DecryptLocal opens the fixture envelope locally
		// without a vault round-trip.
		c.cachePut(cacheID(le.Namespace, le.Key, aad), cachedDEK{plaintext: dek, wrapped: wrapped, version: uint32(version64), expiresAt: time.Now().Add(time.Minute)})
		got, err := c.DecryptLocal(le.Namespace, le.Key, le.Envelope, aad)
		if err != nil {
			t.Fatalf("DecryptLocal(local_envelope): %v", err)
		}
		if string(got) != le.Plaintext {
			t.Errorf("DecryptLocal(local_envelope): got %q, want %q", got, le.Plaintext)
		}
		// Wrong AAD must fail. Prime the wrong-AAD cache entry too, so
		// the failure comes from the AEAD AAD binding rather than from
		// a cache miss falling through to a vault unwrap.
		wrongAAD := []byte("wrong")
		c.cachePut(cacheID(le.Namespace, le.Key, wrongAAD), cachedDEK{plaintext: dek, wrapped: wrapped, version: uint32(version64), expiresAt: time.Now().Add(time.Minute)})
		if _, err := c.DecryptLocal(le.Namespace, le.Key, le.Envelope, wrongAAD); err == nil {
			t.Fatal("DecryptLocal(local_envelope) with wrong aad must fail")
		}
	})
}
