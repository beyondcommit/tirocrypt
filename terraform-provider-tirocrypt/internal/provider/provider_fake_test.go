package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body map[string]any) (*http.Response, error) {
	return jsonResponseAny(status, body)
}

func jsonResponseAny(status int, body any) (*http.Response, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode:    status,
		Header:        make(http.Header),
		Body:          io.NopCloser(bytes.NewReader(raw)),
		ContentLength: int64(len(raw)),
	}, nil
}

// fakeKeyClient serves one GET key spec response with the given state
// encoding through an in-memory transport, so Read behavior can be
// tested without opening a local socket or contacting a remote host.
func fakeKeyClient(spec map[string]any, paths *[]string) *client {
	return testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		*paths = append(*paths, r.Method+" "+r.URL.Path)
		if r.Method != http.MethodGet || r.URL.Path != "/v1/namespaces/app/keys/card-key" {
			return jsonResponse(http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "NOT_FOUND", "message": "not found"},
			})
		}
		return jsonResponse(http.StatusOK, spec)
	}))
}

func testClient(transport http.RoundTripper) *client {
	return &client{
		base:  "http://tirocrypt.test",
		token: "test-token",
		http:  &http.Client{Transport: transport},
	}
}

func TestKeySpecReadUsesIDNamespaceAndDetectsPendingDeletion(t *testing.T) {
	spec := map[string]any{
		"name":              "card-key",
		"algorithm":         "HkdfAes256Gcm",
		"allowed_ops":       15,
		"require_aad":       true,
		"max_payload_bytes": 65536,
		"state":             map[string]any{"PendingDeletion": map[string]any{"delete_after": "2026-01-08T00:00:00Z"}},
		"current_version":   1,
	}
	var paths []string
	d := schema.TestResourceDataRaw(t, resourceKeySpec().Schema, map[string]any{})
	d.SetId("app/card-key")
	if diags := keySpecRead(context.Background(), d, fakeKeyClient(spec, &paths)); diags.HasError() {
		t.Fatalf("read diagnostics: %v", diags)
	}
	if d.Id() != "" {
		t.Fatalf("pending-deletion key should leave state, got ID %q", d.Id())
	}
	if len(paths) != 1 || paths[0] != "GET /v1/namespaces/app/keys/card-key" {
		t.Fatalf("request paths = %v", paths)
	}
}

func TestKeySpecReadImportsIntoState(t *testing.T) {
	spec := map[string]any{
		"name":              "card-key",
		"algorithm":         "FpeFf1",
		"algorithm_params":  map[string]any{"Ff1": map[string]any{"format": "decimal"}},
		"allowed_ops":       15,
		"require_aad":       true,
		"max_payload_bytes": 1048576,
		"state":             "Active",
		"current_version":   3,
		"rotation_policy":   map[string]any{"auto_rotate": false},
	}
	var paths []string
	// Simulate an import: only the ID is known, nothing in config.
	d := schema.TestResourceDataRaw(t, resourceKeySpec().Schema, map[string]any{})
	d.SetId("app/card-key")
	if diags := keySpecRead(context.Background(), d, fakeKeyClient(spec, &paths)); diags.HasError() {
		t.Fatalf("read diagnostics: %v", diags)
	}
	if d.Get("namespace") != "app" || d.Get("name") != "card-key" {
		t.Fatalf("identity = %q/%q", d.Get("namespace"), d.Get("name"))
	}
	if d.Get("require_aad") != true || d.Get("ff1_format") != "decimal" {
		t.Fatalf("require_aad=%v ff1_format=%q", d.Get("require_aad"), d.Get("ff1_format"))
	}
	if d.Get("current_version") != 3 || d.Get("state") != "Active" {
		t.Fatalf("version=%v state=%q", d.Get("current_version"), d.Get("state"))
	}
}

func TestNamespaceReadSetsComputedID(t *testing.T) {
	c := testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/namespaces/app" {
			return jsonResponse(http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "NOT_FOUND", "message": "not found"},
			})
		}
		return jsonResponse(http.StatusOK, map[string]any{
			"id":   "018f0000-0000-7000-8000-000000000001",
			"name": "app",
		})
	}))
	d := schema.TestResourceDataRaw(t, resourceNamespace().Schema, map[string]any{})
	d.SetId("app")
	if diags := namespaceRead(context.Background(), d, c); diags.HasError() {
		t.Fatalf("read diagnostics: %v", diags)
	}
	if d.Get("namespace_id") != "018f0000-0000-7000-8000-000000000001" {
		t.Fatalf("namespace_id = %q", d.Get("namespace_id"))
	}
}

func TestNamespaceCreatePostsNameAndReadsBack(t *testing.T) {
	spec := map[string]any{
		"id":   "018f0000-0000-7000-8000-000000000001",
		"name": "app",
	}
	var requests []string
	var createBody map[string]any
	c := testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization = %q", got)
		}
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/namespaces":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(raw, &createBody); err != nil {
				return nil, err
			}
			return jsonResponse(http.StatusCreated, spec)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/namespaces/app":
			return jsonResponse(http.StatusOK, spec)
		default:
			return jsonResponse(http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "NOT_FOUND", "message": "not found"},
			})
		}
	}))
	d := schema.TestResourceDataRaw(t, resourceNamespace().Schema, map[string]any{"name": "app"})
	if diags := namespaceCreate(context.Background(), d, c); diags.HasError() {
		t.Fatalf("create diagnostics: %v", diags)
	}
	if d.Id() != "app" || d.Get("namespace_id") != spec["id"] {
		t.Fatalf("ID=%q namespace_id=%q", d.Id(), d.Get("namespace_id"))
	}
	if createBody["name"] != "app" {
		t.Fatalf("create body = %v", createBody)
	}
	want := []string{"POST /v1/namespaces", "GET /v1/namespaces/app"}
	if len(requests) != len(want) {
		t.Fatalf("requests = %v", requests)
	}
	for i := range want {
		if requests[i] != want[i] {
			t.Fatalf("requests = %v, want %v", requests, want)
		}
	}
}

func TestNamespaceReadClearsStateWhenMissingOrDeleted(t *testing.T) {
	for name, spec := range map[string]map[string]any{
		"missing": nil,
		"deleted": {
			"id":         "018f0000-0000-7000-8000-000000000001",
			"name":       "app",
			"deleted_at": "2026-01-08T00:00:00Z",
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodGet || r.URL.Path != "/v1/namespaces/app" {
					t.Errorf("request = %s %s", r.Method, r.URL.Path)
				}
				if spec == nil {
					return jsonResponse(http.StatusNotFound, map[string]any{
						"error": map[string]any{"code": "NOT_FOUND", "message": "not found"},
					})
				}
				return jsonResponse(http.StatusOK, spec)
			}))
			d := schema.TestResourceDataRaw(t, resourceNamespace().Schema, map[string]any{})
			d.SetId("app")
			if diags := namespaceRead(context.Background(), d, c); diags.HasError() {
				t.Fatalf("read diagnostics: %v", diags)
			}
			if d.Id() != "" {
				t.Fatalf("ID should be cleared, got %q", d.Id())
			}
		})
	}
}

func TestNamespaceDeleteOnlyWarnsAndClearsState(t *testing.T) {
	d := schema.TestResourceDataRaw(t, resourceNamespace().Schema, map[string]any{"name": "app"})
	d.SetId("app")
	diags := namespaceDelete(context.Background(), d, nil)
	if diags.HasError() {
		t.Fatalf("delete diagnostics: %v", diags)
	}
	if d.Id() != "" {
		t.Fatalf("ID should be cleared, got %q", d.Id())
	}
	if len(diags) != 1 || diags[0].Severity != diag.Warning || !strings.Contains(diags[0].Detail, "terraform import") {
		t.Fatalf("delete diagnostics = %v", diags)
	}
}

func TestValidateNamespaceName(t *testing.T) {
	for _, name := range []string{"a", "app", "app-1", strings.Repeat("a", 63)} {
		if _, errs := validateNamespaceName(name, "name"); len(errs) != 0 {
			t.Errorf("validateNamespaceName(%q) errors = %v", name, errs)
		}
	}
	for _, name := range []string{"", "-app", "App", "app_name", "app/name", strings.Repeat("a", 64)} {
		if _, errs := validateNamespaceName(name, "name"); len(errs) == 0 {
			t.Errorf("validateNamespaceName(%q) should fail", name)
		}
	}
}

func TestPolicyCreateCarriesAlgorithmRestriction(t *testing.T) {
	policy := map[string]any{
		"id":           "018f0000-0000-7000-8000-000000000002",
		"namespace_id": "018f0000-0000-7000-8000-000000000001",
		"name":         "aes-only",
		"rules": []any{
			map[string]any{
				"effect":           "Allow",
				"key_spec_pattern": "card-*",
				"actions":          []any{"Encrypt"},
				"algorithms":       []any{"HkdfAes256Gcm"},
			},
			map[string]any{
				"effect":           "Allow",
				"key_spec_pattern": "*",
				"actions":          []any{"KeyRead"},
			},
		},
		"created_at": "2026-01-01T00:00:00Z",
		"updated_at": "2026-01-01T00:00:00Z",
	}
	var createBody map[string]any
	c := testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/namespaces/app/policies":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(raw, &createBody); err != nil {
				return nil, err
			}
			return jsonResponse(http.StatusCreated, policy)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/namespaces/app/policies/aes-only":
			return jsonResponse(http.StatusOK, policy)
		default:
			return jsonResponse(http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "NOT_FOUND", "message": "not found"},
			})
		}
	}))
	d := schema.TestResourceDataRaw(t, resourcePolicy().Schema, map[string]any{
		"namespace": "app",
		"name":      "aes-only",
		"rules": []any{
			map[string]any{
				"effect":           "Allow",
				"key_spec_pattern": "card-*",
				"actions":          []any{"Encrypt"},
				"algorithms":       []any{"HkdfAes256Gcm"},
			},
			map[string]any{
				"effect":           "Allow",
				"key_spec_pattern": "*",
				"actions":          []any{"KeyRead"},
			},
		},
	})
	if diags := policyCreate(context.Background(), d, c); diags.HasError() {
		t.Fatalf("create diagnostics: %v", diags)
	}
	rules, ok := createBody["rules"].([]any)
	if !ok || len(rules) != 2 {
		t.Fatalf("create body rules = %v", createBody["rules"])
	}
	first := rules[0].(map[string]any)
	if got := first["algorithms"]; len(got.([]any)) != 1 || got.([]any)[0] != "HkdfAes256Gcm" {
		t.Fatalf("restricted rule algorithms = %v", got)
	}
	// Unrestricted rules keep the pre-POL-001 wire shape (no key).
	second := rules[1].(map[string]any)
	if _, present := second["algorithms"]; present {
		t.Fatalf("unrestricted rule should omit algorithms, got %v", second)
	}
	// Read back: state carries the restriction.
	stateRules := d.Get("rules").([]any)
	if len(stateRules) != 2 {
		t.Fatalf("state rules = %v", stateRules)
	}
	stateFirst := stateRules[0].(map[string]any)
	algoSet := stateFirst["algorithms"].(*schema.Set)
	if algoSet.Len() != 1 || !algoSet.Contains("HkdfAes256Gcm") {
		t.Fatalf("state algorithms = %v", algoSet.List())
	}
}

func TestPolicyBindingCreateReadAndDelete(t *testing.T) {
	const bindingUUID = "018f0000-0000-7000-8000-000000000010"
	binding := map[string]any{
		"id":           bindingUUID,
		"namespace_id": "018f0000-0000-7000-8000-000000000001",
		"policy_id":    "018f0000-0000-7000-8000-000000000002",
		"subject_type": "Role",
		"subject_id":   "operators",
		"created_at":   "2026-01-01T00:00:00Z",
	}
	readBinding := map[string]any{
		"id":           bindingUUID,
		"namespace_id": "018f0000-0000-7000-8000-000000000001",
		"policy_id":    "018f0000-0000-7000-8000-000000000002",
		"subject_type": "Role",
		"subject_id":   "operators",
		"created_at":   "2026-01-02T00:00:00Z",
	}
	otherBinding := map[string]any{
		"id":           "018f0000-0000-7000-8000-000000000099",
		"namespace_id": "018f0000-0000-7000-8000-000000000001",
		"policy_id":    "018f0000-0000-7000-8000-000000000002",
		"subject_type": "Principal",
		"subject_id":   "alice",
		"created_at":   "2026-01-01T00:00:00Z",
	}
	var requests []string
	var createBody map[string]any
	c := testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		requests = append(requests, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/namespaces/app/policies/app-crypto/bindings":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if err := json.Unmarshal(raw, &createBody); err != nil {
				return nil, err
			}
			return jsonResponse(http.StatusCreated, binding)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/namespaces/app/policies/app-crypto/bindings":
			return jsonResponseAny(http.StatusOK, []any{otherBinding, readBinding})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/namespaces/app/policies/app-crypto/bindings/"+bindingUUID:
			return &http.Response{
				StatusCode:    http.StatusNoContent,
				Header:        make(http.Header),
				Body:          io.NopCloser(bytes.NewReader(nil)),
				ContentLength: 0,
			}, nil
		default:
			return jsonResponse(http.StatusNotFound, map[string]any{
				"error": map[string]any{"code": "NOT_FOUND", "message": "not found"},
			})
		}
	}))
	d := schema.TestResourceDataRaw(t, resourcePolicyBinding().Schema, map[string]any{
		"namespace":    "app",
		"policy_name":  "app-crypto",
		"subject_type": "Role",
		"subject_id":   "operators",
	})
	if diags := policyBindingCreate(context.Background(), d, c); diags.HasError() {
		t.Fatalf("create diagnostics: %v", diags)
	}
	wantID := "app/app-crypto/" + bindingUUID
	if d.Id() != wantID || d.Get("binding_id") != bindingUUID || d.Get("policy_id") != binding["policy_id"] {
		t.Fatalf("ID=%q binding_id=%q policy_id=%q", d.Id(), d.Get("binding_id"), d.Get("policy_id"))
	}
	if d.Get("namespace") != "app" || d.Get("policy_name") != "app-crypto" {
		t.Fatalf("identity = %q/%q", d.Get("namespace"), d.Get("policy_name"))
	}
	if d.Get("subject_type") != "Role" || d.Get("subject_id") != "operators" {
		t.Fatalf("subject = %q/%q", d.Get("subject_type"), d.Get("subject_id"))
	}
	if d.Get("created_at") != "2026-01-02T00:00:00Z" {
		t.Fatalf("created_at should come from read, got %q", d.Get("created_at"))
	}
	if createBody["subject_type"] != "Role" || createBody["subject_id"] != "operators" {
		t.Fatalf("create body = %v", createBody)
	}
	if diags := policyBindingDelete(context.Background(), d, c); diags.HasError() {
		t.Fatalf("delete diagnostics: %v", diags)
	}
	if d.Id() != "" {
		t.Fatalf("ID should be cleared after delete, got %q", d.Id())
	}
	wantRequests := []string{
		"POST /v1/namespaces/app/policies/app-crypto/bindings",
		"GET /v1/namespaces/app/policies/app-crypto/bindings",
		"DELETE /v1/namespaces/app/policies/app-crypto/bindings/" + bindingUUID,
	}
	if len(requests) != len(wantRequests) {
		t.Fatalf("requests = %v", requests)
	}
	for i := range wantRequests {
		if requests[i] != wantRequests[i] {
			t.Fatalf("requests = %v, want %v", requests, wantRequests)
		}
	}
}

func TestPolicyBindingReadClearsMissingBinding(t *testing.T) {
	c := testClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/namespaces/app/policies/app-crypto/bindings" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		return jsonResponseAny(http.StatusOK, []any{
			map[string]any{"id": "018f0000-0000-7000-8000-000000000099"},
		})
	}))
	d := schema.TestResourceDataRaw(t, resourcePolicyBinding().Schema, map[string]any{})
	d.SetId("app/app-crypto/018f0000-0000-7000-8000-000000000010")
	if diags := policyBindingRead(context.Background(), d, c); diags.HasError() {
		t.Fatalf("read diagnostics: %v", diags)
	}
	if d.Id() != "" {
		t.Fatalf("missing binding should leave state, got %q", d.Id())
	}
}

func TestPolicyBindingReadRejectsMalformedID(t *testing.T) {
	c := testClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("malformed IDs must not reach HTTP")
		return nil, nil
	}))
	d := schema.TestResourceDataRaw(t, resourcePolicyBinding().Schema, map[string]any{})
	d.SetId("app/app-crypto/not-a-uuid")
	if diags := policyBindingRead(context.Background(), d, c); !diags.HasError() {
		t.Fatal("malformed binding ID should error")
	}
}

func TestCallListResponseShapes(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		raw        string
		wantLength int
		wantErr    bool
		wantNil    bool
	}{
		{name: "not found", status: http.StatusNotFound, raw: `{"error":{"code":"NOT_FOUND","message":"missing"}}`, wantNil: true},
		{name: "empty", status: http.StatusOK, raw: ``, wantLength: 0},
		{name: "items", status: http.StatusOK, raw: `[{"id":"1"},{"id":"2"}]`, wantLength: 2},
		{name: "server error", status: http.StatusInternalServerError, raw: `{"error":{"code":"INTERNAL","message":"boom"}}`, wantErr: true},
		{name: "invalid json", status: http.StatusOK, raw: `{`, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := testClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    tc.status,
					Header:        make(http.Header),
					Body:          io.NopCloser(bytes.NewReader([]byte(tc.raw))),
					ContentLength: int64(len(tc.raw)),
				}, nil
			}))
			got, err := c.callList(context.Background(), "GET", "/v1/test", nil)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("callList error: %v", err)
			}
			if tc.wantNil {
				if got != nil {
					t.Fatalf("got %v, want nil", got)
				}
				return
			}
			if len(got) != tc.wantLength {
				t.Fatalf("length = %d, want %d", len(got), tc.wantLength)
			}
		})
	}
}

func TestWrite404IsAnErrorNotAbsence(t *testing.T) {
	c := testClient(roundTripFunc(func(*http.Request) (*http.Response, error) {
		return jsonResponse(http.StatusNotFound, map[string]any{
			"error": map[string]any{"code": "NOT_FOUND", "message": "namespace not found"},
		})
	}))
	if _, err := c.call(context.Background(), "POST", "/v1/namespaces/app/keys", map[string]any{"name": "x"}); err == nil {
		t.Fatal("POST 404 should be an error")
	}
	got, err := c.call(context.Background(), "GET", "/v1/namespaces/app/keys/x", nil)
	if err != nil || got != nil {
		t.Fatalf("GET 404 should be (nil, nil), got %v, %v", got, err)
	}
}
