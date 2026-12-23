package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// fakeKeyServer serves one GET key spec response with the given
// state encoding, so Read behavior can be tested without a vault.
func fakeKeyServer(t *testing.T, spec map[string]any) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/namespaces/app/keys/card-key", func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(spec)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &paths
}

func testClient(base string) *client {
	return &client{base: base, token: "test-token", http: http.DefaultClient}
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
	srv, paths := fakeKeyServer(t, spec)
	d := schema.TestResourceDataRaw(t, resourceKeySpec().Schema, map[string]any{})
	d.SetId("app/card-key")
	if diags := keySpecRead(context.Background(), d, testClient(srv.URL)); diags.HasError() {
		t.Fatalf("read diagnostics: %v", diags)
	}
	if d.Id() != "" {
		t.Fatalf("pending-deletion key should leave state, got ID %q", d.Id())
	}
	if len(*paths) != 1 || (*paths)[0] != "GET /v1/namespaces/app/keys/card-key" {
		t.Fatalf("request paths = %v", *paths)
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
	srv, _ := fakeKeyServer(t, spec)
	// Simulate an import: only the ID is known, nothing in config.
	d := schema.TestResourceDataRaw(t, resourceKeySpec().Schema, map[string]any{})
	d.SetId("app/card-key")
	if diags := keySpecRead(context.Background(), d, testClient(srv.URL)); diags.HasError() {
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

func TestWrite404IsAnErrorNotAbsence(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/namespaces/app/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": map[string]any{"code": "NOT_FOUND", "message": "namespace not found"},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(srv.URL)
	if _, err := c.call(context.Background(), "POST", "/v1/namespaces/app/keys", map[string]any{"name": "x"}); err == nil {
		t.Fatal("POST 404 should be an error")
	}
	got, err := c.call(context.Background(), "GET", "/v1/namespaces/app/keys/x", nil)
	if err != nil || got != nil {
		t.Fatalf("GET 404 should be (nil, nil), got %v, %v", got, err)
	}
}
