// Package provider implements the TiroCrypt Terraform provider:
// namespace, key spec, RBAC policy, and policy binding resources
// over the vault REST API.
package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/hashicorp/terraform-plugin-sdk/v2/diag"
	"github.com/hashicorp/terraform-plugin-sdk/v2/helper/schema"
)

// New returns the TiroCrypt Terraform provider.
func New() *schema.Provider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{
			"address": {
				Type:        schema.TypeString,
				Optional:    true,
				DefaultFunc: schema.EnvDefaultFunc("TIROCRYPT_ADDR", "http://127.0.0.1:8200"),
				Description: "Base URL of the TiroCrypt REST API.",
			},
			"token": {
				Type:        schema.TypeString,
				Optional:    true,
				Sensitive:   true,
				DefaultFunc: schema.EnvDefaultFunc("TIROCRYPT_TOKEN", ""),
				Description: "Bearer token for the REST API. Prefer the TIROCRYPT_TOKEN environment variable.",
			},
		},
		ResourcesMap: map[string]*schema.Resource{
			"tirocrypt_namespace":      resourceNamespace(),
			"tirocrypt_key_spec":       resourceKeySpec(),
			"tirocrypt_policy":         resourcePolicy(),
			"tirocrypt_policy_binding": resourcePolicyBinding(),
		},
		ConfigureContextFunc: configure,
	}
}

type client struct {
	base  string
	token string
	http  *http.Client
}

func configure(_ context.Context, d *schema.ResourceData) (any, diag.Diagnostics) {
	token := d.Get("token").(string)
	if token == "" {
		return nil, diag.Errorf("a token is required: set the provider token or TIROCRYPT_TOKEN")
	}
	address := strings.TrimRight(d.Get("address").(string), "/")
	// The bearer token must not cross the network in cleartext:
	// plain HTTP is accepted only for loopback addresses.
	if strings.HasPrefix(address, "http://") {
		host := strings.TrimPrefix(address, "http://")
		host = strings.SplitN(host, "/", 2)[0]
		host = strings.SplitN(host, ":", 2)[0]
		if host != "localhost" && host != "127.0.0.1" && host != "[::1]" && host != "::1" {
			return nil, diag.Errorf("address %q uses plain HTTP for a non-loopback host; use https or a loopback address", address)
		}
	}
	return &client{
		base:  address,
		token: token,
		http:  &http.Client{Timeout: 30 * time.Second},
	}, nil
}

// do performs one authenticated REST call and returns the status
// and raw response body. Callers decide how 404 and JSON decoding
// should be handled for their response shape.
func (c *client) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, raw, nil
}

func statusError(method, path string, status int, raw []byte) error {
	return fmt.Errorf("%s %s: status %d: %s", method, path, status, summarizeError(raw))
}

// call performs one authenticated REST call and decodes a JSON
// object response. A GET 404 yields (nil, nil) so reads can detect
// out-of-band deletion; any other non-2xx status (including 404 on
// writes) is an error with the server's error code when present.
func (c *client) call(ctx context.Context, method, path string, body any) (map[string]any, error) {
	status, raw, err := c.do(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound && method == http.MethodGet {
		return nil, nil
	}
	if status < 200 || status > 299 {
		return nil, statusError(method, path, status, raw)
	}
	if len(raw) == 0 {
		return map[string]any{}, nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s %s: invalid JSON response: %w", method, path, err)
	}
	return out, nil
}

// callList is call for endpoints whose successful response is a
// top-level JSON array.
func (c *client) callList(ctx context.Context, method, path string, body any) ([]any, error) {
	status, raw, err := c.do(ctx, method, path, body)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound && method == http.MethodGet {
		return nil, nil
	}
	if status < 200 || status > 299 {
		return nil, statusError(method, path, status, raw)
	}
	if len(raw) == 0 {
		return []any{}, nil
	}
	var out []any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s %s: invalid JSON response: %w", method, path, err)
	}
	return out, nil
}

func summarizeError(raw []byte) string {
	var envelope struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &envelope); err == nil && envelope.Error.Code != "" {
		return envelope.Error.Code + ": " + envelope.Error.Message
	}
	text := strings.TrimSpace(string(raw))
	if len(text) > 200 {
		text = text[:200]
	}
	return text
}

// splitID parses the "<namespace>/<name>" resource ID.
func splitID(id string) (string, string, error) {
	ns, name, ok := strings.Cut(id, "/")
	if !ok || ns == "" || name == "" || strings.Contains(name, "/") {
		return "", "", fmt.Errorf("invalid ID %q: expected <namespace>/<name>", id)
	}
	return ns, name, nil
}

func resourceID(namespace, name string) string {
	return namespace + "/" + name
}
