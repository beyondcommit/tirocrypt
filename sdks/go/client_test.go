package tirocrypt

import (
	"encoding/base64"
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
