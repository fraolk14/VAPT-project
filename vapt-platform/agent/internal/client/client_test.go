package client

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPinnedSelfSignedServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	sum := sha256.Sum256(srv.Certificate().Raw)
	pin := strings.ToUpper(hex.EncodeToString(sum[:]))

	if _, err := newHTTPClient("").Get(srv.URL); err == nil {
		t.Fatal("an unpinned client must reject a self-signed certificate")
	}
	if _, err := newHTTPClient(strings.Repeat("ab", 32)).Get(srv.URL); err == nil {
		t.Fatal("a wrong pin must be rejected")
	}
	resp, err := newHTTPClient(pin).Get(srv.URL)
	if err != nil {
		t.Fatalf("the pinned certificate must be accepted: %v", err)
	}
	resp.Body.Close()
}

func TestSecretRoundTrip(t *testing.T) {
	stored, err := protectSecret("vap_key_123")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, protectedPrefix) || strings.Contains(stored, "vap_key_123") {
		t.Fatalf("secret not protected: %q", stored)
	}
	plain, legacy, err := unprotectSecret(stored)
	if err != nil || plain != "vap_key_123" || legacy {
		t.Fatalf("round trip failed: %q %v %v", plain, legacy, err)
	}
	plain, legacy, _ = unprotectSecret("old-plaintext")
	if plain != "old-plaintext" || !legacy {
		t.Fatal("legacy plaintext must be read and flagged for migration")
	}
}
