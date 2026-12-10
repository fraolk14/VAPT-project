package client

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFeatureMarkerNamesTLSPin(t *testing.T) {
	if !strings.Contains(FeatureMarker, "tls-pin") || !strings.HasPrefix(FeatureMarker, "VAP_AGENT_FEATURES=") || !strings.HasSuffix(FeatureMarker, ";") {
		t.Fatalf("the console parses this marker; got %q", FeatureMarker)
	}
	if !strings.Contains(VersionText(), FeatureMarker) {
		t.Fatal("the version command must print the marker, which also keeps it in the binary")
	}
}

func TestEnrollExplainsCertificateFailures(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer srv.Close()

	unpinned := NewAgentClient(Config{BackendURL: srv.URL})
	err := unpinned.Enroll("vap_tok_x", "")
	if err == nil || !strings.Contains(err.Error(), "--cert-sha256") {
		t.Fatalf("an untrusted certificate must explain how to pin it, got: %v", err)
	}

	wrong := NewAgentClient(Config{BackendURL: srv.URL, TLSPinSHA256: strings.Repeat("ab", 32)})
	err = wrong.Enroll("vap_tok_x", "")
	if err == nil || !strings.Contains(err.Error(), "renewed") {
		t.Fatalf("a pin mismatch must say the certificate may have been renewed, got: %v", err)
	}

	sum := sha256.Sum256(srv.Certificate().Raw)
	pinned := NewAgentClient(Config{BackendURL: srv.URL, TLSPinSHA256: hex.EncodeToString(sum[:])})
	err = pinned.Enroll("vap_tok_x", "")
	if err == nil || strings.Contains(err.Error(), "certificate") {
		t.Fatalf("with the right pin TLS must succeed (the 500 is the server's answer), got: %v", err)
	}
	if certificateHint(err, "") != "" {
		t.Fatal("non-certificate errors get no certificate hint")
	}
}
