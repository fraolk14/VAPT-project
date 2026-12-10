package client

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// normalizePin turns "AB:CD:..." or "abcd..." into lowercase hex without separators.
func normalizePin(pin string) string {
	pin = strings.ToLower(strings.TrimSpace(pin))
	pin = strings.ReplaceAll(pin, ":", "")
	pin = strings.ReplaceAll(pin, " ", "")
	return pin
}

// certificateHint turns a certificate failure into what to do about it, or "" for other errors.
func certificateHint(err error, pin string) string {
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var verify *tls.CertificateVerificationError
	if !(errors.As(err, &unknown) || errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &verify)) {
		return ""
	}
	if normalizePin(pin) != "" {
		return "\n\nThe console's certificate is not the pinned one (--cert-sha256 or the TLSPinSHA256 registry value)." +
			" If the console's certificate was renewed, copy the current fingerprint from the console's Agents page."
	}
	return "\n\nThis PC does not trust the console's TLS certificate (it is self-signed or from an internal CA)." +
		" Use the enrollment command from the console's Agents page, which includes --cert-sha256," +
		" or install with the console's install-agent.ps1, which pins the certificate for you."
}

// newHTTPClient returns a client that verifies the server normally, and, when a pin is set, also
// accepts the server whose certificate has exactly that SHA-256 fingerprint. This lets agents talk
// HTTPS to a console that uses a self-signed or internal-CA certificate without disabling checks.
func newHTTPClient(pin string) *http.Client {
	pin = normalizePin(pin)
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if pin != "" {
		transport.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // replaced by VerifyConnection below, which always runs
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return fmt.Errorf("server sent no certificate")
				}
				leaf := cs.PeerCertificates[0]
				sum := sha256.Sum256(leaf.Raw)
				if hex.EncodeToString(sum[:]) == pin {
					return nil
				}
				intermediates := x509.NewCertPool()
				for _, cert := range cs.PeerCertificates[1:] {
					intermediates.AddCert(cert)
				}
				_, err := leaf.Verify(x509.VerifyOptions{DNSName: cs.ServerName, Intermediates: intermediates})
				if err != nil {
					return fmt.Errorf("server certificate is neither trusted nor the pinned one: %w", err)
				}
				return nil
			},
		}
	} else {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: transport}
}
