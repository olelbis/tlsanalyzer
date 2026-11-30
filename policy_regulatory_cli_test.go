package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
)

// newConformingTLSServer serves TLS 1.2 and 1.3 with the settings the
// regulatory presets ask for as far as Go lets a server choose them: ECDSA P-256
// certificate signed with SHA-256, two ECDHE AES-GCM suites for TLS 1.2, only
// the P-256 and P-384 groups. Go does not let a server drop ChaCha20-Poly1305
// from TLS 1.3, and the certificate is self-signed, so a scan can never fully
// pass here; the tests check that those are the only failures.
func newConformingTLSServer(t *testing.T) (host, port string) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{testTLSCertificate(t)},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		},
		CurvePreferences: []tls.CurveID{tls.CurveP256, tls.CurveP384},
	}
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split server address: %v", err)
	}
	return host, port
}

func TestRunRegulatoryPresetsPassEverythingButTheCertificateTrustAndChaCha20(t *testing.T) {
	tests := []struct {
		policy string
		// want maps a failed check to the TLS versions it fails on.
		want map[string][]string
	}{
		{"anssi-tls", map[string][]string{"invalid-cert": {"TLS 1.2", "TLS 1.3"}}},
		{"nist-sp800-52r2", map[string][]string{"invalid-cert": {"TLS 1.2", "TLS 1.3"}, "cipher-allowlist": {"TLS 1.3"}}},
		{"bsi-tr-02102-2", map[string][]string{"invalid-cert": {"TLS 1.2", "TLS 1.3"}, "cipher-allowlist": {"TLS 1.3"}}},
	}
	for _, tt := range tests {
		t.Run(tt.policy, func(t *testing.T) {
			host, port := newConformingTLSServer(t)
			var stdout, stderr bytes.Buffer
			code := run([]string{"--host", host, "--port", port, "--policy", tt.policy, "--skip-verify", "--json", "--no-clear"}, &stdout, &stderr)
			if code != exitCodePolicyFailure {
				t.Fatalf("run() exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitCodePolicyFailure, stdout.String(), stderr.String())
			}
			var report struct {
				Policy struct {
					Failures []struct {
						Check   string `json:"check"`
						Version string `json:"version"`
						Message string `json:"message"`
					} `json:"failures"`
				} `json:"policy"`
			}
			if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
				t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
			}
			got := make(map[string][]string)
			for _, failure := range report.Policy.Failures {
				got[failure.Check] = append(got[failure.Check], failure.Version)
				if failure.Check == "cipher-allowlist" && (!strings.Contains(failure.Message, "TLS_CHACHA20_POLY1305_SHA256") || strings.Contains(failure.Message, "TLS_AES_")) {
					t.Errorf("cipher-allowlist message = %q, want only ChaCha20 outside the list", failure.Message)
				}
			}
			for _, versions := range got {
				sort.Strings(versions)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("failed checks = %v, want %v", got, tt.want)
			}
			for check, versions := range tt.want {
				if strings.Join(got[check], ",") != strings.Join(versions, ",") {
					t.Fatalf("failed checks = %v, want %v", got, tt.want)
				}
			}
		})
	}
}
