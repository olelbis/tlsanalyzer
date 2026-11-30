package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/olelbis/tlsanalyzer/tlsprobe"
)

// newDHEServer imitates a TLS 1.2 server that offers DHE suites with a prime
// of the given size. A ClientHello that offers DHE suites only is answered
// with a ServerHello, a fake Certificate and the matching ServerKeyExchange;
// anything else goes to a real crypto/tls backend, so the version scan,
// certificate checks and ECDHE probes behave as on any server.
func newDHEServer(t *testing.T, bits int) (host, port string) {
	t.Helper()
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	backend.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	backend.Config.ErrorLog = log.New(io.Discard, "", 0)
	backend.StartTLS()
	t.Cleanup(backend.Close)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				record, suites, ok := readHelloSuites(conn)
				if !ok {
					return
				}
				if len(suites) > 0 && allDHE(suites) {
					_, _ = conn.Write(dheFlight(suites[0], bits))
					time.Sleep(50 * time.Millisecond)
					return
				}
				upstream, err := net.Dial("tcp", backend.Listener.Addr().String())
				if err != nil {
					return
				}
				defer upstream.Close()
				_ = upstream.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := upstream.Write(record); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
				go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
				<-done
			}()
		}
	}()

	host, port, err = net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split address: %v", err)
	}
	return host, port
}

func allDHE(suites []uint16) bool {
	for _, suite := range suites {
		if !strings.HasPrefix(tlsprobe.CipherSuiteName(suite), "TLS_DHE_") {
			return false
		}
	}
	return true
}

// readHelloSuites reads the first TLS record and returns it with the cipher
// suites of the ClientHello it carries.
func readHelloSuites(conn net.Conn) (record []byte, suites []uint16, ok bool) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, nil, false
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, nil, false
	}
	record = append(header, body...)
	// handshake header (4), version (2), random (32), session ID.
	if len(body) < 4+2+32+1 {
		return nil, nil, false
	}
	p := body[4+2+32:]
	p = p[1+int(p[0]):]
	if len(p) < 2 {
		return nil, nil, false
	}
	size := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	for i := 0; i+1 < size && i+1 < len(p); i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(p[i:]))
	}
	return record, suites, true
}

// dheFlight is a TLS 1.2 ServerHello selecting suite, a fake Certificate and a
// DHE ServerKeyExchange with a prime of the given size.
func dheFlight(suite uint16, bits int) []byte {
	message := func(kind byte, body []byte) []byte {
		out := []byte{kind, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
		return append(out, body...)
	}
	record := func(payload []byte) []byte {
		out := []byte{22, 3, 3, byte(len(payload) >> 8), byte(len(payload))}
		return append(out, payload...)
	}
	vector := func(data []byte) []byte {
		return append([]byte{byte(len(data) >> 8), byte(len(data))}, data...)
	}

	hello := []byte{3, 3}
	hello = append(hello, make([]byte, 32)...)
	hello = append(hello, 0, byte(suite>>8), byte(suite), 0, 0, 0)

	prime := make([]byte, bits/8)
	prime[0] = 0x80
	exchange := append(vector(prime), vector([]byte{2})...)
	exchange = append(exchange, vector(make([]byte, bits/8))...)
	exchange = append(exchange, make([]byte, 40)...)

	var flight []byte
	flight = append(flight, record(message(2, hello))...)
	flight = append(flight, record(message(11, make([]byte, 20)))...)
	flight = append(flight, record(message(12, exchange))...)
	flight = append(flight, record(message(14, nil))...)
	return flight
}

type dhReport struct {
	Results []struct {
		Version      string `json:"version"`
		DHParameters *struct {
			Bits        int    `json:"bits"`
			Weak        bool   `json:"weak"`
			CipherSuite string `json:"cipher_suite"`
			Evidence    string `json:"evidence"`
		} `json:"dh_parameters"`
		Incomplete bool `json:"dh_parameters_incomplete"`
	} `json:"results"`
}

func TestRunEnumGroupsReportsWeakDHParameters(t *testing.T) {
	host, port := newDHEServer(t, 1024)
	args := []string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--enum-groups", "--no-clear"}

	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != exitCodeOK {
		t.Fatalf("run() exit code = %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	if out := stdout.String(); !strings.Contains(out, "Diffie-Hellman Parameters: 1024-bit prime (weak, below 2048 bits) with TLS_DHE_") {
		t.Fatalf("stdout does not report the weak prime:\n%s", out)
	}

	stdout.Reset()
	if code := run(append(args, "--json"), &stdout, &stderr); code != exitCodeOK {
		t.Fatalf("run() --json exit code = %d\n%s", code, stdout.String())
	}
	var report dhReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	dh := report.Results[0].DHParameters
	if report.Results[0].Version != "TLS 1.2" || dh == nil || dh.Bits != 1024 || !dh.Weak || dh.Evidence != "server-key-exchange" || !strings.HasPrefix(dh.CipherSuite, "TLS_DHE_") {
		t.Fatalf("results = %+v, want a weak 1024-bit prime on TLS 1.2", report.Results)
	}
	if report.Results[1].DHParameters != nil {
		t.Fatalf("the unsupported TLS 1.3 result has DH parameters: %+v", report.Results[1])
	}

	stdout.Reset()
	markdownPath := filepath.Join(t.TempDir(), "r.md")
	if code := run(append(args[:len(args):len(args)], "--markdown", markdownPath), &stdout, &stderr); code != exitCodeOK {
		t.Fatalf("run() --markdown exit code = %d", code)
	}
	markdown, err := os.ReadFile(markdownPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(markdown), "- **TLS 1.2 Diffie-Hellman**: 1024-bit prime (weak, below 2048 bits) with TLS_DHE_") {
		t.Fatalf("the Markdown report does not list the prime:\n%s", markdown)
	}
}

func TestRunWithoutEnumGroupsDoesNotProbeDH(t *testing.T) {
	host, port := newDHEServer(t, 1024)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--json", "--no-clear"}, &stdout, &stderr); code != exitCodeOK {
		t.Fatalf("run() exit code = %d\n%s", code, stdout.String())
	}
	if strings.Contains(stdout.String(), "dh_parameters") {
		t.Fatalf("the report has DH parameters without --enum-groups:\n%s", stdout.String())
	}
}

func TestRunFailOnWeakDH(t *testing.T) {
	host, port := newDHEServer(t, 1024)
	var stdout, stderr bytes.Buffer
	code := run([]string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--fail-on", "weak-dh", "--no-clear"}, &stdout, &stderr)
	if code != exitCodePolicyFailure {
		t.Fatalf("run() exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitCodePolicyFailure, stdout.String(), stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "weak-dh") || !strings.Contains(out, "1024-bit Diffie-Hellman prime") {
		t.Fatalf("stdout does not report the weak-dh failure:\n%s", out)
	}

	host, port = newDHEServer(t, 2048)
	stdout.Reset()
	code = run([]string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--fail-on", "weak-dh", "--no-clear"}, &stdout, &stderr)
	if code != exitCodeOK {
		t.Fatalf("run() exit code = %d for a 2048-bit prime\nstdout:\n%s", code, stdout.String())
	}
	if !strings.Contains(stdout.String(), "Diffie-Hellman Parameters: 2048-bit prime with TLS_DHE_") {
		t.Fatalf("weak-dh did not measure the prime:\n%s", stdout.String())
	}
}

func TestRunFailOnWeakDHPassesWithoutDHE(t *testing.T) {
	host, port := newTLS12CurveServer(t, tls.X25519)
	var stdout, stderr bytes.Buffer
	code := run([]string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--fail-on", "weak-dh", "--no-clear"}, &stdout, &stderr)
	if code != exitCodeOK {
		t.Fatalf("run() exit code = %d, want 0 for a server without DHE\nstdout:\n%s", code, stdout.String())
	}
	if strings.Contains(stdout.String(), "Diffie-Hellman") {
		t.Fatalf("stdout mentions Diffie-Hellman for a server without DHE:\n%s", stdout.String())
	}
}

func TestRunBaselineFailsOnNewWeakDH(t *testing.T) {
	host, port := newDHEServer(t, 1024)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--enum-groups", "--json", "--no-clear"}, &stdout, &stderr); code != exitCodeOK {
		t.Fatalf("recording the baseline failed: %d", code)
	}

	// The same endpoint, recorded when its prime was still 2048 bits.
	var raw map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &raw); err != nil {
		t.Fatalf("baseline is not JSON: %v", err)
	}
	for _, result := range raw["results"].([]any) {
		if dh, ok := result.(map[string]any)["dh_parameters"].(map[string]any); ok {
			dh["bits"], dh["weak"] = 2048, false
		}
	}
	data, _ := json.Marshal(raw)
	baselinePath := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(baselinePath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	code := run([]string{"--host", host, "--port", port, "--min-version", "1.2", "--skip-verify", "--baseline", baselinePath, "--no-clear"}, &stdout, &stderr)
	if code != exitCodePolicyFailure {
		t.Fatalf("run() exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, exitCodePolicyFailure, stdout.String(), stderr.String())
	}
	if out := stdout.String(); !strings.Contains(out, "now uses a weak 1024-bit Diffie-Hellman prime") {
		t.Fatalf("stdout does not report the regression:\n%s", out)
	}
}
