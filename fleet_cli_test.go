package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/olelbis/tlsanalyzer/output"
)

func writeBatchTargets(t *testing.T, host, port string, count int) string {
	t.Helper()
	var entries []string
	for i := 0; i < count; i++ {
		entries = append(entries, `{"host":"`+host+`","port":"`+port+`","sni":"alias`+string(rune('a'+i))+`.test"}`)
	}
	path := filepath.Join(t.TempDir(), "targets.json")
	if err := os.WriteFile(path, []byte("["+strings.Join(entries, ",")+"]"), 0640); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunBatchPrintsFleetSummary(t *testing.T) {
	server, host, port := newMainLocalTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	defer server.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--targets-file", writeBatchTargets(t, host, port, 2),
		"--min-version", "1.3", "--skip-verify", "--no-clear",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d\nstdout:\n%s\nstderr:\n%s", code, stdout.String(), stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{"Batch Summary:", "Fleet Summary:", "Targets: 2 scanned, 0 failed", "Without TLS 1.3: 0", "Post-quantum key exchange: not checked"} {
		if !strings.Contains(text, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, text)
		}
	}
}

func TestRunBatchOfOneTargetSkipsFleetSummary(t *testing.T) {
	server, host, port := newMainLocalTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	defer server.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--targets-file", writeBatchTargets(t, host, port, 1),
		"--min-version", "1.3", "--skip-verify", "--no-clear",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d\nstderr:\n%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "Fleet Summary:") {
		t.Fatalf("one target is not a fleet:\n%s", stdout.String())
	}
}

func TestRunBatchJSONHasSummaryAndNoHumanText(t *testing.T) {
	server, host, port := newMainLocalTLSServer(t, tls.VersionTLS13, tls.VersionTLS13)
	defer server.Close()

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"--targets-file", writeBatchTargets(t, host, port, 2),
		"--min-version", "1.3", "--skip-verify", "--no-clear", "--json",
	}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() exit code = %d\nstderr:\n%s", code, stderr.String())
	}
	var report output.JSONBatchReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("--json stdout must stay pure JSON: %v\n%s", err, stdout.String())
	}
	if report.SchemaVersion != "1.1" || report.Summary == nil || report.Summary.Targets != 2 || report.Summary.Scanned != 2 {
		t.Fatalf("summary = %+v (schema %s)", report.Summary, report.SchemaVersion)
	}
	if got := report.Summary.TLSVersions[3]; got.Name != "TLS 1.3" || got.Targets != 2 {
		t.Fatalf("TLS 1.3 count = %+v, want 2 targets", got)
	}
}
