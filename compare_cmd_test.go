package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/olelbis/tlsanalyzer/output"
	"github.com/olelbis/tlsanalyzer/scan"
)

func versionResult(name string, id uint16, supported bool) scan.TLSScanResult {
	status := scan.ScanStatusUnsupported
	if supported {
		status = scan.ScanStatusSupported
	}
	return scan.TLSScanResult{Version: name, VersionID: id, Supported: supported, Status: status}
}

func writeReport(t *testing.T, name, host, port string, results ...scan.TLSScanResult) string {
	t.Helper()
	data, err := output.BuildJSONReport(host, port, "", "vtest", time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC), results)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCompareCmd(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(append([]string{"compare"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestCompareSubcommandPassesWithoutRegressions(t *testing.T) {
	good := []scan.TLSScanResult{versionResult("TLS 1.2", tls.VersionTLS12, true), versionResult("TLS 1.3", tls.VersionTLS13, true)}
	base := writeReport(t, "base.json", "example.com", "443", good...)
	cur := writeReport(t, "cur.json", "example.com", "443", good...)

	code, stdout, stderr := runCompareCmd(base, cur)
	if code != exitCodeOK {
		t.Fatalf("exit code = %d, want 0\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "example.com:443: no regressions") || !strings.Contains(stdout, "Result: passed (1 target(s) compared") {
		t.Fatalf("stdout does not report a pass:\n%s", stdout)
	}
}

func TestCompareSubcommandFailsOnRegression(t *testing.T) {
	base := writeReport(t, "base.json", "example.com", "443",
		versionResult("TLS 1.0", tls.VersionTLS10, false), versionResult("TLS 1.3", tls.VersionTLS13, true))
	cur := writeReport(t, "cur.json", "example.com", "443",
		versionResult("TLS 1.0", tls.VersionTLS10, true), versionResult("TLS 1.3", tls.VersionTLS13, true))

	code, stdout, _ := runCompareCmd(base, cur)
	if code != exitCodePolicyFailure {
		t.Fatalf("exit code = %d, want 3\n%s", code, stdout)
	}
	for _, want := range []string{"example.com:443: 1 regression(s)", "[baseline] TLS 1.0 is now supported", "Result: failed (1 of 1 target(s) regressed)"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}

func TestCompareSubcommandJSONAndFlagPosition(t *testing.T) {
	base := writeReport(t, "base.json", "example.com", "443", versionResult("TLS 1.3", tls.VersionTLS13, true))
	cur := writeReport(t, "cur.json", "example.com", "443", versionResult("TLS 1.3", tls.VersionTLS13, false))

	for _, args := range [][]string{{"--json", base, cur}, {base, "--json", cur}, {base, cur, "--json"}} {
		code, stdout, stderr := runCompareCmd(args...)
		if code != exitCodePolicyFailure {
			t.Fatalf("args %v: exit code = %d, want 3\nstderr:\n%s", args, code, stderr)
		}
		var report compareReport
		if err := json.Unmarshal([]byte(stdout), &report); err != nil {
			t.Fatalf("args %v: stdout is not JSON: %v\n%s", args, err, stdout)
		}
		if report.Passed || len(report.Targets) != 1 || len(report.Targets[0].Failures) != 1 || report.Targets[0].Failures[0].Check != "baseline" {
			t.Fatalf("args %v: report = %+v, want one baseline failure", args, report)
		}
		if report.BaselineWritten == "" || report.CurrentWritten == "" {
			t.Fatalf("args %v: report = %+v, want both generation times", args, report)
		}
	}
}

func TestCompareSubcommandBatchReports(t *testing.T) {
	good := versionResult("TLS 1.3", tls.VersionTLS13, true)
	bad := versionResult("TLS 1.3", tls.VersionTLS13, false)
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	batch := func(name string, reports ...output.TargetReport) string {
		data, err := output.BuildJSONBatchReport("vtest", at, reports, output.BatchRunMetadata{TargetCount: len(reports)})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	base := batch("base.json",
		output.TargetReport{Host: "a.example.com", Port: "443", Results: []scan.TLSScanResult{good}},
		output.TargetReport{Host: "b.example.com", Port: "443", Results: []scan.TLSScanResult{good}},
		output.TargetReport{Host: "gone.example.com", Port: "443", Results: []scan.TLSScanResult{good}})
	cur := batch("cur.json",
		output.TargetReport{Host: "a.example.com", Port: "443", Results: []scan.TLSScanResult{good}},
		output.TargetReport{Host: "b.example.com", Port: "443", Results: []scan.TLSScanResult{bad}},
		output.TargetReport{Host: "new.example.com", Port: "443", Results: []scan.TLSScanResult{good}})

	code, stdout, _ := runCompareCmd(base, cur)
	if code != exitCodePolicyFailure {
		t.Fatalf("exit code = %d, want 3\n%s", code, stdout)
	}
	for _, want := range []string{
		"a.example.com:443: no regressions",
		"b.example.com:443: 1 regression(s)",
		"not in the current report, so not compared: gone.example.com:443",
		"not in the baseline, so not compared: new.example.com:443",
		"Result: failed (1 of 2 target(s) regressed)",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout)
		}
	}
}

func TestCompareSubcommandMixesSingleAndBatchReports(t *testing.T) {
	good := versionResult("TLS 1.3", tls.VersionTLS13, true)
	single := writeReport(t, "single.json", "a.example.com", "443", good)
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	data, err := output.BuildJSONBatchReport("vtest", at, []output.TargetReport{
		{Host: "a.example.com", Port: "443", Results: []scan.TLSScanResult{good}},
	}, output.BatchRunMetadata{TargetCount: 1})
	if err != nil {
		t.Fatal(err)
	}
	batch := filepath.Join(t.TempDir(), "batch.json")
	if err := os.WriteFile(batch, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, stdout, stderr := runCompareCmd(single, batch); code != exitCodeOK {
		t.Fatalf("exit code = %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
}

func TestCompareSubcommandInputErrors(t *testing.T) {
	good := versionResult("TLS 1.3", tls.VersionTLS13, true)
	a := writeReport(t, "a.json", "a.example.com", "443", good)
	b := writeReport(t, "b.json", "b.example.com", "443", good)
	notJSON := filepath.Join(t.TempDir(), "x.json")
	if err := os.WriteFile(notJSON, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	oldSchema := filepath.Join(t.TempDir(), "old.json")
	if err := os.WriteFile(oldSchema, []byte(`{"schema_version":"9.0","results":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no files", nil, "got 0 file(s)"},
		{"one file", []string{a}, "got 1 file(s)"},
		{"three files", []string{a, a, a}, "got 3 file(s)"},
		{"missing file", []string{a, filepath.Join(t.TempDir(), "missing.json")}, "load baseline"},
		{"not a report", []string{a, notJSON}, "not a tlsanalyzer JSON report"},
		{"unsupported schema", []string{oldSchema, a}, "unsupported schema_version"},
		{"no target in common", []string{a, b}, "no target of"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, stdout, stderr := runCompareCmd(tt.args...)
			if code != exitCodeInputRuntimeFailure {
				t.Fatalf("exit code = %d, want 1\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Fatalf("stderr lacks %q:\n%s", tt.want, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout = %q, want nothing on an input error", stdout)
			}
		})
	}

	if code, _, _ := runCompareCmd("--nonsense"); code != exitCodeFlagError {
		t.Fatalf("exit code for an unknown flag = %d, want 2", code)
	}
}

func TestCompareSubcommandNotesStartTLSDifference(t *testing.T) {
	good := versionResult("TLS 1.3", tls.VersionTLS13, true)
	base := writeReport(t, "base.json", "mail.example.com", "25", good)
	data, err := output.BuildJSONReport("mail.example.com", "25", "", "vtest", time.Now(), []scan.TLSScanResult{good})
	if err != nil {
		t.Fatal(err)
	}
	var withStartTLS output.JSONReport
	if err := json.Unmarshal(data, &withStartTLS); err != nil {
		t.Fatal(err)
	}
	withStartTLS.StartTLS = "smtp"
	data, err = output.MarshalJSONReport(withStartTLS)
	if err != nil {
		t.Fatal(err)
	}
	cur := filepath.Join(t.TempDir(), "cur.json")
	if err := os.WriteFile(cur, data, 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCompareCmd(base, cur)
	if code != exitCodeOK || !strings.Contains(stdout, "baseline does not record one") {
		t.Fatalf("exit code = %d, want 0 with the STARTTLS note\n%s", code, stdout)
	}
}
