package output

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/scan"
)

func fleetTestReports(t *testing.T) []TargetReport {
	cert := cbomTestCert(t, "fleet.test", true) // valid until 2026-12-31
	pq := scan.KeyExchangeGroupResult{Name: "X25519MLKEM768", PostQuantum: true, Evidence: scan.GroupEvidenceHandshake}
	classical := scan.KeyExchangeGroupResult{Name: "X25519"}
	return []TargetReport{
		{ // modern host, post-quantum, policy passes
			Host: "a.test", Port: "443", ScannerVersion: "v9.9.9",
			Results: []scan.TLSScanResult{
				{Version: "TLS 1.2", Supported: true, Certificate: cert, CertValidationStatus: scan.CertValidationValid},
				{Version: "TLS 1.3", Supported: true, Certificate: cert, CertValidationStatus: scan.CertValidationValid, KeyExchangeGroups: []scan.KeyExchangeGroupResult{pq, classical}},
			},
			Policy: &policy.Result{Enabled: true, Name: "modern", Passed: true},
		},
		{ // legacy host without TLS 1.3, policy fails twice
			Host: "b.test", Port: "443", ScannerVersion: "v9.9.9",
			Results: []scan.TLSScanResult{
				{Version: "TLS 1.0", Supported: true, Certificate: cert, CertValidationStatus: scan.CertValidationInvalid},
				{Version: "TLS 1.2", Supported: true, Certificate: cert, CertValidationStatus: scan.CertValidationInvalid},
				{Version: "TLS 1.3", Supported: false},
			},
			Policy: &policy.Result{Enabled: true, Name: "modern", Passed: false, Failures: []policy.Failure{
				{Check: "legacy-tls", Version: "TLS 1.0"}, {Check: "legacy-tls", Version: "TLS 1.1"}, {Check: "weak-cipher", Version: "TLS 1.2"},
			}},
		},
		{Host: "c.test", Port: "443", ScannerVersion: "v9.9.9", Error: "dial tcp: i/o timeout", ExitCode: 1},
		{ // TLS 1.3 only, enumerated, no post-quantum group
			Host: "d.test", Port: "8443", ServerName: "d.example", ScannerVersion: "v9.9.9",
			Results: []scan.TLSScanResult{
				{Version: "TLS 1.3", Supported: true, Certificate: cert, CertValidationStatus: scan.CertValidationValid, KeyExchangeGroups: []scan.KeyExchangeGroupResult{classical}},
			},
			Policy: &policy.Result{Enabled: true, Name: "modern", Passed: false, Failures: []policy.Failure{{Check: "weak-cipher"}}},
		},
	}
}

func TestBuildFleetSummaryCountsTheFleet(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC) // 10.5 days before the certificates expire
	summary := BuildFleetSummary(fleetTestReports(t), now)

	if summary.Targets != 4 || summary.Scanned != 3 || summary.Failed != 1 || !reflect.DeepEqual(summary.FailedTargets, []string{"c.test:443"}) {
		t.Fatalf("targets/scanned/failed = %d/%d/%d %v", summary.Targets, summary.Scanned, summary.Failed, summary.FailedTargets)
	}
	if summary.Policy == nil || summary.Policy.Evaluated != 3 || summary.Policy.Passed != 1 || summary.Policy.Failed != 2 {
		t.Fatalf("policy = %+v, want 3 evaluated, 1 passed, 2 failed", summary.Policy)
	}
	// A target counts once per check however many versions failed it.
	wantChecks := []FleetCount{{Name: "weak-cipher", Targets: 2}, {Name: "legacy-tls", Targets: 1}}
	if !reflect.DeepEqual(summary.Policy.FailuresByCheck, wantChecks) {
		t.Fatalf("failures by check = %v, want %v", summary.Policy.FailuresByCheck, wantChecks)
	}
	wantVersions := []FleetCount{{"TLS 1.0", 1}, {"TLS 1.1", 0}, {"TLS 1.2", 2}, {"TLS 1.3", 2}}
	if !reflect.DeepEqual(summary.TLSVersions, wantVersions) {
		t.Fatalf("tls versions = %v, want %v", summary.TLSVersions, wantVersions)
	}
	if !reflect.DeepEqual(summary.LegacyTLS, []string{"b.test:443"}) {
		t.Fatalf("legacy = %v", summary.LegacyTLS)
	}
	if !reflect.DeepEqual(summary.NoTLS13, []string{"b.test:443"}) {
		t.Fatalf("no TLS 1.3 = %v", summary.NoTLS13)
	}
	// b.test has no enumerated groups, so it is neither accepting nor missing.
	pq := summary.PostQuantum
	if pq.Checked != 2 || pq.Accepting != 1 || !reflect.DeepEqual(pq.Missing, []string{"d.test:8443 sni=d.example"}) {
		t.Fatalf("post-quantum = %+v", pq)
	}
	certs := summary.Certificates
	if !reflect.DeepEqual(certs.Invalid, []string{"b.test:443"}) || len(certs.Expired) != 0 {
		t.Fatalf("certificates = %+v", certs)
	}
	if len(certs.ExpiringSoon) != 3 || certs.ExpiringSoon[0].Days != 10 || certs.Earliest == nil || certs.Earliest.Days != 10 {
		t.Fatalf("expiry = %+v earliest %+v, want three targets at 10 days", certs.ExpiringSoon, certs.Earliest)
	}
}

func TestBuildFleetSummaryFlagsExpiredCertificatesAndHandlesAnEmptyFleet(t *testing.T) {
	later := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	summary := BuildFleetSummary(fleetTestReports(t)[:1], later)
	if !reflect.DeepEqual(summary.Certificates.Expired, []string{"a.test:443"}) || len(summary.Certificates.ExpiringSoon) != 0 {
		t.Fatalf("an expired certificate is expired, not expiring soon: %+v", summary.Certificates)
	}

	if summary.Certificates.Earliest != nil {
		t.Fatalf("an expired certificate is not the next one to expire: %+v", summary.Certificates.Earliest)
	}

	empty := BuildFleetSummary(nil, later)
	if empty.Targets != 0 || empty.Policy != nil || len(empty.TLSVersions) != 4 {
		t.Fatalf("empty fleet = %+v", empty)
	}
}

func TestPrintFleetSummary(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	PrintFleetSummary(&out, BuildFleetSummary(fleetTestReports(t), now))
	text := out.String()
	for _, want := range []string{
		"Fleet Summary:",
		"Targets: 3 scanned, 1 failed (c.test:443)",
		"Policy: 1 passed, 2 failed of 3 (weak-cipher 2, legacy-tls 1)",
		"TLS accepted by targets: 1.0 1, 1.1 0, 1.2 2, 1.3 2",
		"Legacy TLS (1.0 or 1.1): 1 (b.test:443)",
		"Without TLS 1.3: 1 (b.test:443)",
		"Post-quantum key exchange: 1 of 2 checked (d.test:8443 sni=d.example)",
		"Certificates: 1 invalid (b.test:443), 0 expired, 3 expiring within 30 days",
		"3 expiring within 30 days (a.test:443 in 10 days, b.test:443 in 10 days, d.test:8443 sni=d.example in 10 days)",
		"Next certificate to expire: a.test:443 in 10 days",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("fleet summary does not contain %q:\n%s", want, text)
		}
	}

	var plain bytes.Buffer
	PrintFleetSummary(&plain, BuildFleetSummary(fleetTestReports(t)[2:3], now))
	if !strings.Contains(plain.String(), "not checked (use --enum-groups)") {
		t.Errorf("without enumerated groups the summary must say post-quantum was not checked:\n%s", plain.String())
	}
}

func TestFleetNamesTruncatesLongLists(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e", "f", "g"}
	if got := fleetNames(names); got != " (a, b, c, d, e and 2 more)" {
		t.Fatalf("fleetNames = %q", got)
	}
	if fleetNames(nil) != "" {
		t.Fatal("no names, no text")
	}
}

func TestBuildJSONBatchReportCarriesTheSummary(t *testing.T) {
	data, err := BuildJSONBatchReport("v9.9.9", time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC), fleetTestReports(t), BatchRunMetadata{TargetCount: 4})
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		SchemaVersion string        `json:"schema_version"`
		Summary       *FleetSummary `json:"summary"`
	}
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != JSONSchemaVersion || decoded.Summary == nil || decoded.Summary.Scanned != 3 || decoded.Summary.Failed != 1 {
		t.Fatalf("batch JSON summary = %+v (schema %s)", decoded.Summary, decoded.SchemaVersion)
	}
}
