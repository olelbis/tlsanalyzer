package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/olelbis/tlsanalyzer/scan"
)

func TestJSONReportDHParameters(t *testing.T) {
	at := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	results := []scan.TLSScanResult{
		{Version: "TLS 1.2", VersionID: 0x0303, Supported: true, Status: "supported", DHParameters: &scan.DHParametersResult{
			Bits: 1024, Weak: true, CipherSuite: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", Evidence: scan.DHEvidenceServerKeyExchange,
			Group: "RFC 2409 Oakley group 2 (1024-bit MODP)", PrimeSHA256: "3f35a3f5f6c4376a744acad409bb22f8d897f949d2311d885adaa890981b67a0",
		}},
		{Version: "TLS 1.1", VersionID: 0x0302, Supported: true, Status: "supported", DHParametersIncomplete: true},
		{Version: "TLS 1.0", VersionID: 0x0301, Supported: true, Status: "supported"},
	}
	data, err := BuildJSONReport("example.com", "443", "", "vtest", at, results)
	if err != nil {
		t.Fatal(err)
	}
	var decoded JSONReport
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	dh := decoded.Results[0].DHParameters
	if dh == nil || dh.Bits != 1024 || !dh.Weak || dh.CipherSuite != "TLS_DHE_RSA_WITH_AES_128_CBC_SHA" || dh.Evidence != "server-key-exchange" {
		t.Fatalf("dh_parameters = %+v", dh)
	}
	if dh.Group != "RFC 2409 Oakley group 2 (1024-bit MODP)" || dh.PrimeSHA256 != "3f35a3f5f6c4376a744acad409bb22f8d897f949d2311d885adaa890981b67a0" {
		t.Fatalf("dh_parameters group/fingerprint = %q / %q", dh.Group, dh.PrimeSHA256)
	}
	if decoded.Results[1].DHParameters != nil || !decoded.Results[1].DHParametersIncomplete {
		t.Fatalf("TLS 1.1 = %+v, want only dh_parameters_incomplete", decoded.Results[1])
	}
	if decoded.Results[2].DHParameters != nil || decoded.Results[2].DHParametersIncomplete {
		t.Fatalf("TLS 1.0 = %+v, want no DH fields", decoded.Results[2])
	}
	if strings.Count(string(data), `"dh_parameters"`) != 1 || strings.Count(string(data), `"dh_parameters_incomplete"`) != 1 {
		t.Fatalf("unexpected DH fields in the report:\n%s", data)
	}
}

func TestPrintTLSPostureDHParameters(t *testing.T) {
	var out bytes.Buffer
	PrintTLSPosture(&out, scan.TLSScanResult{VersionID: 0x0303, DHParameters: &scan.DHParametersResult{Bits: 2048, CipherSuite: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}})
	if got := out.String(); !strings.Contains(got, "Diffie-Hellman Parameters: 2048-bit prime with TLS_DHE_RSA_WITH_AES_128_GCM_SHA256") {
		t.Fatalf("output = %q", got)
	}
	out.Reset()
	PrintTLSPosture(&out, scan.TLSScanResult{VersionID: 0x0303, DHParametersIncomplete: true})
	if got := out.String(); !strings.Contains(got, "Diffie-Hellman evidence is incomplete") {
		t.Fatalf("output = %q", got)
	}
	out.Reset()
	PrintTLSPosture(&out, scan.TLSScanResult{VersionID: 0x0303})
	if got := out.String(); strings.Contains(got, "Diffie-Hellman") {
		t.Fatalf("output mentions Diffie-Hellman without evidence: %q", got)
	}
}
