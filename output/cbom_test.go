package output

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/scan"
	"github.com/olelbis/tlsanalyzer/utils"
)

var cbomTestTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func cbomTestCert(t *testing.T, cn string, ecdsaKey bool) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"Example"}},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	var der []byte
	var err error
	if ecdsaKey {
		key, kerr := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if kerr != nil {
			t.Fatal(kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	} else {
		key, kerr := rsa.GenerateKey(rand.Reader, 2048)
		if kerr != nil {
			t.Fatal(kerr)
		}
		der, err = x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	}
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func cbomTestResults(t *testing.T) []scan.TLSScanResult {
	leaf := cbomTestCert(t, "example.test", true)
	issuer := cbomTestCert(t, "Example Root", false)
	chain := utils.ExtractCertInfos([]*x509.Certificate{leaf, issuer})
	return []scan.TLSScanResult{
		{Version: "TLS 1.0", Supported: false, Status: "unsupported"},
		{
			Version:               "TLS 1.2",
			Supported:             true,
			NegotiatedCipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
			CipherSuites:          []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "TLS_RSA_WITH_3DES_EDE_CBC_SHA"},
			CipherSuitesObserved:  true,
			CipherDiscovery:       "probe",
			KeyExchangeGroups:     []scan.KeyExchangeGroupResult{{Name: "CurveP256"}},
			KeyExchangeSignatures: []string{"rsa_pss_rsae_sha256"},
			DHParameters:          &scan.DHParametersResult{Bits: 1024},
			Certificate:           leaf,
			CertInfos:             chain,
		},
		{
			Version:               "TLS 1.3",
			Supported:             true,
			NegotiatedCipherSuite: "TLS_AES_128_GCM_SHA256",
			CipherSuites:          []string{"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"},
			CipherSuitesObserved:  true,
			CipherDiscovery:       "probe",
			KeyExchangeGroup:      "X25519MLKEM768",
			KeyExchangeGroups: []scan.KeyExchangeGroupResult{
				{Name: "X25519MLKEM768", PostQuantum: true},
				{Name: "X25519"},
			},
			Certificate: leaf,
			CertInfos:   chain,
		},
	}
}

// cbomSchema holds the parts of the CycloneDX 1.6 JSON schema that the export
// uses: every object is closed (additionalProperties false) and its string
// fields are enums. It is written from the published schema so the test can
// catch a field or value the schema would reject.
var cbomSchema = map[string]map[string][]string{
	"cryptoProperties":                {"assetType": {"algorithm", "certificate", "protocol", "related-crypto-material"}, "algorithmProperties": nil, "certificateProperties": nil, "relatedCryptoMaterialProperties": nil, "protocolProperties": nil, "oid": nil},
	"algorithmProperties":             {"primitive": {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"}, "parameterSetIdentifier": nil, "curve": nil, "mode": {"cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown"}, "classicalSecurityLevel": nil, "nistQuantumSecurityLevel": nil},
	"certificateProperties":           {"subjectName": nil, "issuerName": nil, "notValidBefore": nil, "notValidAfter": nil, "signatureAlgorithmRef": nil, "subjectPublicKeyRef": nil, "certificateFormat": nil},
	"relatedCryptoMaterialProperties": {"type": {"private-key", "public-key", "secret-key", "key", "ciphertext", "signature", "digest", "initialization-vector", "nonce", "seed", "salt", "shared-secret", "tag", "additional-data", "password", "credential", "token", "other", "unknown"}, "size": nil, "algorithmRef": nil},
	"protocolProperties":              {"type": {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}, "version": nil, "cipherSuites": nil},
	"cipherSuite":                     {"name": nil, "algorithms": nil, "identifiers": nil},
}

func checkClosedObject(t *testing.T, where, kind string, obj map[string]any) {
	t.Helper()
	fields, ok := cbomSchema[kind]
	if !ok {
		t.Fatalf("%s: no schema for %s", where, kind)
	}
	for key, value := range obj {
		allowed, known := fields[key]
		if !known {
			t.Errorf("%s: field %q is not in the CycloneDX 1.6 %s object", where, key, kind)
			continue
		}
		if allowed == nil {
			continue
		}
		text, _ := value.(string)
		found := false
		for _, candidate := range allowed {
			if candidate == text {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: %s.%s = %q is not an allowed value %v", where, kind, key, text, allowed)
		}
	}
}

func decodeCBOM(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("CBOM is not JSON: %v", err)
	}
	return doc
}

func validateCBOM(t *testing.T, doc map[string]any) {
	t.Helper()
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" {
		t.Fatalf("bomFormat/specVersion = %v/%v", doc["bomFormat"], doc["specVersion"])
	}
	serial, _ := doc["serialNumber"].(string)
	if len(serial) != len("urn:uuid:")+36 || !strings.HasPrefix(serial, "urn:uuid:") {
		t.Fatalf("serialNumber = %q, want a urn:uuid", serial)
	}
	refs := map[string]bool{}
	components, _ := doc["components"].([]any)
	for _, raw := range components {
		component := raw.(map[string]any)
		ref, _ := component["bom-ref"].(string)
		if ref == "" || refs[ref] {
			t.Fatalf("bom-ref %q is empty or repeated", ref)
		}
		refs[ref] = true
		if component["type"] != "cryptographic-asset" || component["name"] == "" {
			t.Fatalf("component %q: type/name = %v/%v", ref, component["type"], component["name"])
		}
		crypto := component["cryptoProperties"].(map[string]any)
		checkClosedObject(t, ref, "cryptoProperties", crypto)
		for _, kind := range []string{"algorithmProperties", "certificateProperties", "relatedCryptoMaterialProperties", "protocolProperties"} {
			if sub, ok := crypto[kind].(map[string]any); ok {
				checkClosedObject(t, ref, kind, sub)
			}
		}
		if protocol, ok := crypto["protocolProperties"].(map[string]any); ok {
			for _, suite := range protocol["cipherSuites"].([]any) {
				checkClosedObject(t, ref, "cipherSuite", suite.(map[string]any))
			}
		}
	}
	// Every reference points at a component that exists.
	var walk func(v any)
	walk = func(v any) {
		switch value := v.(type) {
		case map[string]any:
			for key, inner := range value {
				if strings.HasSuffix(key, "Ref") {
					if !refs[inner.(string)] {
						t.Errorf("%s = %v does not match any bom-ref", key, inner)
					}
				}
				walk(inner)
			}
		case []any:
			for _, inner := range value {
				walk(inner)
			}
		}
	}
	for _, raw := range components {
		walk(raw.(map[string]any)["cryptoProperties"])
	}
	dependencies, _ := doc["dependencies"].([]any)
	for _, raw := range dependencies {
		dep := raw.(map[string]any)
		if !refs[dep["ref"].(string)] {
			t.Errorf("dependency ref %v does not match any bom-ref", dep["ref"])
		}
		for _, target := range dep["dependsOn"].([]any) {
			if !refs[target.(string)] {
				t.Errorf("dependsOn %v does not match any bom-ref", target)
			}
		}
	}
}

func componentByRefPrefix(doc map[string]any, prefix string) []map[string]any {
	var out []map[string]any
	for _, raw := range doc["components"].([]any) {
		component := raw.(map[string]any)
		if strings.HasPrefix(component["bom-ref"].(string), prefix) {
			out = append(out, component)
		}
	}
	return out
}

func TestBuildCBOMReportInventoriesProtocolsSuitesAndCertificates(t *testing.T) {
	data, err := BuildCBOMReport("example.test", "443", "", "v9.9.9", cbomTestResults(t), cbomTestTime)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeCBOM(t, data)
	validateCBOM(t, doc)

	protocols := componentByRefPrefix(doc, "crypto/protocol/")
	if len(protocols) != 2 {
		t.Fatalf("protocol components = %d, want only the 2 supported versions", len(protocols))
	}
	names := []string{protocols[0]["name"].(string), protocols[1]["name"].(string)}
	if !reflect.DeepEqual(names, []string{"TLSv1.2", "TLSv1.3"}) {
		t.Fatalf("protocol names = %v", names)
	}
	tls12 := protocols[0]["cryptoProperties"].(map[string]any)["protocolProperties"].(map[string]any)
	if tls12["type"] != "tls" || tls12["version"] != "1.2" {
		t.Fatalf("TLS 1.2 protocolProperties = %v", tls12)
	}
	suites := tls12["cipherSuites"].([]any)
	if len(suites) != 3 {
		t.Fatalf("TLS 1.2 cipher suites = %d, want 3", len(suites))
	}
	first := suites[0].(map[string]any)
	if first["name"] != "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" || !reflect.DeepEqual(first["identifiers"], []any{"0xC0", "0x2B"}) {
		t.Fatalf("first suite = %v, want name and identifiers 0xC0 0x2B", first)
	}

	// The certificate is inventoried once for both versions, with its chain.
	certs := componentByRefPrefix(doc, "crypto/certificate/")
	if len(certs) != 2 {
		t.Fatalf("certificates = %d, want leaf and issuer", len(certs))
	}
	leaf := certs[0]["cryptoProperties"].(map[string]any)["certificateProperties"].(map[string]any)
	if !strings.Contains(leaf["subjectName"].(string), "example.test") || leaf["certificateFormat"] != "X.509" {
		t.Fatalf("leaf certificateProperties = %v", leaf)
	}
	if leaf["notValidAfter"] != "2026-12-31T00:00:00Z" {
		t.Fatalf("notValidAfter = %v", leaf["notValidAfter"])
	}
	keys := componentByRefPrefix(doc, "crypto/key/")
	if len(keys) != 2 {
		t.Fatalf("public keys = %d, want 2", len(keys))
	}
	keyProps := keys[0]["cryptoProperties"].(map[string]any)["relatedCryptoMaterialProperties"].(map[string]any)
	if keyProps["type"] != "public-key" || keyProps["size"].(float64) != 256 {
		t.Fatalf("leaf key = %v, want a 256-bit public key", keyProps)
	}
}

func TestBuildCBOMReportDescribesAlgorithms(t *testing.T) {
	data, err := BuildCBOMReport("example.test", "443", "", "v9.9.9", cbomTestResults(t), cbomTestTime)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeCBOM(t, data)
	type want struct{ primitive, mode string }
	byName := map[string]want{}
	for _, c := range componentByRefPrefix(doc, "crypto/algorithm/") {
		props := c["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
		mode, _ := props["mode"].(string)
		byName[c["name"].(string)+"/"+props["primitive"].(string)] = want{props["primitive"].(string), mode}
	}
	for name, mode := range map[string]string{
		"AES-128-GCM/ae":                "gcm",
		"AES-256-CBC/block-cipher":      "cbc",
		"3DES-EDE-CBC/block-cipher":     "cbc",
		"ChaCha20-Poly1305/ae":          "",
		"HMAC-SHA-1/mac":                "",
		"SHA-256/hash":                  "",
		"ECDHE/key-agree":               "",
		"ECDSA/signature":               "",
		"RSA/pke":                       "",
		"X25519MLKEM768/kem":            "",
		"X25519/key-agree":              "",
		"DH-1024/key-agree":             "",
		"ECDSA-P-256/signature":         "",
		"RSA-2048/pke":                  "",
		"ECDSA-SHA256/signature":        "",
		"SHA256-RSA/signature":          "",
		"rsa_pss_rsae_sha256/signature": "",
	} {
		got, ok := byName[name]
		if !ok {
			t.Errorf("algorithm %q is missing; have %v", name, keysOf(byName))
			continue
		}
		if got.mode != mode {
			t.Errorf("algorithm %q mode = %q, want %q", name, got.mode, mode)
		}
	}
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestBuildCBOMReportNamesAWellKnownDHGroup(t *testing.T) {
	results := []scan.TLSScanResult{
		{Version: "TLS 1.2", Supported: true, NegotiatedCipherSuite: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", DHParameters: &scan.DHParametersResult{Bits: 2048, Group: "RFC 7919 ffdhe2048"}},
		{Version: "TLS 1.1", Supported: true, NegotiatedCipherSuite: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", DHParameters: &scan.DHParametersResult{Bits: 2048, Group: "RFC 7919 ffdhe2048"}},
		{Version: "TLS 1.0", Supported: true, NegotiatedCipherSuite: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", DHParameters: &scan.DHParametersResult{Bits: 2048}},
	}
	data, err := BuildCBOMReport("example.test", "443", "", "v9.9.9", results, cbomTestTime)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeCBOM(t, data)
	validateCBOM(t, doc)
	var named, unnamed int
	for _, c := range componentByRefPrefix(doc, "crypto/algorithm/key-agree/") {
		switch c["name"] {
		case "RFC 7919 ffdhe2048":
			named++
		case "DH-2048":
			unnamed++
		}
	}
	if named != 1 || unnamed != 1 {
		t.Fatalf("named/unnamed DH components = %d/%d, want the shared group once and the unnamed prime once", named, unnamed)
	}
}

func TestBuildCBOMBatchReportSharesAlgorithmsAndCarriesPolicy(t *testing.T) {
	results := cbomTestResults(t)
	reports := []TargetReport{
		{Host: "a.test", Port: "443", ScannerVersion: "v9.9.9", Results: results, Policy: &policy.Result{Enabled: true, Name: "modern", Passed: true}},
		{Host: "b.test", Port: "8443", ScannerVersion: "v9.9.9", StartTLS: "smtp", Results: results, Policy: &policy.Result{Enabled: true, Name: "modern", Passed: false}},
		{Host: "c.test", Port: "443", ScannerVersion: "v9.9.9", Error: "dial failed", ExitCode: 1},
	}
	data, err := BuildCBOMBatchReport(reports, cbomTestTime)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeCBOM(t, data)
	validateCBOM(t, doc)

	protocols := componentByRefPrefix(doc, "crypto/protocol/")
	if len(protocols) != 4 {
		t.Fatalf("protocols = %d, want 2 versions for each of the 2 reachable targets", len(protocols))
	}
	seen := map[string]bool{}
	for _, p := range protocols {
		for _, prop := range p["properties"].([]any) {
			prop := prop.(map[string]any)
			if prop["name"] == "tlsanalyzer:policy" {
				seen[prop["value"].(string)] = true
			}
		}
	}
	if !seen["modern:pass"] || !seen["modern:fail"] {
		t.Fatalf("policy properties = %v, want modern:pass and modern:fail", seen)
	}
	if got := len(componentByRefPrefix(doc, "crypto/certificate/")); got != 2 {
		t.Fatalf("certificates = %d, want the chain once for both targets", got)
	}
	if strings.Contains(string(data), "c.test") {
		t.Fatalf("a target that failed must not appear in the CBOM")
	}
}

func TestBuildCBOMReportIsDeterministicAndHandlesNoEvidence(t *testing.T) {
	results := cbomTestResults(t)
	a, _ := BuildCBOMReport("example.test", "443", "", "v9.9.9", results, cbomTestTime)
	b, _ := BuildCBOMReport("example.test", "443", "", "v9.9.9", results, cbomTestTime)
	if string(a) != string(b) {
		t.Fatal("the same scan must serialize the same way")
	}

	empty, err := BuildCBOMReport("example.test", "443", "", "v9.9.9", []scan.TLSScanResult{{Version: "TLS 1.2", Status: "unsupported"}}, cbomTestTime)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeCBOM(t, empty)
	validateCBOM(t, doc)
	if _, has := doc["components"]; has {
		t.Fatalf("a scan without a supported version must have no components")
	}
}

func TestSuiteAlgorithmsParsesSuiteNames(t *testing.T) {
	cases := map[string][]string{
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384":         {"ECDHE", "RSA", "AES-256-GCM", "SHA-384"},
		"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256": {"ECDHE", "ECDSA", "ChaCha20-Poly1305", "SHA-256"},
		"TLS_RSA_WITH_AES_128_CBC_SHA256":               {"RSA", "AES-128-CBC", "HMAC-SHA-256"},
		"TLS_ECDHE_RSA_WITH_RC4_128_SHA":                {"ECDHE", "RSA", "RC4-128", "HMAC-SHA-1"},
		"TLS_AES_256_GCM_SHA384":                        {"AES-256-GCM", "SHA-384"},
		"TLS_CHACHA20_POLY1305_SHA256":                  {"ChaCha20-Poly1305", "SHA-256"},
	}
	for suite, want := range cases {
		var got []string
		for _, spec := range suiteAlgorithms(suite) {
			got = append(got, spec.name)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s -> %v, want %v", suite, got, want)
		}
	}
	// Suites crypto/tls does not implement still get their registry bytes.
	for suite, want := range map[string][]string{
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384": {"0xC0", "0x24"},
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384":   {"0xC0", "0x28"},
		"TLS_RSA_WITH_AES_256_CBC_SHA256":         {"0x00", "0x3D"},
	} {
		if got := suiteIdentifiers(suite); !reflect.DeepEqual(got, want) {
			t.Errorf("suiteIdentifiers(%s) = %v, want %v", suite, got, want)
		}
	}
	if suiteIdentifiers("TLS_NOT_A_SUITE") != nil {
		t.Fatal("an unknown suite has no identifiers")
	}
}

func TestCBOMFilePath(t *testing.T) {
	for in, want := range map[string]string{
		"inventory":       "inventory.cdx.json",
		"inventory.cdx":   "inventory.cdx.cdx.json",
		"bom.cdx.json":    "bom.cdx.json",
		"/tmp/fleet.json": "/tmp/fleet.json",
	} {
		if got := CBOMFilePath(in); got != want {
			t.Errorf("CBOMFilePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWriteCBOMReportToFileAddsSuffix(t *testing.T) {
	dir := t.TempDir()
	results := cbomTestResults(t)
	if err := WriteCBOMReportToFile("example.test", "443", "", "v9.9.9", results, filepath.Join(dir, "inventory"), cbomTestTime); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "inventory.cdx.json")); err != nil {
		t.Fatalf("expected inventory.cdx.json: %v", err)
	}
	if err := WriteCBOMReportToFile("example.test", "443", "", "v9.9.9", results, filepath.Join(dir, "bom.cdx.json"), cbomTestTime); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "bom.cdx.json")); err != nil {
		t.Fatalf("a name that ends in .json is kept: %v", err)
	}
}

func TestBuildCBOMReportLinksEachVersionToTheCertificateItServed(t *testing.T) {
	rsaCert := cbomTestCert(t, "rsa.test", false)
	ecCert := cbomTestCert(t, "ec.test", true)
	results := []scan.TLSScanResult{
		{Version: "TLS 1.0", Supported: true, NegotiatedCipherSuite: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Certificate: rsaCert},
		{Version: "TLS 1.2", Supported: true, NegotiatedCipherSuite: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", Certificate: ecCert},
		{Version: "TLS 1.3", Supported: true, NegotiatedCipherSuite: "TLS_AES_128_GCM_SHA256"},
	}
	data, err := BuildCBOMReport("example.test", "443", "", "v9.9.9", results, cbomTestTime)
	if err != nil {
		t.Fatal(err)
	}
	doc := decodeCBOM(t, data)
	validateCBOM(t, doc)
	if got := len(componentByRefPrefix(doc, "crypto/certificate/")); got != 2 {
		t.Fatalf("certificates = %d, want both the RSA and the ECDSA certificate", got)
	}

	subjectOf := map[string]string{}
	for _, c := range componentByRefPrefix(doc, "crypto/certificate/") {
		props := c["cryptoProperties"].(map[string]any)["certificateProperties"].(map[string]any)
		subjectOf[c["bom-ref"].(string)] = props["subjectName"].(string)
	}
	served := map[string]string{}
	for _, raw := range doc["dependencies"].([]any) {
		dep := raw.(map[string]any)
		ref := dep["ref"].(string)
		if !strings.HasPrefix(ref, "crypto/protocol/") {
			continue
		}
		served[ref] = ""
		for _, target := range dep["dependsOn"].([]any) {
			if subject, ok := subjectOf[target.(string)]; ok {
				served[ref] = subject
			}
		}
	}
	want := map[string]string{
		"crypto/protocol/tls@1.0#example.test:443": "CN=rsa.test,O=Example",
		"crypto/protocol/tls@1.2#example.test:443": "CN=ec.test,O=Example",
		"crypto/protocol/tls@1.3#example.test:443": "",
	}
	if !reflect.DeepEqual(served, want) {
		t.Fatalf("certificates served per version = %v, want %v", served, want)
	}
}
