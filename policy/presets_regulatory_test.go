package policy

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/olelbis/tlsanalyzer/scan"
)

func signedCert(cert *x509.Certificate, algorithm x509.SignatureAlgorithm) *x509.Certificate {
	cert.SignatureAlgorithm = algorithm
	return cert
}

func tls12AndTLS13(cert *x509.Certificate, tls12, tls13 []string) []scan.TLSScanResult {
	return []scan.TLSScanResult{
		unsupportedResult("TLS 1.0", tls.VersionTLS10),
		unsupportedResult("TLS 1.1", tls.VersionTLS11),
		supportedResult("TLS 1.2", tls.VersionTLS12, cert, tls12...),
		supportedResult("TLS 1.3", tls.VersionTLS13, cert, tls13...),
	}
}

func TestRegulatoryPresetsAreKnown(t *testing.T) {
	for _, name := range []string{NameNISTSP80052r2, NameANSSITLS} {
		if !IsKnownName(name) {
			t.Fatalf("%s is not a known policy", name)
		}
		if err := ValidateConfig(Config{Name: name}); err != nil {
			t.Fatalf("ValidateConfig(%s) = %v", name, err)
		}
	}
}

func TestRegulatoryPresetsDoNotEnableWeakCipher(t *testing.T) {
	for _, name := range []string{NameNISTSP80052r2, NameANSSITLS} {
		checks := checksForConfig(Config{Name: name})
		if checks[CheckWeakCipher] || checks[CheckLegacyTLS] {
			t.Fatalf("%s enables weak-cipher or legacy-tls, which would repeat the document lists: %v", name, checks)
		}
		if !checks[CheckCipherAllowlist] || !RequiresCipherProbe(Config{Name: name}) {
			t.Fatalf("%s must run the cipher probe and check the allowlist", name)
		}
	}
	if !RequiresGroupProbe(Config{Name: NameNISTSP80052r2}) {
		t.Fatal("nist-sp800-52r2 checks curves and DH primes, so it needs the group probe")
	}
	if RequiresGroupProbe(Config{Name: NameANSSITLS}) {
		t.Fatal("anssi-tls does not check curves or DH primes and must not trigger the group probe")
	}
}

func TestNISTPassesAConformingServer(t *testing.T) {
	cert := signedCert(ecdsaCert(days(365)), x509.ECDSAWithSHA256)
	results := tls12AndTLS13(cert,
		[]string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"},
		[]string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"})
	if result := Evaluate(results, Config{Name: NameNISTSP80052r2}, presetNow); !result.Passed {
		t.Fatalf("nist-sp800-52r2 should pass: %+v", result.Failures)
	}
}

func TestNISTRequiresTLS13AndForbidsTLS10And11(t *testing.T) {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	tls12Only := []scan.TLSScanResult{
		unsupportedResult("TLS 1.0", tls.VersionTLS10),
		unsupportedResult("TLS 1.1", tls.VersionTLS11),
		supportedResult("TLS 1.2", tls.VersionTLS12, cert, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
		unsupportedResult("TLS 1.3", tls.VersionTLS13),
	}
	if checks := failureChecks(Evaluate(tls12Only, Config{Name: NameNISTSP80052r2}, presetNow)); checks[CheckRequiredTLS] != 1 {
		t.Fatalf("a TLS 1.2 only server must fail required-tls once, got %v", checks)
	}
	legacy := tls12AndTLS13(cert, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"})
	legacy[1] = supportedResult("TLS 1.1", tls.VersionTLS11, cert, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA")
	if checks := failureChecks(Evaluate(legacy, Config{Name: NameNISTSP80052r2}, presetNow)); checks[CheckForbiddenTLS] != 1 {
		t.Fatalf("TLS 1.1 must fail forbidden-tls once, got %v", checks)
	}
}

func TestNISTCipherList(t *testing.T) {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	results := tls12AndTLS13(cert,
		[]string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"},
		[]string{"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"})
	result := Evaluate(results, Config{Name: NameNISTSP80052r2}, presetNow)
	var messages []string
	for _, failure := range result.Failures {
		if failure.Check == CheckCipherAllowlist {
			messages = append(messages, failure.Message)
		}
	}
	if len(messages) != 2 {
		t.Fatalf("want one allowlist failure for TLS 1.2 and one for TLS 1.3, got %v", messages)
	}
	if !strings.Contains(messages[0], "TLS_RSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA") || !strings.Contains(messages[0], NameNISTSP80052r2) {
		t.Fatalf("TLS 1.2 message = %q, want RSA key transport and 3DES named with the preset", messages[0])
	}
	if !strings.Contains(messages[1], "TLS_CHACHA20_POLY1305_SHA256") {
		t.Fatalf("TLS 1.3 message = %q, want ChaCha20 outside the NIST list", messages[1])
	}
}

func TestNISTCertificateRules(t *testing.T) {
	ed := &x509.Certificate{PublicKey: ed25519.PublicKey(make([]byte, 32)), NotBefore: presetNow.Add(-24 * time.Hour), NotAfter: presetNow.Add(days(90))}
	p384 := ecdsaCert(days(90))
	p384.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P384()}
	p521 := ecdsaCert(days(90))
	p521.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P521()}
	tests := []struct {
		name string
		cert *x509.Certificate
		want map[string]int
	}{
		{"ECDSA P-256", signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256), nil},
		{"ECDSA P-384", signedCert(p384, x509.ECDSAWithSHA384), nil},
		{"ECDSA P-521 is outside the P-256/P-384 recommendation", signedCert(p521, x509.ECDSAWithSHA512), map[string]int{CheckCertKey: 2}},
		{"Ed25519 is not in the document", signedCert(ed, x509.PureEd25519), map[string]int{CheckCertKey: 2}},
		{"RSA 2048", signedCert(rsaCert(2048, days(90)), x509.SHA256WithRSA), nil},
		{"RSA 1024", signedCert(rsaCert(1024, days(90)), x509.SHA256WithRSA), map[string]int{CheckCertKey: 2}},
		{"SHA-1 signature", signedCert(rsaCert(2048, days(90)), x509.SHA1WithRSA), map[string]int{CheckCertSignature: 2}},
		{"three years", signedCert(ecdsaCert(days(1096)), x509.ECDSAWithSHA256), nil},
		{"over three years", signedCert(ecdsaCert(days(1097)), x509.ECDSAWithSHA256), map[string]int{CheckCertLifespan: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := tls12AndTLS13(tt.cert, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"})
			got := failureChecks(Evaluate(results, Config{Name: NameNISTSP80052r2}, presetNow))
			if len(got) != len(tt.want) {
				t.Fatalf("failures = %v, want %v", got, tt.want)
			}
			for check, count := range tt.want {
				if got[check] != count {
					t.Fatalf("failures = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestNISTWeakCurveAndDH(t *testing.T) {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	results := tls12AndTLS13(cert, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"})
	results[2].KeyExchangeGroupsIncomplete = true
	got := failureChecks(Evaluate(results, Config{Name: NameNISTSP80052r2}, presetNow))
	if got[CheckWeakCurve] != 1 {
		t.Fatalf("incomplete curve evidence must fail weak-curve, got %v", got)
	}
}

func TestANSSIPassesAConformingServer(t *testing.T) {
	cert := signedCert(rsaCert(2048, days(90)), x509.SHA256WithRSA)
	results := tls12AndTLS13(cert,
		[]string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"},
		[]string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"})
	if result := Evaluate(results, Config{Name: NameANSSITLS}, presetNow); !result.Passed {
		t.Fatalf("anssi-tls should pass: %+v", result.Failures)
	}
	// TLS 1.3 is preferred, not required: a TLS 1.2 only server passes.
	tls12Only := []scan.TLSScanResult{
		unsupportedResult("TLS 1.0", tls.VersionTLS10),
		unsupportedResult("TLS 1.1", tls.VersionTLS11),
		supportedResult("TLS 1.2", tls.VersionTLS12, cert, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
		unsupportedResult("TLS 1.3", tls.VersionTLS13),
	}
	if result := Evaluate(tls12Only, Config{Name: NameANSSITLS}, presetNow); !result.Passed {
		t.Fatalf("anssi-tls should accept TLS 1.2 without TLS 1.3: %+v", result.Failures)
	}
}

func TestANSSICipherListExcludesCBCAndDHE(t *testing.T) {
	cert := signedCert(rsaCert(2048, days(90)), x509.SHA256WithRSA)
	results := tls12AndTLS13(cert,
		[]string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"},
		[]string{"TLS_AES_128_GCM_SHA256"})
	result := Evaluate(results, Config{Name: NameANSSITLS}, presetNow)
	if len(result.Failures) != 1 || result.Failures[0].Check != CheckCipherAllowlist ||
		!strings.Contains(result.Failures[0].Message, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA, TLS_DHE_RSA_WITH_AES_256_GCM_SHA384") {
		t.Fatalf("failures = %+v, want one allowlist failure naming the CBC and DHE suites", result.Failures)
	}
}

func TestANSSICertificateRules(t *testing.T) {
	smallExponent := rsaCert(2048, days(90))
	smallExponent.PublicKey.(*rsa.PublicKey).E = 3
	ed := &x509.Certificate{PublicKey: ed25519.PublicKey(make([]byte, 32)), NotBefore: presetNow.Add(-24 * time.Hour), NotAfter: presetNow.Add(days(90))}
	p521 := ecdsaCert(days(90))
	p521.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P521()}
	p224 := ecdsaCert(days(90))
	p224.PublicKey = &ecdsa.PublicKey{Curve: elliptic.P224()}
	tests := []struct {
		name string
		cert *x509.Certificate
		want map[string]int
	}{
		{"RSA 2048", signedCert(rsaCert(2048, days(90)), x509.SHA256WithRSA), nil},
		{"RSA with a small exponent", signedCert(smallExponent, x509.SHA256WithRSA), map[string]int{CheckCertKey: 2}},
		{"RSA 1024", signedCert(rsaCert(1024, days(90)), x509.SHA256WithRSA), map[string]int{CheckCertKey: 2}},
		{"ECDSA P-521", signedCert(p521, x509.ECDSAWithSHA512), nil},
		{"ECDSA P-224", signedCert(p224, x509.ECDSAWithSHA256), map[string]int{CheckCertKey: 2}},
		{"Ed25519 is preferred by R8", signedCert(ed, x509.PureEd25519), nil},
		{"SHA-1 signature", signedCert(rsaCert(2048, days(90)), x509.SHA1WithRSA), map[string]int{CheckCertSignature: 2}},
		{"825 days", signedCert(ecdsaCert(days(825)), x509.ECDSAWithSHA256), nil},
		{"over 825 days", signedCert(ecdsaCert(days(826)), x509.ECDSAWithSHA256), map[string]int{CheckCertLifespan: 2}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := tls12AndTLS13(tt.cert, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"})
			got := failureChecks(Evaluate(results, Config{Name: NameANSSITLS}, presetNow))
			if len(got) != len(tt.want) {
				t.Fatalf("failures = %v, want %v", got, tt.want)
			}
			for check, count := range tt.want {
				if got[check] != count {
					t.Fatalf("failures = %v, want %v", got, tt.want)
				}
			}
		})
	}
}

func TestRegulatoryPresetsFailWithoutCertificate(t *testing.T) {
	for _, name := range []string{NameNISTSP80052r2, NameANSSITLS} {
		results := tls12AndTLS13(nil, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"})
		got := failureChecks(Evaluate(results, Config{Name: name}, presetNow))
		if got[CheckCertKey] == 0 || got[CheckCertLifespan] == 0 || got[CheckCertSignature] == 0 {
			t.Fatalf("%s without a certificate must fail cert-key, cert-lifespan and cert-signature, got %v", name, got)
		}
	}
}

func TestRegulatoryPresetsRejectContradictingVersions(t *testing.T) {
	err := ValidateConfig(Config{Name: NameNISTSP80052r2, RequiredTLSVersions: []uint16{tls.VersionTLS11}})
	if err == nil || !strings.Contains(err.Error(), NameNISTSP80052r2) {
		t.Fatalf("ValidateConfig() = %v, want a conflict naming the preset", err)
	}
	err = ValidateConfig(Config{Name: NameNISTSP80052r2, ForbiddenTLSVersions: []uint16{tls.VersionTLS13}})
	if err == nil || !strings.Contains(err.Error(), "requires TLS 1.3") {
		t.Fatalf("ValidateConfig() = %v, want TLS 1.3 reported as required", err)
	}
}

func bsiResults(cert *x509.Certificate, tls12, tls13 []string, groups12, groups13 []string) []scan.TLSScanResult {
	results := tls12AndTLS13(cert, tls12, tls13)
	groupResults := func(names []string) []scan.KeyExchangeGroupResult {
		var groups []scan.KeyExchangeGroupResult
		for _, name := range names {
			groups = append(groups, scan.KeyExchangeGroupResult{Name: name, PostQuantum: strings.Contains(name, "MLKEM")})
		}
		return groups
	}
	results[2].KeyExchangeGroups = groupResults(groups12)
	results[3].KeyExchangeGroups = groupResults(groups13)
	return results
}

func bsiConformingResults() []scan.TLSScanResult {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	return bsiResults(cert,
		[]string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
		[]string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"},
		[]string{"P-256", "P-384"}, []string{"P-256", "P-384", "X25519MLKEM768"})
}

func TestBSIPassesAConformingServer(t *testing.T) {
	if !IsKnownName(NameBSITR021022) || !RequiresGroupProbe(Config{Name: NameBSITR021022}) {
		t.Fatal("bsi-tr-02102-2 must be known and must need the group probe")
	}
	if result := Evaluate(bsiConformingResults(), Config{Name: NameBSITR021022}, presetNow); !result.Passed {
		t.Fatalf("bsi-tr-02102-2 should pass: %+v", result.Failures)
	}
}

func TestBSIGroupAllowlist(t *testing.T) {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	suites12 := []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}
	suites13 := []string{"TLS_AES_128_GCM_SHA256"}
	result := Evaluate(bsiResults(cert, suites12, suites13, []string{"X25519", "P-256"}, []string{"X25519", "P-256", "X25519MLKEM768"}), Config{Name: NameBSITR021022}, presetNow)
	if got := failureChecks(result); got[CheckGroupAllowlist] != 2 || len(got) != 1 {
		t.Fatalf("X25519 must fail group-allowlist once per version and nothing else, got %v", got)
	}
	if !strings.Contains(result.Failures[0].Message, "X25519") || strings.Contains(result.Failures[1].Message, "MLKEM") {
		t.Fatalf("messages = %q, %q: want X25519 named and the post-quantum hybrid left out", result.Failures[0].Message, result.Failures[1].Message)
	}
	incomplete := bsiConformingResults()
	incomplete[2].KeyExchangeGroupsIncomplete = true
	if got := failureChecks(Evaluate(incomplete, Config{Name: NameBSITR021022}, presetNow)); got[CheckGroupAllowlist] != 1 {
		t.Fatalf("incomplete group evidence must fail group-allowlist, got %v", got)
	}
}

func TestBSICipherPeriodsOfUse(t *testing.T) {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	suites12 := []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", // Table 3, until 2031
		"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",     // Table 3, until 2029
		"TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",  // Table 4, until 2026
	}
	groups := []string{"P-256"}
	count := func(now time.Time) int {
		results := bsiResults(cert, suites12, []string{"TLS_AES_128_GCM_SHA256"}, groups, groups)
		return strings.Count(strings.Join(allowlistMessages(Evaluate(results, Config{Name: NameBSITR021022}, now)), " "), "TLS_")
	}
	if got := count(presetNow); got != 0 {
		t.Fatalf("2026: %d suites outside the list, want 0", got)
	}
	if got := count(presetNow.AddDate(1, 0, 0)); got != 1 {
		t.Fatalf("2027: %d suites outside the list, want the static ECDH suite only", got)
	}
	if got := count(presetNow.AddDate(4, 0, 0)); got != 2 {
		t.Fatalf("2030: %d suites outside the list, want the static ECDH and DHE suites", got)
	}
}

func allowlistMessages(result Result) []string {
	var messages []string
	for _, failure := range result.Failures {
		if failure.Check == CheckCipherAllowlist {
			messages = append(messages, failure.Message)
		}
	}
	return messages
}

func TestBSITLS13ListLeavesOutChaCha20(t *testing.T) {
	cert := signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256)
	results := bsiResults(cert, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"}, []string{"P-256"}, []string{"P-256"})
	messages := allowlistMessages(Evaluate(results, Config{Name: NameBSITR021022}, presetNow))
	if len(messages) != 1 || !strings.Contains(messages[0], "TLS_CHACHA20_POLY1305_SHA256") {
		t.Fatalf("messages = %q, want ChaCha20 outside the TLS 1.3 list", messages)
	}
}

func TestBSITLS12EndsAfter2031(t *testing.T) {
	result := Evaluate(bsiConformingResults(), Config{Name: NameBSITR021022}, presetNow.AddDate(6, 0, 0))
	got := failureChecks(result)
	if got[CheckForbiddenTLS] != 1 {
		t.Fatalf("in 2032 TLS 1.2 must fail forbidden-tls once, got %v", got)
	}
}

func TestBSICertificateRules(t *testing.T) {
	rsa3000 := rsaCert(3000, days(90))
	tests := []struct {
		name string
		cert *x509.Certificate
		want map[string]int
	}{
		{"ECDSA P-256 SHA-256", signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA256), nil},
		{"RSA 3000 with PSS", signedCert(rsa3000, x509.SHA256WithRSAPSS), nil},
		{"RSA 2048 is below 3000 bits", signedCert(rsaCert(2048, days(90)), x509.SHA256WithRSAPSS), map[string]int{CheckCertKey: 2}},
		{"PKCS #1 v1.5 ended in 2025", signedCert(rsaCert(3072, days(90)), x509.SHA256WithRSA), map[string]int{CheckCertSignature: 2}},
		{"SHA-1", signedCert(ecdsaCert(days(90)), x509.ECDSAWithSHA1), map[string]int{CheckCertSignature: 2}},
		{"no lifespan limit", signedCert(ecdsaCert(days(3000)), x509.ECDSAWithSHA256), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			results := bsiResults(tt.cert, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"}, []string{"P-256"}, []string{"P-256"})
			got := failureChecks(Evaluate(results, Config{Name: NameBSITR021022}, presetNow))
			if len(got) != len(tt.want) {
				t.Fatalf("failures = %v, want %v", got, tt.want)
			}
			for check, count := range tt.want {
				if got[check] != count {
					t.Fatalf("failures = %v, want %v", got, tt.want)
				}
			}
		})
	}
	// PKCS #1 v1.5 was still recommended in 2025.
	pkcs := bsiResults(signedCert(rsaCert(3072, days(90)), x509.SHA256WithRSA), []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, []string{"TLS_AES_128_GCM_SHA256"}, []string{"P-256"}, []string{"P-256"})
	if result := Evaluate(pkcs, Config{Name: NameBSITR021022}, presetNow.AddDate(-1, 0, 0)); !result.Passed {
		t.Fatalf("in 2025 an RSA PKCS #1 v1.5 certificate should pass: %+v", result.Failures)
	}
}

func TestBSIDiffieHellmanNeeds3000Bits(t *testing.T) {
	for _, tt := range []struct {
		name       string
		bits       int
		incomplete bool
		fails      bool
	}{{"2048 bits", 2048, false, true}, {"3072 bits", 3072, false, false}, {"unanswered probe", 0, true, true}} {
		t.Run(tt.name, func(t *testing.T) {
			results := bsiConformingResults()
			if tt.bits > 0 {
				results[2].DHParameters = &scan.DHParametersResult{Bits: tt.bits, Weak: tt.bits < scan.WeakDHBits, CipherSuite: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}
			}
			results[2].DHParametersIncomplete = tt.incomplete
			got := failureChecks(Evaluate(results, Config{Name: NameBSITR021022}, presetNow))
			if (got[CheckWeakDH] == 1) != tt.fails {
				t.Fatalf("weak-dh failures = %v, want fails = %v", got, tt.fails)
			}
		})
	}
	// NIST keeps its 2048-bit floor.
	nist := bsiConformingResults()
	nist[2].DHParameters = &scan.DHParametersResult{Bits: 2048, CipherSuite: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}
	if got := failureChecks(Evaluate(nist, Config{Name: NameNISTSP80052r2}, presetNow)); got[CheckWeakDH] != 0 {
		t.Fatalf("2048 bits must pass the NIST floor, got %v", got)
	}
}
