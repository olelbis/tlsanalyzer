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
