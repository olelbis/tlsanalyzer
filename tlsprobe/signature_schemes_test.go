package tlsprobe

import (
	"context"
	"crypto/tls"
	"testing"
	"time"
)

func TestSignatureSchemeNameAndWeakness(t *testing.T) {
	for id, want := range map[uint16]string{0x0804: "rsa_pss_rsae_sha256", 0x0201: "rsa_pkcs1_sha1", 0x0403: "ecdsa_secp256r1_sha256", 0x0807: "ed25519", 0x1234: "0x1234"} {
		if got := SignatureSchemeName(id); got != want {
			t.Errorf("SignatureSchemeName(%#04x) = %q, want %q", id, got, want)
		}
	}
	for id, weak := range map[uint16]bool{0x0101: true, 0x0201: true, 0x0203: true, 0x0202: true, 0x0401: false, 0x0804: false, 0x0807: false, 0x0603: false} {
		if got := SignatureSchemeHashIsWeak(id); got != weak {
			t.Errorf("SignatureSchemeHashIsWeak(%#04x) = %t, want %t", id, got, weak)
		}
	}
}

// signedDHExchange builds a DHE ServerKeyExchange with a 2048-bit prime
// followed by a signature, which on TLS 1.2 starts with the scheme.
func signedDHExchange(scheme uint16, withScheme bool) []byte {
	prime := make([]byte, 256)
	prime[0] = 0x80
	var out []byte
	out = appendOpaque16(out, prime)
	out = appendOpaque16(out, []byte{2})
	out = appendOpaque16(out, make([]byte, 256))
	if withScheme {
		out = appendUint16(out, scheme)
	}
	return appendOpaque16(out, make([]byte, 64))
}

func TestSelectDHParametersReadsTheSignatureSchemeOnTLS12Only(t *testing.T) {
	suite := DHECipherSuites(tls.VersionTLS12)[0]
	address, _ := dhFixture(t, tls.VersionTLS12, suite, signedDHExchange(0x0201, true))
	result := SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS12)
	if result.Status != StatusSupported || result.KeyExchangeSignature != 0x0201 || result.KeyExchangeSignatureName != "rsa_pkcs1_sha1" {
		t.Fatalf("TLS 1.2 result = %+v, want rsa_pkcs1_sha1", result)
	}

	// TLS 1.1 has no scheme field: the bytes after the parameters are the
	// signature itself and must not be read as a scheme.
	suite = DHECipherSuites(tls.VersionTLS11)[0]
	address, _ = dhFixture(t, tls.VersionTLS11, suite, signedDHExchange(0, false))
	result = SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS11)
	if result.Status != StatusSupported || result.KeyExchangeSignature != 0 || result.KeyExchangeSignatureName != "" {
		t.Fatalf("TLS 1.1 result = %+v, want no signature scheme", result)
	}
}

func TestParseNamedCurveReadsTheSignatureScheme(t *testing.T) {
	point := make([]byte, 65)
	body := []byte{3, 0x00, 0x17, byte(len(point))}
	body = append(body, point...)
	body = appendUint16(body, 0x0804)
	body = appendOpaque16(body, make([]byte, 256))

	result := parseNamedCurve(body, Result{})
	if result.Status != StatusSupported || result.SelectedGroup != 0x0017 || result.KeyExchangeSignatureName != "rsa_pss_rsae_sha256" {
		t.Fatalf("result = %+v, want secp256r1 signed with rsa_pss_rsae_sha256", result)
	}

	// A body cut after the curve still names the curve, without a scheme.
	short := parseNamedCurve([]byte{3, 0x00, 0x17}, Result{})
	if short.Status != StatusSupported || short.KeyExchangeSignature != 0 {
		t.Fatalf("short result = %+v", short)
	}
}
