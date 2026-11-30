package tlsprobe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// dhFixture answers every ClientHello with a ServerHello for suite on
// version, a fake Certificate and a ServerKeyExchange built from exchange. It
// records the cipher suites of the ClientHello it received.
func dhFixture(t *testing.T, version uint16, suite uint16, exchange []byte) (address string, offered func() []uint16) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })

	message := func(kind byte, body []byte) []byte {
		out := append([]byte{kind}, appendUint24(nil, len(body))...)
		return append(out, body...)
	}
	record := func(payload []byte) []byte {
		out := append([]byte{22, 3, 3}, appendUint16(nil, uint16(len(payload)))...)
		return append(out, payload...)
	}

	var hello []byte
	hello = appendUint16(hello, version)
	hello = append(hello, make([]byte, 32)...)
	hello = appendOpaque8(hello, nil)
	hello = appendUint16(hello, suite)
	hello = append(hello, 0)
	hello = appendOpaque16(hello, nil)

	var flight []byte
	flight = append(flight, record(message(handshakeServerHello, hello))...)
	flight = append(flight, record(message(11, make([]byte, 600)))...)
	if exchange != nil {
		flight = append(flight, record(message(handshakeServerKeyExchange, exchange))...)
	}
	flight = append(flight, record(message(handshakeServerHelloDone, nil))...)

	suites := make(chan []uint16, 8)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				payload, err := readTLSRecord(conn)
				if err != nil {
					return
				}
				suites <- clientHelloSuites(payload)
				_, _ = conn.Write(flight)
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()
	return listener.Addr().String(), func() []uint16 {
		select {
		case got := <-suites:
			return got
		case <-time.After(time.Second):
			return nil
		}
	}
}

// clientHelloSuites returns the cipher suites of a ClientHello handshake.
func clientHelloSuites(handshake []byte) []uint16 {
	// handshake header (4), version (2), random (32), session ID.
	if len(handshake) < 4+2+32+1 {
		return nil
	}
	p := handshake[4+2+32:]
	p = p[1+int(p[0]):]
	if len(p) < 2 {
		return nil
	}
	size := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	var suites []uint16
	for i := 0; i+1 < size && i+1 < len(p); i += 2 {
		suites = append(suites, binary.BigEndian.Uint16(p[i:]))
	}
	return suites
}

// dhExchange builds a DHE ServerKeyExchange with a prime of the given size,
// optionally preceded by zero bytes.
func dhExchange(bits int, leadingZeros int) []byte {
	prime := make([]byte, leadingZeros+(bits+7)/8)
	prime[leadingZeros] = 0x80 >> uint((8-bits%8)%8)
	var out []byte
	out = appendOpaque16(out, prime)
	out = appendOpaque16(out, []byte{2})
	out = appendOpaque16(out, make([]byte, (bits+7)/8))
	return append(out, make([]byte, 40)...) // signature
}

func TestSelectDHParametersReadsPrimeSize(t *testing.T) {
	for _, tc := range []struct {
		name         string
		version      uint16
		bits         int
		leadingZeros int
	}{
		{"TLS 1.2 2048", tls.VersionTLS12, 2048, 0},
		{"TLS 1.2 1024", tls.VersionTLS12, 1024, 0},
		{"TLS 1.1 leading zero bytes", tls.VersionTLS11, 1024, 2},
		{"TLS 1.0 non-multiple of eight", tls.VersionTLS10, 1021, 0},
		{"TLS 1.2 4096", tls.VersionTLS12, 4096, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suite := DHECipherSuites(tc.version)[0]
			address, offered := dhFixture(t, tc.version, suite, dhExchange(tc.bits, tc.leadingZeros))

			result := SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tc.version)
			if result.Status != StatusSupported || result.DHPrimeBits != tc.bits {
				t.Fatalf("result = %+v, want a %d-bit prime", result, tc.bits)
			}
			if result.CipherSuite != suite {
				t.Errorf("CipherSuite = %#04x, want %#04x", result.CipherSuite, suite)
			}
			if result.EvidenceLevel != EvidenceClientHelloOnly || result.CompletedHandshake {
				t.Errorf("evidence = %q, completed = %t, want ClientHello-only", result.EvidenceLevel, result.CompletedHandshake)
			}
			if got := offered(); len(got) != len(DHECipherSuites(tc.version)) {
				t.Errorf("offered %d suites, want %d", len(got), len(DHECipherSuites(tc.version)))
			}
		})
	}
}

func TestDHECipherSuitesAreDHEOnlyAndSkipExport(t *testing.T) {
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12} {
		suites := DHECipherSuites(version)
		if len(suites) == 0 {
			t.Fatalf("no DHE suite for %s", legacyVersionName(version))
		}
		for _, id := range suites {
			name := CipherSuiteName(id)
			if len(name) < 8 || name[:8] != "TLS_DHE_" {
				t.Errorf("%s: %q is not a DHE suite", legacyVersionName(version), name)
			}
			if containsString(name, "EXPORT") {
				t.Errorf("%s: %q is an EXPORT suite", legacyVersionName(version), name)
			}
		}
	}
	if len(DHECipherSuites(tls.VersionTLS12)) <= len(DHECipherSuites(tls.VersionTLS10)) {
		t.Error("TLS 1.2 should offer more DHE suites than TLS 1.0 (GCM, SHA-256)")
	}
}

func containsString(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestSelectDHParametersRejectsMalformedExchanges(t *testing.T) {
	suite := DHECipherSuites(tls.VersionTLS12)[0]
	for name, exchange := range map[string][]byte{
		"truncated prime":   {0x01, 0x00, 0x80},
		"missing generator": append(appendOpaque16(nil, make([]byte, 128)), 0),
		"empty generator":   append(appendOpaque16(appendOpaque16(nil, append([]byte{0x80}, make([]byte, 127)...)), nil), 0, 0),
		"tiny prime":        append(append(appendOpaque16(nil, []byte{3}), appendOpaque16(nil, []byte{2})...), appendOpaque16(nil, []byte{1})...),
		"ECDHE named curve": {3, 0, 23, 4, 1, 2, 3},
	} {
		t.Run(name, func(t *testing.T) {
			address, _ := dhFixture(t, tls.VersionTLS12, suite, exchange)
			result := SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS12)
			if result.Status != StatusInconclusive || result.ErrorCode != ErrorCodeServerKeyExchangeMalformed {
				t.Fatalf("result = %+v, want server_key_exchange_malformed", result)
			}
		})
	}
}

func TestSelectDHParametersReportsMissingExchangeAndVersionMismatch(t *testing.T) {
	suite := DHECipherSuites(tls.VersionTLS12)[0]
	address, _ := dhFixture(t, tls.VersionTLS12, suite, nil)
	result := SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS12)
	if result.Status != StatusInconclusive || result.ErrorCode != ErrorCodeServerKeyExchangeNotFound {
		t.Fatalf("result = %+v, want server_key_exchange_not_found", result)
	}

	address, _ = dhFixture(t, tls.VersionTLS11, suite, dhExchange(1024, 0))
	result = SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS12)
	if result.Status != StatusRejected || result.ErrorCode != ErrorCodeVersionMismatch {
		t.Fatalf("result = %+v, want a version mismatch", result)
	}
}

func TestSelectDHParametersRejectsAnUnofferedSuite(t *testing.T) {
	address, _ := dhFixture(t, tls.VersionTLS12, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, dhExchange(2048, 0))
	result := SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS12)
	if result.Status != StatusRejected || result.ErrorCode != ErrorCodeRejectedCipher {
		t.Fatalf("result = %+v, want rejected_cipher", result)
	}
}

func TestSelectDHParametersReportsAnAlert(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = readTLSRecord(conn)
				_, _ = conn.Write([]byte{21, 3, 3, 0, 2, 2, 40})
				time.Sleep(50 * time.Millisecond)
			}()
		}
	}()
	result := SelectDHParameters(context.Background(), Options{Address: listener.Addr().String(), Timeout: time.Second}, tls.VersionTLS12)
	if result.Status != StatusAlert || result.AlertDescription != 40 {
		t.Fatalf("result = %+v, want a handshake_failure alert", result)
	}
}

func TestSelectDHParametersRejectsOtherVersions(t *testing.T) {
	result := SelectDHParameters(context.Background(), Options{Address: "127.0.0.1:1", Timeout: time.Second}, tls.VersionTLS13)
	if result.ErrorCode != ErrorCodeBuildClientHelloFailed {
		t.Fatalf("result = %+v, want build_client_hello_failed", result)
	}
}

func TestPrimeBits(t *testing.T) {
	for _, tc := range []struct {
		in   []byte
		want int
	}{
		{nil, 0}, {[]byte{0}, 0}, {[]byte{1}, 1}, {[]byte{0, 0, 0x80}, 8}, {[]byte{0x01, 0x00}, 9}, {append([]byte{0xff}, make([]byte, 127)...), 1024},
	} {
		if got := primeBits(tc.in); got != tc.want {
			t.Errorf("primeBits(%x) = %d, want %d", tc.in[:min(len(tc.in), 4)], got, tc.want)
		}
	}
}
