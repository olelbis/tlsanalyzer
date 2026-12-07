package scan

import (
	"crypto/tls"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// dhListener runs handle for every connection and counts them.
func dhListener(t *testing.T, handle func(net.Conn)) (host, port string, connections *atomic.Int32) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { listener.Close() })
	connections = new(atomic.Int32)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				handle(conn)
			}()
		}
	}()
	host, port, err = net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("split address: %v", err)
	}
	return host, port, connections
}

func fastDHRetries(t *testing.T) {
	t.Helper()
	previous := dhRetryPause
	dhRetryPause = 5 * time.Millisecond
	t.Cleanup(func() { dhRetryPause = previous })
}

func dheServerFlight(t *testing.T, conn net.Conn, bits int, suiteOverride uint16) {
	t.Helper()
	_, suites, ok := readClientHelloSuites(conn)
	if !ok || len(suites) == 0 {
		return
	}
	suite := suites[0]
	if suiteOverride != 0 {
		suite = suiteOverride
	}
	_, _ = conn.Write(dheFlightBytes(suite, bits))
	time.Sleep(30 * time.Millisecond)
}

func TestProbeDHParametersReadsThePrime(t *testing.T) {
	for _, tc := range []struct {
		bits int
		weak bool
	}{{1024, true}, {1536, true}, {2048, false}, {4096, false}} {
		host, port, connections := dhListener(t, func(conn net.Conn) { dheServerFlight(t, conn, tc.bits, 0) })
		result := ProbeDHParameters(Options{Host: host, Port: port, Timeout: time.Second}, tls.VersionTLS12)
		if result.Incomplete || result.Parameters == nil || result.Parameters.Bits != tc.bits || result.Parameters.Weak != tc.weak {
			t.Fatalf("%d bits: result = %+v %+v", tc.bits, result, result.Parameters)
		}
		if result.Parameters.Evidence != DHEvidenceServerKeyExchange || !strings.HasPrefix(result.Parameters.CipherSuite, "TLS_DHE_") {
			t.Errorf("%d bits: parameters = %+v", tc.bits, result.Parameters)
		}
		if result.Connections != 1 || connections.Load() != 1 {
			t.Errorf("%d bits: Connections = %d (server saw %d), want 1", tc.bits, result.Connections, connections.Load())
		}
	}
}

func TestProbeDHParametersTreatsAnAlertAsNoDHE(t *testing.T) {
	host, port, _ := dhListener(t, func(conn net.Conn) {
		_, _, _ = readClientHelloSuites(conn)
		_, _ = conn.Write([]byte{21, 3, 3, 0, 2, 2, 40})
		time.Sleep(30 * time.Millisecond)
	})
	result := ProbeDHParameters(Options{Host: host, Port: port, Timeout: time.Second}, tls.VersionTLS12)
	if result.Parameters != nil || result.Incomplete || result.Connections != 1 {
		t.Fatalf("result = %+v, want no parameters, complete, one connection", result)
	}
}

func TestProbeDHParametersTreatsRepeatedCloseAsNoDHE(t *testing.T) {
	fastDHRetries(t)
	host, port, connections := dhListener(t, func(conn net.Conn) { _, _, _ = readClientHelloSuites(conn) })
	result := ProbeDHParameters(Options{Host: host, Port: port, Timeout: time.Second}, tls.VersionTLS12)
	if result.Parameters != nil || result.Incomplete {
		t.Fatalf("result = %+v, want no parameters and complete evidence", result)
	}
	if result.Connections != 3 || connections.Load() != 3 {
		t.Fatalf("Connections = %d (server saw %d), want the probe repeated twice", result.Connections, connections.Load())
	}
}

func TestProbeDHParametersMarksUnansweredProbesIncomplete(t *testing.T) {
	fastDHRetries(t)
	host, port, _ := dhListener(t, func(conn net.Conn) {
		_, _, _ = readClientHelloSuites(conn)
		time.Sleep(500 * time.Millisecond)
	})
	result := ProbeDHParameters(Options{Host: host, Port: port, Timeout: 100 * time.Millisecond}, tls.VersionTLS12)
	if result.Parameters != nil || !result.Incomplete || result.Connections != 3 {
		t.Fatalf("result = %+v, want incomplete after three attempts", result)
	}
	if len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "TLS 1.2 Diffie-Hellman probe went unanswered") {
		t.Fatalf("Warnings = %v, want the unanswered probe reported", result.Warnings)
	}
}

func TestProbeDHParametersMarksAnUnexpectedAnswerIncomplete(t *testing.T) {
	host, port, _ := dhListener(t, func(conn net.Conn) { dheServerFlight(t, conn, 2048, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256) })
	result := ProbeDHParameters(Options{Host: host, Port: port, Timeout: time.Second}, tls.VersionTLS12)
	if result.Parameters != nil || !result.Incomplete || len(result.Warnings) != 1 || !strings.Contains(result.Warnings[0], "unexpected answer") {
		t.Fatalf("result = %+v, want incomplete with an unexpected-answer warning", result)
	}
}

func TestFormatDHParameters(t *testing.T) {
	if got := FormatDHParameters(nil); got != "" {
		t.Errorf("FormatDHParameters(nil) = %q", got)
	}
	if got := FormatDHParameters(&DHParametersResult{Bits: 2048, CipherSuite: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"}); got != "2048-bit prime with TLS_DHE_RSA_WITH_AES_128_GCM_SHA256" {
		t.Errorf("FormatDHParameters() = %q", got)
	}
	if got := FormatDHParameters(&DHParametersResult{Bits: 1024, Weak: true}); got != "1024-bit prime (weak, below 2048 bits)" {
		t.Errorf("FormatDHParameters() = %q", got)
	}
	named := &DHParametersResult{Bits: 1024, Weak: true, Group: "RFC 2409 Oakley group 2 (1024-bit MODP)", CipherSuite: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"}
	if got := FormatDHParameters(named); got != "1024-bit prime (RFC 2409 Oakley group 2 (1024-bit MODP)) (weak, below 2048 bits) with TLS_DHE_RSA_WITH_AES_128_CBC_SHA" {
		t.Errorf("FormatDHParameters() = %q", got)
	}
}
