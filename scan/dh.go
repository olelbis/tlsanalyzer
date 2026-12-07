package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"time"

	"github.com/olelbis/tlsanalyzer/tlsprobe"
)

const (
	// DHEvidenceServerKeyExchange labels Diffie-Hellman parameters read from
	// the ServerKeyExchange of a ClientHello-only probe.
	DHEvidenceServerKeyExchange = "server-key-exchange"

	// WeakDHBits is the size below which a finite-field Diffie-Hellman prime
	// is weak.
	WeakDHBits = tlsprobe.WeakDHBits

	// dhProbeRetries is the number of times an unanswered probe is repeated.
	dhProbeRetries = 2
)

// dhRetryPause is the wait before an unanswered DHE probe is repeated. It is a
// variable so that tests do not have to wait.
var dhRetryPause = 300 * time.Millisecond

// DHParametersResult is the finite-field Diffie-Hellman prime a TLS 1.0-1.2
// server announced for a DHE cipher suite.
type DHParametersResult struct {
	// Bits is the size of the prime p.
	Bits int
	// Weak reports that Bits is below WeakDHBits.
	Weak bool
	// Group names the well-known group the prime is (an RFC 7919, RFC 3526 or
	// RFC 2409 group). It is empty for any other prime, which says nothing
	// about its strength.
	Group string
	// PrimeSHA256 is the hex SHA-256 of the prime. Servers that announce the
	// same prime have the same value, so a prime shared by several hosts shows
	// even when it is not a known group.
	PrimeSHA256 string
	// SignatureScheme is the scheme the server signed the TLS 1.2 DHE
	// ServerKeyExchange with; empty on TLS 1.0 and 1.1.
	SignatureScheme string
	// CipherSuite is the DHE suite the server selected for the probe.
	CipherSuite string
	// Evidence is DHEvidenceServerKeyExchange.
	Evidence string
}

// DHProbeResult is the outcome of ProbeDHParameters.
type DHProbeResult struct {
	// Parameters is nil when the server offers no DHE suite on the version,
	// or when the probe could not tell (see Incomplete).
	Parameters *DHParametersResult
	// Incomplete reports that the probe went unanswered or got an answer it
	// could not use, so a server without Parameters may still offer DHE.
	Incomplete     bool
	Warnings       []string
	Connections    int
	DurationMillis int64
}

// ProbeDHParameters finds the size of the Diffie-Hellman prime a server uses
// for DHE cipher suites on one TLS 1.0-1.2 version.
//
// It sends a ClientHello that offers every DHE suite and reads the prime from
// the ServerKeyExchange of the server's answer, then drops the connection, so
// no key exchange is completed. A handshake_failure (or any other alert) or a
// closed connection means the server offers no DHE suite on that version. An
// unanswered probe is repeated twice before the result is marked Incomplete.
//
// Only the prime the server announces for the suite it selects is seen: a
// server that holds several primes can use another one for another client.
func ProbeDHParameters(opts Options, version uint16) DHProbeResult {
	start := time.Now()
	var result DHProbeResult
	probeOptions := tlsprobe.Options{
		Address:     net.JoinHostPort(opts.Host, opts.Port),
		ServerName:  opts.tlsServerName(),
		Timeout:     opts.Timeout,
		ALPN:        DefaultALPNProtocols(),
		DialContext: opts.probeDialContext(),
	}

	label := versionLabel(version)
	for attempt := 0; ; attempt++ {
		answer := tlsprobe.SelectDHParameters(context.Background(), probeOptions, version)
		result.Connections++

		switch answer.Status {
		case tlsprobe.StatusSupported:
			result.Parameters = &DHParametersResult{
				Bits:            answer.DHPrimeBits,
				Weak:            answer.DHPrimeBits < WeakDHBits,
				Group:           answer.DHGroup,
				PrimeSHA256:     answer.DHPrimeSHA256,
				SignatureScheme: answer.KeyExchangeSignatureName,
				CipherSuite:     answer.Name,
				Evidence:        DHEvidenceServerKeyExchange,
			}
			result.DurationMillis = time.Since(start).Milliseconds()
			return result
		case tlsprobe.StatusAlert:
			// The server refuses every DHE suite: nothing to measure.
			result.DurationMillis = time.Since(start).Milliseconds()
			return result
		case tlsprobe.StatusRejected:
			// A ServerHello that does not match the offer cannot be read as
			// "no DHE": the server answered with something else.
			result.Incomplete = true
			result.Warnings = append(result.Warnings, fmt.Sprintf(
				"the %s Diffie-Hellman probe got an unexpected answer (%s); DHE parameters could not be read.", label, answer.Error))
			result.DurationMillis = time.Since(start).Milliseconds()
			return result
		}

		if attempt < dhProbeRetries {
			time.Sleep(dhRetryPause)
			continue
		}
		if answer.Status == tlsprobe.StatusClosed {
			result.DurationMillis = time.Since(start).Milliseconds()
			return result
		}
		result.Incomplete = true
		reason := answer.Error
		if reason == "" {
			reason = string(answer.Status)
		}
		result.Warnings = append(result.Warnings, fmt.Sprintf(
			"the %s Diffie-Hellman probe went unanswered (%s); the endpoint may be rate limiting or unstable, so DHE parameters cannot be ruled out.", label, reason))
		result.DurationMillis = time.Since(start).Milliseconds()
		return result
	}
}

func versionLabel(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", version)
}

// FormatDHParameters renders DH parameters for console output.
func FormatDHParameters(parameters *DHParametersResult) string {
	if parameters == nil {
		return ""
	}
	text := fmt.Sprintf("%d-bit prime", parameters.Bits)
	if parameters.Group != "" {
		text += fmt.Sprintf(" (%s)", parameters.Group)
	}
	if parameters.Weak {
		text += fmt.Sprintf(" (weak, below %d bits)", WeakDHBits)
	}
	if parameters.CipherSuite != "" {
		text += fmt.Sprintf(" with %s", parameters.CipherSuite)
	}
	return text
}
