package tlsprobe

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"strings"
)

// WeakDHBits is the size below which the prime of a finite-field
// Diffie-Hellman key exchange is considered weak. 1024-bit primes are within
// reach of precomputation by a well-resourced attacker (Logjam, CVE-2015-4000),
// and Mozilla's Server Side TLS guidelines ask for at least 2048 bits.
const WeakDHBits = 2048

// DHECipherSuites returns the DHE cipher suites of the legacy catalog that a
// client can offer on version, EXPORT suites excluded: an EXPORT suite would
// reveal the 512-bit export prime instead of what the server uses for the
// suites it really prefers.
func DHECipherSuites(version uint16) []uint16 {
	var ids []uint16
	for _, suite := range legacyCipherSuites {
		if strings.HasPrefix(suite.Name, "TLS_DHE_") && !strings.Contains(suite.Name, "EXPORT") && suite.MinVersion <= version {
			ids = append(ids, suite.ID)
		}
	}
	return ids
}

// SelectDHParameters sends one ClientHello on version (tls.VersionTLS10,
// tls.VersionTLS11 or tls.VersionTLS12) that offers every DHE cipher suite,
// and reads the finite-field Diffie-Hellman parameters the server announces
// in its ServerKeyExchange (RFC 5246 section 7.4.3). On StatusSupported,
// Result.DHPrimeBits is the size of the prime p, Result.DHPrimeSHA256 its
// fingerprint, Result.DHGroup the name of the well-known group it is (empty for
// any other prime) and Result.CipherSuite the
// suite the server chose. A handshake_failure alert means the server offers no
// DHE suite on that version. The connection is dropped after the
// ServerKeyExchange, so no key exchange is completed.
//
// A server announces the prime for the suite it selects; one that holds
// several primes, or negotiates a named group when the client offers one
// (RFC 7919), can use others for other clients.
func SelectDHParameters(ctx context.Context, opts Options, version uint16) Result {
	switch version {
	case tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12:
	default:
		return withError(Result{Status: StatusInconclusive, EvidenceLevel: EvidenceClientHelloOnly},
			ErrorCodeBuildClientHelloFailed, fmt.Sprintf("DH parameters are read on TLS 1.0 to 1.2, not %s", legacyVersionName(version)))
	}
	suites := DHECipherSuites(version)
	parse := func(body []byte, result Result) Result {
		result = parseDHParameters(body, result)
		if result.Status == StatusSupported {
			result = readKeyExchangeSignature(dhParamsEnd(body), version, result)
		}
		return result
	}
	return probeServerKeyExchange(ctx, opts, version, suites, normalizedKeyShareGroups(opts), parse)
}

// parseDHParameters reads the DHE ServerKeyExchange: dh_p, dh_g and dh_Ys,
// each an opaque vector with a two-byte length.
func parseDHParameters(body []byte, result Result) Result {
	malformed := func(reason string) Result {
		result.Status = StatusInconclusive
		return withError(result, ErrorCodeServerKeyExchangeMalformed, "ServerKeyExchange is not a DHE exchange: "+reason)
	}

	var vectors [3][]byte
	rest := body
	for i := range vectors {
		if len(rest) < 2 {
			return malformed("truncated")
		}
		size := int(binary.BigEndian.Uint16(rest))
		if len(rest) < 2+size {
			return malformed("truncated")
		}
		vectors[i] = rest[2 : 2+size]
		rest = rest[2+size:]
	}

	bits := primeBits(vectors[0])
	if bits < 16 || len(vectors[1]) == 0 || len(vectors[2]) == 0 {
		return malformed("implausible parameters")
	}
	result.DHPrimeBits = bits
	result.DHPrimeSHA256 = DHPrimeSHA256(vectors[0])
	if group, ok := IdentifyDHPrime(vectors[0]); ok {
		result.DHGroup = group.Name
	}
	result.Status = StatusSupported
	return result
}

// primeBits is the bit length of a big-endian integer, ignoring leading zero
// bytes.
func primeBits(value []byte) int {
	for len(value) > 0 && value[0] == 0 {
		value = value[1:]
	}
	if len(value) == 0 {
		return 0
	}
	bits := 8 * (len(value) - 1)
	for b := value[0]; b != 0; b >>= 1 {
		bits++
	}
	return bits
}

// dhParamsEnd returns what follows dh_p, dh_g and dh_Ys in a DHE
// ServerKeyExchange that parseDHParameters accepted.
func dhParamsEnd(body []byte) []byte {
	rest := body
	for i := 0; i < 3; i++ {
		size := int(binary.BigEndian.Uint16(rest))
		rest = rest[2+size:]
	}
	return rest
}
