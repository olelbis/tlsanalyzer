package policy

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/olelbis/tlsanalyzer/scan"
)

// Regulatory presets.
//
// NameNISTSP80052r2 follows NIST SP 800-52 Revision 2 (August 2019),
// "Guidelines for the Selection, Configuration, and Use of Transport Layer
// Security (TLS) Implementations", read as the profile of a server that must
// meet the guideline. NameANSSITLS follows the ANSSI guide "Recommandations de
// sécurité relatives à TLS" (SDE-NT-35), version 1.2 of 26 March 2020.
//
// As with the Mozilla presets, only what a client-side scan can observe is
// checked. docs/policy-presets.md lists, requirement by requirement, what each
// preset checks, how it reads the document, and what it leaves unchecked
// (server cipher order, OCSP, TLS extensions, renegotiation, 0-RTT, session
// ticket lifetime, FIPS 140 validation and so on).
const (
	NameNISTSP80052r2 = "nist-sp800-52r2"
	NameANSSITLS      = "anssi-tls"

	// CheckCertSignature fails when the certificate is signed with a hash
	// outside the SHA-2 family (or SHA-1, MD5 or an unknown algorithm).
	CheckCertSignature = "cert-signature"
)

func isRegulatoryPreset(name string) bool {
	return name == NameNISTSP80052r2 || name == NameANSSITLS
}

// nistTLS12 is the TLS 1.2 list of SP 800-52r2 section 3.3.1.1: the suites for
// ECDSA, RSA, DSA, DH and ECDH certificates (3.3.1.1.1 to 3.3.1.1.5). The
// CBC suites with a SHA-1 MAC are in the same tables and are allowed with TLS
// 1.2. RSA key transport (Appendix D, a transition exception) and
// pre-shared-key suites (Appendix C) are not in the list.
var nistTLS12 = suiteSet(
	// 3.3.1.1.1 ECDSA certificates
	"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
	// 3.3.1.1.2 RSA certificates
	"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_DHE_RSA_WITH_AES_128_CCM", "TLS_DHE_RSA_WITH_AES_256_CCM",
	"TLS_DHE_RSA_WITH_AES_128_CCM_8", "TLS_DHE_RSA_WITH_AES_256_CCM_8",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	"TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
	"TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
	// 3.3.1.1.3 DSA certificates
	"TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
	"TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
	"TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA",
	// 3.3.1.1.4 DH certificates
	"TLS_DH_DSS_WITH_AES_128_GCM_SHA256", "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
	"TLS_DH_DSS_WITH_AES_128_CBC_SHA256", "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
	"TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_DH_RSA_WITH_AES_128_CBC_SHA256", "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
	"TLS_DH_DSS_WITH_AES_128_CBC_SHA", "TLS_DH_DSS_WITH_AES_256_CBC_SHA",
	"TLS_DH_RSA_WITH_AES_128_CBC_SHA", "TLS_DH_RSA_WITH_AES_256_CBC_SHA",
	// 3.3.1.1.5 ECDH certificates
	"TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
	"TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
	"TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA",
	"TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA",
)

// nistTLS13 is the TLS 1.3 list of SP 800-52r2 section 3.3.1.2. ChaCha20-
// Poly1305 is not in it.
var nistTLS13 = suiteSet(
	"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
	"TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_8_SHA256",
)

// anssiTLS12 holds the TLS 1.2 suites of the ANSSI guide: Table 2.2 (ECDSA
// certificates) and Table 2.3 (RSA certificates). The ChaCha20 suites appear
// under both names because Go and the IANA registry spell them differently.
var anssiTLS12 = suiteSet(
	"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
	"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
	"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
	"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305",
)

// anssiTLS13 is Table 2.1 of the ANSSI guide.
var anssiTLS13 = suiteSet(
	"TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256",
	"TLS_AES_128_CCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256",
)

func suiteSet(names ...string) map[string]bool {
	set := make(map[string]bool, len(names))
	for _, name := range names {
		set[name] = true
	}
	return set
}

// regulatoryAllowlist returns the cipher suites a regulatory preset allows
// for a TLS version, or nil when the preset does not judge that version.
func regulatoryAllowlist(name string, version uint16) map[string]bool {
	switch {
	case name == NameNISTSP80052r2 && version == tls.VersionTLS12:
		return nistTLS12
	case name == NameNISTSP80052r2 && version == tls.VersionTLS13:
		return nistTLS13
	case name == NameANSSITLS && version == tls.VersionTLS12:
		return anssiTLS12
	case name == NameANSSITLS && version == tls.VersionTLS13:
		return anssiTLS13
	}
	return nil
}

// regulatoryAllowlistFailure reports the observed suites outside the preset
// list as one failure per version. Unlike the Mozilla list it does not leave
// out suites that weak-cipher flags, because weak-cipher is not enabled by
// these presets: the document's list decides alone.
func regulatoryAllowlistFailure(r scan.TLSScanResult, name string) (Failure, bool) {
	allowed := regulatoryAllowlist(name, r.VersionID)
	if allowed == nil {
		return Failure{}, false
	}
	var outside []string
	for _, cipher := range r.CipherSuites {
		if !allowed[cipher] {
			outside = append(outside, cipher)
		}
	}
	if len(outside) == 0 {
		return Failure{}, false
	}
	noun := "cipher suites"
	if len(outside) == 1 {
		noun = "cipher suite"
	}
	return Failure{
		Check:   CheckCipherAllowlist,
		Version: r.Version,
		Message: fmt.Sprintf("%s allows %d %s outside the %s list: %s", r.Version, len(outside), noun, name, strings.Join(outside, ", ")),
	}, true
}

// regulatoryCertKeyFailure judges the certificate public key.
//
// NIST SP 800-52r2 3.2 and Table 3-1: RSA of at least 2048 bits, ECDSA on P-256
// or P-384. The document says "should" for the curves; the preset treats that
// as the requirement.
//
// ANSSI R26: RSA of at least 2048 bits with a public exponent of at least
// 2^16+1, ECDSA of at least 256 bits (the curves Go parses are P-256, P-384 and
// P-521). R8 also prefers EdDSA, so an Ed25519 key passes.
func regulatoryCertKeyFailure(r scan.TLSScanResult, name string) (Failure, bool) {
	algorithm, bits := certificatePublicKeyMetadata(r.Certificate)
	want := "an RSA key of at least 2048 bits or an ECDSA key on P-256 or P-384"
	if name == NameANSSITLS {
		want = "an RSA key of at least 2048 bits with a public exponent of at least 65537, an ECDSA key of at least 256 bits or an Ed25519 key"
	}
	failure := func(detail string) (Failure, bool) {
		return Failure{
			Check:   CheckCertKey,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate public key %s; the %s preset requires %s", r.Version, detail, name, want),
		}, true
	}
	if bits == 0 {
		return failure("is unavailable")
	}
	detail := fmt.Sprintf("is %s %d-bit", algorithm, bits)
	switch algorithm {
	case "RSA":
		if bits < 2048 {
			return failure(detail)
		}
		if name == NameANSSITLS {
			if key, ok := r.Certificate.PublicKey.(*rsa.PublicKey); ok && key.E < 1<<16+1 {
				return failure(fmt.Sprintf("has the small public exponent %d", key.E))
			}
		}
		return Failure{}, false
	case "ECDSA":
		if name == NameNISTSP80052r2 && (bits == 256 || bits == 384) {
			return Failure{}, false
		}
		if name == NameANSSITLS && bits >= 256 {
			return Failure{}, false
		}
	case "Ed25519":
		if name == NameANSSITLS {
			return Failure{}, false
		}
	}
	return failure(detail)
}

// sha2Signatures are the certificate signature algorithms that use a hash of
// the SHA-2 family (or Ed25519, which hashes with SHA-512). NIST Table 3-1
// asks for SHA-256 or stronger; ANSSI R24 asks for the SHA-2 family.
var sha2Signatures = map[x509.SignatureAlgorithm]bool{
	x509.SHA256WithRSA:    true,
	x509.SHA384WithRSA:    true,
	x509.SHA512WithRSA:    true,
	x509.SHA256WithRSAPSS: true,
	x509.SHA384WithRSAPSS: true,
	x509.SHA512WithRSAPSS: true,
	x509.ECDSAWithSHA256:  true,
	x509.ECDSAWithSHA384:  true,
	x509.ECDSAWithSHA512:  true,
	x509.PureEd25519:      true,
}

func certSignatureFailure(r scan.TLSScanResult, name string) (Failure, bool) {
	if r.Certificate == nil {
		return Failure{
			Check:   CheckCertSignature,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate signature is unavailable; the %s preset requires a SHA-256 or stronger signature", r.Version, name),
		}, true
	}
	if sha2Signatures[r.Certificate.SignatureAlgorithm] {
		return Failure{}, false
	}
	return Failure{
		Check:   CheckCertSignature,
		Version: r.Version,
		Message: fmt.Sprintf("%s certificate is signed with %s; the %s preset requires a SHA-256 or stronger signature", r.Version, r.Certificate.SignatureAlgorithm, name),
	}, true
}
