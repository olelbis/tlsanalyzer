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
// NameBSITR021022 follows BSI TR-02102-2, "Cryptographic Mechanisms:
// Recommendations and Key Lengths, Part 2: Use of Transport Layer Security
// (TLS)", version 2026-01 of 27 January 2026. Its recommendations have a
// period of use, "until the end of the year stated"; the preset compares it
// with the year of the scan, so the result of a scan depends on its date.
//
// As with the Mozilla presets, only what a client-side scan can observe is
// checked. docs/policy-presets.md lists, requirement by requirement, what each
// preset checks, how it reads the document, and what it leaves unchecked
// (server cipher order, OCSP, TLS extensions, renegotiation, 0-RTT, session
// ticket lifetime, FIPS 140 validation and so on).
const (
	NameNISTSP80052r2 = "nist-sp800-52r2"
	NameANSSITLS      = "anssi-tls"
	NameBSITR021022   = "bsi-tr-02102-2"

	// CheckCertSignature fails when the certificate is signed with a hash
	// outside the SHA-2 family (or SHA-1, MD5 or an unknown algorithm).
	CheckCertSignature = "cert-signature"
	// CheckGroupAllowlist fails when a TLS 1.2 curve or a TLS 1.3 group the
	// server accepts is outside the preset's list. Post-quantum groups are
	// not judged.
	CheckGroupAllowlist = "group-allowlist"

	// bsiMinDHBits is the Diffie-Hellman key length of TR-02102-2 Table 14.
	bsiMinDHBits = 3000
	// bsiTLS12LastYear is the last year TLS 1.2 is recommended (Table 2).
	bsiTLS12LastYear = 2031
	// noEndYear stands for "2032+": no end of the period of use.
	noEndYear = 9999
)

func isRegulatoryPreset(name string) bool {
	return name == NameNISTSP80052r2 || name == NameANSSITLS || name == NameBSITR021022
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

// bsiTLS12 maps the TLS 1.2 suites of TR-02102-2 to the last year of their
// period of use: Table 3 (with Perfect Forward Secrecy), Table 4 (without) and
// Table 5 (pre-shared key). The CBC suites are recommended only together with
// the Encrypt-then-MAC extension, which the scan does not check.
var bsiTLS12 = bsiSuites(map[int][]string{
	2031: {
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
		"TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256",
	},
	2029: {
		"TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256",
		"TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
		"TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
		"TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_DHE_RSA_WITH_AES_128_CCM", "TLS_DHE_RSA_WITH_AES_256_CCM",
		"TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384",
		"TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384",
		"TLS_DHE_PSK_WITH_AES_128_CCM", "TLS_DHE_PSK_WITH_AES_256_CCM",
	},
	2026: {
		"TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384",
		"TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384",
		"TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_DH_DSS_WITH_AES_128_CBC_SHA256", "TLS_DH_DSS_WITH_AES_256_CBC_SHA256",
		"TLS_DH_DSS_WITH_AES_128_GCM_SHA256", "TLS_DH_DSS_WITH_AES_256_GCM_SHA384",
		"TLS_DH_RSA_WITH_AES_128_CBC_SHA256", "TLS_DH_RSA_WITH_AES_256_CBC_SHA256",
		"TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "TLS_DH_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384",
		"TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384",
	},
})

// bsiTLS13 is Table 13: three suites with no end of the period of use. The
// ChaCha20-Poly1305 suite is not in it.
var bsiTLS13 = bsiSuites(map[int][]string{
	noEndYear: {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_AES_128_CCM_SHA256"},
})

func bsiSuites(byYear map[int][]string) map[string]int {
	suites := make(map[string]int)
	for year, names := range byYear {
		for _, name := range names {
			suites[name] = year
		}
	}
	return suites
}

// bsiGroups maps the groups of Table 6 (TLS 1.2) and Table 10 (TLS 1.3) to
// the last year of their period of use. The finite-field groups of Table 6 end
// in 2029, the others in 2031.
var bsiGroupsTLS12 = map[string]int{
	"P-256": 2031, "P-384": 2031, "P-521": 2031,
	"brainpoolP256r1": 2031, "brainpoolP384r1": 2031, "brainpoolP512r1": 2031,
	"ffdhe3072": 2029, "ffdhe4096": 2029,
}

var bsiGroupsTLS13 = map[string]int{
	"P-256": 2031, "P-384": 2031, "P-521": 2031,
	"brainpoolP256r1tls13": 2031, "brainpoolP384r1tls13": 2031, "brainpoolP512r1tls13": 2031,
	"ffdhe3072": 2031, "ffdhe4096": 2031,
}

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
func regulatoryAllowlistFailure(r scan.TLSScanResult, name string, year int) (Failure, bool) {
	var outside []string
	switch {
	case name == NameBSITR021022 && (r.VersionID == tls.VersionTLS12 || r.VersionID == tls.VersionTLS13):
		table := bsiTLS12
		if r.VersionID == tls.VersionTLS13 {
			table = bsiTLS13
		}
		for _, cipher := range r.CipherSuites {
			if lastYear, ok := table[cipher]; !ok || year > lastYear {
				outside = append(outside, cipher)
			}
		}
	default:
		allowed := regulatoryAllowlist(name, r.VersionID)
		if allowed == nil {
			return Failure{}, false
		}
		for _, cipher := range r.CipherSuites {
			if !allowed[cipher] {
				outside = append(outside, cipher)
			}
		}
	}
	if len(outside) == 0 {
		return Failure{}, false
	}
	noun := "cipher suites"
	if len(outside) == 1 {
		noun = "cipher suite"
	}
	scope := name + " list"
	if name == NameBSITR021022 {
		scope = fmt.Sprintf("%s list for %d (not listed, or past its period of use)", name, year)
	}
	return Failure{
		Check:   CheckCipherAllowlist,
		Version: r.Version,
		Message: fmt.Sprintf("%s allows %d %s outside the %s: %s", r.Version, len(outside), noun, scope, strings.Join(outside, ", ")),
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
	if name == NameBSITR021022 {
		want = "an RSA key of at least 3000 bits or an ECDSA key of at least 250 bits"
	}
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
		if bits < 2048 || (name == NameBSITR021022 && bits < 3000) {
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
		if name == NameBSITR021022 && bits >= 250 {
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

// bsiPKCS1Signatures are the certificate signatures with PKCS #1 v1.5 padding
// that TR-02102-2 Table 12 recommends only up to the end of 2025.
var bsiPKCS1Signatures = map[x509.SignatureAlgorithm]bool{
	x509.SHA256WithRSA: true,
	x509.SHA384WithRSA: true,
	x509.SHA512WithRSA: true,
}

func certSignatureFailure(r scan.TLSScanResult, name string, year int) (Failure, bool) {
	if name == NameBSITR021022 && r.Certificate != nil {
		algorithm := r.Certificate.SignatureAlgorithm
		switch {
		case algorithm == x509.PureEd25519:
			return Failure{
				Check:   CheckCertSignature,
				Version: r.Version,
				Message: fmt.Sprintf("%s certificate is signed with %s, which is not in Table 12 of %s", r.Version, algorithm, name),
			}, true
		case bsiPKCS1Signatures[algorithm] && year > 2025:
			return Failure{
				Check:   CheckCertSignature,
				Version: r.Version,
				Message: fmt.Sprintf("%s certificate is signed with %s (PKCS #1 v1.5 padding), recommended by %s only until the end of 2025", r.Version, algorithm, name),
			}, true
		}
	}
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

// groupAllowlistFailure judges the TLS 1.2 curves and the TLS 1.3 groups the
// server accepts against TR-02102-2 Tables 6 and 10. The post-quantum groups
// are not judged: the BSI intends to recommend the hybrids once the standard is
// adopted, and a group it has not listed yet is not a classical one it
// advises against. Like weak-curve, the check fails when the enumeration is
// incomplete.
func groupAllowlistFailure(r scan.TLSScanResult, year int) (Failure, bool) {
	var table map[string]int
	switch r.VersionID {
	case tls.VersionTLS12:
		table = bsiGroupsTLS12
	case tls.VersionTLS13:
		table = bsiGroupsTLS13
	default:
		return Failure{}, false
	}
	var outside []string
	for _, group := range r.KeyExchangeGroups {
		if group.PostQuantum {
			continue
		}
		if lastYear, ok := table[group.Name]; !ok || year > lastYear {
			outside = append(outside, group.Name)
		}
	}
	if len(outside) > 0 {
		return Failure{
			Check:   CheckGroupAllowlist,
			Version: r.Version,
			Message: fmt.Sprintf("%s accepts key exchange groups outside the %s list for %d (not listed, or past their period of use): %s", r.Version, NameBSITR021022, year, strings.Join(outside, ", ")),
		}, true
	}
	if r.KeyExchangeGroupsIncomplete {
		return Failure{
			Check:   CheckGroupAllowlist,
			Version: r.Version,
			Message: fmt.Sprintf("%s key exchange group evidence is incomplete (probes went unanswered); groups outside the %s list cannot be ruled out", r.Version, NameBSITR021022),
		}, true
	}
	return Failure{}, false
}
