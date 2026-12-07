package policy

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/olelbis/tlsanalyzer/scan"
	"github.com/olelbis/tlsanalyzer/utils"
)

const (
	NameNone   = ""
	NameModern = "modern"

	CheckLegacyTLS   = "legacy-tls"
	CheckWeakCipher  = "weak-cipher"
	CheckInvalidCert = "invalid-cert"
	CheckExpiredCert = "expired-cert"

	// CheckWeakCurve fails when a TLS 1.2 server uses an ECDHE curve smaller
	// than 224 bits. It needs curve enumeration.
	CheckWeakCurve = "weak-curve"

	// CheckWeakDH fails when a TLS 1.0-1.2 server uses a finite-field
	// Diffie-Hellman prime smaller than 2048 bits for DHE suites. It needs
	// the Diffie-Hellman probe.
	CheckWeakDH = "weak-dh"

	// CheckWeakKXSignature fails when a TLS 1.2 server signs its
	// ServerKeyExchange with an MD5 or SHA-1 signature scheme. It needs the
	// group and Diffie-Hellman probes.
	CheckWeakKXSignature = "weak-kx-signature"

	CheckRequiredTLS    = "required-tls"
	CheckForbiddenTLS   = "forbidden-tls"
	CheckRequiredALPN   = "required-alpn"
	CheckForbiddenALPN  = "forbidden-alpn"
	CheckMinCertKeyBits = "min-cert-key-bits"
	CheckMinCertDays    = "min-cert-days"

	// CheckRequirePQ fails when TLS 1.3 does not accept a post-quantum key
	// exchange group (--require-pq).
	CheckRequirePQ = "require-pq"

	// CheckRequirePQPreferred fails when the TLS 1.3 server does not itself
	// prefer a post-quantum key exchange group (--require-pq-preferred).
	CheckRequirePQPreferred = "require-pq-preferred"

	// CheckBaseline marks failures found by comparing a scan with a recorded
	// baseline report (--baseline). It is not selectable with --fail-on.
	CheckBaseline = "baseline"
)

type Config struct {
	Name                       string
	FailOn                     []string
	RequiredTLSVersions        []uint16
	ForbiddenTLSVersions       []uint16
	RequiredALPNProtocols      []string
	ForbiddenALPNProtocols     []string
	MinCertificateKeyBits      int
	MinCertificateValidityDays int
	// RequirePostQuantum fails the run unless TLS 1.3 accepts at least one
	// post-quantum or hybrid key exchange group. It needs group enumeration.
	RequirePostQuantum bool
	// RequirePostQuantumPreferred fails the run unless the TLS 1.3 server
	// picks a post-quantum group even when the client lists classical groups
	// first. It needs group enumeration.
	RequirePostQuantumPreferred bool
}

type Result struct {
	Enabled  bool      `json:"enabled"`
	Name     string    `json:"name,omitempty"`
	Passed   bool      `json:"passed"`
	Failures []Failure `json:"failures,omitempty"`
	// Notes are informational and never change Passed. They flag checks that
	// could only be evaluated on part of the TLS versions.
	Notes []string `json:"notes,omitempty"`
}

type Failure struct {
	Check   string `json:"check"`
	Version string `json:"version,omitempty"`
	Message string `json:"message"`
}

func ParseFailOn(value string) []string {
	return parseCommaList(value)
}

func ParseALPNProtocols(value string) []string {
	return parseCommaList(value)
}

func ParseTLSVersions(value string) ([]uint16, error) {
	if value == "" {
		return nil, nil
	}
	parts := parseCommaList(value)
	versions := make([]uint16, 0, len(parts))
	for _, part := range parts {
		version := utils.TLSVersionToUint16(part)
		if version == 0 {
			return nil, fmt.Errorf("invalid TLS version %q; use 1.0, 1.1, 1.2 or 1.3", part)
		}
		versions = append(versions, version)
	}
	return versions, nil
}

func ValidateConfig(config Config) error {
	if config.Name != "" && !IsKnownName(config.Name) {
		return fmt.Errorf("unknown policy %q; use one of: %s", config.Name, strings.Join(Names(), ", "))
	}
	if err := validatePresetConflicts(config); err != nil {
		return err
	}
	config = expand(config)
	for _, check := range config.FailOn {
		if !isKnownCheck(check) {
			return fmt.Errorf("unknown fail-on check %q", check)
		}
	}
	if config.MinCertificateKeyBits < 0 {
		return fmt.Errorf("minimum certificate key bits cannot be negative")
	}
	if config.MinCertificateValidityDays < 0 {
		return fmt.Errorf("minimum certificate validity days cannot be negative")
	}
	if err := validateTLSVersionList(config.RequiredTLSVersions); err != nil {
		return err
	}
	if err := validateTLSVersionList(config.ForbiddenTLSVersions); err != nil {
		return err
	}
	if overlap := firstTLSVersionOverlap(config.RequiredTLSVersions, config.ForbiddenTLSVersions); overlap != 0 {
		return fmt.Errorf("%s cannot be both required and forbidden", tlsVersionName(overlap))
	}
	if err := validateALPNProtocols(config.RequiredALPNProtocols); err != nil {
		return err
	}
	if err := validateALPNProtocols(config.ForbiddenALPNProtocols); err != nil {
		return err
	}
	if overlap := firstStringOverlap(config.RequiredALPNProtocols, config.ForbiddenALPNProtocols); overlap != "" {
		return fmt.Errorf("ALPN protocol %q cannot be both required and forbidden", overlap)
	}
	return nil
}

// MinimumScanVersion returns the lowest TLS version that has to be scanned for
// the explicit version gates of config to be evaluated faithfully.
//
// Policy checks only see the versions that were scanned. A --forbid-tls,
// --require-tls or --fail-on legacy-tls gate that refers to a version below the
// requested minimum would otherwise pass (or fail) vacuously, so the scan is
// extended down to that version. The implicit legacy-tls check of the modern
// policy does not extend the scan: --min-version stays authoritative there and
// ScanRangeNotes reports the limitation instead.
func MinimumScanVersion(config Config, requested uint16) uint16 {
	config = expand(config)
	minimum := requested
	lower := func(version uint16) {
		if version != 0 && version < minimum {
			minimum = version
		}
	}
	for _, version := range config.ForbiddenTLSVersions {
		lower(version)
	}
	for _, version := range config.RequiredTLSVersions {
		lower(version)
	}
	if containsString(config.FailOn, CheckLegacyTLS) {
		lower(tls.VersionTLS10)
	}
	return minimum
}

// ScanRangeNotes describes policy checks that could not see every TLS version
// they are about to judge because of the requested minimum scan version.
func ScanRangeNotes(config Config, requested uint16) []string {
	config = expand(config)
	if !checksForConfig(config)[CheckLegacyTLS] {
		return nil
	}
	effective := MinimumScanVersion(config, requested)
	if effective <= tls.VersionTLS10 {
		return nil
	}
	return []string{fmt.Sprintf("%s was evaluated only on TLS versions from %s upwards (--min-version); older versions were not scanned", CheckLegacyTLS, tlsVersionName(effective))}
}

// RequiresGroupProbe reports whether config can only be evaluated on a scan
// that enumerated the TLS 1.3 key exchange groups.
func RequiresGroupProbe(config Config) bool {
	return config.RequirePostQuantum || config.RequirePostQuantumPreferred || checksForConfig(config)[CheckWeakCurve] || checksForConfig(config)[CheckWeakDH] || checksForConfig(config)[CheckWeakKXSignature] || checksForConfig(config)[CheckGroupAllowlist]
}

func RequiresCipherProbe(config Config) bool {
	checks := checksForConfig(config)
	return checks[CheckWeakCipher] || checks[CheckCipherAllowlist]
}

func Evaluate(results []scan.TLSScanResult, config Config, now time.Time) Result {
	config = expand(config)
	checks := checksForConfig(config)
	result := Result{
		Enabled: policyEnabled(config, checks),
		Name:    config.Name,
		Passed:  true,
	}
	if !result.Enabled {
		return result
	}

	supportedVersions := make(map[uint16]bool)
	for _, r := range results {
		if !r.Supported {
			if note, ok := indeterminateVersionNote(r, config, checks); ok {
				result.Notes = append(result.Notes, note)
			}
			continue
		}
		supportedVersions[r.VersionID] = true
		if checks[CheckLegacyTLS] && r.VersionID < tls.VersionTLS12 {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckLegacyTLS,
				Version: r.Version,
				Message: legacyTLSMessage(config.Name, r.Version),
			})
		}
		if checks[CheckInvalidCert] {
			if failure, ok := certificateValidationFailure(r); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if checks[CheckExpiredCert] && r.Certificate != nil && !r.Certificate.NotAfter.After(now) {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckExpiredCert,
				Version: r.Version,
				Message: fmt.Sprintf("%s certificate is expired", r.Version),
			})
		}
		if checks[CheckWeakCipher] {
			if r.CipherEvidenceIncomplete {
				// A gate that passes when it could not look protects nobody:
				// with unanswered probes the absence of weak suites is not
				// verified, so the check fails instead of passing on the
				// suites that happened to be found.
				result.Failures = append(result.Failures, Failure{
					Check:   CheckWeakCipher,
					Version: r.Version,
					Message: fmt.Sprintf("%s cipher evidence is incomplete (probes went unanswered); weak cipher suites cannot be ruled out", r.Version),
				})
			}
			for _, cipher := range r.CipherSuites {
				if failure, ok := cipherPolicyFailure(r.Version, r.VersionID, cipher); ok {
					result.Failures = append(result.Failures, failure)
				}
			}
		}
		if checks[CheckWeakCurve] && r.VersionID == tls.VersionTLS12 {
			result.Failures = append(result.Failures, weakCurveFailures(r)...)
		}
		if checks[CheckWeakDH] && r.VersionID >= tls.VersionTLS10 && r.VersionID <= tls.VersionTLS12 {
			result.Failures = append(result.Failures, weakDHFailures(r, dhMinBits(config.Name))...)
		}
		if checks[CheckWeakKXSignature] && r.VersionID == tls.VersionTLS12 {
			if failure, ok := weakKXSignatureFailure(r); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if checks[CheckCipherAllowlist] {
			if failure, ok := cipherAllowlistFailure(r, config.Name, now.Year()); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if checks[CheckGroupAllowlist] {
			if failure, ok := groupAllowlistFailure(r, now.Year()); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if config.Name == NameBSITR021022 && r.VersionID == tls.VersionTLS12 && now.Year() > bsiTLS12LastYear {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckForbiddenTLS,
				Version: r.Version,
				Message: fmt.Sprintf("%s is supported; %s recommends TLS 1.2 only until the end of %d", r.Version, config.Name, bsiTLS12LastYear),
			})
		}
		if checks[CheckCertKey] {
			if failure, ok := certKeyFailure(r, config.Name); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if checks[CheckCertLifespan] {
			if failure, ok := certLifespanFailure(r, config.Name); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if checks[CheckCertSignature] {
			if failure, ok := certSignatureFailure(r, config.Name, now.Year()); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if config.RequirePostQuantum && r.VersionID == tls.VersionTLS13 {
			if failure, ok := postQuantumFailure(r); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if config.RequirePostQuantumPreferred && r.VersionID == tls.VersionTLS13 {
			if failure, ok := postQuantumPreferenceFailure(r); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if containsTLSVersion(config.ForbiddenTLSVersions, r.VersionID) {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckForbiddenTLS,
				Version: r.Version,
				Message: fmt.Sprintf("%s is supported but is forbidden by policy", r.Version),
			})
		}
		if config.MinCertificateKeyBits > 0 {
			if failure, ok := minCertificateKeyFailure(r, config.MinCertificateKeyBits); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if config.MinCertificateValidityDays > 0 {
			if failure, ok := minCertificateValidityFailure(r, config.MinCertificateValidityDays, now); ok {
				result.Failures = append(result.Failures, failure)
			}
		}
		if len(config.RequiredALPNProtocols) > 0 && !containsString(config.RequiredALPNProtocols, r.ALPNProtocol) {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckRequiredALPN,
				Version: r.Version,
				Message: fmt.Sprintf("%s negotiated ALPN %q; policy requires one of: %s", r.Version, valueOrNone(r.ALPNProtocol), strings.Join(config.RequiredALPNProtocols, ", ")),
			})
		}
		if r.ALPNProtocol != "" && containsString(config.ForbiddenALPNProtocols, r.ALPNProtocol) {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckForbiddenALPN,
				Version: r.Version,
				Message: fmt.Sprintf("%s negotiated forbidden ALPN protocol %q", r.Version, r.ALPNProtocol),
			})
		}
	}

	if config.RequirePostQuantum && !supportedVersions[tls.VersionTLS13] {
		result.Failures = append(result.Failures, Failure{
			Check:   CheckRequirePQ,
			Version: tlsVersionName(tls.VersionTLS13),
			Message: "post-quantum key exchange requires TLS 1.3, which is not supported",
		})
	}

	if config.RequirePostQuantumPreferred && !supportedVersions[tls.VersionTLS13] {
		result.Failures = append(result.Failures, Failure{
			Check:   CheckRequirePQPreferred,
			Version: tlsVersionName(tls.VersionTLS13),
			Message: "a post-quantum key exchange preference requires TLS 1.3, which is not supported",
		})
	}

	for _, version := range config.RequiredTLSVersions {
		if !supportedVersions[version] {
			result.Failures = append(result.Failures, Failure{
				Check:   CheckRequiredTLS,
				Version: tlsVersionName(version),
				Message: fmt.Sprintf("%s is required by policy but was not supported", tlsVersionName(version)),
			})
		}
	}

	result.Passed = len(result.Failures) == 0
	return result
}

func checksForConfig(config Config) map[string]bool {
	checks := make(map[string]bool)
	switch config.Name {
	case NameModern:
		checks[CheckLegacyTLS] = true
		checks[CheckWeakCipher] = true
		checks[CheckInvalidCert] = true
		checks[CheckExpiredCert] = true
	case NameMozillaModern:
		// TLS 1.0 to 1.2 are forbidden explicitly (see expand), so legacy-tls
		// and weak-cipher would only repeat those failures.
		checks[CheckInvalidCert] = true
		checks[CheckExpiredCert] = true
		checks[CheckCertKey] = true
		checks[CheckCertLifespan] = true
	case NameMozillaIntermediate:
		checks[CheckLegacyTLS] = true
		checks[CheckWeakCipher] = true
		checks[CheckCipherAllowlist] = true
		checks[CheckInvalidCert] = true
		checks[CheckExpiredCert] = true
		checks[CheckCertKey] = true
		checks[CheckCertLifespan] = true
	case NameNISTSP80052r2:
		// TLS 1.0 and 1.1 are forbidden explicitly (see expand). The cipher
		// list is the document's, so weak-cipher would only repeat it.
		// SP 800-52r2 3.3.1 asks for ephemeral keys of at least 112 bits of
		// security: ECDHE curves of 224 bits or more (weak-curve) and a
		// finite-field prime of 2048 bits or more (weak-dh).
		checks[CheckCipherAllowlist] = true
		checks[CheckInvalidCert] = true
		checks[CheckExpiredCert] = true
		checks[CheckCertKey] = true
		checks[CheckCertLifespan] = true
		checks[CheckCertSignature] = true
		checks[CheckWeakCurve] = true
		checks[CheckWeakDH] = true
	case NameBSITR021022:
		// TLS 1.0 and 1.1 are forbidden explicitly (see expand). The lists
		// are the document's, with their periods of use, so weak-cipher
		// would only repeat them. Table 14: DH keys of at least 3000 bits.
		checks[CheckCipherAllowlist] = true
		checks[CheckGroupAllowlist] = true
		checks[CheckInvalidCert] = true
		checks[CheckExpiredCert] = true
		checks[CheckCertKey] = true
		checks[CheckCertSignature] = true
		checks[CheckWeakDH] = true
	case NameANSSITLS:
		checks[CheckCipherAllowlist] = true
		checks[CheckInvalidCert] = true
		checks[CheckExpiredCert] = true
		checks[CheckCertKey] = true
		checks[CheckCertLifespan] = true
		checks[CheckCertSignature] = true
	}
	for _, check := range config.FailOn {
		checks[check] = true
	}
	return checks
}

func isKnownCheck(check string) bool {
	switch check {
	case CheckLegacyTLS, CheckWeakCipher, CheckInvalidCert, CheckExpiredCert, CheckWeakCurve, CheckWeakDH, CheckWeakKXSignature:
		return true
	default:
		return false
	}
}

// postQuantumFailure judges one supported TLS 1.3 result against
// --require-pq. A post-quantum group that was found is proof whatever else the
// enumeration could not classify; without one, an incomplete enumeration
// cannot prove the absence.
func postQuantumFailure(r scan.TLSScanResult) (Failure, bool) {
	unconfirmed := ""
	for _, group := range r.KeyExchangeGroups {
		if !group.PostQuantum {
			continue
		}
		if group.Evidence != scan.GroupEvidenceHandshakeFailed {
			return Failure{}, false
		}
		unconfirmed = group.Name
	}
	if unconfirmed != "" {
		return Failure{
			Check:   CheckRequirePQ,
			Version: r.Version,
			Message: fmt.Sprintf("%s selected %s but a handshake offering only that group failed; post-quantum support is not confirmed", r.Version, unconfirmed),
		}, true
	}
	if r.KeyExchangeGroupsIncomplete {
		return Failure{
			Check:   CheckRequirePQ,
			Version: r.Version,
			Message: fmt.Sprintf("%s key exchange group evidence is incomplete (probes went unanswered); post-quantum support cannot be confirmed", r.Version),
		}, true
	}
	return Failure{
		Check:   CheckRequirePQ,
		Version: r.Version,
		Message: fmt.Sprintf("%s accepts no post-quantum key exchange group (groups found: %s)", r.Version, groupList(r.KeyExchangeGroups)),
	}, true
}

// weakCurveFailures judges one TLS 1.2 result against weak-curve. Like
// weak-cipher it fails when the enumeration is incomplete: a gate that passes
// without having looked protects nobody.
func weakCurveFailures(r scan.TLSScanResult) []Failure {
	var weak []string
	for _, group := range r.KeyExchangeGroups {
		if group.Weak {
			weak = append(weak, fmt.Sprintf("%s (%d bits)", group.Name, group.Bits))
		}
	}
	if len(weak) > 0 {
		return []Failure{{
			Check:   CheckWeakCurve,
			Version: r.Version,
			Message: fmt.Sprintf("%s uses ECDHE curves below %d bits: %s", r.Version, scan.WeakCurveBits, strings.Join(weak, ", ")),
		}}
	}
	if r.KeyExchangeGroupsIncomplete {
		return []Failure{{
			Check:   CheckWeakCurve,
			Version: r.Version,
			Message: fmt.Sprintf("%s ECDHE curve evidence is incomplete (probes went unanswered); weak curves cannot be ruled out", r.Version),
		}}
	}
	return nil
}

// weakDHFailures judges one TLS 1.0-1.2 result against weak-dh. Like
// weak-curve it fails when the probe could not tell: a gate that passes
// without having looked protects nobody. A server that offers no DHE suite
// has nothing to judge and passes.
func weakDHFailures(r scan.TLSScanResult, minBits int) []Failure {
	if !r.Supported {
		return nil
	}
	if r.DHParameters != nil && (r.DHParameters.Weak || r.DHParameters.Bits < minBits) {
		prime := fmt.Sprintf("%d-bit", r.DHParameters.Bits)
		if r.DHParameters.Group != "" {
			prime += " " + r.DHParameters.Group
		}
		return []Failure{{
			Check:   CheckWeakDH,
			Version: r.Version,
			Message: fmt.Sprintf("%s uses a %s Diffie-Hellman prime for %s; at least %d bits are required", r.Version, prime, r.DHParameters.CipherSuite, minBits),
		}}
	}
	if r.DHParameters == nil && r.DHParametersIncomplete {
		return []Failure{{
			Check:   CheckWeakDH,
			Version: r.Version,
			Message: fmt.Sprintf("%s Diffie-Hellman evidence is incomplete (the probe went unanswered); weak DHE parameters cannot be ruled out", r.Version),
		}}
	}
	return nil
}

// postQuantumPreferenceFailure judges one supported TLS 1.3 result against
// --require-pq-preferred.
func postQuantumPreferenceFailure(r scan.TLSScanResult) (Failure, bool) {
	failure := func(format string, args ...any) (Failure, bool) {
		return Failure{Check: CheckRequirePQPreferred, Version: r.Version, Message: fmt.Sprintf(format, args...)}, true
	}
	switch r.KeyExchangeGroupPreference {
	case scan.PreferencePostQuantum:
		return Failure{}, false
	case scan.PreferenceClassical:
		return failure("%s prefers a classical key exchange group over post-quantum ones", r.Version)
	case scan.PreferenceClient:
		return failure("%s follows the client's group order: it uses a post-quantum group only when the client lists one first", r.Version)
	case scan.PreferenceInconclusive:
		return failure("%s key exchange group preference could not be determined (probes went unanswered)", r.Version)
	}
	if r.KeyExchangeGroupsIncomplete {
		return failure("%s key exchange group evidence is incomplete (probes went unanswered); the group preference cannot be confirmed", r.Version)
	}
	return failure("%s accepts no post-quantum key exchange group (groups found: %s), so none is preferred", r.Version, groupList(r.KeyExchangeGroups))
}

func groupList(groups []scan.KeyExchangeGroupResult) string {
	if len(groups) == 0 {
		return "none"
	}
	return strings.Join(scan.KeyExchangeGroupNames(groups), ", ")
}

func policyEnabled(config Config, checks map[string]bool) bool {
	return config.RequirePostQuantum ||
		config.RequirePostQuantumPreferred ||
		len(checks) > 0 ||
		len(config.RequiredTLSVersions) > 0 ||
		len(config.ForbiddenTLSVersions) > 0 ||
		len(config.RequiredALPNProtocols) > 0 ||
		len(config.ForbiddenALPNProtocols) > 0 ||
		config.MinCertificateKeyBits > 0 ||
		config.MinCertificateValidityDays > 0
}

func cipherPolicyFailure(version string, versionID uint16, cipher string) (Failure, bool) {
	severity := utils.CipherSuiteSeverityForVersion(versionID, cipher)
	if severity == utils.CipherSeverityInsecure || severity == utils.CipherSeverityWeak {
		return Failure{
			Check:   CheckWeakCipher,
			Version: version,
			Message: fmt.Sprintf("%s allows weak cipher %s", version, cipher),
		}, true
	}
	if severity == utils.CipherSeverityUnknown {
		return Failure{
			Check:   CheckWeakCipher,
			Version: version,
			Message: fmt.Sprintf("%s allows unclassified cipher %s", version, cipher),
		}, true
	}
	return Failure{}, false
}

func certificateValidationFailure(r scan.TLSScanResult) (Failure, bool) {
	switch r.CertValidationStatus {
	case scan.CertValidationInvalid:
		return Failure{
			Check:   CheckInvalidCert,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate validation failed", r.Version),
		}, true
	case scan.CertValidationSkipped:
		return Failure{
			Check:   CheckInvalidCert,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate validation was skipped", r.Version),
		}, true
	case scan.CertValidationUnavailable, "":
		return Failure{
			Check:   CheckInvalidCert,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate validation is unavailable", r.Version),
		}, true
	default:
		return Failure{}, false
	}
}

func minCertificateKeyFailure(r scan.TLSScanResult, minimumBits int) (Failure, bool) {
	algorithm, bits := certificatePublicKeyMetadata(r.Certificate)
	if bits == 0 {
		return Failure{
			Check:   CheckMinCertKeyBits,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate public key size is unavailable; policy requires at least %d bits", r.Version, minimumBits),
		}, true
	}
	if bits < minimumBits {
		return Failure{
			Check:   CheckMinCertKeyBits,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate public key is %s %d-bit; policy requires at least %d bits", r.Version, algorithm, bits, minimumBits),
		}, true
	}
	return Failure{}, false
}

func minCertificateValidityFailure(r scan.TLSScanResult, minimumDays int, now time.Time) (Failure, bool) {
	if r.Certificate == nil {
		return Failure{
			Check:   CheckMinCertDays,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate expiry is unavailable; policy requires at least %d valid days", r.Version, minimumDays),
		}, true
	}
	days := int(r.Certificate.NotAfter.Sub(now).Hours() / 24)
	if days < minimumDays {
		return Failure{
			Check:   CheckMinCertDays,
			Version: r.Version,
			Message: fmt.Sprintf("%s certificate expires in %d days; policy requires at least %d valid days", r.Version, days, minimumDays),
		}, true
	}
	return Failure{}, false
}

func certificatePublicKeyMetadata(cert *x509.Certificate) (string, int) {
	if cert == nil {
		return "", 0
	}
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", key.N.BitLen()
	case *ecdsa.PublicKey:
		if key.Curve == nil || key.Curve.Params() == nil {
			return "ECDSA", 0
		}
		return "ECDSA", key.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", len(key) * 8
	case *dsa.PublicKey:
		return "DSA", key.P.BitLen()
	default:
		if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
			return cert.PublicKeyAlgorithm.String(), 0
		}
		return "", 0
	}
}

func parseCommaList(value string) []string {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	values := make([]string, 0, len(parts))
	for _, part := range parts {
		item := strings.TrimSpace(part)
		if item != "" {
			values = append(values, item)
		}
	}
	return values
}

func validateTLSVersionList(versions []uint16) error {
	for _, version := range versions {
		if _, ok := utils.TLSVersions[version]; !ok {
			return fmt.Errorf("invalid TLS version 0x%04x; use 1.0, 1.1, 1.2 or 1.3", version)
		}
	}
	return nil
}

func validateALPNProtocols(protocols []string) error {
	for _, protocol := range protocols {
		if strings.ContainsFunc(protocol, unicode.IsSpace) {
			return fmt.Errorf("ALPN protocol %q cannot contain whitespace", protocol)
		}
		if len(protocol) > 255 {
			return fmt.Errorf("ALPN protocol %q is longer than 255 bytes", protocol)
		}
	}
	return nil
}

func firstTLSVersionOverlap(left []uint16, right []uint16) uint16 {
	for _, version := range left {
		if containsTLSVersion(right, version) {
			return version
		}
	}
	return 0
}

func firstStringOverlap(left []string, right []string) string {
	for _, value := range left {
		if containsString(right, value) {
			return value
		}
	}
	return ""
}

func containsTLSVersion(versions []uint16, target uint16) bool {
	for _, version := range versions {
		if version == target {
			return true
		}
	}
	return false
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func tlsVersionName(version uint16) string {
	if name, ok := utils.TLSVersions[version]; ok {
		return name
	}
	return fmt.Sprintf("TLS 0x%04x", version)
}

func valueOrNone(value string) string {
	if value == "" {
		return "none"
	}
	return value
}

// indeterminateVersionNote reports a TLS version that a gate tries to keep
// absent (forbid-tls, legacy-tls) but that could not be classified because the
// probe timed out or hit a network error. Such a version is not counted as
// supported, so without a note the gate would pass silently. The note is
// informational and never changes Passed: some endpoints silently drop old
// protocol versions, which would otherwise turn compliant hosts into failures.
func indeterminateVersionNote(r scan.TLSScanResult, config Config, checks map[string]bool) (string, bool) {
	if !scan.IsTransientStatus(r.Status) {
		return "", false
	}
	gated := containsTLSVersion(config.ForbiddenTLSVersions, r.VersionID) ||
		(checks[CheckLegacyTLS] && r.VersionID < tls.VersionTLS12)
	if !gated {
		return "", false
	}
	return fmt.Sprintf("%s could not be determined (%s); gates that require it to be absent were not verified for this version", r.Version, r.Status), true
}

// dhMinBits is the smallest Diffie-Hellman prime a policy accepts: the
// 2048 bits of weak-dh, or the 3000 bits of TR-02102-2 Table 14.
func dhMinBits(name string) int {
	if name == NameBSITR021022 {
		return bsiMinDHBits
	}
	return scan.WeakDHBits
}

// weakKXSignatureFailure judges the signature schemes a TLS 1.2 server used
// for its ServerKeyExchanges. A result without any (no ECDHE or DHE suite, or
// no enumeration) has nothing to judge and passes.
func weakKXSignatureFailure(r scan.TLSScanResult) (Failure, bool) {
	if !r.Supported {
		return Failure{}, false
	}
	var weak []string
	for _, scheme := range r.KeyExchangeSignatures {
		if strings.HasSuffix(scheme, "_sha1") || strings.HasSuffix(scheme, "_md5") {
			weak = append(weak, scheme)
		}
	}
	if len(weak) == 0 {
		return Failure{}, false
	}
	return Failure{
		Check:   CheckWeakKXSignature,
		Version: r.Version,
		Message: fmt.Sprintf("%s signs its key exchange with %s; MD5 and SHA-1 no longer resist collisions", r.Version, strings.Join(weak, ", ")),
	}, true
}
