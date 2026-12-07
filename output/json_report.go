package output

import (
	"encoding/json"
	"runtime"
	"time"

	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/scan"
)

const JSONSchemaVersion = "1.1"

type JSONReport struct {
	Host       string `json:"host"`
	Port       string `json:"port"`
	ServerName string `json:"server_name,omitempty"`
	// StartTLS is the protocol (smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server or ldap) the connections were
	// upgraded with before TLS started. It is omitted for a plain TLS port.
	StartTLS       string           `json:"starttls,omitempty"`
	SchemaVersion  string           `json:"schema_version"`
	ScannerVersion string           `json:"scanner_version"`
	GoVersion      string           `json:"go_version,omitempty"`
	GeneratedAt    string           `json:"generated_at"`
	Policy         *policy.Result   `json:"policy,omitempty"`
	Results        []JSONScanResult `json:"results"`
}

type JSONScanResult struct {
	Version                     string                 `json:"version"`
	VersionID                   uint16                 `json:"version_id"`
	Supported                   bool                   `json:"supported"`
	Status                      string                 `json:"status"`
	ErrorMessage                string                 `json:"error_message,omitempty"`
	DurationMillis              int64                  `json:"duration_millis"`
	HandshakeAttempts           int                    `json:"handshake_attempts"`
	KeyExchangeGroup            string                 `json:"key_exchange_group,omitempty"`
	KeyExchangeGroups           []JSONKeyExchangeGroup `json:"key_exchange_groups,omitempty"`
	KeyExchangeGroupsIncomplete bool                   `json:"key_exchange_groups_incomplete,omitempty"`
	KeyExchangeGroupPreference  string                 `json:"key_exchange_group_preference,omitempty"`
	DHParameters                *JSONDHParameters      `json:"dh_parameters,omitempty"`
	DHParametersIncomplete      bool                   `json:"dh_parameters_incomplete,omitempty"`
	KeyExchangeSignatures       []string               `json:"key_exchange_signatures,omitempty"`
	ALPNProtocol                string                 `json:"alpn_protocol,omitempty"`
	VersionEvidence             string                 `json:"version_evidence,omitempty"`
	CipherDiscovery             string                 `json:"cipher_discovery"`
	NegotiatedCipherSuite       string                 `json:"negotiated_cipher_suite,omitempty"`
	CipherSuites                []string               `json:"cipher_suites,omitempty"`
	CipherSuitesObserved        bool                   `json:"cipher_suites_observed"`
	CipherProbeDurationMillis   int64                  `json:"cipher_probe_duration_millis,omitempty"`
	CipherProbeResults          []JSONProbeResult      `json:"cipher_probe_results,omitempty"`
	RawProbeFullHandshake       *bool                  `json:"raw_probe_completed_full_handshake,omitempty"`
	CipherEvidenceIncomplete    bool                   `json:"cipher_evidence_incomplete,omitempty"`
	Warnings                    []string               `json:"warnings,omitempty"`
	Certificate                 *JSONCertificate       `json:"certificate,omitempty"`
	CertValidationStatus        string                 `json:"certificate_validation_status,omitempty"`
	CertValidationMessage       string                 `json:"certificate_validation_message,omitempty"`
}

// JSONKeyExchangeGroup is one TLS 1.3 key exchange group the endpoint accepts.
type JSONKeyExchangeGroup struct {
	Name        string `json:"name"`
	ID          uint16 `json:"id"`
	PostQuantum bool   `json:"post_quantum"`
	// Evidence is hello-retry-request, handshake, handshake-failed or, for a
	// TLS 1.2 curve, server-key-exchange.
	Evidence string `json:"evidence,omitempty"`
	// Bits and Weak describe TLS 1.2 ECDHE curves only.
	Bits int  `json:"bits,omitempty"`
	Weak bool `json:"weak,omitempty"`
}

// JSONDHParameters is the Diffie-Hellman prime a TLS 1.0-1.2 server announces
// for its DHE cipher suites.
type JSONDHParameters struct {
	Bits int  `json:"bits"`
	Weak bool `json:"weak"`
	// Group names the well-known group the prime is (RFC 7919, RFC 3526 or
	// RFC 2409); omitted for any other prime.
	Group string `json:"group,omitempty"`
	// PrimeSHA256 is the hex SHA-256 of the prime, to compare primes between
	// servers.
	PrimeSHA256 string `json:"prime_sha256,omitempty"`
	// SignatureScheme is the scheme of the TLS 1.2 DHE ServerKeyExchange.
	SignatureScheme string `json:"signature_scheme,omitempty"`
	CipherSuite     string `json:"cipher_suite,omitempty"`
	Evidence        string `json:"evidence,omitempty"`
}

type JSONProbeResult struct {
	CipherSuite              string `json:"cipher_suite"`
	Status                   string `json:"status"`
	Evidence                 string `json:"evidence,omitempty"`
	Alert                    string `json:"alert,omitempty"`
	AlertLevel               *uint8 `json:"alert_level,omitempty"`
	AlertDescription         *uint8 `json:"alert_description,omitempty"`
	SelectedGroup            string `json:"selected_group,omitempty"`
	HelloRetryRequest        bool   `json:"hello_retry_request,omitempty"`
	HelloRetryRequestRetried bool   `json:"hello_retry_request_retried,omitempty"`
	Error                    string `json:"error,omitempty"`
}

type JSONCertificate struct {
	SubjectCommonName  string   `json:"subject_common_name"`
	IssuerCommonName   string   `json:"issuer_common_name"`
	ValidFrom          string   `json:"valid_from"`
	ValidTo            string   `json:"valid_to"`
	DaysUntilExpiry    int      `json:"days_until_expiry"`
	PublicKeyAlgorithm string   `json:"public_key_algorithm,omitempty"`
	PublicKeyBits      int      `json:"public_key_bits,omitempty"`
	PublicKeyCurve     string   `json:"public_key_curve,omitempty"`
	SignatureAlgorithm string   `json:"signature_algorithm,omitempty"`
	DNSNames           []string `json:"dns_names,omitempty"`
}

func BuildJSONReport(host, port, serverName, scannerVersion string, generatedAt time.Time, results []scan.TLSScanResult, policyResults ...*policy.Result) ([]byte, error) {
	report := NewJSONReport(host, port, serverName, scannerVersion, generatedAt, results, policyResults...)
	return MarshalJSONReport(report)
}

// MarshalJSONReport serializes a report the way BuildJSONReport does. Callers
// that set fields NewJSONReport does not take, such as StartTLS, use it.
func MarshalJSONReport(report JSONReport) ([]byte, error) {
	return json.MarshalIndent(report, "", "  ")
}

// NewJSONReport builds the single-target report that BuildJSONReport
// serializes. Callers that compare reports use it to get the structured form
// without encoding and decoding it again.
func NewJSONReport(host, port, serverName, scannerVersion string, generatedAt time.Time, results []scan.TLSScanResult, policyResults ...*policy.Result) JSONReport {
	policyResult := firstPolicyResult(policyResults)
	report := JSONReport{
		Host:           host,
		Port:           port,
		ServerName:     serverName,
		SchemaVersion:  JSONSchemaVersion,
		ScannerVersion: scannerVersion,
		GoVersion:      runtime.Version(),
		GeneratedAt:    generatedAt.UTC().Format(time.RFC3339),
		Policy:         policyResult,
		Results:        make([]JSONScanResult, 0, len(results)),
	}

	for _, r := range results {
		jsonResult := JSONScanResult{
			Version:                     r.Version,
			VersionID:                   r.VersionID,
			Supported:                   r.Supported,
			Status:                      r.Status,
			ErrorMessage:                r.ErrorMessage,
			DurationMillis:              r.DurationMillis,
			HandshakeAttempts:           r.HandshakeAttempts,
			KeyExchangeGroup:            r.KeyExchangeGroup,
			ALPNProtocol:                r.ALPNProtocol,
			CipherDiscovery:             r.CipherDiscovery,
			NegotiatedCipherSuite:       r.NegotiatedCipherSuite,
			CipherSuites:                r.CipherSuites,
			CipherSuitesObserved:        r.CipherSuitesObserved,
			CipherProbeDurationMillis:   r.CipherProbeDurationMillis,
			CipherProbeResults:          buildJSONProbeResults(r.CipherProbeResults),
			RawProbeFullHandshake:       rawProbeFullHandshakeFlag(r),
			CipherEvidenceIncomplete:    r.CipherEvidenceIncomplete,
			KeyExchangeGroups:           buildJSONKeyExchangeGroups(r.KeyExchangeGroups),
			KeyExchangeGroupsIncomplete: r.KeyExchangeGroupsIncomplete,
			KeyExchangeGroupPreference:  r.KeyExchangeGroupPreference,
			DHParameters:                buildJSONDHParameters(r.DHParameters),
			DHParametersIncomplete:      r.DHParametersIncomplete,
			KeyExchangeSignatures:       r.KeyExchangeSignatures,
			Warnings:                    r.Warnings,
			VersionEvidence:             r.VersionEvidence,
			CertValidationStatus:        r.CertValidationStatus,
			CertValidationMessage:       r.CertValidationMessage,
		}
		if r.Certificate != nil {
			publicKeyAlgorithm, publicKeyBits, publicKeyCurve := certificatePublicKeyMetadata(r.Certificate)
			daysUntilExpiry := daysUntilCertificateExpiry(r.Certificate, generatedAt)
			jsonResult.Certificate = &JSONCertificate{
				SubjectCommonName:  r.Certificate.Subject.CommonName,
				IssuerCommonName:   r.Certificate.Issuer.CommonName,
				ValidFrom:          r.Certificate.NotBefore.Format(time.RFC3339),
				ValidTo:            r.Certificate.NotAfter.Format(time.RFC3339),
				DaysUntilExpiry:    daysUntilExpiry,
				PublicKeyAlgorithm: publicKeyAlgorithm,
				PublicKeyBits:      publicKeyBits,
				PublicKeyCurve:     publicKeyCurve,
				SignatureAlgorithm: certificateSignatureAlgorithm(r.Certificate),
				DNSNames:           r.Certificate.DNSNames,
			}
		}
		report.Results = append(report.Results, jsonResult)
	}

	return report
}

func buildJSONDHParameters(parameters *scan.DHParametersResult) *JSONDHParameters {
	if parameters == nil {
		return nil
	}
	return &JSONDHParameters{Bits: parameters.Bits, Weak: parameters.Weak, Group: parameters.Group, PrimeSHA256: parameters.PrimeSHA256, SignatureScheme: parameters.SignatureScheme, CipherSuite: parameters.CipherSuite, Evidence: parameters.Evidence}
}

func buildJSONKeyExchangeGroups(groups []scan.KeyExchangeGroupResult) []JSONKeyExchangeGroup {
	if len(groups) == 0 {
		return nil
	}
	out := make([]JSONKeyExchangeGroup, len(groups))
	for i, group := range groups {
		out[i] = JSONKeyExchangeGroup{Name: group.Name, ID: group.ID, PostQuantum: group.PostQuantum, Evidence: group.Evidence, Bits: group.Bits, Weak: group.Weak}
	}
	return out
}

func buildJSONProbeResults(results []scan.CipherProbeStatus) []JSONProbeResult {
	if len(results) == 0 {
		return nil
	}
	jsonResults := make([]JSONProbeResult, 0, len(results))
	for _, result := range results {
		jsonResults = append(jsonResults, JSONProbeResult{
			CipherSuite:              result.CipherSuite,
			Status:                   result.Status,
			Evidence:                 result.Evidence,
			Alert:                    result.Alert,
			AlertLevel:               alertCodePointer(result.Alert, result.AlertLevel),
			AlertDescription:         alertCodePointer(result.Alert, result.AlertDescription),
			SelectedGroup:            result.SelectedGroup,
			HelloRetryRequest:        result.HelloRetryRequest,
			HelloRetryRequestRetried: result.HelloRetryRequestRetried,
			Error:                    result.Error,
		})
	}
	return jsonResults
}

func alertCodePointer(alert string, code uint8) *uint8 {
	if alert == "" {
		return nil
	}
	return &code
}

func rawProbeFullHandshakeFlag(result scan.TLSScanResult) *bool {
	if result.CipherDiscovery != scan.CipherDiscoveryRawProbed && len(RawProbedCipherSuites(result)) == 0 &&
		result.VersionEvidence != scan.VersionEvidenceRawProbe {
		return nil
	}
	completed := false
	return &completed
}
