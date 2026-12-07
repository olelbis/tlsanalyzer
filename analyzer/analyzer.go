package analyzer

import (
	"crypto/tls"
	"fmt"
	"sort"
	"time"

	"github.com/olelbis/tlsanalyzer/baseline"
	"github.com/olelbis/tlsanalyzer/output"
	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/scan"
	"github.com/olelbis/tlsanalyzer/starttls"
	"github.com/olelbis/tlsanalyzer/utils"
)

const (
	// DefaultPort is used when Options.Port is empty.
	DefaultPort = "443"
	// DefaultTimeout is used when Options.Timeout is zero.
	DefaultTimeout = 5 * time.Second
	// DefaultMinVersion is used when Options.MinVersion is zero.
	//
	// TLS 1.0 is intentional: the analyzer is a scanner and must be able to
	// detect and report legacy protocol support on the target. It does not
	// mean TLS 1.0 is recommended for clients or servers; use a policy (for
	// example --policy modern) to fail on legacy versions. Explicit version
	// gates (RequiredTLSVersions, ForbiddenTLSVersions, FailOn legacy-tls)
	// extend the scan below MinVersion when they refer to older versions.
	DefaultMinVersion = tls.VersionTLS10
)

// HookStage identifies the callback that failed.
type HookStage string

const (
	// HookStageSupported identifies errors returned by Hooks.Supported.
	HookStageSupported HookStage = "supported"
)

// Options configures one TLS analysis run for a single target.
type Options struct {
	Host         string
	Port         string
	ServerName   string
	Timeout      time.Duration
	MinVersion   uint16
	ForceCiphers bool
	// EnumGroups enumerates the TLS 1.3 key exchange groups the endpoint
	// accepts (post-quantum hybrids included). A policy that requires post-
	// quantum key exchange and a baseline that lists groups turn it on too.
	EnumGroups bool
	SkipVerify bool
	// StartTLS runs the STARTTLS dialogue of a mail protocol on every
	// connection before the TLS handshake. The dialogue is tried once before
	// the scan; a server that does not offer STARTTLS makes Run return a
	// *starttls.Error instead of a pile of failed TLS versions.
	StartTLS     starttls.Protocol
	PolicyConfig policy.Config
	// Baseline, when set, is a previously recorded report for this target.
	// The run is compared with it and every regression fails the policy
	// result under the "baseline" check; other differences become notes.
	// When the baseline lists cipher suites the run probes them even without
	// ForceCiphers, otherwise every suite but the negotiated one would look
	// removed.
	Baseline *baseline.Report
	Now      time.Time
}

// DefaultOptions returns a single-target configuration matching CLI defaults.
func DefaultOptions(host string) Options {
	return Options{
		Host:       host,
		Port:       DefaultPort,
		Timeout:    DefaultTimeout,
		MinVersion: DefaultMinVersion,
	}
}

// Result contains scan evidence and the evaluated policy result.
type Result struct {
	Results []scan.TLSScanResult
	Policy  policy.Result
}

// HookError wraps errors returned by caller-provided hooks.
type HookError struct {
	Stage   HookStage
	Version string
	Err     error
}

func (e *HookError) Error() string {
	if e.Version == "" {
		return fmt.Sprintf("analyzer %s hook failed: %v", e.Stage, e.Err)
	}
	return fmt.Sprintf("analyzer %s hook failed for %s: %v", e.Stage, e.Version, e.Err)
}

func (e *HookError) Unwrap() error {
	return e.Err
}

// Hooks lets callers observe scan progress without coupling core analysis to UI output.
type Hooks struct {
	VersionStart func(versionName string, version uint16, probeCiphers bool)
	Unsupported  func(result scan.TLSScanResult)
	Supported    func(result scan.TLSScanResult, negotiatedCipher string) error
}

// Run executes the TLS scan matrix and evaluates the configured policy.
func Run(opts Options, hooks Hooks) (Result, error) {
	opts = normalizeOptions(opts)
	probeCiphers := opts.ForceCiphers || policy.RequiresCipherProbe(opts.PolicyConfig) || baseline.NeedsCipherProbe(opts.Baseline)
	probeGroups := opts.EnumGroups || policy.RequiresGroupProbe(opts.PolicyConfig) || baseline.NeedsGroupProbe(opts.Baseline)
	scanOptions := scan.Options{
		Host:         opts.Host,
		Port:         opts.Port,
		ServerName:   opts.ServerName,
		Timeout:      opts.Timeout,
		MinVersion:   opts.MinVersion,
		ForceCiphers: opts.ForceCiphers,
		SkipVerify:   opts.SkipVerify,
		StartTLS:     opts.StartTLS,
	}
	if err := scan.CheckStartTLS(scanOptions); err != nil {
		return Result{}, err
	}

	// Explicit policy gates (--forbid-tls, --require-tls, --fail-on legacy-tls)
	// can only judge the versions that were scanned, so the scan range is
	// extended down to the versions they refer to.
	scanMinVersion := policy.MinimumScanVersion(opts.PolicyConfig, opts.MinVersion)

	var results []scan.TLSScanResult
	for _, version := range utils.FilterTLSVersions(scanMinVersion) {
		name := utils.TLSVersions[version]
		if hooks.VersionStart != nil {
			hooks.VersionStart(name, version, probeCiphers)
		}

		result := scan.ScanTLSVersion(scanOptions, version)
		if !result.Supported {
			if hooks.Unsupported != nil {
				hooks.Unsupported(result)
			}
			results = append(results, result)
			continue
		}

		negotiatedCipher := ""
		if len(result.CipherSuites) > 0 {
			negotiatedCipher = result.CipherSuites[0]
		}
		if probeCiphers {
			probe := scan.ProbeCipherSuitesForVersion(scanOptions, version)
			suites, probeMissedNegotiated := mergeNegotiatedCipher(probe.CipherSuites, negotiatedCipher)
			result.CipherSuites = suites
			result.CipherDiscovery = probe.Discovery
			result.CipherSuitesObserved = probe.ObservedOnly
			result.CipherEvidenceIncomplete = probe.Incomplete
			result.CipherProbeDurationMillis = probe.DurationMillis
			result.CipherProbeResults = probe.Statuses
			result.HandshakeAttempts += probe.Attempts
			result.Warnings = append(result.Warnings, probe.Warnings...)
			if probeMissedNegotiated && !probe.ObservedOnly {
				result.Warnings = append(result.Warnings, fmt.Sprintf(
					"cipher probing did not confirm %s, which the %s handshake negotiated; the endpoint may be rate limiting or unstable and the cipher list may be incomplete.",
					negotiatedCipher, result.Version))
			}
		}

		if probeGroups && (version == tls.VersionTLS13 || version == tls.VersionTLS12) {
			var groups scan.GroupProbeResult
			if version == tls.VersionTLS13 {
				groups = scan.ProbeKeyExchangeGroups(scanOptions, result.KeyExchangeGroup)
			} else {
				groups = scan.ProbeTLS12Curves(scanOptions, result.KeyExchangeGroup)
			}
			result.KeyExchangeGroups = groups.Groups
			result.KeyExchangeGroupsIncomplete = groups.Incomplete
			result.KeyExchangeGroupPreference = groups.Preference
			result.KeyExchangeSignatures = groups.KeyExchangeSignatures
			result.HandshakeAttempts += groups.Connections
			result.Warnings = append(result.Warnings, groups.Warnings...)
		}

		if probeGroups && version <= tls.VersionTLS12 {
			dh := scan.ProbeDHParameters(scanOptions, version)
			result.DHParameters = dh.Parameters
			result.DHParametersIncomplete = dh.Incomplete
			if dh.Parameters != nil && dh.Parameters.SignatureScheme != "" {
				result.KeyExchangeSignatures = scan.AppendSignatureScheme(result.KeyExchangeSignatures, dh.Parameters.SignatureScheme)
			}
			result.HandshakeAttempts += dh.Connections
			result.Warnings = append(result.Warnings, dh.Warnings...)
		}

		if hooks.Supported != nil {
			if err := hooks.Supported(result, negotiatedCipher); err != nil {
				return Result{Results: results}, &HookError{
					Stage:   HookStageSupported,
					Version: result.Version,
					Err:     err,
				}
			}
		}
		results = append(results, result)
	}

	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}

	policyResult := policy.Evaluate(results, opts.PolicyConfig, now)
	if policyResult.Enabled {
		policyResult.Notes = append(policyResult.Notes, policy.ScanRangeNotes(opts.PolicyConfig, opts.MinVersion)...)
	}
	if opts.Baseline != nil {
		current := output.NewJSONReport(opts.Host, opts.Port, opts.ServerName, "", now, results)
		current.StartTLS = string(opts.StartTLS)
		baseline.Compare(opts.Baseline, current).Apply(&policyResult)
	}

	return Result{
		Results: results,
		Policy:  policyResult,
	}, nil
}

// mergeNegotiatedCipher makes sure the cipher suite negotiated by the version
// handshake is part of the reported list. A successful handshake is proof of
// support, so a cipher probe that did not see it (rate limiting, a flaky
// endpoint, a probe limitation) must not erase it. The boolean reports whether
// the suite had to be added.
func mergeNegotiatedCipher(suites []string, negotiated string) ([]string, bool) {
	if negotiated == "" {
		return suites, false
	}
	for _, suite := range suites {
		if suite == negotiated {
			return suites, false
		}
	}
	merged := append(append([]string(nil), suites...), negotiated)
	sort.Strings(merged)
	return merged, true
}

func normalizeOptions(opts Options) Options {
	if opts.Port == "" {
		opts.Port = DefaultPort
	}
	if opts.Timeout == 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MinVersion == 0 {
		opts.MinVersion = DefaultMinVersion
	}
	return opts
}

// RunFailed reports whether the run produced only operational scan errors.
func RunFailed(results []scan.TLSScanResult) bool {
	if len(results) == 0 {
		return true
	}
	for _, result := range results {
		if !scan.IsExecutionStatus(result.Status) {
			return false
		}
	}
	return true
}
