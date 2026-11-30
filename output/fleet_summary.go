package output

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/scan"
)

// fleetExpirySoonDays is how close to expiry a certificate is listed in the
// fleet summary.
const fleetExpirySoonDays = 30

// fleetListLimit is how many target names a human summary line spells out
// before it counts the rest.
const fleetListLimit = 5

// FleetSummary describes a batch run as a whole: how many targets were
// scanned, how they fared against the policy, which of them still accept
// legacy TLS or lack TLS 1.3 or post-quantum key exchange, and which
// certificates are invalid or about to expire. Every figure comes from the
// per-target evidence of the same run.
type FleetSummary struct {
	Targets int `json:"targets"`
	// Scanned counts targets with at least one supported TLS version.
	Scanned int `json:"scanned"`
	// Failed counts targets that could not be scanned or accept no TLS
	// version at all. Their names are in FailedTargets.
	Failed        int      `json:"failed"`
	FailedTargets []string `json:"failed_targets,omitempty"`

	Policy       *FleetPolicy      `json:"policy,omitempty"`
	TLSVersions  []FleetCount      `json:"tls_versions"`
	LegacyTLS    []string          `json:"legacy_tls_targets,omitempty"`
	NoTLS13      []string          `json:"no_tls13_targets,omitempty"`
	PostQuantum  FleetPostQuantum  `json:"post_quantum"`
	Certificates FleetCertificates `json:"certificates"`
}

// FleetPolicy summarizes the policy outcome of the targets that were scanned
// with a policy.
type FleetPolicy struct {
	Evaluated int `json:"evaluated"`
	Passed    int `json:"passed"`
	Failed    int `json:"failed"`
	// FailuresByCheck counts the targets with at least one failure of each
	// check, most common first.
	FailuresByCheck []FleetCount `json:"failures_by_check,omitempty"`
}

// FleetCount is a name with the number of targets it applies to.
type FleetCount struct {
	Name    string `json:"name"`
	Targets int    `json:"targets"`
}

// FleetPostQuantum counts post-quantum key exchange among the targets whose
// TLS 1.3 key exchange groups were enumerated (--enum-groups). A target
// that was not enumerated is neither counted as accepting nor as missing.
type FleetPostQuantum struct {
	Checked   int      `json:"checked"`
	Accepting int      `json:"accepting"`
	Missing   []string `json:"missing_targets,omitempty"`
}

// FleetCertificates lists the targets whose leaf certificate is invalid,
// expired or close to expiry, and the unexpired certificate that expires
// first.
type FleetCertificates struct {
	Invalid      []string      `json:"invalid_targets,omitempty"`
	Expired      []string      `json:"expired_targets,omitempty"`
	ExpiringSoon []FleetExpiry `json:"expiring_soon,omitempty"`
	Earliest     *FleetExpiry  `json:"earliest_expiry,omitempty"`
}

// FleetExpiry is a target with the days left on its leaf certificate.
type FleetExpiry struct {
	Target string `json:"target"`
	Days   int    `json:"days_until_expiry"`
}

// BuildFleetSummary summarizes the reports of a batch run at time now.
func BuildFleetSummary(reports []TargetReport, now time.Time) FleetSummary {
	summary := FleetSummary{Targets: len(reports), TLSVersions: []FleetCount{}}
	versionCounts := map[string]int{}
	checkCounts := map[string]int{}
	var policyTargets *FleetPolicy

	for _, report := range reports {
		label := targetLabel(report.Host, report.Port, report.ServerName)
		supported := supportedResults(report.Results)
		if report.Error != "" || len(supported) == 0 {
			summary.Failed++
			summary.FailedTargets = append(summary.FailedTargets, label)
			continue
		}
		summary.Scanned++

		accepted := map[string]bool{}
		for _, r := range supported {
			accepted[r.Version] = true
			versionCounts[r.Version]++
		}
		if accepted["TLS 1.0"] || accepted["TLS 1.1"] {
			summary.LegacyTLS = append(summary.LegacyTLS, label)
		}
		if !accepted["TLS 1.3"] {
			summary.NoTLS13 = append(summary.NoTLS13, label)
		}

		if report.Policy != nil && report.Policy.Enabled {
			if policyTargets == nil {
				policyTargets = &FleetPolicy{}
			}
			policyTargets.Evaluated++
			if report.Policy.Passed {
				policyTargets.Passed++
			} else {
				policyTargets.Failed++
				for check := range failedChecks(report.Policy) {
					checkCounts[check]++
				}
			}
		}

		fleetPostQuantum(&summary.PostQuantum, label, supported)
		fleetCertificate(&summary.Certificates, label, supported, now)
	}

	for _, version := range []string{"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"} {
		summary.TLSVersions = append(summary.TLSVersions, FleetCount{Name: version, Targets: versionCounts[version]})
	}
	if policyTargets != nil {
		policyTargets.FailuresByCheck = sortedCounts(checkCounts)
		summary.Policy = policyTargets
	}
	sort.Slice(summary.Certificates.ExpiringSoon, func(i, j int) bool {
		return summary.Certificates.ExpiringSoon[i].Days < summary.Certificates.ExpiringSoon[j].Days
	})
	return summary
}

func supportedResults(results []scan.TLSScanResult) []scan.TLSScanResult {
	var out []scan.TLSScanResult
	for _, r := range results {
		if r.Supported {
			out = append(out, r)
		}
	}
	return out
}

func failedChecks(result *policy.Result) map[string]bool {
	checks := map[string]bool{}
	for _, failure := range result.Failures {
		checks[failure.Check] = true
	}
	return checks
}

func sortedCounts(counts map[string]int) []FleetCount {
	out := make([]FleetCount, 0, len(counts))
	for name, n := range counts {
		out = append(out, FleetCount{Name: name, Targets: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Targets != out[j].Targets {
			return out[i].Targets > out[j].Targets
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// fleetPostQuantum counts a target once the TLS 1.3 groups were enumerated for
// it. A group that the server selected but whose handshake failed does not
// count as accepted, as in the require-pq policy check.
func fleetPostQuantum(pq *FleetPostQuantum, label string, supported []scan.TLSScanResult) {
	for _, r := range supported {
		if r.Version != "TLS 1.3" || len(r.KeyExchangeGroups) == 0 {
			continue
		}
		pq.Checked++
		for _, group := range r.KeyExchangeGroups {
			if group.PostQuantum && group.Evidence != scan.GroupEvidenceHandshakeFailed {
				pq.Accepting++
				return
			}
		}
		pq.Missing = append(pq.Missing, label)
		return
	}
}

// fleetCertificate reads the leaf certificate of the first supported version
// that served one.
func fleetCertificate(c *FleetCertificates, label string, supported []scan.TLSScanResult, now time.Time) {
	for _, r := range supported {
		if r.CertValidationStatus == scan.CertValidationInvalid {
			c.Invalid = append(c.Invalid, label)
			break
		}
	}
	for _, r := range supported {
		if r.Certificate == nil {
			continue
		}
		days := int(r.Certificate.NotAfter.Sub(now).Hours() / 24)
		expiry := FleetExpiry{Target: label, Days: days}
		switch {
		case now.After(r.Certificate.NotAfter):
			c.Expired = append(c.Expired, label)
		case days <= fleetExpirySoonDays:
			c.ExpiringSoon = append(c.ExpiringSoon, expiry)
		}
		// An expired certificate is listed as expired; the earliest expiry is
		// the next certificate that still has to be renewed.
		if !now.After(r.Certificate.NotAfter) && (c.Earliest == nil || days < c.Earliest.Days) {
			earliest := expiry
			c.Earliest = &earliest
		}
		return
	}
}

// PrintFleetSummary writes the fleet summary as a short human-readable block.
func PrintFleetSummary(w io.Writer, summary FleetSummary) {
	fmt.Fprintln(w, "\nFleet Summary:")
	fmt.Fprintf(w, "  Targets: %d scanned, %d failed%s\n", summary.Scanned, summary.Failed, fleetNames(summary.FailedTargets))
	if summary.Policy != nil {
		fmt.Fprintf(w, "  Policy: %d passed, %d failed of %d%s\n", summary.Policy.Passed, summary.Policy.Failed, summary.Policy.Evaluated, fleetCheckList(summary.Policy.FailuresByCheck))
	}
	var versions []string
	for _, v := range summary.TLSVersions {
		versions = append(versions, fmt.Sprintf("%s %d", strings.TrimPrefix(v.Name, "TLS "), v.Targets))
	}
	fmt.Fprintf(w, "  TLS accepted by targets: %s\n", strings.Join(versions, ", "))
	fmt.Fprintf(w, "  Legacy TLS (1.0 or 1.1): %d%s\n", len(summary.LegacyTLS), fleetNames(summary.LegacyTLS))
	fmt.Fprintf(w, "  Without TLS 1.3: %d%s\n", len(summary.NoTLS13), fleetNames(summary.NoTLS13))
	if summary.PostQuantum.Checked > 0 {
		fmt.Fprintf(w, "  Post-quantum key exchange: %d of %d checked%s\n", summary.PostQuantum.Accepting, summary.PostQuantum.Checked, fleetNames(summary.PostQuantum.Missing))
	} else {
		fmt.Fprintln(w, "  Post-quantum key exchange: not checked (use --enum-groups)")
	}
	certs := summary.Certificates
	fmt.Fprintf(w, "  Certificates: %d invalid%s, %d expired%s, %d expiring within %d days%s\n",
		len(certs.Invalid), fleetNames(certs.Invalid), len(certs.Expired), fleetNames(certs.Expired), len(certs.ExpiringSoon), fleetExpirySoonDays, fleetExpiries(certs.ExpiringSoon))
	if certs.Earliest != nil {
		fmt.Fprintf(w, "  Next certificate to expire: %s in %d days\n", certs.Earliest.Target, certs.Earliest.Days)
	}
}

// fleetNames renders " (a, b, c and 2 more)" for a short list of targets.
func fleetNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	shown := names
	if len(shown) > fleetListLimit {
		shown = shown[:fleetListLimit]
	}
	text := strings.Join(shown, ", ")
	if rest := len(names) - len(shown); rest > 0 {
		text += fmt.Sprintf(" and %d more", rest)
	}
	return " (" + text + ")"
}

// fleetExpiries renders " (a in 3 days, b in 9 days and 1 more)".
func fleetExpiries(expiries []FleetExpiry) string {
	if len(expiries) == 0 {
		return ""
	}
	shown := expiries
	if len(shown) > fleetListLimit {
		shown = shown[:fleetListLimit]
	}
	parts := make([]string, 0, len(shown))
	for _, e := range shown {
		parts = append(parts, fmt.Sprintf("%s in %d days", e.Target, e.Days))
	}
	text := strings.Join(parts, ", ")
	if rest := len(expiries) - len(shown); rest > 0 {
		text += fmt.Sprintf(" and %d more", rest)
	}
	return " (" + text + ")"
}

func fleetCheckList(counts []FleetCount) string {
	if len(counts) == 0 {
		return ""
	}
	parts := make([]string, 0, len(counts))
	for _, c := range counts {
		parts = append(parts, fmt.Sprintf("%s %d", c.Name, c.Targets))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}
