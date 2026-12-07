// Command tlsanalyzer scans a TLS endpoint and reports what it observes: the
// protocol versions it accepts, its cipher suites, key exchange groups,
// Diffie-Hellman parameters and certificate chain, with the evidence level of
// each finding.
//
// The scan can be checked against a policy (--policy), including presets that
// follow Mozilla Server Side TLS, NIST SP 800-52r2, ANSSI and BSI TR-02102-2,
// compared with an earlier report (--baseline) and written as JSON, Markdown,
// SARIF, JUnit XML or a CycloneDX cryptographic bill of materials (--cbom).
// STARTTLS is supported for smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server
// and ldap. Exit codes are 0 for success, 1 for an input or runtime failure,
// 2 for a flag error and 3 for a policy failure.
//
// Usage:
//
//	tlsanalyzer --host example.com
//	tlsanalyzer --host example.com --policy nist-sp800-52r2 --json
//	tlsanalyzer --targets-file targets.json --cbom fleet.cdx.json
//
// The command is documented in the README and in the user manual at
// https://olelbis.github.io/tlsanalyzer/. The packages that can be imported are
// tlsprobe (ClientHello-only cipher, group and Diffie-Hellman probes), policy,
// scan, output, analyzer, baseline and starttls.
package main

import (
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/olelbis/tlsanalyzer/analyzer"
	"github.com/olelbis/tlsanalyzer/baseline"
	"github.com/olelbis/tlsanalyzer/build"
	"github.com/olelbis/tlsanalyzer/certs"
	"github.com/olelbis/tlsanalyzer/output"
	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/scan"
	"github.com/olelbis/tlsanalyzer/starttls"
	"github.com/olelbis/tlsanalyzer/utils"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

type cliConfig struct {
	configPath      string
	targetName      string
	profileName     string
	targetsFile     string
	host            string
	port            string
	sni             string
	certChain       bool
	checkCertExpiry bool
	timeout         int
	outputFile      string
	minVersionStr   string
	outputMarkdown  string
	outputSARIF     string
	outputJUnit     string
	outputCBOM      string
	forceCiphers    bool
	skipVerify      bool
	outputJSON      bool
	noClear         bool
	compact         bool
	showVersion     bool
	concurrency     int
	retries         int
	retryBackoff    int
	policy          string
	failOn          string
	requireTLS      string
	forbidTLS       string
	requireALPN     string
	forbidALPN      string
	minCertKeyBits  int
	minCertDays     int
	baseline        string
	enumGroups      bool
	startTLS        string
	portSet         bool
	requirePQ       bool
	requirePQPref   bool
}

func run(args []string, stdout io.Writer, stderr io.Writer) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}

	if len(args) > 0 && args[0] == "compare" {
		return runCompare(args[1:], stdout, stderr)
	}

	cfg, err := parseCLIArgs(args, stderr)
	if err != nil {
		var inputErr cliInputError
		if errors.As(err, &inputErr) {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		return exitCodeFlagError
	}

	if cfg.showVersion {
		fmt.Fprintln(stdout, formatVersion())
		return exitCodeOK
	}

	if cfg.targetsFile != "" {
		return runBatch(cfg, stdout, stderr)
	}

	if cfg.host == "" {
		fmt.Fprintln(stderr, "Error: --host is required")
		writeUsage(stderr)
		return exitCodeInputRuntimeFailure
	}

	inputs, errs := validateSingleTargetInput(cfg)
	if len(errs) > 0 {
		for _, err := range errs {
			fmt.Fprintf(stderr, "Error: %v\n", err)
		}
		return exitCodeInputRuntimeFailure
	}
	h := inputs.host
	serverName := inputs.serverName
	port := inputs.port
	minVersion := inputs.minVersion
	policyConfig := inputs.policyConfig
	var baselineReport *baseline.Report
	if cfg.baseline != "" {
		baselineSet, err := baseline.Load(cfg.baseline)
		if err != nil {
			fmt.Fprintf(stderr, "Error: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		report, ok := baselineSet.Lookup(h, port, serverName)
		if !ok {
			fmt.Fprintf(stderr, "Error: baseline %q holds no report for %s:%s (it has: %s)\n", cfg.baseline, h, port, strings.Join(baselineSet.Targets(), ", "))
			return exitCodeInputRuntimeFailure
		}
		baselineReport = report
	}
	humanOutput := !cfg.outputJSON
	verboseOutput := humanOutput && !cfg.compact

	if !cfg.noClear && verboseOutput {
		utils.ClearScreenTo(stdout)
	}

	if verboseOutput {
		fmt.Fprintf(stdout, "\nStarting TLS analysis for %s:%s with minimum TLS version %s\n", h, port, cfg.minVersionStr)
		if serverName != "" {
			fmt.Fprintf(stdout, "Using SNI/certificate name %s\n", serverName)
		}
		if inputs.startTLS != "" {
			fmt.Fprintf(stdout, "Using STARTTLS (%s) before every TLS handshake\n", inputs.startTLS)
		}
		if scanMin := policy.MinimumScanVersion(policyConfig, minVersion); scanMin < minVersion {
			fmt.Fprintf(stdout, "Scanning down to %s because policy gates refer to older TLS versions\n", utils.TLSVersions[scanMin])
		}
	}
	if verboseOutput {
		fmt.Fprintf(stdout, "\n\033[1mTLS Analysis for:\033[0m [%s:%s]\n", h, port)
	}

	runResult, err := analyzer.Run(analyzer.Options{
		Host:         h,
		Port:         port,
		ServerName:   serverName,
		Timeout:      time.Duration(cfg.timeout) * time.Second,
		MinVersion:   minVersion,
		ForceCiphers: cfg.forceCiphers,
		EnumGroups:   cfg.enumGroups,
		SkipVerify:   cfg.skipVerify,
		StartTLS:     inputs.startTLS,
		PolicyConfig: policyConfig,
		Baseline:     baselineReport,
	}, analyzer.Hooks{
		VersionStart: func(name string, version uint16, probeCiphers bool) {
			if verboseOutput {
				fmt.Fprintf(stdout, "\n👉 Trying TLS version %s\n", name)
				if probeCiphers && isPreTLS13(version) {
					fmt.Fprintf(stdout, "🔧 Probing cipher suites for %s\n", name)
				}
				if probeCiphers && isTLS13(version) {
					fmt.Fprintf(stdout, "🔧 Inspecting TLS 1.3 cipher suites for %s\n", name)
				}
			}
		},
		Unsupported: func(result scan.TLSScanResult) {
			if verboseOutput {
				fmt.Fprintf(stdout, "\n🚫 %s: %s\n", result.Version, result.Status)
				if result.ErrorMessage != "" {
					fmt.Fprintf(stdout, "   %s\n", result.ErrorMessage)
				}
			}
		},
		Supported: func(result scan.TLSScanResult, negotiatedCipher string) error {
			if result.Certificate == nil {
				if verboseOutput && result.VersionEvidence == scan.VersionEvidenceRawProbe {
					output.PrintRawVersionSummary(stdout, result)
					output.PrintCipherSuitesForResult(stdout, result)
				}
				return nil
			}
			if verboseOutput {
				output.PrintCertSummary(stdout, result.Certificate, negotiatedCipher, result.Version, cfg.checkCertExpiry, scan.CertValidation{
					Status:  result.CertValidationStatus,
					Message: result.CertValidationMessage,
				})
				output.PrintTLSPosture(stdout, result)
				output.PrintCipherSuitesForResult(stdout, result)
			}
			if !cfg.certChain {
				return nil
			}

			prefix := strings.ReplaceAll(result.Version, " ", "")
			if cfg.outputJSON {
				_, err := certs.SaveCertChainToFile(prefix, result.CertInfos, cfg.outputFile)
				return err
			}
			return certs.SaveOrPrintCertToFile(stdout, prefix, result.CertInfos, cfg.outputFile)
		},
	})
	if err != nil {
		if starttls.IsError(err) {
			fmt.Fprintf(stderr, "Error: %v\n", err)
		} else {
			fmt.Fprintf(stderr, "Error saving certificate chain: %v\n", err)
		}
		return exitCodeInputRuntimeFailure
	}

	results := runResult.Results
	policyResult := runResult.Policy
	if humanOutput {
		if cfg.compact {
			output.PrintCompactScanResults(stdout, results)
		}
		output.PrintScanSummary(stdout, results)
	}

	var reportPolicy *policy.Result
	if policyResult.Enabled {
		reportPolicy = &policyResult
		if humanOutput {
			printPolicyResult(stdout, policyResult)
		}
	}

	if cfg.outputMarkdown != "" {
		err := output.WriteMarkdownReportToFile(h, port, serverName, build.Version, results, cfg.outputMarkdown, reportPolicy)
		if err != nil {
			fmt.Fprintf(stderr, "❌ Failed to write markdown report: %v\n", err)
			return exitCodeInputRuntimeFailure
		} else {
			if humanOutput {
				fmt.Fprintf(stdout, "✅ Markdown report saved to %s\n", cfg.outputMarkdown)
			}
		}
	}

	if cfg.outputSARIF != "" {
		err := output.WriteSARIFReportToFile(h, port, serverName, build.Version, results, cfg.outputSARIF, reportPolicy)
		if err != nil {
			fmt.Fprintf(stderr, "❌ Failed to write SARIF report: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		if humanOutput {
			fmt.Fprintf(stdout, "✅ SARIF report saved to %s\n", cfg.outputSARIF)
		}
	}

	if cfg.outputJUnit != "" {
		err := output.WriteJUnitReportToFile(h, port, serverName, build.Version, results, cfg.outputJUnit, reportPolicy)
		if err != nil {
			fmt.Fprintf(stderr, "❌ Failed to write JUnit report: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		if humanOutput {
			fmt.Fprintf(stdout, "✅ JUnit report saved to %s\n", cfg.outputJUnit)
		}
	}

	if cfg.outputCBOM != "" {
		report := output.TargetReport{Host: h, Port: port, ServerName: serverName, ScannerVersion: build.Version, Results: results, Policy: reportPolicy, StartTLS: string(inputs.startTLS)}
		if err := output.WriteCBOMBatchReportToFile([]output.TargetReport{report}, cfg.outputCBOM, time.Now()); err != nil {
			fmt.Fprintf(stderr, "❌ Failed to write CBOM report: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		if humanOutput {
			fmt.Fprintf(stdout, "✅ CBOM report saved to %s\n", output.CBOMFilePath(cfg.outputCBOM))
		}
	}

	if cfg.outputJSON {
		report := output.NewJSONReport(h, port, serverName, build.Version, time.Now(), results, reportPolicy)
		report.StartTLS = string(inputs.startTLS)
		jsonReport, err := output.MarshalJSONReport(report)
		if err != nil {
			fmt.Fprintf(stderr, "❌ Failed to build JSON report: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		fmt.Fprintln(stdout, string(jsonReport))
	}
	if analyzer.RunFailed(results) {
		return exitCodeInputRuntimeFailure
	}
	if policyResult.Enabled && !policyResult.Passed {
		return exitCodePolicyFailure
	}
	return exitCodeOK
}

func printPolicyResult(stdout io.Writer, result policy.Result) {
	status := "passed"
	if !result.Passed {
		status = "failed"
	}
	name := result.Name
	if name == "" {
		name = "custom"
	}
	fmt.Fprintf(stdout, "\nPolicy %s: %s\n", name, status)
	for _, failure := range result.Failures {
		fmt.Fprintf(stdout, "  - [%s] %s\n", failure.Check, failure.Message)
	}
	for _, note := range result.Notes {
		fmt.Fprintf(stdout, "  note: %s\n", note)
	}
}

func parseCLIArgs(args []string, stderr io.Writer) (cliConfig, error) {
	var cfg cliConfig
	fs := newFlagSet(&cfg, stderr)
	if err := fs.Parse(args); err != nil {
		return cfg, err
	}

	explicit := make(map[string]bool)
	fs.Visit(func(flag *flag.Flag) {
		explicit[flag.Name] = true
	})
	cfg.portSet = explicit["port"]

	if cfg.configPath == "" {
		cfg.resolveStartTLSPort()
		return cfg, nil
	}

	file, err := loadFileConfig(cfg.configPath)
	if err != nil {
		return cfg, cliInputError{err: fmt.Errorf("load config %q: %w", cfg.configPath, err)}
	}

	merged := defaultCLIConfig(stderr)
	merged.configPath = cfg.configPath
	if err := applyFileConfig(&merged, file, cfg.targetName, cfg.profileName); err != nil {
		return cfg, cliInputError{err: err}
	}
	overlayExplicitCLIValues(&merged, cfg, explicit)
	merged.resolveStartTLSPort()
	return merged, nil
}

// resolveStartTLSPort gives --starttls its protocol's port when no port was
// set on the command line or in the config file, instead of the HTTPS default.
func (cfg *cliConfig) resolveStartTLSPort() {
	if cfg.startTLS == "" || cfg.portSet {
		return
	}
	if protocol, err := starttls.Parse(cfg.startTLS); err == nil {
		cfg.port = starttls.DefaultPort(protocol)
	}
}

func newFlagSet(cfg *cliConfig, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("tlsanalyzer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.configPath, "config", "", "JSON config file")
	fs.StringVar(&cfg.targetName, "target", "", "Named target from --config")
	fs.StringVar(&cfg.profileName, "profile", "", "Named policy profile from --config")
	fs.StringVar(&cfg.targetsFile, "targets-file", "", "JSON file with targets to scan in batch mode")
	fs.StringVar(&cfg.host, "host", "", "Hostname or server IP")
	fs.StringVar(&cfg.port, "port", "443", "TLS server port; with --starttls the default is the protocol's port")
	fs.StringVar(&cfg.startTLS, "starttls", "", "Upgrade the connection with STARTTLS before the TLS handshake: smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server or ldap")
	fs.StringVar(&cfg.sni, "sni", "", "TLS Server Name Indication and certificate validation name")
	fs.BoolVar(&cfg.certChain, "cert", false, "Print certificate chain")
	fs.BoolVar(&cfg.checkCertExpiry, "checkcert", false, "Check if the certificate is about to expire")
	fs.IntVar(&cfg.timeout, "timeout", 5, "Connection timeout in seconds")
	fs.StringVar(&cfg.outputFile, "output", "", "Output file for PEM (only with --cert)")
	fs.StringVar(&cfg.minVersionStr, "min-version", "1.0", "Minimum TLS version to test (1.0, 1.1, 1.2, 1.3)")
	fs.StringVar(&cfg.outputMarkdown, "markdown", "", "Write scan result to markdown file")
	fs.StringVar(&cfg.outputSARIF, "sarif", "", "Write policy findings to a SARIF file")
	fs.StringVar(&cfg.outputJUnit, "junit", "", "Write scan and policy results to a JUnit XML file")
	fs.StringVar(&cfg.outputCBOM, "cbom", "", "Write a CycloneDX 1.6 cryptographic bill of materials (CBOM) to a .cdx.json file")
	fs.BoolVar(&cfg.forceCiphers, "force-ciphers", false, "Force all cipher suites during version scan")
	fs.BoolVar(&cfg.skipVerify, "skip-verify", false, "Skip certificate validation and report TLS handshake support only")
	fs.BoolVar(&cfg.outputJSON, "json", false, "Write scan result as JSON to stdout")
	fs.BoolVar(&cfg.noClear, "no-clear", false, "Do not clear the terminal before scanning")
	fs.BoolVar(&cfg.compact, "compact", false, "Use compact human-readable console output")
	fs.BoolVar(&cfg.showVersion, "version", false, "Print version information and exit")
	fs.IntVar(&cfg.concurrency, "concurrency", 4, "Maximum concurrent targets in batch mode")
	fs.IntVar(&cfg.retries, "retries", 0, "Retry count for transient network failures")
	fs.IntVar(&cfg.retryBackoff, "retry-backoff", 1, "Base retry backoff in seconds")
	fs.StringVar(&cfg.policy, "policy", "", "Policy to evaluate: modern, mozilla-modern, mozilla-intermediate, nist-sp800-52r2, anssi-tls or bsi-tr-02102-2")
	fs.StringVar(&cfg.failOn, "fail-on", "", "Comma-separated checks that fail the run: legacy-tls, weak-cipher, weak-curve, weak-dh, weak-kx-signature, invalid-cert, expired-cert")
	fs.StringVar(&cfg.requireTLS, "require-tls", "", "Comma-separated TLS versions that must be supported, such as 1.3")
	fs.StringVar(&cfg.forbidTLS, "forbid-tls", "", "Comma-separated TLS versions that must not be supported, such as 1.0,1.1")
	fs.StringVar(&cfg.requireALPN, "require-alpn", "", "Comma-separated ALPN protocols that supported handshakes must negotiate")
	fs.StringVar(&cfg.forbidALPN, "forbid-alpn", "", "Comma-separated ALPN protocols that must not be negotiated")
	fs.IntVar(&cfg.minCertKeyBits, "min-cert-key-bits", 0, "Minimum certificate public key size in bits")
	fs.IntVar(&cfg.minCertDays, "min-cert-days", 0, "Minimum number of days before certificate expiry")
	fs.BoolVar(&cfg.enumGroups, "enum-groups", false, "Enumerate the key exchange the server accepts: TLS 1.3 groups (post-quantum hybrids included), TLS 1.2 ECDHE curves and the Diffie-Hellman prime size of DHE suites")
	fs.BoolVar(&cfg.requirePQ, "require-pq", false, "Fail when TLS 1.3 accepts no post-quantum key exchange group (implies --enum-groups)")
	fs.BoolVar(&cfg.requirePQPref, "require-pq-preferred", false, "Fail unless the TLS 1.3 server itself prefers a post-quantum key exchange group over classical ones (implies --enum-groups)")
	fs.StringVar(&cfg.baseline, "baseline", "", "Compare with a JSON report recorded earlier with --json; regressions fail the run (exit 3)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage of tlsanalyzer:")
		fs.PrintDefaults()
	}
	return fs
}

func buildPolicyConfig(cfg cliConfig) (policy.Config, error) {
	requiredTLS, err := policy.ParseTLSVersions(cfg.requireTLS)
	if err != nil {
		return policy.Config{}, err
	}
	forbiddenTLS, err := policy.ParseTLSVersions(cfg.forbidTLS)
	if err != nil {
		return policy.Config{}, err
	}
	return policy.Config{
		Name:                        cfg.policy,
		FailOn:                      policy.ParseFailOn(cfg.failOn),
		RequiredTLSVersions:         requiredTLS,
		ForbiddenTLSVersions:        forbiddenTLS,
		RequiredALPNProtocols:       policy.ParseALPNProtocols(cfg.requireALPN),
		ForbiddenALPNProtocols:      policy.ParseALPNProtocols(cfg.forbidALPN),
		MinCertificateKeyBits:       cfg.minCertKeyBits,
		MinCertificateValidityDays:  cfg.minCertDays,
		RequirePostQuantum:          cfg.requirePQ,
		RequirePostQuantumPreferred: cfg.requirePQPref,
	}, nil
}

func formatVersion() string {
	parts := []string{"tlsanalyzer", build.Version, "(" + build.GoVersion() + ")"}
	if build.BuildTime != "" {
		parts = append(parts, "built "+build.BuildTime)
	}
	if build.BuildUser != "" {
		parts = append(parts, "by "+build.BuildUser)
	}
	return strings.Join(parts, " ")
}

func writeUsage(stderr io.Writer) {
	var cfg cliConfig
	newFlagSet(&cfg, stderr).Usage()
}

// singleTargetInput holds the validated and normalized values needed to run a
// single-target scan.
type singleTargetInput struct {
	host         string
	serverName   string
	port         string
	minVersion   uint16
	startTLS     starttls.Protocol
	policyConfig policy.Config
}

// validateSingleTargetInput validates every single-target CLI input and
// returns all problems found, so the user can fix them in one pass instead of
// discovering them one invocation at a time.
func validateSingleTargetInput(cfg cliConfig) (singleTargetInput, []error) {
	var errs []error
	in := singleTargetInput{
		host:       strings.TrimSpace(cfg.host),
		serverName: strings.TrimSpace(cfg.sni),
		port:       strings.TrimSpace(cfg.port),
	}

	if err := validateHost(in.host); err != nil {
		errs = append(errs, fmt.Errorf("invalid --host '%s': %w", cfg.host, err))
	}
	if in.serverName != "" {
		if err := validateHost(in.serverName); err != nil {
			errs = append(errs, fmt.Errorf("invalid --sni '%s': %w", cfg.sni, err))
		}
	}
	if err := validatePort(in.port); err != nil {
		errs = append(errs, fmt.Errorf("invalid --port '%s': %w", cfg.port, err))
	}
	if cfg.timeout < 1 {
		errs = append(errs, fmt.Errorf("--timeout must be at least 1 second"))
	}
	if cfg.startTLS != "" {
		if protocol, err := starttls.Parse(cfg.startTLS); err != nil {
			errs = append(errs, fmt.Errorf("invalid --starttls: %w", err))
		} else {
			in.startTLS = protocol
		}
	}

	in.minVersion = utils.TLSVersionToUint16(cfg.minVersionStr)
	if in.minVersion == 0 {
		errs = append(errs, fmt.Errorf("invalid --min-version '%s'. Use 1.0, 1.1, 1.2 or 1.3", cfg.minVersionStr))
	}
	if err := validateFlagCombination(cfg.outputJSON, cfg.certChain, strings.TrimSpace(cfg.outputFile)); err != nil {
		errs = append(errs, err)
	}

	policyConfig, err := buildPolicyConfig(cfg)
	if err != nil {
		errs = append(errs, err)
	} else if err := policy.ValidateConfig(policyConfig); err != nil {
		errs = append(errs, err)
	} else {
		in.policyConfig = policyConfig
	}

	return in, errs
}

func validateFlagCombination(outputJSON bool, certChain bool, outputFile string) error {
	if outputJSON && certChain && outputFile == "" {
		return fmt.Errorf("--json with --cert requires --output to avoid mixing PEM data with JSON stdout")
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return fmt.Errorf("host cannot be empty")
	}
	if strings.ContainsFunc(host, unicode.IsSpace) {
		return fmt.Errorf("host cannot contain whitespace")
	}
	return nil
}

func validatePort(port string) error {
	if port == "" {
		return fmt.Errorf("port cannot be empty")
	}
	value, err := strconv.Atoi(port)
	if err != nil {
		return fmt.Errorf("port must be numeric")
	}
	if value < 1 || value > 65535 {
		return fmt.Errorf("port must be in range 1..65535")
	}
	return nil
}

func isPreTLS13(version uint16) bool {
	return version <= tls.VersionTLS12
}

func isTLS13(version uint16) bool {
	return version == tls.VersionTLS13
}
