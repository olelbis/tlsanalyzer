package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/olelbis/tlsanalyzer/baseline"
	"github.com/olelbis/tlsanalyzer/policy"
)

const compareUsage = `Usage: tlsanalyzer compare [--json] BASELINE.json CURRENT.json

Compare two reports written by "tlsanalyzer --json" without scanning anything,
and fail (exit 3) when the current one is worse than the baseline.
Both files may be single-target or batch reports.
`

// compareTargetResult is the comparison of one target.
type compareTargetResult struct {
	Host     string           `json:"host"`
	Port     string           `json:"port"`
	Passed   bool             `json:"passed"`
	Failures []policy.Failure `json:"failures"`
	Notes    []string         `json:"notes"`
}

// compareReport is the JSON form of the comparison.
type compareReport struct {
	Baseline        string                `json:"baseline"`
	Current         string                `json:"current"`
	Passed          bool                  `json:"passed"`
	Targets         []compareTargetResult `json:"targets"`
	OnlyInBaseline  []string              `json:"only_in_baseline,omitempty"`
	OnlyInCurrent   []string              `json:"only_in_current,omitempty"`
	BaselineWritten string                `json:"baseline_generated_at,omitempty"`
	CurrentWritten  string                `json:"current_generated_at,omitempty"`
}

// runCompare implements "tlsanalyzer compare": it applies the --baseline
// regression rules to two reports that already exist.
func runCompare(args []string, stdout io.Writer, stderr io.Writer) int {
	fs := flag.NewFlagSet("compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, compareUsage) }
	asJSON := fs.Bool("json", false, "Print the comparison as JSON")

	// Flags may come before, between or after the two file names.
	var files []string
	for {
		if err := fs.Parse(args); err != nil {
			return exitCodeFlagError
		}
		if fs.NArg() == 0 {
			break
		}
		files = append(files, fs.Arg(0))
		args = fs.Args()[1:]
	}
	if len(files) != 2 {
		fmt.Fprintf(stderr, "Error: compare needs a baseline report and a current report, got %d file(s)\n", len(files))
		fmt.Fprint(stderr, compareUsage)
		return exitCodeInputRuntimeFailure
	}

	base, err := baseline.Load(files[0])
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return exitCodeInputRuntimeFailure
	}
	current, err := baseline.Load(files[1])
	if err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return exitCodeInputRuntimeFailure
	}

	report := compareReport{Baseline: files[0], Current: files[1], Passed: true}
	matched := make(map[*baseline.Report]bool)
	for _, target := range current.Reports() {
		name := target.Host + ":" + target.Port
		before, ok := base.Lookup(target.Host, target.Port, target.ServerName)
		if !ok {
			report.OnlyInCurrent = append(report.OnlyInCurrent, name)
			continue
		}
		matched[before] = true
		comparison := baseline.Compare(before, *target.Report)
		result := compareTargetResult{
			Host: target.Host, Port: target.Port,
			Passed:   len(comparison.Failures) == 0,
			Failures: comparison.Failures,
			Notes:    comparison.Notes,
		}
		if result.Failures == nil {
			result.Failures = []policy.Failure{}
		}
		if result.Notes == nil {
			result.Notes = []string{}
		}
		report.Targets = append(report.Targets, result)
		report.Passed = report.Passed && result.Passed
	}
	for _, target := range base.Reports() {
		if !matched[target.Report] {
			report.OnlyInBaseline = append(report.OnlyInBaseline, target.Host+":"+target.Port)
		}
	}
	if len(base.Reports()) == 1 {
		report.BaselineWritten = base.Reports()[0].Report.GeneratedAt
	}
	if len(current.Reports()) == 1 {
		report.CurrentWritten = current.Reports()[0].Report.GeneratedAt
	}

	// Two files with no target in common compared nothing, and passing would
	// say the opposite.
	if len(report.Targets) == 0 {
		fmt.Fprintf(stderr, "Error: no target of %s is in %s (baseline has: %s; current has: %s)\n",
			files[1], files[0], strings.Join(base.Targets(), ", "), strings.Join(current.Targets(), ", "))
		return exitCodeInputRuntimeFailure
	}

	if *asJSON {
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "Error: build the comparison: %v\n", err)
			return exitCodeInputRuntimeFailure
		}
		fmt.Fprintln(stdout, string(data))
	} else {
		printCompareReport(stdout, report)
	}
	if !report.Passed {
		return exitCodePolicyFailure
	}
	return exitCodeOK
}

func printCompareReport(w io.Writer, report compareReport) {
	fmt.Fprintf(w, "Comparing %s with the baseline %s\n", report.Current, report.Baseline)
	if report.BaselineWritten != "" || report.CurrentWritten != "" {
		fmt.Fprintf(w, "Baseline recorded %s, current recorded %s\n", orUnknown(report.BaselineWritten), orUnknown(report.CurrentWritten))
	}

	regressed := 0
	for _, target := range report.Targets {
		status := "no regressions"
		if !target.Passed {
			regressed++
			status = fmt.Sprintf("%d regression(s)", len(target.Failures))
		}
		fmt.Fprintf(w, "\n%s:%s: %s\n", target.Host, target.Port, status)
		for _, failure := range target.Failures {
			fmt.Fprintf(w, "  - [%s] %s\n", failure.Check, failure.Message)
		}
		for _, note := range target.Notes {
			fmt.Fprintf(w, "  note: %s\n", note)
		}
	}
	if len(report.OnlyInBaseline) > 0 {
		fmt.Fprintf(w, "\nIn the baseline but not in the current report, so not compared: %s\n", strings.Join(report.OnlyInBaseline, ", "))
	}
	if len(report.OnlyInCurrent) > 0 {
		fmt.Fprintf(w, "\nIn the current report but not in the baseline, so not compared: %s\n", strings.Join(report.OnlyInCurrent, ", "))
	}

	if regressed == 0 {
		fmt.Fprintf(w, "\nResult: passed (%d target(s) compared, no regressions)\n", len(report.Targets))
		return
	}
	fmt.Fprintf(w, "\nResult: failed (%d of %d target(s) regressed)\n", regressed, len(report.Targets))
}

func orUnknown(value string) string {
	if value == "" {
		return "(not recorded)"
	}
	return value
}
