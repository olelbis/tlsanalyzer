<p align="center">
  <img src="docs/assets/tlsanalyzer-logo.png" alt="tlsanalyzer pixel art logo" width="180">
</p>

<h1 align="center">tlsanalyzer</h1>

<p align="center">
  <a href="https://github.com/olelbis/tlsanalyzer/actions/workflows/ci.yml"><img src="https://github.com/olelbis/tlsanalyzer/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/olelbis/tlsanalyzer/releases/latest"><img src="https://img.shields.io/github/v/release/olelbis/tlsanalyzer?sort=semver" alt="Latest release"></a>
  <a href="https://olelbis.github.io/tlsanalyzer/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-222222?logo=githubpages&logoColor=white" alt="Documentation"></a>
  <a href="https://go.dev/"><img src="https://img.shields.io/badge/Go-1.27.3-00ADD8?logo=go&logoColor=white" alt="Go 1.27.3"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT license"></a>
</p>

`tlsanalyzer` is a small, dependency-free TLS inspection CLI inspired by `sslscan`.

It is built for environments where the scanner should be easy to carry, easy to audit and able to run without installing extra packages or fetching runtime dependencies.

## Project Status

`tlsanalyzer` is preview software on the `v0.x` line. Feature work has resumed, focused on what a plain cipher list does not give you: raw probing of legacy and TLS 1.3 cipher suites, key exchange group, post-quantum and Diffie-Hellman enumeration, policy presets that follow published guidelines (Mozilla, NIST, ANSSI and BSI), STARTTLS services and baseline comparison for regression checks. The contracts in the [compatibility policy](docs/compatibility-policy.md) still apply, and a beta/v1 decision stays open until there is more real-world usage.

External feedback is welcome, especially endpoint compatibility reports, policy false positives/negatives, JSON automation issues and installation or release-verification problems. See [Feedback and compatibility reports](docs/feedback.md) for useful commands and what to include.

## What It Does

- Tests TLS protocol support from TLS 1.0 through TLS 1.3.
- Reports negotiated and supported cipher suites.
- Raw-probes TLS 1.3 cipher support when full cipher probing is enabled.
- Raw-probes legacy TLS 1.0 to 1.2 suites that Go cannot offer (RC4, DHE, anonymous, EXPORT, CAMELLIA, ARIA, CCM and more) when full cipher probing is enabled.
- Detects TLS 1.0 to 1.2 even when the endpoint shares no cipher suite with Go, using a raw ClientHello version probe.
- Reports negotiated key exchange group, ALPN protocol and certificate key/signature metadata.
- Checks a scan against the Mozilla Server Side TLS guidelines 6.0 (`--policy mozilla-modern`, `--policy mozilla-intermediate`), NIST SP 800-52r2 (`--policy nist-sp800-52r2`), the ANSSI TLS guide 1.2 (`--policy anssi-tls`) and BSI TR-02102-2 (`--policy bsi-tr-02102-2`).
- Scans SMTP, IMAP, POP3, FTP (AUTH TLS), PostgreSQL, XMPP and LDAP servers that upgrade to TLS (`--starttls smtp|imap|pop3|ftp|postgres|xmpp|xmpp-server|ldap`), probes included.
- Enumerates the TLS 1.3 key exchange groups the server accepts, including post-quantum hybrids, with `--enum-groups`, confirms `X25519MLKEM768` with a complete handshake, reports whether the server prefers a post-quantum group over classical ones, and fails CI with `--require-pq` (none offered) or `--require-pq-preferred` (not preferred).
- Lists the elliptic curves a TLS 1.2 server uses for ECDHE with `--enum-groups`, marks the ones under 224 bits as weak and fails CI on them with `--fail-on weak-curve`.
- Reads the Diffie-Hellman prime a TLS 1.0 to 1.2 server uses for DHE suites with `--enum-groups`: its size, the standard group it is (RFC 7919, RFC 3526, RFC 2409) when it is one, and a fingerprint to compare primes between hosts. It marks primes under 2048 bits as weak (Logjam) and fails CI on them with `--fail-on weak-dh`.
- Reads the signature scheme a TLS 1.2 server uses to sign its key exchange, which the certificate does not show, and fails CI on MD5 or SHA-1 with `--fail-on weak-kx-signature`.
- Compares a scan with a report recorded earlier and fails on security regressions with `--baseline`, or compares two saved reports without scanning with `tlsanalyzer compare`.
- Keeps TLS support separate from certificate validation status.
- Supports explicit SNI/certificate name overrides for IP and load balancer scans.
- Prints certificate summaries and optional PEM certificate chains.
- Exports human-readable Markdown reports.
- Emits JSON for scripts and automation.
- Writes SARIF and JUnit XML reports for CI and security dashboards.
- Exports a CycloneDX 1.6 cryptographic bill of materials (CBOM) of the protocols, suites, algorithms, groups and certificates a scan observed.
- Reads dependency-free JSON config files for repeatable scans.
- Scans target lists with bounded concurrency and retry controls, and ends a batch with a fleet summary: legacy TLS, missing TLS 1.3, post-quantum key exchange, invalid or expiring certificates and the policy checks that fail most.
- Evaluates configurable TLS policy checks for CI workflows.
- Prints a concise summary for supported TLS versions, certificate validation and cipher findings.
- Builds multi-platform release binaries, Linux packages and verifiable release metadata with GitHub Actions.

## Quick Start

Download a binary from the [GitHub releases page](https://github.com/olelbis/tlsanalyzer/releases), then run:

```bash
tlsanalyzer --host example.com
```

Common examples:

```bash
tlsanalyzer --host example.com --min-version 1.2
tlsanalyzer --host example.com --json
tlsanalyzer --host example.com --markdown example.com.md
tlsanalyzer --host example.com --policy modern --sarif tls.sarif --junit tls.xml
tlsanalyzer --host example.com --force-ciphers --enum-groups --cbom example.com
tlsanalyzer --host example.com --policy modern
tlsanalyzer --host example.com --policy mozilla-intermediate
tlsanalyzer --host example.com --policy nist-sp800-52r2
tlsanalyzer --host example.com --policy anssi-tls
tlsanalyzer --host example.com --policy bsi-tr-02102-2
tlsanalyzer --config tlsanalyzer.json --target production --profile modern-ci
tlsanalyzer --targets-file targets.json --concurrency 4 --retries 2 --json
tlsanalyzer --host example.com --require-tls 1.3 --forbid-tls 1.0,1.1 --min-cert-days 30
tlsanalyzer --host example.com --enum-groups
tlsanalyzer --host mail.example.com --starttls smtp
tlsanalyzer --host ftp.example.com --starttls ftp
tlsanalyzer --host db.example.com --starttls postgres
tlsanalyzer --host 203.0.113.10 --starttls xmpp --sni chat.example.com
tlsanalyzer --host ldap.example.com --starttls ldap
tlsanalyzer --host example.com --require-pq
tlsanalyzer --host example.com --require-pq-preferred
tlsanalyzer --host example.com --fail-on weak-curve
tlsanalyzer --host example.com --fail-on weak-dh
tlsanalyzer --host example.com --force-ciphers --json > baseline.json
tlsanalyzer --host example.com --baseline baseline.json
tlsanalyzer compare baseline.json current.json
tlsanalyzer --host example.com --compact
tlsanalyzer --host example.com --cert --output example.pem
tlsanalyzer --host 203.0.113.10 --sni example.com
tlsanalyzer --version
```

Exit codes are stable for CI: `0` means success, `1` means input/runtime/report failure, `2` means CLI flag parsing failed and `3` means enabled policy checks failed. Single-target input validation reports all detected input errors in one run. Certificate policy checks fail when validation is invalid, skipped or unavailable.

## Documentation

- [Documentation site](https://olelbis.github.io/tlsanalyzer/): GitHub Pages entry point for the project documentation.
- [User manual](docs/user-manual.md): installation, flags, examples, output formats and operational notes.
- [JSON schema v1](docs/json-schema-v1.md): machine-readable output contract.
- [Policy presets](docs/policy-presets.md): what the Mozilla, NIST SP 800-52r2, ANSSI and BSI presets check, requirement by requirement, and what they leave unchecked.
- [CBOM export](docs/cbom.md): the CycloneDX 1.6 cryptographic bill of materials a scan can write, what it maps and what it leaves out.
- [Compatibility policy](docs/compatibility-policy.md): preview stability promises for CLI, JSON, policy and release behavior.
- [TLS probe Go package](docs/tlsprobe-package.md): preview API for raw TLS 1.0 to 1.3 cipher probing, TLS 1.3 key exchange group enumeration, TLS 1.2 ECDHE curve enumeration and Diffie-Hellman prime sizes.
- [Sample Markdown report](docs/example-report.md): example of the generated report format.
- [Output examples](docs/output-examples.md): small console, JSON, Markdown and CI snippets with evidence semantics.
- [Validation matrix](docs/validation-matrix.md): manual real-world smoke checks for release confidence.
- [Feedback and compatibility reports](docs/feedback.md): what to report, useful commands and issue guidance for real-world usage.
- [P24 readiness audit](docs/p24-readiness-audit.md): beta/v1 and raw-probe-library readiness notes.
- [P29 beta-readiness audit](docs/p29-beta-readiness-audit.md): final preview contract review before a beta decision.
- [Changelog](CHANGELOG.md): release history.
- [Backlog](BACKLOG.md): prioritized future work.

## Use As A Go Package

The `analyzer` package exposes the same single-target scan orchestration used by the CLI:

```go
opts := analyzer.DefaultOptions("example.com")
opts.MinVersion = tls.VersionTLS12
opts.PolicyConfig = policy.Config{Name: policy.NameModern}

result, err := analyzer.Run(opts, analyzer.Hooks{})
if err != nil {
	var hookErr *analyzer.HookError
	if errors.As(err, &hookErr) {
		// A caller-provided hook failed.
	}
}
```

Operational scan failures are returned as structured `scan.TLSScanResult` statuses such as `network_error`, `timeout` and `handshake_error`. `analyzer.Run` returns an error only when caller-provided hooks fail, or when the run cannot start: for example a `*starttls.Error` when the server does not offer STARTTLS.

`analyzer.Options` carries the newer CLI features too. `EnumGroups` turns on key exchange group and ECDHE curve enumeration, `StartTLS` runs the STARTTLS dialogue first (set `Port` yourself: the library keeps the `443` default, and `starttls.DefaultPort` gives the protocol's port), and `Baseline` compares the run with a recorded report. The policy gates live in `policy.Config`:

```go
opts := analyzer.DefaultOptions("mail.example.com")
opts.StartTLS = starttls.SMTP
opts.Port = "587"
opts.EnumGroups = true
opts.PolicyConfig = policy.Config{
	FailOn:             []string{policy.CheckWeakCurve, policy.CheckWeakDH},
	RequirePostQuantum: true,
}

set, err := baseline.Load("baseline.json")
if err != nil {
	return err
}
if report, ok := set.Lookup(opts.Host, opts.Port, ""); ok {
	opts.Baseline = report
}

result, err := analyzer.Run(opts, analyzer.Hooks{})
if err != nil {
	return err
}
for _, r := range result.Results {
	for _, group := range r.KeyExchangeGroups {
		fmt.Println(r.Version, group.Name, group.PostQuantum, group.Evidence)
	}
}
if !result.Policy.Passed {
	for _, failure := range result.Policy.Failures {
		fmt.Println(failure.Check, failure.Message)
	}
}
```

Each `scan.TLSScanResult` also has `KeyExchangeGroupPreference` (`post-quantum`, `classical`, `client-order` or `inconclusive`, empty when no post-quantum group was found), `KeyExchangeGroupsIncomplete` and, on TLS 1.0 to 1.2, `DHParameters` (the size of the Diffie-Hellman prime of the DHE suites, nil when the server offers none) with `DHParametersIncomplete`. `result.Policy` holds the evaluated gates, baseline regressions included (check name `baseline`) and `Notes` for what changed without failing. The JSON and console output are produced from the same results by the `output` package.

The `tlsprobe` package exposes the raw probes used by the scanner. `ProbeTLS13CipherSuites` and `ProbeLegacyCipherSuite` cover cipher suites on TLS 1.3 and on TLS 1.0 to 1.2, and `EnumerateTLS13Groups`, `EnumerateTLS12Curves` and `SelectDHParameters` find the key exchange groups, ECDHE curves and Diffie-Hellman prime a server uses:

```go
probe := tlsprobe.Options{
	Address:    net.JoinHostPort("example.com", "443"),
	ServerName: "example.com",
	Timeout:    5 * time.Second,
}

results, err := tlsprobe.ProbeTLS13CipherSuites(ctx, probe, tlsprobe.SupportedTLS13CipherSuites())

groups, err := tlsprobe.EnumerateTLS13Groups(ctx, probe, tlsprobe.KeyExchangeGroupIDs())
for _, group := range groups.Supported {
	fmt.Println(group.Name, group.PostQuantum)
}

dh := tlsprobe.SelectDHParameters(ctx, probe, tls.VersionTLS12)
if dh.Status == tlsprobe.StatusSupported {
	fmt.Println(dh.DHPrimeBits, dh.DHPrimeBits < tlsprobe.WeakDHBits)
}
```

`tlsprobe` is ClientHello-only evidence and never completes a full TLS handshake; the scanner adds the complete handshake that confirms `X25519MLKEM768` itself, in the `scan` package. The exported API is preview-level and may change in a minor release until `v1.0`. See the [TLS probe package documentation](docs/tlsprobe-package.md) for status semantics and current limits.

## Build From Source

Requirements:

- Go 1.27.3 or newer

```bash
CGO_ENABLED=0 go build -v -ldflags="-X 'github.com/olelbis/tlsanalyzer/build.Version=$(cat VERSION)' -X 'github.com/olelbis/tlsanalyzer/build.BuildUser=Team tlsanalyzer' -X 'github.com/olelbis/tlsanalyzer/build.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)'" -o tlsanalyzer .
```

Or use the build script:

```bash
./scripts/build.sh
./scripts/build.sh --all
```

## Stability & Guarantees

`tlsanalyzer` is preview software. The core workflow is covered by unit tests, local TLS integration tests, CI and automated release builds, and the JSON v1 output contract is documented for automation consumers.

The scanner is suitable for controlled operational checks and CI policy gates, but findings should still be validated before using them as the sole basis for compliance, audit or production security decisions.

- The documented [compatibility policy](docs/compatibility-policy.md) defines stable preview contracts for exit codes, JSON schema v1, policy behavior and TLS 1.3 evidence labels.
- JSON output uses `schema_version: "1.1"` and follows the documented [JSON schema v1](docs/json-schema-v1.md) contract.
- Minor releases may add optional JSON fields; removing or renaming fields requires a new schema version.
- TLS 1.3 cipher suites are raw-probed with minimal ClientHello handshakes when cipher probing is enabled, with per-cipher report evidence and observed-handshake fallback for inconclusive raw probes.
- TLS 1.0 to 1.2 cipher probing combines full handshakes for the suites Go implements with ClientHello-only raw probes for a catalog of legacy suites Go cannot offer. PSK, SRP, Kerberos, GOST and static DH/ECDH suites are not probed.
- Raw probe reports include ClientHello-only evidence level, selected key share group, HelloRetryRequest retry metadata and TLS alert codes when available.
- The raw probes (TLS 1.0 to 1.3 cipher suites, TLS 1.3 key exchange groups, TLS 1.2 ECDHE curves and the Diffie-Hellman prime of DHE suites) are available as the preview `tlsprobe` package inside this module.
- `--policy mozilla-modern` and `--policy mozilla-intermediate` check a scan against the Mozilla Server Side TLS guidelines 6.0 (protocol versions, TLS 1.2 cipher list, certificate key and lifespan). `--policy nist-sp800-52r2`, `--policy anssi-tls` and `--policy bsi-tr-02102-2` do the same for NIST SP 800-52r2, the ANSSI TLS guide 1.2 and BSI TR-02102-2 (2026-01); [docs/policy-presets.md](docs/policy-presets.md) lists each requirement and what is not checked. They are separate from `modern`.
- `--policy modern` is intentionally conservative: invalid, skipped or unavailable certificate validation fails certificate policy checks, and unclassified cipher suites fail weak-cipher checks.
- Custom policy gates can require or forbid TLS versions and ALPN protocols, enforce minimum certificate key size and require a minimum certificate validity window.
- Key exchange groups carry an `evidence` label (`hello-retry-request`, `handshake`, `handshake-failed`, `server-key-exchange`), and incomplete evidence fails the gates that depend on it instead of passing silently.
- The project remains dependency-free at runtime and uses only the Go standard library.

## Release Process

Releases are created by pushing a semantic version tag:

```bash
git tag -a vX.Y.Z -m "tlsanalyzer release vX.Y.Z"
git push origin vX.Y.Z
```

Release checklist:

1. Update `VERSION`, `build/build.go` and `CHANGELOG.md` (the `Unreleased` entries move under the new `## vX.Y.Z` heading), and the version in the documentation examples: the container image tag in this README and in `docs/user-manual.md` and `docs/index.md`, the `go get` line in `docs/tlsprobe-package.md`, the `v0.X.x` status line in this README, `docs/index.md` and `docs/feedback.md`, and `scanner_version` in `docs/output-examples.md` and `docs/example-report.md` (`grep -rn 'v0\.[0-9]*\.[0-9]' README.md docs` lists them).
2. Run `go test ./...`, `go test -race ./...` and `go vet ./...`.
3. Open a release pull request, wait for CI and merge it.
4. Pull `main` and check that `cat VERSION` prints the new version. The tag must point at this commit: a tag created earlier builds the old version and finds no changelog section.
5. Create and push an annotated tag.
6. Run `scripts/check-release-alignment.sh` to confirm `main` points at the latest release tag.

GitHub Actions builds Linux, macOS and Windows binaries for `amd64` and `arm64`, Linux `.deb` and `.rpm` packages, an SPDX SBOM, SHA256 checksums and GitHub artifact attestations. The matching `CHANGELOG.md` section is used as the GitHub release body.

## Verifying Releases

Download the release assets you need together with `checksums.txt`, then verify the files:

```bash
sha256sum --ignore-missing -c checksums.txt
```

GitHub artifact attestations can be verified with the GitHub CLI:

```bash
gh attestation verify tlsanalyzer-linux-amd64 --repo olelbis/tlsanalyzer
```

Linux packages include the `tlsanalyzer(1)` man page:

```bash
sudo dpkg -i tlsanalyzer_*.deb
sudo rpm -i tlsanalyzer-*.rpm
man tlsanalyzer
```

## Container Image

Release tags publish a minimal multi-arch image to GitHub Container Registry:

```bash
docker run --rm ghcr.io/olelbis/tlsanalyzer:v0.44.0 --host example.com --no-clear
docker run --rm ghcr.io/olelbis/tlsanalyzer:latest --host example.com --policy modern --no-clear
```

Images are published for `linux/amd64` and `linux/arm64` with registry SBOM and provenance attestations.
