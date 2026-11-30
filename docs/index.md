<h1 class="doc-title">tlsanalyzer documentation</h1>

<div class="doc-hero">
  <img src="assets/tlsanalyzer-logo.png" alt="tlsanalyzer pixel art logo" width="168">
  <p class="doc-kicker">Dependency-free TLS inspection CLI</p>
  <p class="doc-lead">
    Inspect TLS protocol support, negotiated and probed cipher evidence,
    certificate trust, CI policy gates and machine-readable reports from a
    small Go binary with no runtime dependencies.
  </p>
  <p class="doc-badges">
    <a href="https://github.com/olelbis/tlsanalyzer/releases/latest">Latest release</a>
    <a href="https://github.com/olelbis/tlsanalyzer">GitHub</a>
    <a href="https://pkg.go.dev/github.com/olelbis/tlsanalyzer/tlsprobe">tlsprobe docs</a>
    <a href="https://pkg.go.dev/github.com/olelbis/tlsanalyzer/analyzer">analyzer docs</a>
  </p>
</div>

<div class="notice">
  <strong>Project status:</strong> preview software on the <code>v0.x</code>
  line. Feature work has resumed, focused on raw cipher probing, key exchange
  group, post-quantum and Diffie-Hellman enumeration, policy presets for
  Mozilla, NIST, ANSSI and BSI, STARTTLS services and
  baseline comparison; the compatibility
  policy still applies and a beta/v1 decision stays open until there is more
  real-world usage. Endpoint compatibility reports and automation feedback are
  welcome.
</div>

## Quick Start

```bash
tlsanalyzer --host example.com
tlsanalyzer --host example.com --policy modern
tlsanalyzer --host example.com --policy mozilla-intermediate
tlsanalyzer --host example.com --policy nist-sp800-52r2
tlsanalyzer --host example.com --json
tlsanalyzer --host example.com --markdown example.com.md
tlsanalyzer --host mail.example.com --starttls smtp
tlsanalyzer --host ldap.example.com --starttls ldap
tlsanalyzer --host example.com --enum-groups
tlsanalyzer compare baseline.json current.json
```

Container image:

```bash
docker run --rm ghcr.io/olelbis/tlsanalyzer:v0.41.0 --host example.com --no-clear
```

## Documentation Map

<div class="doc-grid">
  <a class="doc-card" href="user-manual.html">
    <span>User manual</span>
    Installation, CLI flags, config files, batch scans, STARTTLS, key exchange groups, baselines, reports and policy checks.
  </a>
  <a class="doc-card" href="json-schema-v1.html">
    <span>JSON schema v1</span>
    Stable machine-readable output for single-target and batch scans.
  </a>
  <a class="doc-card" href="compatibility-policy.html">
    <span>Compatibility policy</span>
    Preview stability promises for CLI, JSON, policy and release behavior.
  </a>
  <a class="doc-card" href="tlsprobe-package.html">
    <span>TLS probe package</span>
    Preview Go API for ClientHello-only cipher evidence, TLS 1.3 group and TLS 1.2 curve enumeration, Diffie-Hellman prime sizes.
  </a>
  <a class="doc-card" href="policy-presets.html">
    <span>Policy presets</span>
    What the Mozilla, NIST SP 800-52r2, ANSSI and BSI presets check, section by section, and what they leave unchecked.
  </a>
  <a class="doc-card" href="cbom.html">
    <span>CBOM export</span>
    The CycloneDX 1.6 cryptographic bill of materials a scan writes with <code>--cbom</code>, and what it leaves out.
  </a>
  <a class="doc-card" href="example-report.html">
    <span>Sample report</span>
    Human-readable Markdown report with TLS 1.3 raw-probe evidence and key exchange groups.
  </a>
  <a class="doc-card" href="output-examples.html">
    <span>Output examples</span>
    Small console, JSON, Markdown and CI snippets with evidence semantics.
  </a>
  <a class="doc-card" href="validation-matrix.html">
    <span>Validation matrix</span>
    Manual real-world smoke checks for release confidence.
  </a>
  <a class="doc-card" href="feedback.html">
    <span>Feedback reports</span>
    What to report, useful commands and issue guidance for real-world usage.
  </a>
  <a class="doc-card" href="p24-readiness-audit.html">
    <span>Readiness audit</span>
    Current beta/v1 posture, known limits and remaining decisions.
  </a>
  <a class="doc-card" href="p29-beta-readiness-audit.html">
    <span>Beta-readiness audit</span>
    Final preview contract review before a beta decision.
  </a>
</div>

## What It Reports

| Area | Evidence |
| --- | --- |
| TLS protocol support | TLS 1.0 through TLS 1.3 support, status and attempt duration. |
| Cipher suites | Negotiated, probed, raw-probed or observed cipher evidence depending on TLS version and scan mode. |
| TLS 1.3 raw probes | ClientHello-only ServerHello evidence with selected key share group, HelloRetryRequest and alert metadata. |
| Legacy raw probes | TLS 1.0 to 1.2 version and cipher suite detection for suites Go cannot offer (RC4, DHE, anonymous, EXPORT and more). |
| STARTTLS services | SMTP, IMAP, POP3, FTP, PostgreSQL, XMPP and LDAP with `--starttls`, including raw probes and group enumeration. |
| Key exchange groups | TLS 1.3 groups the server accepts, post-quantum hybrids marked, with `--enum-groups` (TLS 1.3 groups and TLS 1.2 ECDHE curves, weak curves flagged by `--fail-on weak-curve`, Diffie-Hellman prime sizes of DHE suites flagged by `--fail-on weak-dh`), hybrid handshake confirmation, server group preference and the `--require-pq` and `--require-pq-preferred` gates. |
| Regression checks | `--baseline` compares a scan with an earlier JSON report and fails only on security regressions; `tlsanalyzer compare` does the same for two saved reports without scanning. |
| Certificates | Trust status, issuer, subject, SANs, expiry, public key and signature details. |
| CI policy | Exit codes, the `modern` policy, the Mozilla Server Side TLS, NIST SP 800-52r2, ANSSI and BSI TR-02102-2 presets, SARIF output and JUnit XML output. |
| CBOM | `--cbom` writes a CycloneDX 1.6 cryptographic bill of materials of what the scan observed. |

## Release Artifacts

Each release publishes:

- Linux, macOS and Windows binaries for amd64 and arm64.
- Debian and RPM packages for Linux amd64 and arm64.
- Multi-arch container images on GitHub Container Registry.
- Checksums, SBOM and GitHub artifact attestations.

## TLS 1.3 Note

Go's standard TLS API does not allow a caller to force individual TLS 1.3 cipher
suites in a full handshake. `tlsanalyzer` therefore uses a minimal raw
ClientHello probe when cipher probing is enabled. Reports label this evidence
explicitly as ClientHello-only and do not claim full-handshake completion for
raw TLS 1.3 probes. The same applies to the raw probes for TLS 1.0 to 1.2 and
to key exchange group enumeration, which reads the group the server names in a
HelloRetryRequest without completing any handshake. The one exception is the
confirmation of the `X25519MLKEM768` hybrid, which the scanner checks with a
complete TLS 1.3 handshake and labels as such (`evidence: handshake`).
