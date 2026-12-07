# User Manual

This manual covers day-to-day usage of `tlsanalyzer`.

## Installation

The easiest path is to download a binary from the [GitHub releases page](https://github.com/olelbis/tlsanalyzer/releases).

Linux users can also install the `.deb` or `.rpm` packages from the same release page. These packages install the binary and the `tlsanalyzer(1)` man page:

```bash
sudo dpkg -i tlsanalyzer_*.deb
sudo rpm -i tlsanalyzer-*.rpm
man tlsanalyzer
```

Release tags also publish a minimal multi-arch container image to GitHub Container Registry:

```bash
docker run --rm ghcr.io/olelbis/tlsanalyzer:v0.44.0 --host example.com --no-clear
docker run --rm ghcr.io/olelbis/tlsanalyzer:latest --host example.com --policy modern --no-clear
```

The image supports `linux/amd64` and `linux/arm64`, includes CA certificates for normal certificate validation and is published with registry SBOM and provenance attestations.

Homebrew and Windows package-manager support are not published yet. For now, macOS users should use the release binaries or the container image, and Windows users should use the release `.exe` assets. A dedicated Homebrew tap and Scoop or WinGet manifests are the next installation-channel candidates.

You can also build from source:

```bash
CGO_ENABLED=0 go build -v -ldflags="-X 'github.com/olelbis/tlsanalyzer/build.Version=$(cat VERSION)' -X 'github.com/olelbis/tlsanalyzer/build.BuildUser=Team tlsanalyzer' -X 'github.com/olelbis/tlsanalyzer/build.BuildTime=$(date -u +%Y-%m-%dT%H:%M:%SZ)'" -o tlsanalyzer .
```

Or use the build script:

```bash
./scripts/build.sh
./scripts/build.sh --all
```

## Release Verification

Each release includes `checksums.txt`, an SPDX SBOM and GitHub artifact attestations.

Verify downloaded files with SHA256:

```bash
sha256sum --ignore-missing -c checksums.txt
```

Verify provenance attestations with the GitHub CLI:

```bash
gh attestation verify tlsanalyzer-linux-amd64 --repo olelbis/tlsanalyzer
```

Container provenance is attached to the GHCR image by the release workflow.

## Go Package Usage

The CLI is backed by the reusable `analyzer` package. The [README](https://github.com/olelbis/tlsanalyzer#use-as-a-go-package) has the worked examples; this section covers the contract around them.

```go
opts := analyzer.DefaultOptions("example.com")
opts.MinVersion = tls.VersionTLS12
opts.PolicyConfig = policy.Config{Name: policy.NameModern}

result, err := analyzer.Run(opts, analyzer.Hooks{})
```

The built-in policies are the `policy.Name*` constants (`policy.NameModern`, `policy.NameMozillaIntermediate`, `policy.NameNISTSP80052r2`, `policy.NameANSSITLS`, `policy.NameBSITR021022` and so on), and `policy.Names()` lists them. Use `analyzer.DefaultOptions` for CLI-like defaults, then override host, port, SNI, timeout, minimum TLS version and policy settings as needed. The options that correspond to the newer flags are `EnumGroups` (`--enum-groups`), `StartTLS` (`--starttls`, with the port set by the caller) and `Baseline` (`--baseline`, a `*baseline.Report` taken from `baseline.Load(...).Lookup(host, port, sni)`); the gates are fields of `policy.Config`, such as `FailOn`, `RequirePostQuantum` and `RequirePostQuantumPreferred`.

Operational target failures are represented in `result.Results` with scan statuses such as `network_error`, `timeout` and `handshake_error`. `Run` returns an error for caller hook failures, wrapped as `*analyzer.HookError`, and when the run cannot start, for example a `*starttls.Error` for a server that does not offer STARTTLS. `result.Policy` holds the evaluated gates, baseline regressions included.

The preview `tlsprobe` package exposes the raw probes: cipher suites on TLS 1.3 and on TLS 1.0 to 1.2, the TLS 1.3 key exchange groups and the TLS 1.2 ECDHE curves a server accepts. It sends ClientHello-only probes and classifies the first useful server response, so it does not complete full TLS handshakes. Results carry the selected key share group, HelloRetryRequest and TLS alert-code metadata when available. See [TLS probe Go package](tlsprobe-package.md) for the entry points, status values and current limits.

## Basic Usage

```bash
tlsanalyzer --host example.com
```

Scan a different port:

```bash
tlsanalyzer --host example.com --port 8443
```

Scan an IP address or load balancer while sending a specific SNI name:

```bash
tlsanalyzer --host 203.0.113.10 --sni example.com
```

Start from TLS 1.2:

```bash
tlsanalyzer --host example.com --min-version 1.2
```

Use a JSON config file:

```bash
tlsanalyzer --config tlsanalyzer.json --target production --profile modern-ci
```

## Flags

```text
  --config string
        JSON config file
  --target string
        Named target from --config
  --profile string
        Named policy profile from --config
  --host string
        Hostname or server IP to scan (required unless provided by --config)
  --port string
        TLS server port; with --starttls the default is the protocol's port (default "443")
  --sni string
        TLS Server Name Indication and certificate validation name
  --targets-file string
        JSON file with targets to scan in batch mode
  --concurrency int
        Maximum concurrent targets in batch mode, capped at 64 (default 4)
  --retries int
        Retry count for transient network failures
  --retry-backoff int
        Base retry backoff in seconds (default 1)
  --timeout int
        Connection timeout in seconds (default 5)
  --min-version string
        Minimum TLS version to test: 1.0, 1.1, 1.2 or 1.3 (default "1.0").
        Explicit --forbid-tls, --require-tls and --fail-on legacy-tls gates
        that refer to older versions lower the scan range for that run
  --cert
        Print certificate chain
  --output string
        File to save PEM output to; only used with --cert
  --checkcert
        Print days until certificate expiration
  --force-ciphers
        Probe cipher suites on every scanned TLS version (raw enumeration plus full handshakes on TLS 1.0 to 1.2, raw probes on TLS 1.3)
  --skip-verify
        Skip certificate validation and report TLS handshake support only
  --json
        Write scan result as JSON to stdout
  --no-clear
        Do not clear the terminal before scanning
  --compact
        Use compact human-readable console output
  --version
        Print version information and exit
  --policy string
        Policy to evaluate: modern, mozilla-modern, mozilla-intermediate, nist-sp800-52r2, anssi-tls or bsi-tr-02102-2
  --fail-on string
        Comma-separated checks that fail the run: legacy-tls, weak-cipher, weak-curve, weak-dh, weak-kx-signature, invalid-cert, expired-cert
  --require-tls string
        Comma-separated TLS versions that must be supported, such as 1.3
  --forbid-tls string
        Comma-separated TLS versions that must not be supported, such as 1.0,1.1
  --require-alpn string
        Comma-separated ALPN protocols that supported handshakes must negotiate
  --forbid-alpn string
        Comma-separated ALPN protocols that must not be negotiated
  --min-cert-key-bits int
        Minimum certificate public key size in bits
  --min-cert-days int
        Minimum number of days before certificate expiry
  --starttls string
        Upgrade the connection with STARTTLS before the TLS handshake: smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server or ldap
  --enum-groups
        Enumerate the key exchange the server accepts: TLS 1.3 groups (post-quantum hybrids included), TLS 1.2 ECDHE curves and the Diffie-Hellman prime size of DHE suites
  --require-pq
        Fail when TLS 1.3 accepts no post-quantum key exchange group (implies --enum-groups)
  --require-pq-preferred
        Fail unless the TLS 1.3 server itself prefers a post-quantum key exchange group over classical ones (implies --enum-groups)
  --baseline string
        Compare with a JSON report recorded earlier with --json; regressions fail the run (exit 3)
  --markdown string
        Write scan result to a Markdown file
  --sarif string
        Write policy findings to a SARIF file
  --junit string
        Write scan and policy results to a JUnit XML file
  --cbom string
        Write a CycloneDX 1.6 cryptographic bill of materials (CBOM) to a .cdx.json file
```

Subcommand:

```text
tlsanalyzer compare [--json] BASELINE.json CURRENT.json
        Compare two reports written with --json, without scanning
```

`compare` has its own flag (`--json`) and does not accept the scan flags. See [Comparing two reports without scanning](#comparing-two-reports-without-scanning).

## Common Workflows

### Human-readable scan

```bash
tlsanalyzer --host example.com --no-clear
```

Use `--no-clear` when running in terminals, logs or CI systems where clearing the screen is unwanted.

The verbose per-version output prints the negotiated cipher suite once and labels it as the cipher selected in that handshake. Additional cipher lists are shown only when the scanner has probed, raw-probed or observed extra cipher evidence. The console output ends with a compact summary covering supported TLS versions, protocol findings, certificate validation status and cipher findings. Cipher findings include the evidence mode, such as `negotiated`, `probed`, `raw-probed`, `observed` or mixed evidence. When TLS 1.3 raw probe evidence is available, the summary also reports the supported raw-probed cipher count and makes clear that the evidence is ClientHello-only ServerHello evidence, not a full TLS handshake. Cipher severity is version-aware, so CBC cipher suites negotiated on TLS 1.0 or TLS 1.1 are reported as legacy CBC findings.

Use `--compact` for shorter human-readable output while preserving the final summary:

```bash
tlsanalyzer --host example.com --compact
```

`tlsanalyzer` offers `h2` and `http/1.1` through ALPN to observe the negotiated TLS application protocol. It does not send HTTP requests or evaluate non-TLS HTTP behavior.

See [output-examples.md](output-examples.md) for small examples that explain negotiated, probed, raw-probed and observed evidence.

### JSON config file

`tlsanalyzer` can read repeatable scan settings from a JSON file without adding runtime dependencies:

```json
{
  "target": "production",
  "profile": "modern-ci",
  "timeout": 5,
  "min_version": "1.2",
  "json": true,
  "sarif": "tlsanalyzer.sarif",
  "junit": "tlsanalyzer.xml",
  "cbom": "tlsanalyzer.cdx.json",
  "no_clear": true,
  "targets_file": "targets.json",
  "concurrency": 4,
  "retries": 2,
  "retry_backoff": 1,
  "targets": {
    "production": {
      "host": "example.com",
      "port": "443",
      "sni": "example.com"
    }
  },
  "profiles": {
    "modern-ci": {
      "policy": "modern",
      "require_tls": "1.3",
      "forbid_tls": "1.0,1.1",
      "min_cert_days": 30
    }
  }
}
```

Run it with:

```bash
tlsanalyzer --config tlsanalyzer.json
```

Use `--target` or `--profile` to select a different named entry from the same file:

```bash
tlsanalyzer --config tlsanalyzer.json --target staging --profile baseline
```

CLI flags override values loaded from the config file:

```bash
tlsanalyzer --config tlsanalyzer.json --target production --host override.example.com
```

Unknown JSON fields are rejected so configuration typos fail early.

The top level accepts the scan flags under their snake_case names: `host`, `port`, `sni`, `starttls`, `timeout`, `min_version`, `force_ciphers`, `skip_verify`, `enum_groups`, `baseline`, `cert`, `checkcert`, `output`, `markdown`, `sarif`, `junit`, `cbom`, `json`, `no_clear`, `compact`, `targets_file`, `concurrency`, `retries`, `retry_backoff`, `target` and `profile`, plus the policy keys below. A named entry in `targets` takes `host`, `port`, `sni` and `starttls`. A named entry in `profiles`, and the top level, take the policy keys:

| Key | Flag |
| --- | --- |
| `policy` | `--policy` |
| `fail_on` | `--fail-on` |
| `require_tls`, `forbid_tls` | `--require-tls`, `--forbid-tls` |
| `require_alpn`, `forbid_alpn` | `--require-alpn`, `--forbid-alpn` |
| `min_cert_key_bits`, `min_cert_days` | `--min-cert-key-bits`, `--min-cert-days` |
| `require_pq`, `require_pq_preferred` | `--require-pq`, `--require-pq-preferred` |

### Batch scans

Use `--targets-file` to scan multiple endpoints in one run. The file can be a JSON array:

```json
[
  {"host": "example.com"},
  {"host": "203.0.113.10", "port": "443", "sni": "example.com"}
]
```

It can also be wrapped in a `targets` object:

```json
{
  "targets": [
    {"host": "example.com", "port": "443"}
  ]
}
```

Run a batch scan with bounded concurrency and retry controls:

```bash
tlsanalyzer --targets-file targets.json --concurrency 4 --retries 2 --retry-backoff 1 --json
```

Batch mode supports human summaries, aggregate JSON output, SARIF and JUnit XML:

```bash
tlsanalyzer --targets-file targets.json --policy modern --sarif tls.sarif --junit tls.xml
```

A batch of two or more targets ends with a Fleet Summary: how many targets were scanned or failed, how many passed the policy and which checks fail most, how many accept TLS 1.0/1.1 or lack TLS 1.3 (with their names), how many accept a post-quantum key exchange group (only for targets scanned with `--enum-groups`), and which certificates are invalid, expired or expire within 30 days. With `--json` the same figures are the `summary` object of the batch report. To see which targets got worse since an earlier run, record that run with `--json` and pass it as `--baseline`.

Retries are only applied when a target produces transient `network_error` or `timeout` scan statuses. Backoff is linear, so `--retry-backoff 2` waits 2 seconds before the first retry, 4 seconds before the second retry and so on.

If a target omits `port`, the global `--port` value is used. If a target omits `sni`, the global `--sni` value is used when present.

Unknown fields in target files are rejected so typos fail early. Batch concurrency is capped at 64 workers to keep local resource usage predictable.

`--cert` and `--markdown` are currently single-target features and are rejected together with `--targets-file`.

### CI report formats

Write SARIF output for security dashboards:

```bash
tlsanalyzer --host example.com --policy modern --sarif tlsanalyzer.sarif
```

SARIF output uses version 2.1.0 and reports enabled policy failures and scan execution errors as SARIF results. A passing policy with no scan execution errors still produces a valid SARIF file with no results.

Write JUnit XML output for CI test report views:

```bash
tlsanalyzer --host example.com --policy modern --junit tlsanalyzer.xml
```

JUnit output includes one testcase per scanned TLS version. Network, timeout and handshake execution errors are reported as JUnit errors, while policy failures are reported as JUnit failures.

### CBOM (CycloneDX)

Write a CycloneDX 1.6 cryptographic bill of materials of what the scan observed:

```bash
tlsanalyzer --host example.com --force-ciphers --enum-groups --cbom example.com
tlsanalyzer --targets-file targets.json --cbom fleet.cdx.json
```

The file name gets the `.cdx.json` suffix unless it already ends in `.json`. The document lists the TLS versions and cipher suites the endpoint accepted, the algorithms and key exchange groups behind them, and the certificate chain. [CBOM export](cbom.md) describes the mapping and what is left out.

### Markdown report

```bash
tlsanalyzer --host example.com --markdown example.com.md
```

Markdown reports include:

- Generation timestamp and scanner version
- Supported and unsupported TLS versions
- Negotiated key exchange group and ALPN protocol when available
- Accepted key exchange groups, TLS 1.2 ECDHE curves and the server's group preference, with `--enum-groups`
- Cipher suites grouped by TLS version
- Cipher classification labels
- Unique certificate details grouped by TLS version
- Certificate public key, signature algorithm, validation status and DNS names

See [example-report.md](example-report.md) for a sample report.

### JSON output

```bash
tlsanalyzer --host example.com --json
```

JSON output is intended for scripts and automation. It includes:

- Schema version
- Host and port
- Server name, when `--sni` is used
- Scanner version and generation timestamp
- Per-version support status
- Scan status and error messages
- STARTTLS protocol, when `--starttls` is used
- Negotiated key exchange group and ALPN protocol when available
- Accepted key exchange groups with their evidence, TLS 1.2 ECDHE curves (with size and weak flag) and the server's group preference, with `--enum-groups`
- Negotiated cipher suite
- Cipher suite discovery mode: `negotiated`, `probed`, `raw-probed` or `observed`
- Cipher suites found by probing or observation
- Raw probe status details when available
- Handshake attempts, scan duration and warnings
- Certificate details, including public key and signature algorithm metadata when available
- Certificate validation status
- Policy result, when any policy gate is enabled

The current JSON schema version is `1.1`. See [json-schema-v1.md](json-schema-v1.md) for the field contract. Additive fields may be introduced in later minor releases. Removing or renaming existing fields should be treated as a breaking schema change.

### Certificate chain

Print the certificate chain:

```bash
tlsanalyzer --host example.com --cert
```

Save the PEM chain to a file:

```bash
tlsanalyzer --host example.com --cert --output example.pem
```

The saved file is prefixed by TLS version, for example `TLS1.2_example.pem`.

When using JSON output, `--cert` requires `--output` so PEM data does not mix with JSON on stdout:

```bash
tlsanalyzer --host example.com --json --cert --output example.pem
```

### Certificate expiration

```bash
tlsanalyzer --host example.com --checkcert
```

This prints days until certificate expiration in the human-readable output and includes expiration data in Markdown and JSON reports.

### Certificate validation behavior

By default, certificate validation is enabled and reported separately from TLS protocol support.

This means a server can be reported as supporting TLS 1.2 while its certificate is reported as invalid.

Use `--skip-verify` only when you intentionally want to inspect the TLS handshake without validating certificate trust:

```bash
tlsanalyzer --host expired.example.com --skip-verify
```

When certificate policy checks are enabled with `--policy modern` or `--fail-on invalid-cert`, skipped or unavailable certificate validation fails the policy.

### Cipher probing

```bash
tlsanalyzer --host example.com --force-ciphers
```

For TLS 1.0, 1.1 and 1.2, `tlsanalyzer` finds the supported cipher suites in two steps:

- A raw enumeration over the `tlsprobe` legacy catalog (124 suites on TLS 1.2, 54 on TLS 1.0 and 1.1). The scanner sends a minimal ClientHello that offers a group of suites, reads which one the ServerHello selects, removes it and asks again until the server refuses the rest. It never needs an implementation of the suite, so it also reaches RC4, DES, 3DES, EXPORT, NULL, anonymous DH/ECDH, DHE with RSA or DSS certificates, CAMELLIA, ARIA, SEED, IDEA, AES-CCM and the CBC-SHA256/SHA384 suites. An endpoint with k suites costs about k connections plus a few refusals, not one connection per catalog suite.
- A full TLS handshake for every enumerated suite that Go's `crypto/tls` implements, so those keep full-handshake evidence.

A suite found only by the raw enumeration is reported as supported because the ServerHello selected it on the probed protocol version. In the console list such suites are marked `(raw probe, ClientHello-only)`; in JSON and Markdown they have a `cipher_probe_results` row with `clienthello-serverhello` evidence while `cipher_discovery` stays `probed`.

Unanswered probes are repeated once. If the enumeration still cannot finish, or full-handshake probes time out twice, the result is flagged `cipher_evidence_incomplete`: the console and the reports carry a warning, and the `weak-cipher` check fails with `cipher evidence is incomplete`, because a suite missing from the list is then not proof that the endpoint refuses it. This usually means the endpoint or a firewall is rate limiting or dropping connections; scanning again later, or with a longer `--timeout`, normally clears it.

Raw-probed suites without an explicit classification are rated from their name: NULL, anonymous, EXPORT, RC4, DES, 3DES, IDEA and MD5 suites are insecure; static RSA or DSS with CBC, and `CCM_8`, are weak; forward-secret CBC and all DHE suites are acceptable (the name does not tell the Diffie-Hellman prime size; `--enum-groups` and `--fail-on weak-dh` measure it, see [Diffie-Hellman parameters](#diffie-hellman-parameters)); other AEAD suites are secure.

Not covered: PSK, SRP, Kerberos, GOST and static DH/ECDH suites, and SSLv2/SSLv3.

### Endpoints Go cannot negotiate with

TLS version detection uses a full Go TLS handshake. Some endpoints refuse every such handshake on TLS 1.0 to 1.2 because they only accept suites Go does not implement (RC4, NULL, anonymous, DHE), or because they demand a client certificate. When the handshake is refused or dropped, `tlsanalyzer` sends one raw ClientHello offering the whole legacy catalog. If the ServerHello selects a suite on that version, the version is reported as supported with reduced evidence:

```text
✅ TLS 1.2: supported (raw probe, ClientHello-only)
   Cipher suite selected in ServerHello: TLS_RSA_WITH_RC4_128_SHA
   Full handshake: not completed (remote error: tls: handshake failure)
   Certificate: not retrieved
```

In JSON the result has `version_evidence: "clienthello-serverhello"`, no `certificate`, and `certificate_validation_status: "unavailable"`. Cipher probing and policy gates then work as for any other version. Since the certificate cannot be validated, `--policy modern` and `--fail-on invalid-cert` fail on a version detected this way; `legacy-tls`, `weak-cipher`, `--forbid-tls` and `--require-tls` are evaluated normally. A version the server rejects explicitly, a timeout or a failed TCP connection is not probed again.

By default, `tlsanalyzer` reports the cipher suite negotiated by the normal TLS handshake. Full cipher probing runs when `--force-ciphers` is used, or when a policy check needs cipher evidence, such as `--policy modern` or `--fail-on weak-cipher`.

Go does not allow forcing individual TLS 1.3 cipher suites through `tls.Config.CipherSuites`. When cipher probing is enabled for TLS 1.3, `tlsanalyzer` uses its preview `tlsprobe` raw probe to send minimal ClientHello messages with one TLS 1.3 cipher suite at a time. The probe reads ServerHello, HelloRetryRequest, alert, close, timeout or inconclusive outcomes and records per-cipher status without completing the full TLS handshake.

If the raw probe cannot confirm support, `tlsanalyzer` falls back to observed handshakes so the report still includes the negotiated TLS 1.3 evidence.

JSON and Markdown output distinguish:

- `negotiated`: the cipher selected by the first successful handshake.
- `probed`: cipher suites accepted when forcing individual TLS 1.0, 1.1 or 1.2 suites.
- `raw-probed`: TLS 1.3 cipher suites accepted by the raw ClientHello probe.
- `observed`: the cipher suite negotiated by the version handshake, reported when raw probing is inconclusive.

Raw probe status rows may include:

- `evidence`: classification level such as `clienthello-serverhello`, `clienthello-hrr-serverhello`, `clienthello-alert`, `clienthello-timeout`, `clienthello-closed` or `clienthello-inconclusive`.
- `selected_group`: the key share group selected by ServerHello or HelloRetryRequest when available.
- `hello_retry_request` and `hello_retry_request_retried`: whether the server requested a different key share and whether the probe retried it.
- `alert_level` and `alert_description`: raw TLS alert codes when the server returned an alert.

### Policy mode

Evaluate a built-in policy:

```bash
tlsanalyzer --host example.com --policy modern
```

| Policy | What it follows |
| --- | --- |
| `modern` | tlsanalyzer's own baseline: TLS 1.2 or newer, no weak ciphers, a valid certificate. |
| `mozilla-modern`, `mozilla-intermediate` | Mozilla Server Side TLS guidelines 6.0. |
| `nist-sp800-52r2` | NIST SP 800-52 Revision 2 (August 2019). |
| `anssi-tls` | ANSSI TLS guide version 1.2 (March 2020). |
| `bsi-tr-02102-2` | BSI TR-02102-2 version 2026-01. |

The five presets are described below and, requirement by requirement, in [Policy presets](policy-presets.md).

The `modern` policy fails the run when it detects:

- TLS 1.0 or TLS 1.1 support
- Weak or insecure cipher suites
- Unclassified cipher suites
- Invalid certificates
- Expired certificates

Because the `modern` policy includes weak cipher checks, it automatically enables cipher probing.

Because the `modern` policy includes certificate checks, certificate validation must succeed. Invalid, skipped or unavailable validation fails the policy.

#### Mozilla presets

`mozilla-modern` and `mozilla-intermediate` follow the Modern and Intermediate configurations of the [Mozilla Server Side TLS guidelines](https://wiki.mozilla.org/Security/Server_Side_TLS), version 6.0:

```bash
tlsanalyzer --host example.com --policy mozilla-intermediate
tlsanalyzer --host example.com --policy mozilla-modern --require-pq
```

They are separate from `modern`, which keeps its meaning as tlsanalyzer's own TLS 1.2 baseline. Mozilla removed its Old configuration in version 6.0, so there is no preset for it.

| Check | `mozilla-modern` | `mozilla-intermediate` |
| --- | --- | --- |
| TLS versions | TLS 1.3 required, TLS 1.0 to 1.2 forbidden (`required-tls`, `forbidden-tls`) | TLS 1.0 and 1.1 forbidden (`legacy-tls`) |
| TLS 1.2 cipher suites | not applicable | only the six ECDHE AES-GCM and ChaCha20 suites of the guideline (`cipher-allowlist`, one failure per version listing the suites outside it), plus `weak-cipher` |
| Certificate key | ECDSA, P-256 or larger (`cert-key`) | ECDSA, P-256 or larger, or RSA of at least 2048 bits (`cert-key`) |
| Certificate lifespan | at most 90 days, `NotAfter` minus `NotBefore` (`cert-lifespan`) | at most 366 days (`cert-lifespan`) |
| Certificate trust | valid and not expired (`invalid-cert`, `expired-cert`) | valid and not expired |

`mozilla-modern` scans down to TLS 1.0 whatever `--min-version` says, because the versions it forbids have to be looked at. `mozilla-intermediate` enables cipher probing, since it judges the TLS 1.2 suite list. Lifespans are compared in whole days, rounded down. A version detected only by the raw probe has no certificate, so the key and lifespan checks fail on it.

Only what a client-side scan can observe is checked. The server's cipher preference order, HSTS, OCSP stapling and the key exchange groups are not. Add `--require-pq` to also require a post-quantum group; the presets do not, so their result does not change when a server adds or drops one. The size of the Diffie-Hellman prime is not part of the presets either; add `--fail-on weak-dh` to require at least 2048 bits. An explicit gate that contradicts a preset, such as `--policy mozilla-modern --require-tls 1.2`, is an input error (exit 1).

#### NIST, ANSSI and BSI presets

`nist-sp800-52r2` follows NIST SP 800-52 Revision 2 (August 2019), `anssi-tls` follows the ANSSI guide *Recommandations de sécurité relatives à TLS*, version 1.2 (March 2020), and `bsi-tr-02102-2` follows BSI TR-02102-2, version 2026-01:

```bash
tlsanalyzer --host example.com --policy nist-sp800-52r2
tlsanalyzer --host example.com --policy anssi-tls
tlsanalyzer --host example.com --policy bsi-tr-02102-2
```

The BSI recommendations have periods of use, so its result depends on the year of the scan. They check the TLS versions, the cipher suites of the document, the certificate key, signature and lifespan, and for NIST the size of ephemeral keys. They scan down to TLS 1.0 and enable cipher probing like `mozilla-intermediate`. [Policy Presets and the Documents They Follow](policy-presets.md) lists every requirement, the section it comes from, how the preset reads it, and what is not checked.

Use targeted checks without a named policy:

```bash
tlsanalyzer --host example.com --fail-on legacy-tls,weak-cipher
```

The `weak-cipher` check also enables cipher probing.

Available checks are:

- `legacy-tls`
- `weak-cipher`
- `weak-curve`: a TLS 1.2 server uses an ECDHE curve smaller than 224 bits (see [TLS 1.2 ECDHE curves](#tls-12-ecdhe-curves)); it enables curve enumeration
- `weak-kx-signature`: a TLS 1.2 server signs its ServerKeyExchange with an MD5 or SHA-1 scheme (see [Key exchange signature](#key-exchange-signature)); it enables the group probes
- `weak-dh`: a TLS 1.0 to 1.2 server uses a Diffie-Hellman prime smaller than 2048 bits for DHE suites (see [Diffie-Hellman parameters](#diffie-hellman-parameters)); it enables the Diffie-Hellman probe
- `invalid-cert`
- `expired-cert`

Use configurable policy gates for stricter environments:

```bash
tlsanalyzer --host example.com --require-tls 1.3 --forbid-tls 1.0,1.1 --require-alpn h2 --min-cert-key-bits 2048 --min-cert-days 30
```

Configurable policy flags are evaluated together with `--policy` and `--fail-on` when they are present:

- `--require-tls`: fails when any listed TLS version is not supported.
- `--forbid-tls`: fails when any listed TLS version is supported.
- `--require-alpn`: fails when a supported handshake does not negotiate one of the listed ALPN protocols.
- `--forbid-alpn`: fails when a supported handshake negotiates a listed ALPN protocol.
- `--min-cert-key-bits`: fails when the certificate public key is unavailable or smaller than the configured size.
- `--min-cert-days`: fails when certificate expiry is unavailable or closer than the configured threshold.

### Servers with STARTTLS

SMTP, IMAP, POP3, FTP, PostgreSQL, XMPP and LDAP servers usually start in plaintext and switch to TLS on request. `--starttls` runs that plaintext dialogue first, so the scan sees the TLS the server really offers:

```bash
tlsanalyzer --host mail.example.com --starttls smtp
tlsanalyzer --host mail.example.com --starttls smtp --port 587 --force-ciphers
tlsanalyzer --host mail.example.com --starttls imap --policy mozilla-intermediate
tlsanalyzer --host mail.example.com --starttls pop3 --enum-groups
tlsanalyzer --host ftp.example.com --starttls ftp
tlsanalyzer --host db.example.com --starttls postgres --policy mozilla-intermediate
tlsanalyzer --host 203.0.113.10 --starttls xmpp --sni chat.example.com
tlsanalyzer --host ldap.example.com --starttls ldap
```

Without `--port`, the protocol's own port is used: 25 for `smtp`, 143 for `imap`, 110 for `pop3`, 21 for `ftp`, 5432 for `postgres`, 5222 for `xmpp`, 5269 for `xmpp-server` and 389 for `ldap`. Mail submission usually listens on 587, which has to be passed explicitly. Implicit-TLS ports such as 465, 993, 995 and 990 need no `--starttls`.

The dialogues are the plaintext part of each protocol and nothing more: SMTP `EHLO` and `STARTTLS`; IMAP `CAPABILITY` and `STARTTLS`; POP3 `STLS`; FTP `AUTH TLS`, answered with `234` (explicit FTPS, RFC 4217, on the control connection only); PostgreSQL the `SSLRequest` message, answered with `S` (a server that answers `N` has TLS switched off); XMPP opens a stream and sends `<starttls/>`, answered with `<proceed/>` (RFC 6120; `xmpp-server` does the same on a `jabber:server` stream); LDAP sends the StartTLS extended operation and expects result code `success` (RFC 4511). The XMPP stream header names the XMPP domain, which is `--sni` when given and the host otherwise; use `--sni` when you scan an IP address or a host whose name differs from the domain. No login, no startup message and no query is sent.

Every connection of the scan starts with the dialogue, the raw probes and the group enumeration included, so `--force-ciphers` and `--enum-groups` work as on a web server. The dialogue stops as soon as the server agrees to start TLS; no authentication is attempted and no mail is sent. SMTP announces itself as `tlsanalyzer.invalid` in `EHLO`.

Before the scan the dialogue is tried once. A server that does not offer STARTTLS, refuses it, or does not speak the chosen protocol ends the run with exit 1 and a message such as `starttls smtp: the server does not offer STARTTLS`, instead of four unsupported TLS versions.

A full scan opens many connections, each with its own greeting. Mail servers often limit how fast a client may connect, and some tarpit or block it, so scan servers you run or have permission to test, and keep `--force-ciphers` for those. In a config file, `starttls` is accepted at the top level and in a named target; with `--targets-file` the one `--starttls` applies to every target.

### Key exchange groups and post-quantum support

By default the scan reports the key exchange group the TLS handshake negotiated. `--enum-groups` finds every TLS 1.3 group the endpoint accepts, which answers the question "does this server offer post-quantum key exchange?":

```bash
tlsanalyzer --host example.com --min-version 1.3 --enum-groups
```

```
   Accepted Key Exchange Groups: X25519MLKEM768 (post-quantum), X25519, P-256
   Key Exchange Group Preference: post-quantum first (server preference)
```

The 17 groups of the catalog are classical (P-256, P-384, P-521, X25519, X448, ffdhe2048 to ffdhe8192), hybrid (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), pure ML-KEM (`MLKEM512`, `MLKEM768`, `MLKEM1024`) and the pre-standard `X25519Kyber768Draft00`. Groups marked `post_quantum` in the JSON report are the ones that include a post-quantum KEM.

How it works matters for reading the result. Each probe is a ClientHello that offers the remaining groups with an empty key share; the server answers with a HelloRetryRequest naming the group it wants. The group is recorded and removed, and the probe repeats until the server refuses, so an endpoint with three groups costs four connections. A HelloRetryRequest shows that the server selects a group, not that a key exchange works with it. For `X25519MLKEM768`, the hybrid current browsers offer, the scan therefore also completes a TLS 1.3 handshake that offers only that group. The JSON field `evidence` of each group is `hello-retry-request`, `handshake` (confirmed by a complete handshake) or `handshake-failed` (the server selected the group but the handshake failed; the console marks it `[handshake failed]` and it does not count as post-quantum support). The other groups, including the other hybrids, are not confirmed by a handshake because the scanner's TLS library cannot offer them.

The order of the list is the order in which the probes found the groups; it says nothing about preference. The preference is measured separately.

#### Server group preference

When the server accepts post-quantum and classical groups, the scan sends two more ClientHellos that list the same groups with the post-quantum ones first and last, and compares what the server selects:

| `key_exchange_group_preference` | Meaning |
| --- | --- |
| `post-quantum` | The server picks a post-quantum group whatever the client's order. |
| `classical` | The server picks a classical group even when the client lists a post-quantum group first. |
| `client-order` | The server follows the client's order: it uses a post-quantum group only when the client lists one first. |
| `inconclusive` | The probes were not answered or contradicted each other. |

The field is omitted when no post-quantum group was found. A server that accepts a hybrid but follows the client's order protects only clients that list the hybrid first, which current browsers do.

The enumeration is checked against the handshake: the group the version handshake negotiated has to be in the list. When it is not, or when probes went unanswered, `key_exchange_groups_incomplete` is set and the console warns that the list may be missing groups.

TLS 1.3 groups and TLS 1.2 ECDHE curves are enumerated; TLS 1.0 and 1.1 have no curve enumeration (their Diffie-Hellman prime is read, see below).

#### TLS 1.2 ECDHE curves

With `--enum-groups` a supported TLS 1.2 result also lists the elliptic curves the server uses for ECDHE:

```
 TLS 1.2
   Accepted ECDHE Curves: X25519, P-256, P-384
```

Each probe is a TLS 1.2 ClientHello that offers every ECDHE cipher suite and the remaining curves of the catalog (the 30 IANA elliptic curves, from X25519 down to `sect163k1`). The server picks a suite and names its curve in the ServerKeyExchange (RFC 8422 section 5.4); the scan reads it, drops the connection, removes the curve from the offer and repeats until the server refuses, so k curves cost k+1 connections. No key exchange is completed, and the JSON `evidence` of each curve is `server-key-exchange`.

Curves smaller than 224 bits are marked `(weak)` in the console, and have `weak: true` and `bits` in the JSON report. `--fail-on weak-curve` fails the run (exit 3) when a TLS 1.2 server uses one, and also when the enumeration is incomplete and none was found; it enables curve enumeration by itself. With a [baseline](#baseline-comparison) that lists groups, a weak curve that the baseline did not have is a regression.

Only what the server does for the certificate it selects is seen: a server that holds an RSA and an ECDSA certificate can use different curves for each, and the scan reports the curves of the certificate the server picks for the offered suites. The server's curve preference is not measured for TLS 1.2.

#### Diffie-Hellman parameters

With `--enum-groups` every supported TLS 1.0, 1.1 and 1.2 result also reports the size of the finite-field Diffie-Hellman prime the server uses for its DHE cipher suites:

```
 TLS 1.2
   Diffie-Hellman Parameters: 1024-bit prime (weak, below 2048 bits) with TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
```

The probe is one TLS ClientHello per version that offers every DHE suite of the catalog (EXPORT suites excluded, so the 512-bit export prime does not hide what the server uses for the suites it really prefers). The server picks a suite and announces its prime, generator and public value in the ServerKeyExchange (RFC 5246 section 7.4.3); the scan reads the length of the prime, drops the connection and completes no key exchange. A server that offers no DHE suite answers with a handshake failure alert, or closes the connection, and has nothing to report. The JSON `evidence` is `server-key-exchange`.

A prime under 2048 bits is weak: 1024-bit primes are within reach of precomputation by a well-resourced attacker (Logjam, CVE-2015-4000), and the Mozilla Server Side TLS guidelines ask for at least 2048 bits. The scan also recognises the standardized groups by value, which tells a shared prime from a custom one: the three RFC 2409 and RFC 3526 families (Oakley groups 1 and 2 and the 1536- to 8192-bit MODP groups) and the five RFC 7919 groups (`ffdhe2048` to `ffdhe8192`). A recognised prime prints with its group name, and `weak-dh` failures name it, for example a 1024-bit RFC 2409 Oakley group 2 prime. A prime that is not on the list has no name; it is not necessarily weak or custom-made, since a server can use any group the list lacks. The JSON result carries `dh_parameters` (`bits`, `weak`, `group`, `prime_sha256`, `cipher_suite`, `evidence`), and `prime_sha256` lets you spot the same prime on several hosts; `dh_parameters_incomplete` is `true` when the probe went unanswered after two retries, or got an answer that could not be used, so DHE suites cannot be ruled out.

`--fail-on weak-dh` fails the run (exit 3, check `weak-dh`) when a TLS 1.0 to 1.2 result uses a weak prime, and also when the probe is incomplete and no prime was read; it enables the probe by itself. A server without DHE suites passes. With a [baseline](#baseline-comparison) recorded with `--enum-groups`, a weak prime that the baseline did not have is a regression; a prime that grew or shrank, and DHE suites that appeared or disappeared, are notes.

Only the prime the server announces for the suite it selects is seen: a server that holds several primes, or that negotiates a named group when the client offers one (RFC 7919), can use another one for other clients.

#### Key exchange signature

On TLS 1.2 the ServerKeyExchange of an ECDHE or DHE suite is signed with the certificate key, and the server names the signature scheme it used (RFC 5246 section 7.4.3). The probes that read the curves and the Diffie-Hellman prime keep that scheme, so `--enum-groups` also shows how the key exchange is signed, for example `Key Exchange Signature: rsa_pss_rsae_sha256`. The certificate's own signature says nothing about this: a server with a SHA-256 certificate can still sign its key exchange with SHA-1. The JSON result carries the schemes in `key_exchange_signatures`, and the DHE one also in `dh_parameters.signature_scheme`.

The probes offer the client signature algorithms strongest first and SHA-1 last, so a SHA-1 scheme means the server picked it over SHA-256 and the PSS schemes; `rsa_pkcs1_*` instead of `rsa_pss_*` means it does not use PSS for the key exchange or ignores the client's order. TLS 1.0 and 1.1 have no scheme field: their key exchange signature is always MD5 and SHA-1 combined, which `legacy-tls` already covers.

`--fail-on weak-kx-signature` fails the run (exit 3, check `weak-kx-signature`) when a TLS 1.2 key exchange is signed with an MD5 or SHA-1 scheme, and enables the probes by itself. A server without ECDHE or DHE suites passes. The policy presets do not use this check.

#### Requiring post-quantum key exchange

`--require-pq` turns the group list into a gate: the run fails (exit 3, check `require-pq`) when TLS 1.3 accepts no post-quantum group, when TLS 1.3 is not supported, or when the enumeration is incomplete and no post-quantum group was found. It implies `--enum-groups`, and `require_pq` can be set in a config file or a policy profile. With a [baseline](#baseline-comparison) that lists groups, losing a post-quantum group is a regression.

`--require-pq-preferred` is the stricter gate: the run fails (exit 3, check `require-pq-preferred`) unless the server's group preference is `post-quantum`, and also when TLS 1.3 is not supported, no post-quantum group was found or the preference is inconclusive. It implies `--enum-groups`, and `require_pq_preferred` can be set in a config file or a policy profile. A baseline that recorded a `post-quantum` preference fails when the server now prefers `classical` or follows the client, or when its hybrid handshake now fails.

### Baseline comparison

A baseline turns a scan into a regression check: instead of asking whether an endpoint meets a fixed policy, it asks whether the endpoint got worse since a known-good scan.

Record the baseline once with `--json`, adding `--force-ciphers` so that the cipher suites are part of it:

```bash
tlsanalyzer --host example.com --force-ciphers --json --no-clear > baseline.json
```

Then compare later scans with it:

```bash
tlsanalyzer --host example.com --baseline baseline.json
```

A report records the `--starttls` protocol it was made with (`starttls` in the JSON). When the baseline and the scan differ, for example a baseline recorded on a web port and a scan of a mail server, the comparison adds a note because the results may differ for that reason; it does not fail the run. Reports written before v0.38.0 carry no record.

The baseline is an ordinary report, single-target or batch, so it can be committed next to the infrastructure it describes and replaced by recording a new one. `baseline` can also be set in a [config file](#json-config-file).

A scan fails (exit 3, check `baseline`) when security got worse:

- a legacy version (TLS 1.0 or 1.1) is supported that was not;
- TLS 1.3 is no longer supported;
- a cipher suite that is insecure, weak or unclassified is offered that was not;
- cipher evidence became incomplete (probes went unanswered), so changes cannot be ruled out;
- a post-quantum key exchange group (see above) is no longer accepted, or the group evidence became incomplete;
- a weak Diffie-Hellman prime (see [Diffie-Hellman parameters](#diffie-hellman-parameters)) is used that was not, or its evidence became incomplete;
- the certificate is no longer valid, expires earlier than the one in the baseline, or has a shorter key.

Everything else that changed is reported as a `baseline:` note and does not change the exit code: a suite that disappeared, TLS 1.3 that appeared, a legacy version that is gone, a certificate that was renewed. A version that timed out or failed on either side, a version the baseline did not scan and a certificate that the current scan could not retrieve are notes as well, never regressions, so a flaky probe cannot fail the run by itself.

Baseline failures are combined with `--policy` and the other gates; the policy fails when any of them fails. When the baseline lists cipher suites, the run probes them even without `--force-ciphers`.

In batch mode pass a batch report recorded with `--targets-file ... --json`. Each target is compared with its own entry, matched by host, port and SNI. A target that is not in the baseline is scanned and noted. In single-target mode, a baseline without a report for the scanned host and port is an input error (exit 1), because comparing with another endpoint would pass silently.

A baseline recorded with another JSON schema major version is refused. Scan the same range it was recorded with: versions the baseline has and the run did not scan (`--min-version`) are listed in a note and not compared.

#### Comparing two reports without scanning

`tlsanalyzer compare` applies the same rules to two reports that already exist, so nothing is scanned and nothing touches the network:

```bash
tlsanalyzer compare baseline.json current.json
tlsanalyzer compare --json baseline.json current.json
```

Each file can be a single-target or a batch report, in any combination. Every target of the current report is compared with its entry in the baseline, matched by host, port and SNI as for `--baseline`; failures are the same regressions and everything else is a `baseline:` note. Targets that are in only one of the files are listed and not compared. The exit code is `0` when no target regressed, `3` when at least one did, `1` when a file cannot be read, is not a tlsanalyzer report, has another schema major version, or when the two files have no target in common (comparing nothing must not look like a pass), and `2` for a flag error. `--json` prints `{"passed", "targets": [{"host", "port", "passed", "failures", "notes"}], "only_in_baseline", "only_in_current"}` instead of the text.

What can be compared is what the two files hold: a baseline recorded with `--force-ciphers` and `--enum-groups` and a current report without them compares the versions and certificates, and says in a note that the cipher suites or groups were not compared. It suits audits and CI jobs that keep scan results as artifacts and judge them later, and re-checking an old report against a newer one.

## Interpreting Scan Status

Each TLS version has a scan status:

- `supported`: the TLS handshake succeeded.
- `unsupported`: the remote endpoint rejected or does not support that protocol version.
- `timeout`: the connection or handshake timed out.
- `handshake_error`: the endpoint was reachable, but the TLS handshake failed for a reason other than a clear unsupported protocol version.
- `network_error`: the endpoint could not be reached or another network error occurred.

Certificate validation is reported separately:

- `valid`: the certificate chain validates for the scanned host.
- `invalid`: the TLS handshake succeeded, but certificate validation failed.
- `skipped`: validation was intentionally skipped with `--skip-verify`.
- `unavailable`: no peer certificate was available.

## Exit Behavior

| Code | Meaning |
| ---: | --- |
| 0 | Scan completed successfully and enabled policy checks passed. |
| 1 | Invalid input, scan setup failure, report write failure, certificate output failure or target-level scan execution failure. |
| 2 | CLI flag parsing failed. |
| 3 | Scan completed but enabled policy checks failed. |

Unsupported TLS versions are scan results, not CLI failures.

For single-target scans, input validation reports all detected input problems in
one response when possible, while preserving the documented exit codes. The
special `--host is required` case still prints usage help.

A target-level scan execution failure means every attempted TLS version ended with `network_error`, `timeout` or `handshake_error`. Mixed results are still reported as scan evidence; use policy gates when a specific TLS posture must fail the run.

See [compatibility-policy.md](compatibility-policy.md) for the preview stability
promises around exit codes, JSON schema v1, policy behavior and TLS 1.3
evidence labels.

## Operational Notes

- `--host` must not contain whitespace.
- `--port` must be numeric and in the `1..65535` range.
- `--sni`, when set, must not contain whitespace.
- `--timeout` must be at least one second.
- Some legacy TLS versions and cipher suites may be disabled by the remote server or by the Go runtime.
- The scanner uses only the Go standard library at runtime.
