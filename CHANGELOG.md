# Changelog

All notable changes to `tlsanalyzer` are documented here.

## Unreleased

## v0.44.0 - 2026-12-07

### Added

- `--enum-groups` reads the signature scheme a TLS 1.2 server uses to sign its ECDHE and DHE ServerKeyExchange, for example `rsa_pss_rsae_sha256` or `rsa_pkcs1_sha1`. The posture output and the Markdown report show it, the JSON result gains `key_exchange_signatures` and `dh_parameters.signature_scheme`, and the CBOM lists the schemes as signature algorithms of the protocol. `--fail-on weak-kx-signature` fails the run when the key exchange is signed with MD5 or SHA-1. The policy presets do not use the check.
- `--enum-groups` recognises the finite-field Diffie-Hellman prime of a TLS 1.0 to 1.2 server by value: the RFC 7919 groups (`ffdhe2048` to `ffdhe8192`), the RFC 3526 MODP groups (1536 to 8192 bits) and the RFC 2409 Oakley groups 1 and 2. The console result names the group, the `weak-dh` failure names it, and `dh_parameters` in the JSON report gains `group` (omitted for any other prime) and `prime_sha256`, the fingerprint of the prime, to compare primes between servers. A recognised group is one asset in the CBOM. The primes are not embedded: they are matched by SHA-256, and a test recomputes each one from the formula of its RFC and checks that it is a safe prime with that hash. See `docs/user-manual.md`.

## v0.43.0 - 2026-11-30

### Added

- A batch of two or more targets ends with a Fleet Summary, and the batch JSON report gains an optional `summary` object (`schema_version` stays `1.1`). It counts the targets scanned and failed, the policy outcome and the checks that fail most, the targets that accept TLS 1.0 or 1.1 or lack TLS 1.3, the targets that accept a post-quantum key exchange group among those scanned with `--enum-groups`, and the invalid, expired and soon-to-expire leaf certificates, with the target names. See `docs/json-schema-v1.md`.

## v0.42.0 - 2026-11-30

### Added

- `--cbom FILE` (and the `cbom` config key) writes a CycloneDX 1.6 cryptographic bill of materials: a `protocol` component for every TLS version the endpoint accepted with its cipher suites and their registry identifiers, `algorithm` components for the key agreement, signature, bulk cipher and hash or MAC they name and for the key exchange groups and Diffie-Hellman size, and `certificate` and public-key components for the chain, linked by `dependencies`. A batch run writes one document, with shared algorithms and certificates listed once. The JSON report and its schema version are unchanged. See `docs/cbom.md`.
- The `tlsanalyzer` command has a package comment, so its page on pkg.go.dev is no longer empty.

### Changed

- Documentation aligned with `v0.41.0`: the project status no longer names a minor version, the README, site and manual list the five presets and the XMPP and LDAP examples, the JSON schema lists the `cert-signature` and `group-allowlist` checks, the compatibility policy states what a preset promises, and the validation matrix and `scripts/validate-real-world.sh` cover the FTP, XMPP, LDAP and regulatory preset checks.
- The Go documentation of the `policy` package describes the presets.

## v0.41.0 - 2026-11-30

### Added

- `--policy nist-sp800-52r2` and `--policy anssi-tls`: policy presets that follow NIST SP 800-52 Revision 2 (August 2019) and the ANSSI guide *Recommandations de sécurité relatives à TLS*, version 1.2 (March 2020). They check the TLS versions, the cipher suites of the document (`cipher-allowlist`, for TLS 1.2 and TLS 1.3), the certificate key (`cert-key`), signature (`cert-signature`) and lifespan (`cert-lifespan`); `nist-sp800-52r2` also checks ECDHE curves and Diffie-Hellman primes (`weak-curve`, `weak-dh`). Each requirement, its section or recommendation number, how the preset reads it and what is not checked are listed in `docs/policy-presets.md`.
- The `cert-signature` check, which fails a certificate signed with SHA-1, MD5 or an unknown algorithm. It is part of the regulatory presets.
- `--policy bsi-tr-02102-2`, which follows BSI TR-02102-2 version 2026-01. It checks the TLS versions (TLS 1.2 until the end of 2031), the TLS 1.2 and TLS 1.3 cipher suites with their periods of use, the accepted curves and groups (`group-allowlist`, from which post-quantum groups are exempt), Diffie-Hellman primes of at least 3000 bits, the certificate key (RSA of at least 3000 bits) and the certificate signature (RSA with PKCS #1 v1.5 padding ended in 2025). The periods of use are compared with the year of the scan. `docs/policy-presets.md` lists each requirement and what is not checked.
- The `group-allowlist` check, which fails a server that accepts a classical curve or group outside the preset's list, and when the enumeration is incomplete.
- CLI tests that scan a local server set up as the three regulatory presets ask, as far as Go allows, and check that the only failures are the untrusted certificate and, for the NIST and BSI presets, ChaCha20-Poly1305 on TLS 1.3.

## v0.40.0 - 2026-11-30

### Added

- `--starttls xmpp`, `--starttls xmpp-server` and `--starttls ldap`, with the default ports 5222, 5269 and 389. XMPP opens a stream, checks that the features offer STARTTLS and sends `<starttls/>` (RFC 6120); the stream header names the XMPP domain, taken from `--sni` or else the host. LDAP sends the StartTLS extended operation and expects result code success (RFC 4511). Both stop at the server's agreement: no SASL, bind or search is sent.
- `starttls` exports the `XMPP`, `XMPPServer` and `LDAP` protocols and the `WithServerName` option, which `Upgrade` and `DialContext` accept.
- `scripts/validate-real-world.sh` runs XMPP (`jabber.org`) and LDAP (`db.debian.org`, 30 second timeout) checks, and now also FTP (`test.rebex.net`), by default; `TLSANALYZER_VALIDATION_STARTTLS_XMPP_HOST`, `..._LDAP_HOST`, `..._LDAP_TIMEOUT` and `..._FTP_HOST` replace them. The three protocols were checked against those servers.

### Changed

- An LDAP server that does not answer the StartTLS request in time is reported with a hint to use a longer `--timeout`.

## v0.39.0 - 2026-11-30

### Added

- `--enum-groups` now also reads the size of the finite-field Diffie-Hellman prime a TLS 1.0 to 1.2 server uses for DHE cipher suites. One extra ClientHello per supported version offers every DHE suite (EXPORT suites excluded), reads dh_p from the ServerKeyExchange and drops the connection; no key exchange is completed. The console prints `Diffie-Hellman Parameters`, the Markdown report lists it, and the JSON result has `dh_parameters` (`bits`, `weak`, `cipher_suite`, `evidence`) and, when the probe could not tell, `dh_parameters_incomplete`. Primes under 2048 bits are weak (Logjam).
- `--fail-on weak-dh` (policy check `weak-dh`) fails the run when a TLS 1.0 to 1.2 server uses a prime under 2048 bits, or when the probe went unanswered and none was ruled out. It enables the probe by itself; a server that offers no DHE suite passes.
- `--baseline` and `compare` fail when a weak Diffie-Hellman prime appears that the baseline did not have, and note a prime that grew or shrank or DHE suites that appeared or disappeared. A baseline recorded without `--enum-groups` is not compared for this.
- `tlsprobe` exports `SelectDHParameters`, `DHECipherSuites`, `WeakDHBits` and `Result.DHPrimeBits`; `scan` exports `ProbeDHParameters` and `DHParametersResult`.
- `scripts/badssl-cases.tsv` has `--fail-on weak-dh` cases for the badssl `dh480`, `dh512`, `dh1024` and `dh2048` endpoints.

### Changed

- `--enum-groups` help text and the Go package documentation of `analyzer` and `tlsprobe` describe what the flag enumerates today (TLS 1.3 groups, TLS 1.2 ECDHE curves, Diffie-Hellman prime size) and the newer `analyzer.Options` fields; the `analyzer` and `tlsprobe` packages have runnable examples for them.

## v0.38.0 - 2026-11-30

### Added

- `--starttls ftp` (explicit FTPS: `AUTH TLS`, answered with `234`) and `--starttls postgres` (the `SSLRequest` message, answered with `S`), with the default ports 21 and 5432. Like the mail protocols they apply to every connection of the scan, the raw probes and the group enumeration included, and stop at the server's agreement to start TLS: no login, startup message or query is sent.
- `tlsanalyzer compare BASELINE.json CURRENT.json` compares two JSON reports, single-target or batch, without scanning. It applies the `--baseline` rules to every target of the current report, lists targets that are in only one file, and exits `3` on a regression, `1` on an unusable file or when the files share no target. `--json` prints the comparison as JSON.
- The JSON report has an optional `starttls` field (`smtp`, `imap` or `pop3`) when the scan used `--starttls`, in single-target and batch reports. It is omitted for a plain TLS port.
- `--baseline` notes when the baseline and the scan differ in STARTTLS (for example a baseline recorded on port 443 compared with a scan of an SMTP server), because the results may differ for that reason. It is a note, not a failure. Reports written before this release carry no record, and the note says so.

## v0.37.0 - 2026-11-27

### Added

- `--enum-groups` now also enumerates the elliptic curves a TLS 1.2 server uses for ECDHE. Each probe offers every ECDHE cipher suite and the remaining curves, reads the curve from the ServerKeyExchange and repeats until the server refuses; no key exchange is completed. The console prints `Accepted ECDHE Curves`, and the curves appear in `key_exchange_groups` of the TLS 1.2 result with `evidence: server-key-exchange` and the new `bits` and `weak` fields. The catalog covers the 30 IANA elliptic curves.
- `--fail-on weak-curve` (policy check `weak-curve`) fails the run when a TLS 1.2 server uses an ECDHE curve smaller than 224 bits, or when the enumeration is incomplete and none was ruled out. It enables curve enumeration by itself.
- `--baseline` fails when the scan finds a weak ECDHE curve the baseline did not have.
- `tlsprobe` exports `EnumerateTLS12Curves`, `SelectTLS12Curve`, the `ECDHECurve` catalog (`ECDHECurves`, `ECDHECurveIDs`, `LookupECDHECurve`).

## v0.36.0 - 2026-11-14

### Added

- `X25519MLKEM768` is now confirmed with a complete TLS 1.3 handshake that offers only that group, instead of relying on the HelloRetryRequest alone. Each entry of `key_exchange_groups` has an `evidence` field (`hello-retry-request`, `handshake`, `handshake-failed`). A group the server selects but then fails to complete is marked `[handshake failed]` and no longer counts for `--require-pq`.
- The scan measures the server's key exchange group preference with two extra ClientHellos (post-quantum groups listed first and last). The console prints `Key Exchange Group Preference` and the JSON report has `key_exchange_group_preference` (`post-quantum`, `classical`, `client-order`, `inconclusive`), so a server that accepts a hybrid but only uses it when the client asks first is visible.
- `--require-pq-preferred` (config key `require_pq_preferred`, policy check `require-pq-preferred`) fails the run unless the server prefers a post-quantum group. It implies `--enum-groups`.
- `--baseline` fails when a server that preferred post-quantum groups no longer does, or when its hybrid handshake now fails.

## v0.35.0 - 2026-11-14

### Added

- `--starttls smtp|imap|pop3` scans mail servers that start in plaintext and upgrade to TLS. Every connection of the scan, the full handshakes, the raw cipher and version probes and the key exchange group enumeration, first runs the STARTTLS dialogue and only then starts TLS, so `--force-ciphers`, `--enum-groups`, policies and baselines work on mail servers as on web servers. Without `--port` the protocol's own port is used (25, 143, 110); `--port 587` selects mail submission. The config file accepts `starttls` at the top level and in a named target.
- The dialogue is tried once before the scan. A server that does not offer STARTTLS, refuses it or does not speak the protocol ends the run with exit 1 and a message such as `starttls smtp: the server does not offer STARTTLS`; it is not reported as unsupported TLS versions. No authentication is attempted and no mail is sent.
- New `starttls` package and `scan.CheckStartTLS`; the `scan` and `analyzer` options have a `StartTLS` field.
- With `--targets-file`, the one `--starttls` applies to every target. The JSON report does not record the protocol; the port identifies the service.

## v0.34.1 - 2026-11-14

### Changed

- The `cipher-allowlist` check of `--policy mozilla-intermediate` now reports one failure per TLS version, with the count and the list of the suites outside the guideline, and leaves out the suites that `weak-cipher` already reports for that version. Before, every suite produced its own line, so most of them appeared twice. A scan that failed before still fails.

## v0.34.0 - 2026-11-14

### Added

- `--policy mozilla-modern` and `--policy mozilla-intermediate` check a scan against the Modern and Intermediate configurations of the Mozilla Server Side TLS guidelines, version 6.0 (Mozilla removed its Old configuration in 6.0, so there is no preset for it). `mozilla-modern` requires TLS 1.3, forbids TLS 1.0 to 1.2 and asks for an ECDSA certificate issued for at most 90 days. `mozilla-intermediate` forbids TLS 1.0 and 1.1, allows only the six ECDHE AES-GCM and ChaCha20 suites of the guideline on TLS 1.2, and accepts an ECDSA certificate or an RSA one of at least 2048 bits issued for at most 366 days. Both also require a valid, unexpired certificate.
- New policy checks `cert-key`, `cert-lifespan` and `cipher-allowlist`, reported in `policy.failures`, SARIF and JUnit like the others. They are only enabled by the Mozilla presets and cannot be selected with `--fail-on`.
- The presets are separate from `modern`, which keeps its meaning. They check what a client-side scan can see; cipher preference order, HSTS, OCSP stapling and key exchange groups are not checked (`--require-pq` still adds the post-quantum group). A gate that contradicts a preset, such as `--policy mozilla-modern --require-tls 1.2`, is an input error.
- The unknown-policy error now lists the built-in policy names.

## v0.33.0 - 2026-11-14

### Added

- `--enum-groups` enumerates the TLS 1.3 key exchange groups the endpoint accepts, including the post-quantum hybrids `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, the pure ML-KEM groups, the pre-standard `X25519Kyber768Draft00`, P-256/384/521, X25519, X448 and the FFDHE groups (17 groups in the catalog). Each ClientHello offers the remaining groups with an empty `key_share`, which RFC 8446 section 4.2.8 answers with a HelloRetryRequest that names the group the server wants, so no key material is needed (ML-KEM does not have to be implemented) and a server with k groups costs k+1 connections. A group counts as supported when the server selects it; no handshake is completed with it, and the evidence is labeled ClientHello-only.
- The result is the new `key_exchange_groups` array of the TLS 1.3 result (`name`, `id`, `post_quantum`), in the order the server selected the groups, and `key_exchange_groups_incomplete` when the enumeration could not finish or contradicts the version handshake (the group the handshake negotiated must be in the list). The console prints `Accepted Key Exchange Groups` and the Markdown report has a section. Both are omitted without `--enum-groups`; the config file accepts `enum_groups`.
- `--require-pq` fails the run (exit 3, check `require-pq`) when TLS 1.3 accepts no post-quantum or hybrid group, when TLS 1.3 is not supported, or when the group evidence is incomplete and no post-quantum group was found. It implies `--enum-groups`; the config file and policy profiles accept `require_pq`.
- `--baseline` compares the groups too when the baseline lists them (and then enumerates them without `--enum-groups`): a post-quantum group that is no longer accepted, or group evidence that became incomplete, is a regression; groups that appear or a classical group that disappears are notes.
- `tlsprobe.EnumerateTLS13Groups`, `KeyExchangeGroups`, `KeyExchangeGroupIDs`, `LookupKeyExchangeGroup` and `IsPostQuantumGroup`.
- `--baseline FILE` compares the scan with a report recorded earlier with `--json` and fails the run (exit 3) on regressions. The baseline is an ordinary single-target or batch report, so nothing new has to be maintained; the config file accepts `baseline` too. Record it once (`tlsanalyzer --host example.com --force-ciphers --json > baseline.json`), then scan with `--baseline baseline.json` from CI or a scheduled job.
- What counts as a regression is limited to security getting worse: a legacy TLS version (1.0, 1.1) that is now supported, TLS 1.3 that is no longer supported, a cipher suite that is insecure, weak or unclassified and was not offered before, cipher evidence that became incomplete, a certificate that is no longer valid, that expires earlier than the baseline one or that has a shorter key. Each is reported as a policy failure with the new check name `baseline`, in the console, in `policy.failures` of the JSON report, and in the SARIF and JUnit reports.
- Everything else that changed is a policy `notes` entry prefixed `baseline:` and never changes the exit code: improvements (a suite removed, TLS 1.3 added, a legacy version gone), a renewed certificate, and comparisons that could not be made, such as a version that timed out on either side or that the baseline did not scan.
- When the baseline lists cipher suites, the run probes them even without `--force-ciphers`; otherwise every suite but the negotiated one would look removed.
- In batch mode (`--targets-file`) the baseline is a batch report and each target is compared with its own entry (matched by host, port and SNI). A target missing from the baseline is scanned and noted, not failed. In single-target mode a baseline that has no report for the scanned host and port is an input error (exit 1), as are an unreadable file, a file that is not a tlsanalyzer report and a different JSON schema major version.
- New `baseline` package and `output.NewJSONReport`, the structured form of the report that `output.BuildJSONReport` serializes.

## v0.32.0 - 2026-11-13

### Added

- TLS 1.0, 1.1 and 1.2 are now detected even when the endpoint shares no cipher suite with Go's `crypto/tls`. When the version handshake is refused or dropped, one raw ClientHello offering the whole legacy catalog asks the server whether it speaks that version. Before this change an endpoint limited to RC4, NULL, anonymous or DHE suites looked like it supported no TLS version: the run ended with exit 1, or, when another version answered `unsupported`, with a passing policy and exit 0. Such endpoints are now scanned, their cipher suites are enumerated and policy gates judge them.
- A version detected this way is labeled: new `version_evidence` JSON field with value `clienthello-serverhello` (omitted for full handshakes), `error_message` keeps the reason the full handshake failed, the certificate is `unavailable`, and the console prints `supported (raw probe, ClientHello-only)`. Because no certificate is retrieved, `--policy modern` and `--fail-on invalid-cert` fail on these versions. TLS 1.2 endpoints that require a client certificate are reported the same way instead of as `handshake_error`.
- `tlsprobe.SelectLegacyCipherSuite` sends one ClientHello offering several suites and returns the one the server selects.
- `scripts/badssl-cases.tsv`: `rc4`, `null`, `dh480`, `dh512` and `dh1024` now expect exit 3 instead of exit 1.
- Cipher probing for TLS 1.0, 1.1 and 1.2 now also finds the cipher suites that `crypto/tls` cannot or will not offer as a client: RC4, DES, EXPORT, NULL, anonymous, DHE, DSS, CAMELLIA, ARIA, SEED, CCM and the CBC-SHA256/SHA384 suites (124 suites in the catalog). Before this change `--force-ciphers`, `--policy modern` and `--fail-on weak-cipher` could only see 16 suites, so an endpoint that also accepted, for example, `TLS_RSA_WITH_RC4_128_SHA` or a DHE suite passed the weak-cipher gate. Endpoints that enable such suites now report them, and weak or insecure ones fail the gate.
- Suites found only by the raw probe are ClientHello-only evidence and are labeled as such: `cipher_discovery` stays `probed`, each suite gets a `cipher_probe_results` row with `clienthello-serverhello` evidence, `raw_probe_completed_full_handshake` is `false`, the console list marks them `(raw probe, ClientHello-only)` and a per-version warning counts them. Suites `crypto/tls` implements are still confirmed with a full handshake.
- Cipher probing opens far fewer connections. The catalog is enumerated with raw ClientHellos that offer many suites at once and remove the one the server selects, so an endpoint with k suites costs about k connections plus a few refusals instead of one connection per candidate suite. A typical endpoint is now probed with fewer connections than before this change, which keeps scans below the connection rate limits of endpoints and firewalls. Unanswered probes are repeated once, full-handshake probes included (they were previously read as "not supported").
- New `cipher_evidence_incomplete` JSON field, set when probes went unanswered and the cipher list may be missing suites. The console prints the corresponding warning, and the `weak-cipher` check fails with `cipher evidence is incomplete` instead of passing on the suites that happened to be found.
- `scripts/badssl-cases.tsv`: `ecc256` and `ecc384` now expect exit 3, because both endpoints accept `TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA`, which only the raw probe can see.
- `tlsprobe` exposes the TLS 1.0 to 1.2 probe as `EnumerateLegacyCipherSuites`, `ProbeLegacyCipherSuite`, `ProbeLegacyCipherSuites`, `LegacyCipherSuites` and `LegacyCipherSuitesForVersion`, plus the `server_version_mismatch` error code. `CipherSuiteName` resolves IANA names for suites `crypto/tls` does not know.
- Cipher suites without an explicit classification entry are classified from their IANA name (key exchange, cipher, mode), so every suite the scanner can detect has a severity. Names the rules do not fully recognise remain `unknown` and still fail the weak-cipher check as unclassified.
- `--version`, the JSON report (`go_version`, single-target and batch) and the SPDX SBOM now record the Go toolchain the binary was built with. Certificate verdicts depend on that toolchain's `crypto/x509`.
- Policy results carry an informational `notes` entry when a TLS version covered by `--forbid-tls` or `legacy-tls` could not be determined (timeout or network error), so a flaky probe no longer looks like a verified absence. Notes never change the exit code.

### Changed

- `release.yml` now defaults to read-only permissions; `contents: write`, `id-token` and `attestations` are granted only to the release job and `packages: write` only to the container image job.
- Explicit `--forbid-tls`, `--require-tls` and `--fail-on legacy-tls` gates that refer to versions below `--min-version` now extend the scan for that run, so they are evaluated instead of silently passing. `--policy modern` keeps `--min-version` authoritative and reports an informational `notes` entry in the policy result.
- Built with Go 1.27.3 (crypto/x509 security fix). CI, release workflow, Dockerfile and README now reference Go 1.27.3.
- Updated documentation examples and packaged version metadata to `v0.32.0`.

### Fixed

- The raw TLS 1.3 probe now repeats `ClientHello.random` and uses record version `0x0303` after a HelloRetryRequest (RFC 8446 sections 4.1.2 and 5.1). Servers that only accept a non-X25519 group no longer abort the retry, so TLS 1.3 cipher support is reported for them.
- The TLS 1.3 probe advertises ECDSA (P-256, P-384, P-521), Ed25519 and RSA signature schemes, so endpoints with those certificate types are no longer reported as lacking TLS 1.3.
- The TLS 1.3 probe no longer sends an SNI extension for IP literals (RFC 6066 section 3).
- The TLS 1.3 probe honours context cancellation instead of waiting for the full timeout.
- The TLS 1.0 to 1.2 version handshake offers every known suite ordered by preference, so endpoints that only offer static RSA key exchange or 3DES are no longer reported as unsupported.
- The negotiated cipher suite is kept in the cipher list when the raw probe misses it, and a warning is emitted.
- Cipher suites that `crypto/tls` names `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256` and `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` were probed under a name without `_SHA256`, so a TLS 1.2 endpoint offering them listed the same suite twice (the negotiated name and the probed name). The probed list now uses the IANA and `crypto/tls` spelling everywhere; the names without `_SHA256` still classify. The suite names in the cipher list change accordingly.

## v0.31.3 - 2026-07-30

### Added

- Added `scripts/validate-badssl.sh` and `scripts/badssl-cases.tsv`, a 30-case exit-code regression matrix against badssl.com covering certificate validation failures, key types and sizes, protocol version gates, SAN parsing limits and weak-cipher error handling.
- Added exit-code contract checks to `scripts/validate-real-world.sh`, covering the policy exit-code risk previously listed as an uncovered concern in `docs/validation-matrix.md`.
- Documented the badssl exit-code matrix in `docs/validation-matrix.md`, including the RSA-endpoint policy behaviour and the absence of revocation checking.

### Fixed

- `scripts/validate-real-world.sh` no longer aborts silently under `set -e` when a scan exits non-zero. The exit status is captured and asserted, and the captured output is printed on mismatch.
- Both validation scripts now build the binary with `go build` instead of invoking `go run .`, which collapsed every non-zero exit code to `1` and made assertions on documented exit codes impossible.
- Tightened the expired-certificate assertion to match the full `certificate_validation_status` field instead of a bare `"invalid"` substring.
- Removed the macOS-specific `/private/tmp` default for `GOCACHE` in `scripts/validate-real-world.sh`.

### Changed

- Updated documentation examples and packaged version metadata to `v0.31.3`.

## v0.31.2 - 2026-07-13

### Changed

- Removed CodeQL-flagged cipher suite constants from the active TLS 1.0-1.2 probe set while retaining their negotiated-evidence classification for reports and policy checks.
- Updated documentation examples and packaged version metadata to `v0.31.2`.

## v0.31.1 - 2026-07-13

### Changed

- Stopped actively probing TLS cipher suites that Go and CodeQL treat as insecure client configurations while keeping their negotiated-evidence classification for reports and policy checks.
- Removed the TLS 1.3 observed fallback probe after raw probing fails, avoiding an extra certificate-verification-bypassing handshake path.
- Updated documentation examples and packaged version metadata to `v0.31.1`.

## v0.31.0 - 2026-07-13

### Added

- Added single-target CLI validation that reports all detected input errors in one run while preserving existing error wording and exit codes.
- Added a regression test covering multiple simultaneous input validation errors.
- Added gosec `G402` annotations for intentional TLS scanner handshakes that disable built-in certificate verification while validating peer certificates separately.

### Changed

- Moved project status to the `v0.31.x` input-validation and scanner-suppression hardening line.
- Documented why the analyzer default minimum TLS version remains TLS 1.0 for scanner visibility while policy gates can fail on legacy protocol support.

## v0.30.0 - 2026-05-31

### Added

- Added GitHub issue templates for bug reports, endpoint compatibility reports and feature requests.
- Added feedback guidance for real-world endpoint behavior, automation integration and release verification reports.
- Added `tlsprobe` API maturation helpers: `EvidenceLevel`, `CompletedHandshake`, `ErrorCode`, `CipherSuiteName`, `Summary` and `Summarize`.
- Added `Options.DialContext` so embedded callers can provide custom connection behavior for tests, proxies and instrumentation.

### Changed

- Moved project status to the `v0.30.x` tlsprobe API maturation line.
- Expanded `tlsprobe` package documentation to identify stable integration points beyond unstructured error text.

## v0.29.0 - 2026-05-31

### Added

- Added package documentation for `output`, `policy` and `scan` to improve Go package discoverability before beta.
- Added a P29 beta-readiness audit covering CLI flags, exit codes, JSON schema, policy behavior, public Go packages, release assets and validation.

### Changed

- Moved project status to the `v0.29.x` beta-readiness review line.
- Clarified that JSON `policy` output is emitted for any enabled policy gate, not only `--policy` and `--fail-on`.
- Documented the JSON policy failure object fields and automation guidance.
- Added the missing `--timeout` option to the man page.
- Tightened the real-world validation script to assert the exact expected scanner version.

## v0.28.0 - 2026-05-24

### Added

- Added a dedicated compatibility policy for preview-stable CLI exit codes, JSON schema v1 behavior, policy semantics and TLS 1.3 evidence labels.
- Added explicit CLI exit code constants in code to keep the documented automation contract visible to maintainers.

### Changed

- Moved the project status to the `v0.28.x` preview stabilization line.
- Linked the compatibility policy from the README, user manual and GitHub Pages documentation home.

### Tests

- Added focused exit-code contract tests for flag parsing and policy-failure behavior.

## v0.27.0 - 2026-05-22

### Added

- Added curated output examples for console, JSON, Markdown and CI report formats.
- Added a real-world validation matrix for manual release confidence checks.
- Added `scripts/validate-real-world.sh` to exercise live TLS 1.3, raw-probe, JSON, Markdown, policy and invalid-certificate scenarios without external JSON tools.

### Changed

- Linked the new output examples and validation matrix from the README, user manual and GitHub Pages documentation.
- Moved the preview maintenance line forward to `v0.27.x` after P27 hardening and validation work.

### Tests

- Added config parser hardening tests for nested unknown fields and multiple JSON objects.

## v0.26.0 - 2026-05-22

### Changed

- Clarified verbose console output so the negotiated cipher suite is labeled as selected in the current handshake.
- Removed duplicate negotiated cipher lists from verbose console output.
- Added evidence-specific labels for probed, observed and raw-probed cipher lists.
- Moved the preview maintenance line forward to `v0.26.x` after P26 console output polish.

### Tests

- Added focused tests for negotiated cipher wording and evidence-specific cipher list labels.

## v0.25.2 - 2026-05-20

### Changed

- Expanded the GitHub Pages documentation home into a richer project portal with quick-start commands, documentation cards, release artifact notes and TLS 1.3 evidence guidance.
- Added lightweight custom styling for the published documentation site.

## v0.25.1 - 2026-05-19

### Changed

- Switched GitHub Pages publishing from legacy branch-based builds to an explicit Pages workflow using current Pages actions and Node 24 opt-in.
- Updated the release-alignment workflow to use `actions/checkout@v6`.

## v0.25.0 - 2026-05-19

### Added

- Added configurable TLS 1.3 raw probe key share groups with X25519, P-256, P-384 and P-521 support.
- Added raw probe metadata for selected key share group, HelloRetryRequest retry evidence, raw alert codes and per-cipher evidence level.
- Added JSON and Markdown output fields that expose stronger TLS 1.3 raw probe evidence without claiming full-handshake completion.

### Changed

- Hardened TLS 1.3 raw probe parsing so fragmented handshake records can be reassembled before classification.
- Clarified raw-probe console and Markdown summaries as ClientHello-only ServerHello evidence.
- Moved the preview maintenance line forward to `v0.25.x` after compatibility-preserving TLS 1.3 hardening.

### Tests

- Added offline raw-probe fixtures for fragmented handshakes, configured key share groups, selected group metadata and unsupported group validation.

## v0.24.2 - 2026-05-19

### Changed

- Reviewed and tightened README and documentation wording for the `v0.24.x` maintenance phase.
- Added a GitHub Pages documentation home under `docs/`.
- Updated documentation examples to reference `v0.24.2`.

## v0.24.1 - 2026-05-19

### Changed

- Documented the `v0.24.x` maintenance focus: bug fixes, documentation updates and compatibility-preserving hardening only while beta/v1 planning is deferred.

## v0.24.0 - 2026-05-19

### Added

- Promoted the raw TLS 1.3 probe to the public preview `tlsprobe` Go package.
- Added `tlsprobe.ConfigError` for typed probe option validation failures.
- Added dedicated `tlsprobe` package documentation with status semantics, limits and usage guidance.
- Added offline Go documentation examples for `tlsprobe`.

### Changed

- Updated the scanner to consume the public `tlsprobe` package instead of the previous internal package.
- Documented that `tlsprobe` remains ClientHello-only preview API while the module is under `v0.x`.
- Marked P22 complete and refreshed the P24 audit decisions.

### Tests

- Added raw-probe fixtures for rejected ServerHello, closed connections, timeout classification, incomplete handshakes, unexpected record types, malformed HelloRetryRequest data and malformed alerts.

## v0.23.1 - 2026-05-19

### Fixed

- Made release creation idempotent when GitHub starts duplicate tag-release runs for the same version.

## v0.23.0 - 2026-05-19

### Added

- Added a P24 readiness audit for beta/v1 planning and future raw-probe-library extraction.
- Linked the readiness audit from the README documentation section.

### Changed

- Tightened raw TLS 1.3 probe option validation for malformed `host:port` addresses, invalid TCP ports, address whitespace and negative timeouts.
- Marked P24 complete in the backlog with the remaining P22 library extraction blockers documented.

### Tests

- Added raw-probe validation tests for malformed addresses and pre-dial configuration errors.

## v0.22.0 - 2026-05-18

### Added

- Added `analyzer.DefaultOptions` and documented analyzer defaults for library callers.
- Added `analyzer.HookError` with unwrap support so callers can distinguish hook failures from operational scan evidence.
- Added analyzer package examples for Go documentation.
- Documented package usage in the README and user manual.

### Tests

- Added coverage for analyzer defaults and hook error wrapping.

## v0.21.0 - 2026-05-18

### Changed

- Extracted scan orchestration and policy evaluation into the new `analyzer` package as the first public core boundary toward a future library API.
- Centralized scan execution and transient-status predicates in the `scan` package to avoid duplicated status logic across CLI and reports.
- Split JSON report generation into a dedicated output file while preserving the existing report API and JSON schema.
- Hardened SARIF target URIs with URL path escaping and refreshed SARIF comments to include scan execution findings.

### Tests

- Added analyzer and scan status predicate coverage, then reran the full test suite and vet checks.

## v0.20.1 - 2026-05-18

### Fixed

- Return exit code `1` when a target cannot be scanned because all attempted TLS versions end in scan execution errors.
- Reject unknown fields in batch target files so typos such as `server_name` do not silently drop SNI settings.
- Limit batch concurrency to a documented maximum of 64 workers.
- Include scan execution errors such as `network_error`, `timeout` and `handshake_error` in SARIF output.
- Document the batch JSON shape alongside the single-target JSON contract.

### Tests

- Added coverage for unreachable single-target and batch runs, strict batch target parsing, excessive concurrency rejection and SARIF scan-error output.

## v0.20.0 - 2026-05-18

### Added

- Added `--targets-file` for dependency-free JSON batch scans.
- Added `--concurrency`, `--retries` and `--retry-backoff` to control batch parallelism and transient network retries.
- Added aggregate batch JSON output with embedded per-target scan reports.
- Added batch SARIF and JUnit XML report generation for CI/security workflows.

### Changed

- Documented batch target files, retry behavior and batch report limitations in the README, user manual and man page.
- Marked operational hardening work complete in the backlog.

### Tests

- Added tests for batch JSON output, target-file normalization, default batch SNI, config-driven batch settings and retryable scan detection.

## v0.19.0 - 2026-05-18

### Added

- Added `--sarif` to write SARIF v2.1.0 policy finding reports for security dashboards.
- Added `--junit` to write JUnit XML scan and policy reports for CI systems.
- Added JSON config support for SARIF and JUnit report paths.

### Changed

- Marked report-format work complete for SARIF and JUnit XML while deferring self-contained HTML reports.
- Updated README, user manual and man page examples for CI report output.

### Tests

- Added tests for SARIF report generation, empty SARIF output, JUnit scan errors and policy failures, and CLI report flags.

## v0.18.0 - 2026-05-18

### Added

- Added `--config` for dependency-free JSON configuration files.
- Added `--target` for selecting reusable targets from a JSON config file.
- Added `--profile` for selecting reusable policy profiles from a JSON config file.

### Changed

- Refactored scan orchestration into a small runner layer so CLI parsing and scan execution are easier to test independently.
- Updated container documentation examples to the current release tag.

### Tests

- Added coverage for JSON config loading, CLI override behavior and runner execution against a local TLS server.

## v0.17.0 - 2026-05-18

### Added

- Added package-level documentation and examples for the internal TLS 1.3 raw probe package.
- Added explicit TLS probe option validation and a reusable supported TLS 1.3 cipher suite list.

### Changed

- Kept the raw TLS 1.3 probe internal while tightening its small exported API for future extraction.
- Updated the scanner integration to use the probe package's supported cipher list directly.

## v0.16.0 - 2026-05-18

### Added

- Added a minimal runtime container image build for `linux/amd64` and `linux/arm64`.
- Added GitHub Container Registry publishing on release tags with version, semver and `latest` tags.
- Added container SBOM and provenance attestations through the release workflow.
- Documented container usage and installation channel evaluation.

## v0.15.1 - 2026-05-18

### Fixed

- Updated the release attestation action to a Node 24-compatible version to remove GitHub Actions deprecation warnings.

## v0.15.0 - 2026-05-18

### Added

- Added configurable policy gates for required and forbidden TLS versions, required and forbidden ALPN protocols, minimum certificate public key size and minimum certificate validity days.
- Documented the expanded policy controls in the README, user manual and man page.

## v0.14.1 - 2026-05-18

### Changed

- Refined README badges to highlight verifiable releases, Linux packages, SBOMs and checksums.

## v0.14.0 - 2026-05-18

### Added

- Added `--version` for quick version checks.
- Added `--compact` for concise human-readable console output.
- Documented exit codes more explicitly in README, user manual and man page.
- Added future roadmap items for policy depth, installation channels, raw probe extraction, additional report formats and config profiles.

## v0.13.0 - 2026-05-18

### Added

- Added SHA256 checksums for release assets.
- Added Linux `.deb` and `.rpm` packages for `amd64` and `arm64`.
- Added a `tlsanalyzer(1)` man page to Linux packages.
- Added an SPDX SBOM release asset.
- Added GitHub artifact attestations for release assets.

## v0.12.0 - 2026-05-17

### Added

- Added negotiated key exchange group evidence to console, Markdown and JSON output.
- Added ALPN negotiation evidence to console, Markdown and JSON output.
- Added certificate public key and signature algorithm metadata to console, Markdown and JSON output.

## v0.11.0 - 2026-05-17

### Added

- Added Markdown tables for per-cipher raw probe results.
- Added a concise console summary for TLS 1.3 raw probe support counts.
- Added optional JSON `raw_probe_completed_full_handshake` metadata for raw-probed results.

### Changed

- Documented raw probe evidence more clearly as ClientHello-only and not a full TLS handshake.

## v0.10.2 - 2026-05-17

### Changed

- Clarified supported TLS version summaries to show supported and tested counts.

## v0.10.1 - 2026-05-17

### Changed

- Made the TLS 1.3 raw probe retry `HelloRetryRequest` with the requested key share when supported.
- Stabilized raw probe network error messages.
- Reduced expected local TLS probe noise in tests.

### Tests

- Added fixture-style tests for `ServerHello`, `HelloRetryRequest` and TLS alert parsing.

## v0.10.0 - 2026-05-17

### Added

- Added an internal TLS 1.3 raw ClientHello probe for per-cipher support checks.
- Added JSON `cipher_probe_results` details for raw probe statuses.

### Changed

- Bumped the JSON schema version to `1.1` for the new TLS 1.3 raw probe evidence value.
- TLS 1.3 cipher probing now reports `raw-probed` evidence when ServerHello confirms support.
- TLS 1.3 probing falls back to observed handshakes when raw probing is inconclusive.

## v0.9.3 - 2026-05-17

### Changed

- Made cipher severity and Markdown cipher labels account for the negotiated TLS version.
- Added protocol findings to console and Markdown summaries.
- Improved console spacing before supported TLS version results.

## v0.9.2 - 2026-05-17

### Added

- Added a pixel art project logo to the README.

## v0.9.1 - 2026-05-17

### Added

- Added backlog items for a future internal TLS 1.3 raw probe library.

## v0.9.0 - 2026-05-17

### Changed

- Updated project status from experimental to preview.
- Documented stability guarantees for JSON output, TLS 1.3 cipher evidence, policy behavior and runtime dependencies.
- Cleaned up low-value source and workflow comments.
- Added focused source comments for TLS 1.3 cipher observation and cipher severity policy semantics.

## v0.8.13 - 2026-05-17

### Added

- Added `server_name` to JSON output when `--sni` is used.
- Added SNI details to Markdown reports when `--sni` is used.
- Added JSON schema v1 documentation.
- Added a local TLS test that verifies SNI is sent during the handshake.

### Changed

- Made weak-cipher policy checks fail on unclassified cipher suites.
- Made scan summaries report unknown cipher evidence explicitly.

## v0.8.12 - 2026-05-17

### Added

- Added `--sni` to scan an address while using a separate TLS Server Name Indication and certificate validation name.
- Added typed cipher severity metadata for policy decisions.

### Changed

- Made policy certificate checks fail when certificate validation is skipped or unavailable.
- Made cipher summaries state the evidence mode used for the finding.
- Made Markdown and JSON certificate expiry days relative to the report generation timestamp.

## v0.8.11 - 2026-05-17

### Added

- Added a stable JSON golden test for the machine-readable report contract.
- Added a human-readable scan summary to console output.
- Added a release alignment check script and scheduled GitHub Actions workflow.

## v0.8.10 - 2026-05-17

### Changed

- Changed default scans to report only the negotiated cipher suite unless cipher probing is requested.
- Made `--force-ciphers` the explicit switch for full TLS 1.0, 1.1 and 1.2 cipher probing and TLS 1.3 cipher observation.
- Made weak-cipher policy checks automatically enable cipher probing to avoid false policy passes.
- Documented policy exit behavior and cipher probing semantics.

## v0.8.9 - 2026-05-17

### Added

- Added JSON schema version `1.0` to machine-readable output.
- Added scan metadata for duration, handshake attempts, cipher discovery mode, negotiated cipher and warnings.
- Added `--policy modern` and `--fail-on` policy failure controls for CI workflows.

### Changed

- Improved Markdown reports with a summary, TLS version table, cipher tables and policy failure details.
- Documented JSON schema expectations, cipher discovery semantics and policy mode.

### Tests

- Added policy tests and expanded JSON, Markdown and scan metadata coverage.

## v0.8.8 - 2026-05-17

### Changed

- Updated the sample Markdown report in `docs/example-report.md`.

## v0.8.7 - 2026-05-16

### Changed

- Refactored the CLI entrypoint into a testable `run(args, stdout, stderr) int` flow.
- Replaced process-global CLI flags with isolated per-run flag parsing.
- Routed human-readable CLI output through injected writers.

### Tests

- Added CLI tests for exit codes, usage output, flag combination validation and independent flag parsing.

## v0.8.6 - 2026-05-16

### Changed

- Changed the project license from GPLv3 to MIT.
- Documented the project as experimental in the README.
- Made Markdown report write failures exit with a non-zero status.
- Made `--json --cert` require `--output` and save PEM chains without corrupting JSON stdout.
- Added a distinct `handshake_error` scan status for non-protocol TLS handshake failures.
- Updated the Go toolchain target from 1.23.4 to 1.26.3.
- Refined the README as a concise project overview.
- Added CI, release, version, dependency and platform badges to the README.
- Moved detailed usage documentation into `docs/user-manual.md`.

## v0.8.5 - 2026-05-16

### Added

- Added a CI workflow for tests, race tests and `go vet`.
- Added a sample Markdown report under `docs/`.

### Changed

- Release notes are now extracted from `CHANGELOG.md` instead of being duplicated in the release workflow.
- Documented the release checklist in the README.

## v0.8.4 - 2026-05-16

### Added

- Added `--json` for machine-readable scan output.
- Added `--no-clear` for CI, logs and copy/paste workflows.

### Changed

- Markdown reports now include generation timestamp and scanner version.
- Markdown reports now group unique certificates by TLS version instead of only reporting the first certificate.

## v0.8.3 - 2026-05-16

### Changed

- Introduced `scan.Options` and structured scan result statuses.
- Moved user-facing scan progress messages out of the `scan` package.
- Changed certificate output helpers to return errors instead of exiting the process.

### Tests

- Added local TLS integration tests for TLS 1.2, TLS 1.3, invalid certificates, unsupported protocols and timeouts.

## v0.8.2 - 2026-05-16

### Changed

- Report certificate validation status separately from TLS protocol support.
- Report TLS 1.3 cipher suites as observed cipher suites.
- Validate host, port and timeout inputs before scanning.

### Added

- Added `--skip-verify` for intentionally skipping certificate validation.

### Tests

- Added tests for CLI input validation and certificate validation status reporting.

## v0.8.1 - 2026-05-16

### Changed

- Aligned the Go module path with `github.com/olelbis/tlsanalyzer`.
- Reused the normalized host value throughout scan and report generation.
- Made cipher suite output deterministic.
- Added timeouts to TLS 1.3 cipher probing.
- Documented the TLS 1.3 cipher probing limitation from Go's TLS API.

### Fixed

- Corrected certificate expiration day calculation.
- Avoided reporting every TLS 1.3 cipher suite as supported when Go cannot force them individually.
- Added explicit release workflow permissions for publishing GitHub releases.

### Tests

- Added unit tests for TLS version parsing, TLS version filtering, cipher compatibility, Markdown report generation and certificate expiry calculation.

## v0.8.0 - 2025-07-21

- Code modularity refactor.

## v0.7.0 - 2025-07-20

- Code cleanup.

## v0.6.9 - 2025-07-18

- Added full build shell script.

## v0.6.2 - 2025-07-17

- Bugfix release.

## v0.6.1 - 2025-07-16

- Extended force-cipher behavior to TLS 1.3 scan attempts.

## v0.6.0 - 2025-07-16

- Added force-cipher negotiation.

## v0.5.2 - 2025-07-16

- Scan fixes.

## v0.5.1 - 2025-07-13

- GitHub Actions test release.

## v0.5.0 - 2025-07-13

- Renamed the project to `tlsanalyzer`.

## v0.4.0

- Added Markdown report export.

## v0.3.0

- Added goroutines to improve scanning performance.

## v0.2.0

- Added terminal screen cleanup.

## v0.1.0

- First release.
