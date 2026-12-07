# JSON Schema v1

This document describes the `schema_version: "1.1"` JSON output contract.

`tlsanalyzer --json` writes one JSON object to stdout. PEM certificate chains are never mixed into JSON stdout; `--json --cert` requires `--output`.

Single-target scans and batch scans share the same schema version but use different top-level shapes. Batch target entries embed the single-target object in their `report` field.

## Single-Target Top-Level Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `host` | string | yes | TCP host or IP address scanned. |
| `port` | string | yes | TCP port scanned. |
| `server_name` | string | no | TLS SNI and certificate validation name when `--sni` is used. |
| `starttls` | string | no | `smtp`, `imap`, `pop3`, `ftp`, `postgres`, `xmpp`, `xmpp-server` or `ldap` when the scan upgraded every connection with `--starttls`. Omitted for a plain TLS port, and in reports written before v0.38.0. |
| `schema_version` | string | yes | JSON schema version. Current value is `1.1`. |
| `go_version` | string | no | Go toolchain version the scanner binary was built with, for example `go1.27.3`. Certificate verdicts depend on that toolchain's `crypto/x509`. |
| `scanner_version` | string | yes | Scanner version embedded at build time. |
| `generated_at` | string | yes | UTC RFC3339 timestamp for report generation. |
| `policy` | object | no | Policy result when any policy gate is enabled, including `--policy`, `--fail-on`, `--require-*`, `--forbid-*`, `--min-cert-key-bits`, `--min-cert-days`, `--require-pq`, `--require-pq-preferred` or `--baseline`. |
| `results` | array | yes | Per-TLS-version scan results. |

## Batch Top-Level Object

`tlsanalyzer --targets-file targets.json --json` writes a batch object:

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `schema_version` | string | yes | JSON schema version. Current value is `1.1`. |
| `scanner_version` | string | yes | Scanner version embedded at build time. |
| `go_version` | string | no | Go toolchain version the scanner binary was built with. |
| `generated_at` | string | yes | UTC RFC3339 timestamp for report generation. |
| `batch` | object | yes | Batch run metadata. |
| `summary` | object | no | Fleet summary of the run. See [Batch Summary Object](#batch-summary-object). |
| `targets` | array | yes | Per-target batch results. |

## Batch Metadata Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `target_count` | number | yes | Number of targets loaded from the target file. |
| `concurrency` | number | yes | Maximum concurrent target workers used by the run. |
| `retries` | number | yes | Retry count configured for transient network failures. |
| `retry_backoff` | string | yes | Linear retry backoff duration, for example `1s`. |

## Batch Summary Object

`summary` describes the run as a whole. Every figure comes from the per-target reports of the same run, and a target that could not be scanned only counts under `failed`.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `targets` | number | yes | Targets in the run. |
| `scanned` | number | yes | Targets with at least one supported TLS version. |
| `failed` | number | yes | Targets that could not be scanned or accept no TLS version. |
| `failed_targets` | array of string | no | Their `host:port` labels, with `sni=` when an SNI was set. |
| `policy` | object | no | Only when a policy ran: `evaluated`, `passed`, `failed`, and `failures_by_check`, an array of `{name, targets}` counting the targets with at least one failure of that check, most common first. |
| `tls_versions` | array | yes | `{name, targets}` for `TLS 1.0` to `TLS 1.3`: the number of targets that accept each version. |
| `legacy_tls_targets` | array of string | no | Targets that accept TLS 1.0 or 1.1. |
| `no_tls13_targets` | array of string | no | Scanned targets that do not accept TLS 1.3. |
| `post_quantum` | object | yes | `checked`: targets whose TLS 1.3 key exchange groups were enumerated (`--enum-groups`); `accepting`: those that accept a post-quantum group; `missing_targets`: those that do not. A target that was not enumerated is in none of them. |
| `certificates` | object | yes | `invalid_targets`, `expired_targets`, `expiring_soon` (`{target, days_until_expiry}`, within 30 days, soonest first) and `earliest_expiry`, the unexpired certificate that expires first (an expired one is listed in `expired_targets`), from the leaf certificate of the first supported version. |

## Batch Target Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `host` | string | yes | TCP host or IP address scanned. |
| `port` | string | yes | TCP port scanned. |
| `server_name` | string | no | TLS SNI and certificate validation name when set. |
| `starttls` | string | no | STARTTLS protocol of the target's report, as in the single-target report. |
| `attempts` | number | yes | Full target scan attempts, including retries. |
| `exit_code` | number | yes | Per-target exit evidence: `0`, `1` or `3`. |
| `error` | string | no | Target-level setup or execution error when available. |
| `report` | object | yes | Embedded single-target JSON report for this target. |

## Result Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `version` | string | yes | TLS version label, for example `TLS 1.2`. |
| `version_id` | number | yes | Go TLS version ID. |
| `supported` | boolean | yes | Whether the TLS handshake succeeded. |
| `status` | string | yes | `supported`, `unsupported`, `timeout`, `handshake_error` or `network_error`. |
| `error_message` | string | no | Original scan error when the handshake did not succeed. |
| `duration_millis` | number | yes | Scan duration for the TLS version. |
| `handshake_attempts` | number | yes | Handshake attempts used for this result. |
| `key_exchange_group` | string | no | Negotiated key exchange group, for example `X25519`; omitted when unavailable or when legacy RSA key exchange does not expose a group. |
| `key_exchange_groups` | array | no | TLS 1.3 key exchange groups the endpoint accepts, in the order it selected them. Only present with `--enum-groups` (or `--require-pq`, or a baseline that lists groups) on a supported TLS 1.3 result. Also present on a supported TLS 1.2 result, where it lists the ECDHE curves the server uses. Each item is `{"name", "id", "post_quantum", "evidence"}`, plus `bits` and `weak` for TLS 1.2 curves: `id` is the IANA named group number and `post_quantum` is `true` for groups that include ML-KEM or Kyber. A TLS 1.3 group is listed when the server selected it in a HelloRetryRequest; a group with `handshake-failed` evidence is listed but does not count as post-quantum support for `--require-pq`. `evidence` is `hello-retry-request`, `handshake` (`X25519MLKEM768` confirmed by a complete handshake offering only that group), `handshake-failed` (selected, but the handshake failed) or, for a TLS 1.2 curve, `server-key-exchange` (announced in the ServerKeyExchange). `bits` is the curve size and `weak` is `true` for curves under 224 bits. |
| `key_exchange_group_preference` | string | no | Whether the server picks a post-quantum group whatever order the client lists the groups in: `post-quantum`, `classical`, `client-order` (follows the client) or `inconclusive`. Omitted when no post-quantum group was found. |
| `key_exchange_groups_incomplete` | boolean | no | `true` when the enumeration could not classify every group or did not find the group the version handshake negotiated, so `key_exchange_groups` may be missing groups. Omitted when the evidence is complete. |
| `dh_parameters` | object | no | Diffie-Hellman prime a TLS 1.0, 1.1 or 1.2 server announces for its DHE cipher suites. Only present with `--enum-groups` (or `--fail-on weak-dh`, or a baseline that lists it) on a supported result of a server that offers a DHE suite. `{"bits", "weak", "group", "prime_sha256", "cipher_suite", "evidence"}`: `bits` is the size of the prime p, `weak` is `true` under 2048 bits, `group` names the well-known group the prime is (RFC 7919 `ffdhe*`, RFC 3526 MODP, RFC 2409 Oakley) and is omitted for any other prime, `prime_sha256` is the hex SHA-256 of the prime so primes can be compared between servers, `signature_scheme` (TLS 1.2 only) is the scheme the server signed the exchange with, `cipher_suite` is the DHE suite the server selected and `evidence` is `server-key-exchange`. |
| `dh_parameters_incomplete` | boolean | no | `true` when the Diffie-Hellman probe went unanswered or got an unusable answer, so a result without `dh_parameters` may still offer DHE suites. Omitted when the evidence is complete. |
| `key_exchange_signatures` | array of string | no | TLS 1.2 only, with `--enum-groups`: the signature schemes the server used to sign its ECDHE and DHE ServerKeyExchanges, once each, for example `rsa_pss_rsae_sha256`. Omitted when no signed key exchange was read. |
| `alpn_protocol` | string | no | Negotiated ALPN application protocol, for example `h2` or `http/1.1`. |
| `version_evidence` | string | no | Omitted when the version was established by a full TLS handshake. `clienthello-serverhello` when the full handshake failed and the version was detected from the ServerHello answering a raw ClientHello; `certificate` is then absent, `certificate_validation_status` is `unavailable` and `error_message` holds the reason the full handshake failed. |
| `cipher_discovery` | string | yes | `negotiated`, `probed`, `raw-probed` or `observed`. |
| `negotiated_cipher_suite` | string | no | Cipher suite selected by the first successful handshake. |
| `cipher_suites` | array | no | Cipher suites discovered by the selected discovery mode. |
| `cipher_suites_observed` | boolean | yes | `true` when TLS 1.3 suites are observed rather than forced. |
| `cipher_probe_duration_millis` | number | no | Extra duration used for cipher probing or observation. |
| `cipher_probe_results` | array | no | Per-cipher raw probe statuses when available. For `raw-probed` and `observed` (TLS 1.3) every probed suite has a row. For `probed` (TLS 1.0 to 1.2) rows exist only for suites confirmed by a ClientHello-only raw probe; refused suites have no row. |
| `cipher_evidence_incomplete` | boolean | no | `true` when cipher probes went unanswered, so `cipher_suites` may be missing supported suites. Omitted when the evidence is complete. The `weak-cipher` policy check fails on such a result. |
| `raw_probe_completed_full_handshake` | boolean | no | `false` when `cipher_discovery` is `raw-probed`, when `version_evidence` is `clienthello-serverhello`, or when `cipher_discovery` is `probed` and at least one suite in `cipher_suites` is backed only by a raw probe row; raw probes stop after ServerHello, alert or another probe outcome. |
| `warnings` | array | no | Semantics warnings, such as TLS 1.3 observation limitations. |
| `certificate` | object | no | Leaf certificate details when available. |
| `certificate_validation_status` | string | no | `valid`, `invalid`, `skipped` or `unavailable`. |
| `certificate_validation_message` | string | no | Human-readable certificate validation detail. |

## Cipher Probe Result Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `cipher_suite` | string | yes | Cipher suite attempted by the raw probe. |
| `status` | string | yes | `supported`, `rejected`, `hello-retry-request`, `alert`, `timeout`, `closed` or `inconclusive`. |
| `evidence` | string | no | ClientHello-only evidence level, such as `clienthello-serverhello`, `clienthello-hrr-serverhello`, `clienthello-alert`, `clienthello-timeout`, `clienthello-closed` or `clienthello-inconclusive`. |
| `alert` | string | no | TLS alert level and description when the server returned an alert. |
| `alert_level` | number | no | Raw TLS alert level code when an alert is available. |
| `alert_description` | number | no | Raw TLS alert description code when an alert is available. |
| `selected_group` | string | no | Key share group selected by ServerHello or HelloRetryRequest when available. |
| `hello_retry_request` | boolean | no | Whether the server sent HelloRetryRequest. |
| `hello_retry_request_retried` | boolean | no | Whether the probe retried after HelloRetryRequest. |
| `error` | string | no | Probe error detail when the status is not supported. |

## Certificate Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `subject_common_name` | string | yes | Leaf certificate subject common name. |
| `issuer_common_name` | string | yes | Leaf certificate issuer common name. |
| `valid_from` | string | yes | RFC3339 certificate start time. |
| `valid_to` | string | yes | RFC3339 certificate expiration time. |
| `days_until_expiry` | number | yes | Days from `generated_at` to `valid_to`. |
| `public_key_algorithm` | string | no | Leaf certificate public key algorithm, for example `RSA`, `ECDSA` or `Ed25519`. |
| `public_key_bits` | number | no | Leaf certificate public key size in bits when available. |
| `public_key_curve` | string | no | Leaf certificate public key curve for elliptic-curve keys, for example `P-256`. |
| `signature_algorithm` | string | no | Leaf certificate signature algorithm, for example `SHA256-RSA` or `ECDSA-SHA256`. |
| `dns_names` | array | no | DNS SAN names from the certificate. |

## Policy Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `enabled` | boolean | yes | Whether policy evaluation was enabled. |
| `name` | string | no | Built-in policy name: `modern`, `mozilla-modern`, `mozilla-intermediate`, `nist-sp800-52r2`, `anssi-tls` or `bsi-tr-02102-2`. Empty custom policies omit this field. |
| `passed` | boolean | yes | Whether all enabled checks passed. |
| `failures` | array | no | Policy failure details. |
| `notes` | array of strings | no | Informational notes that never change `passed`, for example when `legacy-tls` was evaluated only on the TLS versions selected by `--min-version`. |

## Policy Failure Object

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `check` | string | yes | Policy check identifier, for example `legacy-tls`, `weak-cipher`, `invalid-cert`, `expired-cert`, `weak-curve`, `weak-dh`, `weak-kx-signature`, `required-tls`, `forbidden-tls`, `required-alpn`, `forbidden-alpn`, `min-cert-key-bits`, `min-cert-days`, `cert-key`, `cert-lifespan`, `cert-signature`, `cipher-allowlist`, `group-allowlist` (these five only with the Mozilla, NIST, ANSSI and BSI presets; see [Policy presets](policy-presets.md) for which preset uses which), `require-pq`, `require-pq-preferred` or `baseline` (a regression found by `--baseline`). |
| `version` | string | no | TLS version associated with the failure when applicable. |
| `message` | string | yes | Human-readable failure detail. Message wording is useful for humans, but automation should prefer `check` and `version`. |

## Compare Report Object

`tlsanalyzer compare --json baseline.json current.json` writes a separate object. It is not a scan report and carries no `schema_version`; the files it compares must have the schema major version `1`.

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `baseline` | string | yes | Path of the baseline report. |
| `current` | string | yes | Path of the current report. |
| `passed` | boolean | yes | `true` when no target regressed. |
| `targets` | array | yes | One entry per target found in both files. |
| `only_in_baseline` | array of strings | no | Targets (`host:port`) that only the baseline has; not compared. |
| `only_in_current` | array of strings | no | Targets that only the current report has; not compared. |
| `baseline_generated_at` | string | no | `generated_at` of the baseline report. |
| `current_generated_at` | string | no | `generated_at` of the current report. |

Each `targets` entry is `{"host", "port", "passed", "failures", "notes"}`: `failures` are policy failure objects with the check `baseline`, and `notes` are the informational `baseline:` differences.

## Compatibility

Minor releases may add optional fields. Removing or renaming existing fields, changing field types or changing enum values requires a new schema version.
