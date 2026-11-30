# Output examples

These examples show how to read `tlsanalyzer` evidence. They are intentionally
small and focus on semantics rather than copying every field from a full scan.

## Console

Normal verbose output reports the cipher suite selected in the handshake:

```text
✅ TLS 1.3: supported
   Negotiated cipher suite (selected in this handshake): TLS_AES_128_GCM_SHA256
   Certificate validation: valid
   Key Exchange Group: X25519MLKEM768
   ALPN: h2
```

That line means the server and client selected that cipher for this specific
handshake. It does not mean the server supports only that cipher suite.

When cipher probing is enabled, additional evidence is shown separately:

```text
Raw-probed cipher suites (ClientHello-only support evidence):
  • TLS_AES_128_GCM_SHA256
  • TLS_AES_256_GCM_SHA384
  • TLS_CHACHA20_POLY1305_SHA256
```

For TLS 1.3 this is ClientHello-only ServerHello evidence. It confirms that the
server selected the offered cipher suite, but the raw probe does not complete a
full TLS handshake.

With `--enum-groups` the accepted TLS 1.3 key exchange groups are listed, in the
order the server selected them, with post-quantum groups marked:

```text
   Accepted Key Exchange Groups: X25519MLKEM768 (post-quantum), X25519, P-256
```

A group counts when the server names it in a HelloRetryRequest; `X25519MLKEM768`
is also confirmed with a complete handshake (`evidence` in the JSON report). A
further line, `Key Exchange Group Preference`, says whether the server prefers a
post-quantum group or follows the client's order. When the enumeration could not
finish, the console warns that the list may be missing groups and the JSON report
sets `key_exchange_groups_incomplete`. A hybrid that the server selected but
could not complete a handshake with is marked `[handshake failed]` and does not
count as post-quantum support.

On a TLS 1.2 result the same flag lists the elliptic curves the server uses for
ECDHE, read from its ServerKeyExchange; curves under 224 bits are marked weak:

```text
   Accepted ECDHE Curves: X25519, P-256, P-384, sect163k1 (weak)
```

With `--enum-groups` a supported TLS 1.0, 1.1 or 1.2 result also reports the size
of the Diffie-Hellman prime the server uses for its DHE cipher suites, read from
its ServerKeyExchange; primes under 2048 bits are marked weak:

```text
   Diffie-Hellman Parameters: 1024-bit prime (weak, below 2048 bits) with TLS_DHE_RSA_WITH_AES_128_CBC_SHA
```

In the JSON report the same result has `"dh_parameters": {"bits": 1024, "weak": true, "cipher_suite": "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "evidence": "server-key-exchange"}`.
A server that offers no DHE suite has no such line, and `dh_parameters_incomplete`
means the probe could not tell.

With `--starttls` the scan first upgrades every connection, and the JSON report
records the protocol in a top-level `starttls` field:

```bash
tlsanalyzer --host mail.example.com --port 587 --starttls smtp --json
```

With `--baseline`, regressions are policy failures with the check name `baseline`
(exit 3) and everything else is a `baseline:` note that never changes the exit
code:

```text
baseline: TLS 1.3 is no longer supported; it was in the baseline
```

`tlsanalyzer compare baseline.json current.json` applies the same rules to two
saved reports without scanning, and `--json` prints the result as an object with
`passed` and one entry per target:

```json
{
  "passed": false,
  "targets": [
    {
      "host": "example.com",
      "port": "443",
      "passed": false,
      "failures": [{"check": "baseline", "version": "TLS 1.3", "message": "TLS 1.3 is no longer supported; it was in the baseline"}],
      "notes": []
    }
  ]
}
```

## JSON

JSON output is the best format for automation:

```json
{
  "schema_version": "1.1",
  "scanner_version": "v0.42.0",
  "host": "example.com",
  "port": "443",
  "results": [
    {
      "version": "TLS 1.3",
      "supported": true,
      "status": "supported",
      "negotiated_cipher_suite": "TLS_AES_128_GCM_SHA256",
      "cipher_discovery": "raw-probed",
      "cipher_suites": [
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256"
      ],
      "cipher_probe_results": [
        {
          "cipher_suite": "TLS_AES_128_GCM_SHA256",
          "status": "supported",
          "evidence": "clienthello-serverhello",
          "selected_group": "X25519"
        }
      ],
      "certificate_validation_status": "valid"
    }
  ]
}
```

Important fields:

| Field | Meaning |
| --- | --- |
| `negotiated_cipher_suite` | Cipher selected by the normal TLS handshake. |
| `cipher_discovery` | Evidence mode: `negotiated`, `probed`, `raw-probed` or `observed`. |
| `cipher_suites` | Cipher suites found under the evidence mode. |
| `cipher_probe_results[].evidence` | Raw ClientHello evidence level. |
| `key_exchange_groups` | Groups the server accepts on TLS 1.3, or ECDHE curves on TLS 1.2 (`name`, `id`, `post_quantum`, `evidence`, and `bits` and `weak` for curves), only with `--enum-groups`. |
| `key_exchange_group_preference` | `post-quantum`, `classical`, `client-order` or `inconclusive`; omitted when no post-quantum group was found. |
| `key_exchange_groups_incomplete` | `true` when the group list may be missing groups. |
| `dh_parameters` | Size (`bits`), `weak` flag and `cipher_suite` of the Diffie-Hellman prime of the DHE suites on TLS 1.0 to 1.2, only with `--enum-groups`. |
| `dh_parameters_incomplete` | `true` when the Diffie-Hellman probe could not tell whether the server offers DHE suites. |
| `certificate_validation_status` | Certificate trust status, separate from protocol support. |

## Markdown

Markdown reports are intended for review and tickets. Use them when a human
needs a persistent scan artifact:

```bash
tlsanalyzer --host example.com --policy modern --markdown example.com.md
```

The report contains:

- a summary with protocol, certificate and cipher findings;
- a TLS version table;
- the accepted key exchange groups and ECDHE curves, with `--enum-groups`;
- cipher evidence grouped by TLS version;
- policy failures when policy mode is enabled;
- certificate details grouped by identical certificate.

## CI Reports

Use SARIF for security dashboards and JUnit XML for CI test result views:

```bash
tlsanalyzer --host example.com --policy modern --sarif tls.sarif --junit tls.xml
```

SARIF contains policy findings and scan execution errors. JUnit contains one
testcase per scanned TLS version, with scan errors reported as errors and policy
failures reported as failures.
