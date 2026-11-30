# Policy Presets and the Documents They Follow

`--policy` names a built-in policy. This page lists, for each preset that follows an external document, what it checks, which part of the document each check comes from, how the document was read where it leaves a choice, and what is not checked.

Only what a client-side scan can observe is checked. A requirement that needs the server's configuration, a vendor validation or traffic the scan never sends is listed as not checked; the preset neither passes nor fails it.

| Preset | Document | Revision read |
| --- | --- | --- |
| `mozilla-modern`, `mozilla-intermediate` | [Mozilla Server Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS) | 6.0 |
| `nist-sp800-52r2` | NIST SP 800-52 Revision 2, *Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations* | August 2019 |
| `anssi-tls` | ANSSI, *Recommandations de sécurité relatives à TLS* (SDE-NT-35) | version 1.2, 26 March 2020 |
| `bsi-tr-02102-2` | BSI, TR-02102-2 *Cryptographic Mechanisms: Recommendations and Key Lengths, Part 2: Use of Transport Layer Security (TLS)* | version 2026-01, 27 January 2026 |

The Mozilla presets are described in the [user manual](user-manual.md#mozilla-presets). A preset names a document revision, and a preset does not change when a newer revision appears: a newer revision becomes a new preset. NIST announced in May 2026 that it will revise SP 800-52r2; `nist-sp800-52r2` keeps following the August 2019 text.

A preset is not a certification. "Passed" means that nothing the scan observed contradicts the requirements below.

## `nist-sp800-52r2`

The preset reads the guideline as the profile of a server that has to meet it.

| Requirement | Section | Check | How it is read |
| --- | --- | --- | --- |
| Servers support TLS 1.3 (agencies by 1 January 2024) | 3.1 | `required-tls` | TLS 1.3 must be supported. |
| TLS 1.0 and TLS 1.1 are not used | 3.1 | `forbidden-tls` | Both are forbidden. The text says "shall not" for TLS 1.0 and "should not" for TLS 1.1 on government servers, and "discouraged" on citizen- or business-facing ones; the preset takes the stricter government profile. SSL 2.0 and 3.0 are not scanned. |
| TLS 1.2 | 3.1 | none | Neither required nor forbidden: the text says TLS 1.2 may be disabled on a TLS 1.3 server when it is not needed for interoperability. |
| Cipher suites | 3.3.1, 3.3.1.1.1 to 3.3.1.1.5, 3.3.1.2 | `cipher-allowlist` | One failure per TLS version lists the suites the scan saw outside the document's lists. The TLS 1.2 list is the ECDSA, RSA, DSA, DH and ECDH tables, including the CBC suites with a SHA-1 MAC, which the text allows with TLS 1.2. The TLS 1.3 list has the two AES-GCM suites and the two AES-CCM suites; **ChaCha20-Poly1305 is not in it**, so a server that offers it fails. |
| RSA key transport and pre-shared keys | 3.3.1, Appendix C and D | `cipher-allowlist` | Not in the list. Appendix D allows RSA key transport suites for a transition period; the preset reports them, because section 3.3.1 deprecates them. |
| Ephemeral keys of at least 112 bits of security | 3.3.1 | `weak-curve`, `weak-dh` | ECDHE curves under 224 bits and Diffie-Hellman primes under 2048 bits fail. The preset enables the group probe by itself. |
| Server certificate key | 3.2, Table 3-1 | `cert-key` | RSA of at least 2048 bits, or ECDSA on P-256 or P-384. The text says P-256 or P-384 "should" be used; the preset treats that as the requirement, so a P-521 key fails. |
| Certificate signature of SHA-256 or stronger | 3.2.1, Table 3-1 | `cert-signature` | The SHA-2 RSA and ECDSA signatures and Ed25519 pass; SHA-1, MD5 and unknown algorithms fail. |
| Certificate validity of 3 years or less | 3.2.1, Table 3-1 | `cert-lifespan` | At most 1096 days (three years with a leap day), `NotAfter` minus `NotBefore`, in whole days. |
| Certificate is valid and not expired | 3.2 | `invalid-cert`, `expired-cert` | |

Not checked: FIPS 140 validation of the module (3.3.3), OCSP and revocation (3.2), the certificate profile fields such as X.509 version and the serverAuth key purpose (3.2.1), the TLS extensions, renegotiation and session resumption requirements, the order of the server's cipher preference, and the requirement that at least one of P-256 or P-384 is supported (3.4.2.2).

## `anssi-tls`

| Requirement | Recommendation | Check | How it is read |
| --- | --- | --- | --- |
| TLS 1.3 preferred, TLS 1.2 accepted | R3 | none | Neither version is required: a server that supports only TLS 1.2 passes. |
| No SSLv2, SSLv3, TLS 1.0 or TLS 1.1 | R3, R4 | `forbidden-tls` | TLS 1.0 and 1.1 are forbidden; SSL is not scanned. |
| Cipher suites | R6, R9, R10, R11, Tables 2.1 to 2.3 | `cipher-allowlist` | One failure per TLS version lists the suites the scan saw outside the tables. TLS 1.2 allows the ECDHE AES-GCM, AES-CCM and ChaCha20-Poly1305 suites for ECDSA and RSA certificates (Tables 2.2 and 2.3); TLS 1.3 allows the four suites of Table 2.1. This leaves out RSA key exchange and static DH (R6), CBC suites and SHA-1 (R10, R11) and the DHE suites, which the guide only tolerates (R7-) and its tables do not list. The Camellia and ARIA suites that R9- tolerates are not in the tables either. |
| Server certificate key | R26 | `cert-key` | RSA of at least 2048 bits with a public exponent of at least 65537, or ECDSA of at least 256 bits. R8 prefers EdDSA, so an Ed25519 key passes. |
| Certificate signature in the SHA-2 family | R24 | `cert-signature` | Same set as the NIST preset. |
| Certificate validity | R25 | `cert-lifespan` | At most 825 days, the limit for certificates issued after 1 March 2018 (every certificate still valid today), in whole days. |
| Certificate is valid and not expired | none | `invalid-cert`, `expired-cert` | Not a numbered recommendation: R5 asks for server authentication, which only a valid certificate gives. |

Not checked: ECDHE curves and finite-field group sizes (R7, R7-; use `--fail-on weak-curve,weak-dh` for the 224-bit and 2048-bit floors, which are not the guide's exact lists), the server's cipher order (R13), extensions and renegotiation (R14, R22), TLS compression (R19), session ticket lifetime (R20), 0-RTT (R23) and the fields of the certificate (R27 to R32).

## `bsi-tr-02102-2`

Every recommendation of TR-02102-2 has a period of use, "until the end of the year stated" (3.1.1). The preset compares that year with the year of the scan, so the result of a scan depends on its date: a suite recommended until 2026 passes in 2026 and fails from 2027. TLS 1.2 itself is recommended until the end of 2031 and fails from 2032.

| Requirement | Section | Check | How it is read |
| --- | --- | --- | --- |
| TLS 1.0, TLS 1.1 and SSL are not recommended | 3.2, Table 2 | `forbidden-tls` | TLS 1.0 and 1.1 are forbidden. SSL is not scanned. |
| TLS 1.3 in preference; TLS 1.2 until the end of 2031 | 3.2, Table 2 | `forbidden-tls` | TLS 1.3 is not required. TLS 1.2 fails when the scan year is after 2031. |
| TLS 1.2 cipher suites | 3.3.1, Tables 3, 4 and 5 | `cipher-allowlist` | One failure per version lists the suites outside the tables or past their period of use: ECDHE suites until 2031, DHE suites until 2029, the static (EC)DH and RSA-PSK suites until 2026. CBC suites are on the list, but the document recommends them only together with Encrypt-then-MAC (3.3.4.5), which the scan does not check. |
| TLS 1.3 cipher suites | 3.4.4, Table 13 | `cipher-allowlist` | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` and `TLS_AES_128_CCM_SHA256`. **ChaCha20-Poly1305 is not in the table**, so a server that offers it fails. |
| Diffie-Hellman groups | 3.3.2 Table 6, 3.4.2 Table 10 | `group-allowlist` | The TLS 1.2 curves and TLS 1.3 groups the server accepts must be in the table: secp256r1, secp384r1, secp521r1, the Brainpool curves and ffdhe3072 and ffdhe4096. **X25519 and X448 are not in the tables**, so a server that accepts them fails. Post-quantum groups are not judged: the BSI intends to recommend the hybrids once the standard is adopted (3.4.2). The preset enables the group probe by itself, and fails when the enumeration is incomplete. |
| Diffie-Hellman keys of at least 3000 bits | 3.6.1, Table 14 | `weak-dh` | The prime of the DHE suites must have at least 3000 bits, the document's figure, not the 2048 bits of the other presets. |
| Certificate key | 3.6.1, Table 14, 3.6.2 | `cert-key` | RSA of at least 3000 bits, ECDSA of at least 250 bits (P-256, P-384 and P-521 pass). Ed25519 is not in the document and fails. |
| Certificate signature | 3.4.3, Table 12 | `cert-signature` | ECDSA and RSA-PSS with SHA-256, SHA-384 or SHA-512 pass. RSA with PKCS #1 v1.5 padding (`SHA256-RSA` and the like) was recommended only until the end of 2025, so it fails from 2026; version 2026-01 discontinued it. The scan sees the signature of the server certificate, not of the rest of the chain. Ed25519 is not in the table and fails. |
| Certificate is valid and not expired | 3.5 | `invalid-cert`, `expired-cert` | The document refers to TR-02103 for the certificate profile and path validation. |

Not checked: Encrypt-then-MAC, Extended Master Secret and the Heartbeat extension (3.3.4), renegotiation (3.3.4.1), `truncated_hmac` and TLS compression (3.3.4.2, 3.3.4.3), the use of the `supported_groups` and `signature_algorithms` extensions, the signature algorithms of the handshake itself (Tables 7 and 11), PSK modes and 0-RTT (3.4.1), the certificate profile and path validation of TR-02103, the requirements of TR-03116-4 for federal projects, and the preference for Brainpool curves over the NIST ones (3.6.2).

## Using a preset

```bash
tlsanalyzer --host example.com --policy nist-sp800-52r2
tlsanalyzer --host example.com --policy anssi-tls --baseline baseline.json
tlsanalyzer --host example.com --policy bsi-tr-02102-2
```

These presets scan down to TLS 1.0 whatever `--min-version` says, because the versions they forbid have to be looked at, and they enable cipher probing. `nist-sp800-52r2` and `bsi-tr-02102-2` also enable the group probe. A version found only by the raw probe has no certificate, so the certificate checks fail on it. An explicit gate that contradicts a preset, such as `--policy nist-sp800-52r2 --forbid-tls 1.3`, is an input error (exit 1). `--fail-on` and `--require-pq` add to a preset.
