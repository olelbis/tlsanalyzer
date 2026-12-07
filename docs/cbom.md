# Cryptographic Bill of Materials (CBOM)

`--cbom FILE` writes what a scan observed as a [CycloneDX](https://cyclonedx.org/) 1.6 Cryptography Bill of Materials: an inventory of the protocols, cipher suites, algorithms, key exchange groups and certificates an endpoint exposes. It is meant for crypto-inventory and post-quantum migration tooling, and it can sit next to a policy verdict from the same scan.

```bash
tlsanalyzer --host example.com --force-ciphers --enum-groups --cbom example.com
tlsanalyzer --host example.com --policy bsi-tr-02102-2 --cbom example.com.cdx.json
tlsanalyzer --targets-file targets.json --cbom fleet.cdx.json
```

The file name gets the `.cdx.json` suffix unless it already ends in `.json`. `--cbom` works with every other output flag, and `--json` still prints only the JSON report on standard output. It also works with `--starttls`, in batch mode, and as the `cbom` key of a JSON config file. The `--json` report keeps `schema_version` `1.1`; the CBOM is a separate document.

## What the document contains

Every asset is a `cryptographic-asset` component. One document covers one scan or one batch.

| Asset type | One component per | What it carries |
| --- | --- | --- |
| `protocol` | TLS version the endpoint accepted, per target | `protocolProperties` with `type` `tls`, the version and the cipher suites the scan saw, each with its algorithms and the two-byte registry identifier (for example `0xC0`, `0x2F`). |
| `algorithm` | distinct algorithm | Key agreement (ECDHE, DHE, a TLS 1.3 group or curve, a Diffie-Hellman prime, named after its group when it is a standard one, the TLS 1.2 key exchange signature scheme), key transport, signature, bulk cipher with its mode, hash or MAC, and the signature algorithms of the certificates. Post-quantum and hybrid groups such as `X25519MLKEM768` use the `kem` primitive. AES carries its classical and NIST quantum security level. |
| `certificate` | certificate of the chain | Subject, issuer, validity dates, the signature algorithm and public key it refers to, and its SHA-256 fingerprint as a property. |
| `related-crypto-material` | certificate public key | A `public-key` of the size the certificate declares, with its algorithm. |

`dependencies` link each protocol to the algorithms and the leaf certificate it uses, and each certificate to its signature algorithm and key. Algorithms and certificates that several targets share are listed once.

Properties named `tlsanalyzer:*` hold what CycloneDX has no field for: the target (`host:port`), the `--starttls` protocol, the policy name and outcome (`modern:pass`), how the cipher suites were found (`tlsanalyzer:cipher-discovery`: `negotiated`, `probed`, `raw-probed` or `observed`, as in the JSON report) and the version evidence.

## What it does not contain

Without `--force-ciphers` the scan only knows the suite each version negotiated, so a protocol component lists that one suite and carries `tlsanalyzer:cipher-discovery` set to `negotiated`; use `--force-ciphers` for the full list. A certificate is linked to the protocol versions whose handshake served it, so an endpoint that serves an ECDSA certificate to one handshake and an RSA certificate to another lists both. The scan makes one full handshake per version, so a certificate that only a different suite would bring out, such as an RSA certificate on a version whose handshake was served an ECDSA one, is not in the document.

The CBOM lists observed facts only. A TLS version the endpoint rejected, a target that could not be reached and a group that was not enumerated do not appear. Without `--enum-groups` a TLS 1.3 protocol lists only the group of the handshake, and the TLS 1.2 curves and Diffie-Hellman size are absent. When cipher probing could not classify every suite, the protocol component carries `tlsanalyzer:cipher-evidence-incomplete` set to `true`, and the list may be missing suites.

It inventories the endpoint, not the software behind it: it names no library, no HSM and no key storage, and the certificate's private key is never known. The `classicalSecurityLevel` and `nistQuantumSecurityLevel` fields are set only for AES and 3DES, where the level follows from the key size.

## Validating a document

The export is covered by tests that check every object against the field names and enumerations of the CycloneDX 1.6 JSON schema and that every reference points at an existing component. To check a file against the official schema, use any CycloneDX validator, for example:

```bash
cyclonedx validate --input-file example.com.cdx.json --input-version v1_6
```

## Stability

The mapping follows CycloneDX 1.6 and may gain fields in a minor release. A field or enumeration value the 1.6 schema defines is not renamed or removed without a new `specVersion`. The `bom-ref` values are stable identifiers within one document and are not meant to be compared between runs.
