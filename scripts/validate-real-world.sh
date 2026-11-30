#!/bin/bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HOST="${TLSANALYZER_VALIDATION_HOST:-www.example.com}"
SNI="${TLSANALYZER_VALIDATION_SNI:-example.com}"
EXPIRED_HOST="${TLSANALYZER_VALIDATION_EXPIRED_HOST:-expired.badssl.com}"
TIMEOUT="${TLSANALYZER_VALIDATION_TIMEOUT:-8}"
# STARTTLS checks. Mail submission on 587 is reachable from more networks than
# port 25. Set a host to an empty string to skip a check. FTP, XMPP and LDAP
# use public servers (test.rebex.net, jabber.org, db.debian.org; the LDAP one
# answers slowly, hence its own timeout). PostgreSQL has no default because
# there is no public server to rely on.
STARTTLS_SMTP_HOST="${TLSANALYZER_VALIDATION_STARTTLS_SMTP_HOST-smtp.gmail.com}"
STARTTLS_SMTP_PORT="${TLSANALYZER_VALIDATION_STARTTLS_SMTP_PORT:-587}"
STARTTLS_FTP_HOST="${TLSANALYZER_VALIDATION_STARTTLS_FTP_HOST-test.rebex.net}"
STARTTLS_POSTGRES_HOST="${TLSANALYZER_VALIDATION_STARTTLS_POSTGRES_HOST-}"
STARTTLS_XMPP_HOST="${TLSANALYZER_VALIDATION_STARTTLS_XMPP_HOST-jabber.org}"
STARTTLS_LDAP_HOST="${TLSANALYZER_VALIDATION_STARTTLS_LDAP_HOST-db.debian.org}"
STARTTLS_LDAP_TIMEOUT="${TLSANALYZER_VALIDATION_STARTTLS_LDAP_TIMEOUT:-30}"
GO_CACHE="${GOCACHE:-${TMPDIR:-/tmp}/tlsanalyzer-go-build}"
EXPECTED_VERSION="${TLSANALYZER_EXPECTED_VERSION:-v$(cat "$REPO_ROOT/VERSION")}"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tlsanalyzer-validation.XXXXXX")"
BUILD_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tlsanalyzer-build.XXXXXX")"
TLSA_BIN="$BUILD_DIR/tlsanalyzer"
trap 'rm -rf "$TMP_DIR" "$BUILD_DIR"' EXIT

# Il binario viene compilato una volta invece di usare "go run .".
# Motivo: go run rimpiazza l exit code del programma con 1, rendendo
# indistinguibili policy fallita (3), errore di parsing flag (2) ed
# errore runtime (1). Senza build non e possibile asserire sui codici.
echo "==> build"
(cd "$REPO_ROOT" && env GOCACHE="$GO_CACHE" go build -o "$TLSA_BIN" .)

LAST_EXIT=0

run_tlsanalyzer() {
  local status=0
  "$TLSA_BIN" "$@" || status=$?
  LAST_EXIT="$status"
  return 0
}

assert_exit() {
  local expected="$1"
  local context="$2"
  local file="${3:-}"
  if [ "$LAST_EXIT" -ne "$expected" ]; then
    echo "Exit code inatteso in: $context" >&2
    echo "Atteso: $expected, ottenuto: $LAST_EXIT" >&2
    if [ -n "$file" ] && [ -f "$file" ]; then
      echo "--- output ---" >&2
      cat "$file" >&2
    fi
    exit 1
  fi
}

assert_contains() {
  local file="$1"
  local expected="$2"
  if ! grep -Fq "$expected" "$file"; then
    echo "Expected to find: $expected" >&2
    echo "In file: $file" >&2
    echo "--- output ---" >&2
    cat "$file" >&2
    exit 1
  fi
}

assert_not_contains() {
  local file="$1"
  local unexpected="$2"
  if grep -Fq "$unexpected" "$file"; then
    echo "Did not expect to find: $unexpected" >&2
    echo "In file: $file" >&2
    echo "--- output ---" >&2
    cat "$file" >&2
    exit 1
  fi
}

section() {
  echo
  echo "==> $1"
}

section "version"
run_tlsanalyzer --version > "$TMP_DIR/version.txt"
assert_exit 0 "version" "$TMP_DIR/version.txt"
assert_contains "$TMP_DIR/version.txt" "tlsanalyzer"
assert_contains "$TMP_DIR/version.txt" "$EXPECTED_VERSION"

section "TLS 1.3 normal handshake"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.3 --timeout "$TIMEOUT" --no-clear > "$TMP_DIR/tls13.txt"
assert_exit 0 "TLS 1.3 normal handshake" "$TMP_DIR/tls13.txt"
assert_contains "$TMP_DIR/tls13.txt" "TLS 1.3"
assert_contains "$TMP_DIR/tls13.txt" "Negotiated cipher suite (selected in this handshake):"
assert_contains "$TMP_DIR/tls13.txt" "Certificate validation: valid"
assert_not_contains "$TMP_DIR/tls13.txt" "Negotiated Cipher suite:"

section "TLS 1.3 raw probe"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.3 --timeout "$TIMEOUT" --force-ciphers --no-clear > "$TMP_DIR/tls13-raw.txt"
assert_exit 0 "TLS 1.3 raw probe" "$TMP_DIR/tls13-raw.txt"
assert_contains "$TMP_DIR/tls13-raw.txt" "Raw-probed cipher suites (ClientHello-only support evidence):"
assert_contains "$TMP_DIR/tls13-raw.txt" "Raw probe:"
assert_contains "$TMP_DIR/tls13-raw.txt" "ClientHello-only ServerHello evidence"

section "JSON shape"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.3 --timeout "$TIMEOUT" --force-ciphers --json > "$TMP_DIR/report.json"
assert_exit 0 "JSON shape" "$TMP_DIR/report.json"
assert_contains "$TMP_DIR/report.json" '"schema_version"'
assert_contains "$TMP_DIR/report.json" '"scanner_version"'
assert_contains "$TMP_DIR/report.json" '"cipher_discovery"'
assert_contains "$TMP_DIR/report.json" '"raw-probed"'
assert_contains "$TMP_DIR/report.json" '"cipher_probe_results"'

section "Markdown report"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.3 --timeout "$TIMEOUT" --force-ciphers --markdown "$TMP_DIR/report.md" --no-clear > "$TMP_DIR/markdown.txt"
assert_exit 0 "Markdown report" "$TMP_DIR/markdown.txt"
assert_contains "$TMP_DIR/report.md" "# TLS Scan Report"
assert_contains "$TMP_DIR/report.md" "## Summary"
assert_contains "$TMP_DIR/report.md" "## TLS Versions"
assert_contains "$TMP_DIR/report.md" "## Cipher Suites"

section "policy pass smoke"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.3 --timeout "$TIMEOUT" --policy modern --json > "$TMP_DIR/policy.json"
assert_exit 0 "policy pass smoke" "$TMP_DIR/policy.json"
assert_contains "$TMP_DIR/policy.json" '"policy"'
assert_contains "$TMP_DIR/policy.json" '"passed": true'

section "key exchange groups"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.3 --timeout "$TIMEOUT" --enum-groups --json > "$TMP_DIR/groups.json"
assert_exit 0 "key exchange groups" "$TMP_DIR/groups.json"
assert_contains "$TMP_DIR/groups.json" '"key_exchange_groups"'
assert_contains "$TMP_DIR/groups.json" '"evidence"'
assert_not_contains "$TMP_DIR/groups.json" '"key_exchange_groups_incomplete"'

section "TLS 1.2 ECDHE curves"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --enum-groups --no-clear > "$TMP_DIR/curves.txt"
assert_exit 0 "TLS 1.2 ECDHE curves" "$TMP_DIR/curves.txt"
assert_contains "$TMP_DIR/curves.txt" "Accepted ECDHE Curves:"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --fail-on weak-curve --no-clear > "$TMP_DIR/weak-curve.txt"
assert_exit 0 "weak-curve gate on a modern endpoint" "$TMP_DIR/weak-curve.txt"

section "Mozilla preset"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --policy mozilla-intermediate --json > "$TMP_DIR/mozilla.json"
# The verdict depends on the endpoint (certificate lifespan, cipher list), so
# only the contract is asserted: the preset ran and exited 0 or 3.
if [ "$LAST_EXIT" -ne 0 ] && [ "$LAST_EXIT" -ne 3 ]; then
  echo "Exit code inatteso in: Mozilla preset (atteso 0 o 3, ottenuto $LAST_EXIT)" >&2
  cat "$TMP_DIR/mozilla.json" >&2
  exit 1
fi
assert_contains "$TMP_DIR/mozilla.json" '"mozilla-intermediate"'

section "Regulatory presets"
for preset in nist-sp800-52r2 anssi-tls bsi-tr-02102-2; do
  run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --policy "$preset" --json > "$TMP_DIR/$preset.json"
  # Like the Mozilla preset, the verdict depends on the endpoint; only the
  # contract is asserted: the preset ran and exited 0 or 3.
  if [ "$LAST_EXIT" -ne 0 ] && [ "$LAST_EXIT" -ne 3 ]; then
    echo "Exit code inatteso in: $preset (atteso 0 o 3, ottenuto $LAST_EXIT)" >&2
    cat "$TMP_DIR/$preset.json" >&2
    exit 1
  fi
  assert_contains "$TMP_DIR/$preset.json" "\"$preset\""
done

section "CBOM export"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --force-ciphers --enum-groups --cbom "$TMP_DIR/inventory" --no-clear > "$TMP_DIR/cbom.txt"
assert_exit 0 "CBOM export" "$TMP_DIR/cbom.txt"
assert_contains "$TMP_DIR/cbom.txt" "CBOM report saved"
assert_contains "$TMP_DIR/inventory.cdx.json" '"bomFormat": "CycloneDX"'
assert_contains "$TMP_DIR/inventory.cdx.json" '"specVersion": "1.6"'
assert_contains "$TMP_DIR/inventory.cdx.json" '"assetType": "protocol"'
assert_contains "$TMP_DIR/inventory.cdx.json" '"assetType": "certificate"'
# With a CycloneDX validator installed, also check the document against the
# official 1.6 schema.
if command -v cyclonedx >/dev/null 2>&1; then
  cyclonedx validate --input-file "$TMP_DIR/inventory.cdx.json" --input-version v1_6 --fail-on-errors >/dev/null
fi

section "baseline self-check"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --force-ciphers --enum-groups --json > "$TMP_DIR/base.json"
assert_exit 0 "baseline recording" "$TMP_DIR/base.json"
run_tlsanalyzer --host "$HOST" --sni "$SNI" --min-version 1.2 --timeout "$TIMEOUT" --force-ciphers --enum-groups --baseline "$TMP_DIR/base.json" --no-clear > "$TMP_DIR/baseline.txt"
assert_exit 0 "baseline self-check" "$TMP_DIR/baseline.txt"
assert_not_contains "$TMP_DIR/baseline.txt" "[baseline]"

section "compare subcommand"
run_tlsanalyzer compare "$TMP_DIR/base.json" "$TMP_DIR/base.json" > "$TMP_DIR/compare.txt"
assert_exit 0 "compare a report with itself" "$TMP_DIR/compare.txt"
assert_contains "$TMP_DIR/compare.txt" "no regressions"
run_tlsanalyzer compare --json "$TMP_DIR/base.json" "$TMP_DIR/base.json" > "$TMP_DIR/compare.json"
assert_exit 0 "compare --json" "$TMP_DIR/compare.json"
assert_contains "$TMP_DIR/compare.json" '"passed": true'
run_tlsanalyzer compare "$TMP_DIR/base.json" "$TMP_DIR/missing.json" > "$TMP_DIR/compare-missing.txt" 2>&1
assert_exit 1 "compare with a missing file" "$TMP_DIR/compare-missing.txt"

if [ -n "$STARTTLS_SMTP_HOST" ]; then
  section "STARTTLS smtp ($STARTTLS_SMTP_HOST:$STARTTLS_SMTP_PORT)"
  run_tlsanalyzer --host "$STARTTLS_SMTP_HOST" --port "$STARTTLS_SMTP_PORT" --starttls smtp --min-version 1.2 --timeout "$TIMEOUT" --json > "$TMP_DIR/starttls-smtp.json"
  assert_exit 0 "STARTTLS smtp" "$TMP_DIR/starttls-smtp.json"
  assert_contains "$TMP_DIR/starttls-smtp.json" '"starttls": "smtp"'
  assert_contains "$TMP_DIR/starttls-smtp.json" '"supported": true'
  # Comparing with a plain TLS baseline of the same endpoint is not possible
  # (another port), so check the failure path instead: a server that does not
  # speak SMTP must end the run with exit 1 and a STARTTLS message.
  run_tlsanalyzer --host "$HOST" --sni "$SNI" --port 443 --starttls smtp --min-version 1.2 --timeout "$TIMEOUT" --no-clear > "$TMP_DIR/starttls-wrong.txt" 2>&1
  assert_exit 1 "STARTTLS against a web server" "$TMP_DIR/starttls-wrong.txt"
  assert_contains "$TMP_DIR/starttls-wrong.txt" "starttls smtp"
else
  echo
  echo "==> STARTTLS smtp skipped (TLSANALYZER_VALIDATION_STARTTLS_SMTP_HOST is empty)"
fi

if [ -n "$STARTTLS_FTP_HOST" ]; then
  section "STARTTLS ftp ($STARTTLS_FTP_HOST)"
  run_tlsanalyzer --host "$STARTTLS_FTP_HOST" --starttls ftp --min-version 1.2 --timeout "$TIMEOUT" --json > "$TMP_DIR/starttls-ftp.json"
  assert_exit 0 "STARTTLS ftp" "$TMP_DIR/starttls-ftp.json"
  assert_contains "$TMP_DIR/starttls-ftp.json" '"starttls": "ftp"'
fi

if [ -n "$STARTTLS_POSTGRES_HOST" ]; then
  section "STARTTLS postgres ($STARTTLS_POSTGRES_HOST)"
  run_tlsanalyzer --host "$STARTTLS_POSTGRES_HOST" --starttls postgres --min-version 1.2 --timeout "$TIMEOUT" --json > "$TMP_DIR/starttls-postgres.json"
  assert_exit 0 "STARTTLS postgres" "$TMP_DIR/starttls-postgres.json"
  assert_contains "$TMP_DIR/starttls-postgres.json" '"starttls": "postgres"'
fi

if [ -n "$STARTTLS_XMPP_HOST" ]; then
  section "STARTTLS xmpp ($STARTTLS_XMPP_HOST)"
  run_tlsanalyzer --host "$STARTTLS_XMPP_HOST" --starttls xmpp --min-version 1.2 --timeout "$TIMEOUT" --json > "$TMP_DIR/starttls-xmpp.json"
  assert_exit 0 "STARTTLS xmpp" "$TMP_DIR/starttls-xmpp.json"
  assert_contains "$TMP_DIR/starttls-xmpp.json" '"starttls": "xmpp"'
fi

if [ -n "$STARTTLS_LDAP_HOST" ]; then
  section "STARTTLS ldap ($STARTTLS_LDAP_HOST)"
  run_tlsanalyzer --host "$STARTTLS_LDAP_HOST" --starttls ldap --min-version 1.2 --timeout "$STARTTLS_LDAP_TIMEOUT" --json > "$TMP_DIR/starttls-ldap.json"
  assert_exit 0 "STARTTLS ldap" "$TMP_DIR/starttls-ldap.json"
  assert_contains "$TMP_DIR/starttls-ldap.json" '"starttls": "ldap"'
fi

section "expired certificate smoke"
run_tlsanalyzer --host "$EXPIRED_HOST" --min-version 1.2 --timeout "$TIMEOUT" --json > "$TMP_DIR/expired.json"
assert_exit 0 "expired certificate smoke" "$TMP_DIR/expired.json"
assert_contains "$TMP_DIR/expired.json" '"certificate_validation_status": "invalid"'

section "exit code contract"
run_tlsanalyzer --host "$EXPIRED_HOST" --min-version 1.2 --timeout "$TIMEOUT" --policy modern --json > "$TMP_DIR/policy-fail.json"
assert_exit 3 "policy fallita deve uscire 3, non 1" "$TMP_DIR/policy-fail.json"
assert_contains "$TMP_DIR/policy-fail.json" '"passed": false'

run_tlsanalyzer --host "$HOST" --flag-inesistente > "$TMP_DIR/badflag.txt" 2>&1
assert_exit 2 "flag non valido deve uscire 2" "$TMP_DIR/badflag.txt"

echo
echo "Real-world validation passed."
echo "Host: $HOST"
echo "SNI: $SNI"
echo "Expired-cert host: $EXPIRED_HOST"
echo "STARTTLS smtp host: ${STARTTLS_SMTP_HOST:-skipped}"
echo "STARTTLS ftp host: ${STARTTLS_FTP_HOST:-skipped}"
echo "STARTTLS postgres host: ${STARTTLS_POSTGRES_HOST:-skipped}"
echo "STARTTLS xmpp host: ${STARTTLS_XMPP_HOST:-skipped}"
echo "STARTTLS ldap host: ${STARTTLS_LDAP_HOST:-skipped}"
