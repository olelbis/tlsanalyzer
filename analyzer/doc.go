// Package analyzer coordinates TLS version scans and policy evaluation for one
// target.
//
// It is the reusable core behind the command-line interface. The package keeps
// progress reporting optional through hooks so callers can build CLI, batch or
// library workflows on top of the same scan orchestration.
//
// Callers can start with DefaultOptions and then override the fields they need:
//
//	opts := analyzer.DefaultOptions("example.com")
//	opts.MinVersion = tls.VersionTLS12
//	result, err := analyzer.Run(opts, analyzer.Hooks{})
//
// Run returns scan evidence even when a target does not support a requested TLS
// version. It returns an error for caller hook failures (*HookError) and when
// the run cannot start, for example a *starttls.Error when the server does not
// offer STARTTLS; operational scan failures are represented in Result.Results
// with scan statuses such as network_error, timeout and handshake_error.
//
// Options carries the newer scanner features as well:
//
//   - EnumGroups enumerates the TLS 1.3 key exchange groups (post-quantum
//     hybrids included), the TLS 1.2 ECDHE curves and the Diffie-Hellman prime
//     size of DHE suites. The evidence is in scan.TLSScanResult.KeyExchangeGroups,
//     KeyExchangeGroupPreference and DHParameters.
//   - StartTLS runs the STARTTLS dialogue of smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server or ldap
//     on every connection before the TLS handshake. DefaultOptions keeps port
//     443, so callers set Port themselves; starttls.DefaultPort gives the
//     protocol's own port.
//   - Baseline compares the run with a report recorded earlier (see package
//     baseline); regressions fail Result.Policy under the check "baseline".
//
// The policy gates, including weak-curve, weak-dh, require-pq and
// require-pq-preferred, are fields of policy.Config.
package analyzer
