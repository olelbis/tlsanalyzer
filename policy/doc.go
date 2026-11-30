// Package policy evaluates TLS scan evidence against built-in and configurable
// policy gates.
//
// The modern policy is intentionally conservative: legacy protocol support,
// weak or unclassified cipher evidence, invalid certificates and expired
// certificates fail the policy. Callers can also require or forbid TLS versions
// and ALPN protocols, and can enforce minimum certificate key size or validity
// windows.
//
// The presets follow published guidelines: the Mozilla Server Side TLS Modern
// and Intermediate configurations, NIST SP 800-52 Revision 2, the ANSSI TLS
// guide version 1.2 and BSI TR-02102-2 version 2026-01. Only what a
// client-side scan can observe is checked; docs/policy-presets.md lists every
// requirement and what is not checked. IsKnownName and Names list the built-in
// policies.
//
// Policy results are structured so CLI, JSON, SARIF and JUnit output can share
// the same failure evidence.
package policy
