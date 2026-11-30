// Package tlsprobe provides small raw ClientHello probes.
//
// The package is intentionally narrow. It can offer TLS 1.3 cipher suites, one
// at a time, and TLS 1.0 to 1.2 cipher suites, one at a time or enumerated in
// bulk; it parses enough server response data to classify support, and returns
// structured probe evidence. It can advertise a configurable supported key
// share group set and report selected group, HelloRetryRequest and TLS alert
// metadata when the server exposes them.
//
// It also reads what a server announces about its key exchange: the TLS 1.3
// groups it accepts (EnumerateTLS13Groups, from HelloRetryRequests), the TLS 1.2
// ECDHE curves it uses (EnumerateTLS12Curves) and the size of the
// finite-field Diffie-Hellman prime of its DHE suites (SelectDHParameters), the
// last two from the ServerKeyExchange. It is not a general TLS stack and it
// does not complete full TLS handshakes.
//
// The API is public but still preview-level while edge-case fixtures and user
// feedback settle. Callers should treat status values, evidence level,
// CompletedHandshake and ErrorCode as the stable integration points and avoid
// depending on unstructured Result.Error text.
package tlsprobe
