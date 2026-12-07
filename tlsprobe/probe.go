package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Status describes the outcome of a raw TLS 1.3 cipher probe.
type Status string

const (
	// StatusSupported means the server selected the offered TLS 1.3 cipher suite.
	StatusSupported Status = "supported"
	// StatusRejected means the server replied with ServerHello but selected another cipher suite.
	StatusRejected Status = "rejected"
	// StatusHelloRetryRequest means the server sent HelloRetryRequest and the probe could not complete a retry.
	StatusHelloRetryRequest Status = "hello-retry-request"
	// StatusAlert means the server rejected the probe with a TLS alert.
	StatusAlert Status = "alert"
	// StatusTimeout means the TCP connection, write or read timed out.
	StatusTimeout Status = "timeout"
	// StatusClosed means the peer closed the connection before a supported/rejected decision.
	StatusClosed Status = "closed"
	// StatusInconclusive means the probe could not classify the response deterministically.
	StatusInconclusive Status = "inconclusive"
)

// EvidenceLevel describes how much TLS evidence a probe collected.
type EvidenceLevel string

const (
	// EvidenceClientHelloOnly means the probe stopped after ClientHello response evidence.
	EvidenceClientHelloOnly EvidenceLevel = "clienthello-only"
)

// ErrorCode is a stable machine-readable diagnostic code for Result.Error.
type ErrorCode string

const (
	ErrorCodeBuildClientHelloFailed ErrorCode = "build_client_hello_failed"
	ErrorCodeConnectFailed          ErrorCode = "connect_failed"
	ErrorCodeDeadlineFailed         ErrorCode = "deadline_failed"
	ErrorCodeWriteFailed            ErrorCode = "write_failed"
	ErrorCodeReadFailed             ErrorCode = "read_failed"
	ErrorCodeInvalidRecordLength    ErrorCode = "invalid_record_length"
	ErrorCodeUnexpectedRecordType   ErrorCode = "unexpected_record_type"
	ErrorCodeNoServerHelloOrAlert   ErrorCode = "no_server_hello_or_alert"
	ErrorCodeIncompleteHandshake    ErrorCode = "incomplete_handshake"
	ErrorCodeServerHelloNotFound    ErrorCode = "server_hello_not_found"
	ErrorCodeServerHelloTooShort    ErrorCode = "server_hello_too_short"
	ErrorCodeServerHelloTruncated   ErrorCode = "server_hello_truncated"
	ErrorCodeCompressionMissing     ErrorCode = "server_hello_compression_missing"
	ErrorCodeRejectedCipher         ErrorCode = "rejected_cipher"
	ErrorCodeMalformedHRR           ErrorCode = "malformed_hello_retry_request"
	ErrorCodeUnsupportedHRRGroup    ErrorCode = "unsupported_hello_retry_request_group"
	// ErrorCodeVersionMismatch means a TLS 1.0-1.2 probe got a ServerHello that
	// selected the offered cipher suite on a different protocol version.
	ErrorCodeVersionMismatch ErrorCode = "server_version_mismatch"
)

// Options configures raw TLS 1.3 ClientHello probing.
//
// Address is required and must be a host:port TCP address. ServerName is used
// for SNI when set and is not an IP literal: RFC 6066 section 3 forbids literal
// addresses in server_name, and crypto/tls omits SNI for them as well.
// Timeout applies to connect, write and read operations.
// ALPN values are advertised as-is after empty values are ignored. KeyShareGroups
// controls the supported groups advertised by the probe; when empty, a
// conservative default set is used. DialContext can override TCP connection
// creation for tests, proxies or embedded callers; when nil, net.Dialer is used.
type Options struct {
	Address        string
	ServerName     string
	Timeout        time.Duration
	ALPN           []string
	KeyShareGroups []uint16
	DialContext    func(ctx context.Context, network, address string) (net.Conn, error)
}

// Result contains evidence from one raw TLS 1.3 cipher probe.
//
// The probe stops after enough handshake evidence is observed to classify the
// offered cipher suite. It does not complete a full TLS handshake.
type Result struct {
	CipherSuite        uint16
	Name               string
	Status             Status
	EvidenceLevel      EvidenceLevel
	CompletedHandshake bool
	Alert              string
	AlertLevel         uint8
	AlertDescription   uint8
	SelectedGroup      uint16
	SelectedGroupName  string
	// DHPrimeBits is the size of the Diffie-Hellman prime a TLS 1.0-1.2
	// server announced in its ServerKeyExchange, set by SelectDHParameters.
	DHPrimeBits int
	// DHPrimeSHA256 is the hex SHA-256 of that prime, and DHGroup the name of
	// the well-known group it is, empty for any other prime.
	DHPrimeSHA256 string
	DHGroup       string
	// KeyExchangeSignature is the signature scheme a TLS 1.2 server used to
	// sign its ServerKeyExchange (zero for TLS 1.0 and 1.1, which have a
	// fixed MD5+SHA-1 signature), and KeyExchangeSignatureName its name.
	KeyExchangeSignature     uint16
	KeyExchangeSignatureName string
	HelloRetryRequest        bool
	HelloRetryRequestRetried bool
	ErrorCode                ErrorCode
	Error                    string
}

// Summary counts raw probe outcomes for a result set.
type Summary struct {
	Total              int
	Supported          int
	Rejected           int
	Alerts             int
	Timeouts           int
	Closed             int
	HelloRetryRequests int
	Inconclusive       int
}

// ConfigError describes an invalid probe option.
type ConfigError struct {
	Field   string
	Message string
	Err     error
}

func (e *ConfigError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("tlsprobe: invalid %s: %s: %v", e.Field, e.Message, e.Err)
	}
	return fmt.Sprintf("tlsprobe: invalid %s: %s", e.Field, e.Message)
}

func (e *ConfigError) Unwrap() error {
	return e.Err
}

var helloRetryRequestRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
	0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
	0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

const (
	extensionCookie              uint16 = 44
	extensionKeyShare            uint16 = 51
	extensionServerName          uint16 = 0
	extensionSupportedGroups     uint16 = 10
	extensionSignatureAlgorithms uint16 = 13
	extensionALPN                uint16 = 16
	extensionSupportedVersions   uint16 = 43
	extensionPSKModes            uint16 = 45

	// GroupP256 is the TLS supported group ID for secp256r1.
	GroupP256 uint16 = 0x0017
	// GroupP384 is the TLS supported group ID for secp384r1.
	GroupP384 uint16 = 0x0018
	// GroupP521 is the TLS supported group ID for secp521r1.
	GroupP521 uint16 = 0x0019
	// GroupX25519 is the TLS supported group ID for X25519.
	GroupX25519 uint16 = 0x001d

	groupP256   = GroupP256
	groupP384   = GroupP384
	groupP521   = GroupP521
	groupX25519 = GroupX25519
)

// clientHelloSignatureAlgorithms lists the signature schemes advertised by the
// probe. It has to cover the certificate key types servers commonly deploy
// (RSA, ECDSA P-256/P-384/P-521 and Ed25519): a server that finds no usable
// scheme aborts with handshake_failure before sending ServerHello, which would
// hide the cipher suite evidence the probe is looking for.
var clientHelloSignatureAlgorithms = []uint16{
	0x0403, // ecdsa_secp256r1_sha256
	0x0503, // ecdsa_secp384r1_sha384
	0x0603, // ecdsa_secp521r1_sha512
	0x0807, // ed25519
	0x0804, // rsa_pss_rsae_sha256
	0x0805, // rsa_pss_rsae_sha384
	0x0806, // rsa_pss_rsae_sha512
	0x0401, // rsa_pkcs1_sha256
	0x0501, // rsa_pkcs1_sha384
}

// isIPLiteral reports whether name is an IPv4 or IPv6 literal, optionally in
// brackets or with an IPv6 zone.
func isIPLiteral(name string) bool {
	name = strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")
	_, err := netip.ParseAddr(name)
	return err == nil
}

type clientHelloSpec struct {
	opts        Options
	cipherSuite uint16
	sessionID   []byte
	// random is the ClientHello.random. RFC 8446 section 4.1.2 requires the
	// ClientHello sent after a HelloRetryRequest to carry the same value, so
	// the caller generates it once and reuses it for the retry.
	random        []byte
	keyShareGroup uint16
	cookie        []byte
	// cipherSuites, when set, replaces the single cipherSuite of the hello.
	cipherSuites []uint16
	// groups, when set, replaces the supported_groups of opts.
	groups []uint16
	// emptyKeyShare sends an empty client_shares list, which asks the server
	// to name the group it wants in a HelloRetryRequest (RFC 8446 section
	// 4.2.8) without the client having to generate key material for it.
	emptyKeyShare bool
	// afterHRR marks the ClientHello sent in response to a HelloRetryRequest.
	// RFC 8446 section 5.1 requires its record legacy_version to be 0x0303.
	afterHRR bool
}

type helloRetryRequest struct {
	selectedGroup uint16
	cookie        []byte
}

type readResult struct {
	result Result
	hrr    *helloRetryRequest
}

// ProbeTLS13CipherSuites probes each TLS 1.3 cipher suite independently.
//
// Results are returned in the same order as cipherSuites. Configuration errors
// stop probing and are returned as errors; network and protocol outcomes are
// represented in each Result. If ctx ends between two probes, probing stops and
// the results collected so far are returned together with ctx.Err().
func ProbeTLS13CipherSuites(ctx context.Context, opts Options, cipherSuites []uint16) ([]Result, error) {
	if err := ValidateOptions(opts); err != nil {
		return nil, err
	}
	if len(cipherSuites) == 0 {
		return nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	results := make([]Result, 0, len(cipherSuites))
	for _, cipherSuite := range cipherSuites {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		result, err := ProbeTLS13CipherSuite(ctx, opts, cipherSuite)
		if err != nil {
			return results, err
		}
		results = append(results, result)
	}
	return results, nil
}

// ProbeTLS13CipherSuite sends a minimal TLS 1.3 ClientHello offering one cipher suite.
//
// This function is intentionally a probe, not a TLS implementation. It parses
// ServerHello, HelloRetryRequest, alerts, connection close and timeout outcomes
// and then returns the observed classification.
//
// ctx bounds the whole probe: when it ends, blocked reads and writes are
// interrupted and the outcome is reported as StatusTimeout.
func ProbeTLS13CipherSuite(ctx context.Context, opts Options, cipherSuite uint16) (Result, error) {
	result := Result{
		CipherSuite:        cipherSuite,
		Name:               CipherSuiteName(cipherSuite),
		Status:             StatusInconclusive,
		EvidenceLevel:      EvidenceClientHelloOnly,
		ErrorCode:          "",
		CompletedHandshake: false,
	}

	if err := ValidateOptions(opts); err != nil {
		return result, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	keyShareGroups := normalizedKeyShareGroups(opts)
	sessionID := make([]byte, 32)
	random := make([]byte, 32)
	for _, buf := range [][]byte{sessionID, random} {
		if _, err := rand.Read(buf); err != nil {
			result = withError(result, ErrorCodeBuildClientHelloFailed, err.Error())
			return result, nil
		}
	}

	clientHello, err := buildTLS13ClientHello(clientHelloSpec{
		opts:          opts,
		cipherSuite:   cipherSuite,
		sessionID:     sessionID,
		random:        random,
		keyShareGroup: keyShareGroups[0],
	})
	if err != nil {
		result = withError(result, ErrorCodeBuildClientHelloFailed, err.Error())
		return result, nil
	}

	dialContext := opts.DialContext
	if dialContext == nil {
		dialer := net.Dialer{Timeout: timeout}
		dialContext = dialer.DialContext
	}
	conn, err := dialContext(ctx, "tcp", opts.Address)
	if err != nil {
		result.Status = statusForNetworkError(err)
		result = withError(result, ErrorCodeConnectFailed, stableNetworkError(err))
		return result, nil
	}
	defer conn.Close()

	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		result = withError(result, ErrorCodeDeadlineFailed, err.Error())
		return result, nil
	}
	// Interrupt blocked reads and writes as soon as the caller's context ends.
	// It is registered after the timeout deadline so it cannot be overridden.
	stopOnContextDone := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
	defer stopOnContextDone()

	if _, err := conn.Write(clientHello); err != nil {
		result.Status = statusForNetworkError(err)
		result = withError(result, ErrorCodeWriteFailed, stableNetworkError(err))
		return result, nil
	}

	read, err := readProbeRecord(conn, result)
	if err != nil || read.hrr == nil {
		return read.result, err
	}

	retryHello, retryErr := buildRetryClientHello(opts, cipherSuite, sessionID, random, read.hrr)
	if retryErr != nil {
		read.result.Status = StatusHelloRetryRequest
		read.result = withError(read.result, hrrErrorCode(retryErr), retryErr.Error())
		return read.result, nil
	}
	read.result.HelloRetryRequestRetried = true
	if _, err := conn.Write(retryHello); err != nil {
		read.result.Status = statusForNetworkError(err)
		read.result = withError(read.result, ErrorCodeWriteFailed, stableNetworkError(err))
		return read.result, nil
	}

	return readProbeResult(conn, read.result)
}

// CipherSuiteName returns the display name for a TLS cipher suite ID.
//
// Names known to crypto/tls are returned as Go spells them. Suites that
// crypto/tls does not implement are resolved through the TLS 1.0-1.2 probe
// catalog (IANA names); anything else keeps the crypto/tls hex fallback.
func CipherSuiteName(cipherSuite uint16) string {
	name := tls.CipherSuiteName(cipherSuite)
	if !strings.HasPrefix(name, "0x") {
		return name
	}
	if legacyName, ok := legacyCipherSuiteNames[cipherSuite]; ok {
		return legacyName
	}
	return name
}

// SupportedTLS13CipherSuites returns the TLS 1.3 cipher suites understood by the probe.
func SupportedTLS13CipherSuites() []uint16 {
	return []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
	}
}

// Summarize counts probe statuses without interpreting human-readable errors.
func Summarize(results []Result) Summary {
	summary := Summary{Total: len(results)}
	for _, result := range results {
		switch result.Status {
		case StatusSupported:
			summary.Supported++
		case StatusRejected:
			summary.Rejected++
		case StatusAlert:
			summary.Alerts++
		case StatusTimeout:
			summary.Timeouts++
		case StatusClosed:
			summary.Closed++
		case StatusHelloRetryRequest:
			summary.HelloRetryRequests++
		case StatusInconclusive:
			summary.Inconclusive++
		}
	}
	return summary
}

// SupportedKeyShareGroups returns the key share groups understood by the probe.
func SupportedKeyShareGroups() []uint16 {
	return append([]uint16(nil), defaultKeyShareGroups()...)
}

// ValidateOptions checks probe configuration without opening a network connection.
func ValidateOptions(opts Options) error {
	if opts.Address == "" {
		return configError("address", "is required", nil)
	}
	if opts.Address != strings.TrimSpace(opts.Address) {
		return configError("address", "must not contain leading or trailing whitespace", nil)
	}
	host, port, err := net.SplitHostPort(opts.Address)
	if err != nil {
		return configError("address", "must be a host:port TCP address", err)
	}
	if host == "" {
		return configError("address", "host is required", nil)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return configError("address", fmt.Sprintf("port %q must be a TCP port in range 1..65535", port), err)
	}
	if opts.Timeout < 0 {
		return configError("timeout", "must not be negative", nil)
	}
	for _, protocol := range opts.ALPN {
		if len(protocol) > 255 {
			return configError("alpn", fmt.Sprintf("protocol %q is longer than 255 bytes", protocol), nil)
		}
	}
	if opts.KeyShareGroups != nil && len(opts.KeyShareGroups) == 0 {
		return configError("key_share_groups", "must not be empty when set", nil)
	}
	for _, group := range opts.KeyShareGroups {
		if !isSupportedKeyShareGroup(group) {
			return configError("key_share_groups", fmt.Sprintf("unsupported group 0x%04x", group), nil)
		}
	}
	return nil
}

func configError(field, message string, err error) error {
	return &ConfigError{
		Field:   field,
		Message: message,
		Err:     err,
	}
}

func buildRetryClientHello(opts Options, cipherSuite uint16, sessionID, random []byte, hrr *helloRetryRequest) ([]byte, error) {
	if hrr.selectedGroup == 0 {
		return nil, errors.New("HelloRetryRequest did not include a selected group")
	}
	if !isAllowedKeyShareGroup(hrr.selectedGroup, normalizedKeyShareGroups(opts)) {
		return nil, fmt.Errorf("HelloRetryRequest selected unsupported group 0x%04x", hrr.selectedGroup)
	}

	return buildTLS13ClientHello(clientHelloSpec{
		opts:          opts,
		cipherSuite:   cipherSuite,
		sessionID:     sessionID,
		random:        random,
		keyShareGroup: hrr.selectedGroup,
		cookie:        hrr.cookie,
		afterHRR:      true,
	})
}

func buildTLS13ClientHello(spec clientHelloSpec) ([]byte, error) {
	var publicKey []byte
	if !spec.emptyKeyShare {
		var err error
		publicKey, err = generateKeyShare(spec.keyShareGroup)
		if err != nil {
			return nil, err
		}
	}

	randomBytes := spec.random
	if len(randomBytes) == 0 {
		randomBytes = make([]byte, 32)
		if _, err := rand.Read(randomBytes); err != nil {
			return nil, err
		}
	}
	if len(randomBytes) != 32 {
		return nil, errors.New("client random must be 32 bytes")
	}
	if len(spec.sessionID) > 32 {
		return nil, errors.New("session ID is too long")
	}

	var body []byte
	body = appendUint16(body, 0x0303)
	body = append(body, randomBytes...)
	body = appendOpaque8(body, spec.sessionID)
	cipherSuites := spec.cipherSuites
	if len(cipherSuites) == 0 {
		cipherSuites = []uint16{spec.cipherSuite}
	}
	body = appendUint16(body, uint16(2*len(cipherSuites)))
	for _, cipherSuite := range cipherSuites {
		body = appendUint16(body, cipherSuite)
	}
	body = append(body, 1, 0)

	extensions := buildClientHelloExtensions(spec, publicKey)
	body = appendOpaque16(body, extensions)

	handshake := []byte{1}
	handshake = appendUint24(handshake, len(body))
	handshake = append(handshake, body...)

	// The initial ClientHello may use legacy_record_version 0x0301 for
	// compatibility; the one sent after a HelloRetryRequest must use 0x0303
	// (RFC 8446 section 5.1), otherwise strict servers answer with
	// protocol_version.
	recordVersion := uint16(0x0301)
	if spec.afterHRR {
		recordVersion = 0x0303
	}
	record := []byte{22}
	record = appendUint16(record, recordVersion)
	record = appendUint16(record, uint16(len(handshake)))
	record = append(record, handshake...)
	return record, nil
}

func generateKeyShare(group uint16) ([]byte, error) {
	var curve ecdh.Curve
	switch group {
	case GroupX25519:
		curve = ecdh.X25519()
	case GroupP256:
		curve = ecdh.P256()
	case GroupP384:
		curve = ecdh.P384()
	case GroupP521:
		curve = ecdh.P521()
	default:
		return nil, fmt.Errorf("unsupported key share group 0x%04x", group)
	}
	privateKey, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return privateKey.PublicKey().Bytes(), nil
}

func buildClientHelloExtensions(spec clientHelloSpec, keyShare []byte) []byte {
	var extensions []byte
	if spec.opts.ServerName != "" && !isIPLiteral(spec.opts.ServerName) {
		var serverName []byte
		serverName = append(serverName, 0)
		serverName = appendOpaque16(serverName, []byte(spec.opts.ServerName))
		extensions = appendExtension(extensions, extensionServerName, appendOpaque16(nil, serverName))
	}

	groups := spec.groups
	if len(groups) == 0 {
		groups = normalizedKeyShareGroups(spec.opts)
	}
	var supportedGroups []byte
	for _, group := range groups {
		supportedGroups = appendUint16(supportedGroups, group)
	}
	extensions = appendExtension(extensions, extensionSupportedGroups, appendOpaque16(nil, supportedGroups))

	var signatureAlgorithms []byte
	for _, algorithm := range clientHelloSignatureAlgorithms {
		signatureAlgorithms = appendUint16(signatureAlgorithms, algorithm)
	}
	extensions = appendExtension(extensions, extensionSignatureAlgorithms, appendOpaque16(nil, signatureAlgorithms))

	extensions = appendExtension(extensions, extensionSupportedVersions, []byte{2, 0x03, 0x04})

	var keyShareEntry []byte
	if !spec.emptyKeyShare {
		keyShareEntry = appendUint16(keyShareEntry, spec.keyShareGroup)
		keyShareEntry = appendOpaque16(keyShareEntry, keyShare)
	}
	extensions = appendExtension(extensions, extensionKeyShare, appendOpaque16(nil, keyShareEntry))

	extensions = appendExtension(extensions, extensionPSKModes, []byte{1, 1})

	if len(spec.cookie) > 0 {
		extensions = appendExtension(extensions, extensionCookie, spec.cookie)
	}

	if len(spec.opts.ALPN) > 0 {
		var protocols []byte
		for _, protocol := range spec.opts.ALPN {
			if len(protocol) == 0 || len(protocol) > 255 {
				continue
			}
			protocols = appendOpaque8(protocols, []byte(protocol))
		}
		if len(protocols) > 0 {
			extensions = appendExtension(extensions, extensionALPN, appendOpaque16(nil, protocols))
		}
	}

	return extensions
}

func readProbeResult(conn net.Conn, result Result) (Result, error) {
	read, err := readProbeRecord(conn, result)
	return read.result, err
}

func readProbeRecord(conn net.Conn, result Result) (readResult, error) {
	return readProbeRecordWith(conn, result, parseServerHello)
}

// serverHelloParser classifies a ServerHello handshake body for a probe.
type serverHelloParser func(body []byte, result Result) readResult

func readProbeRecordWith(conn net.Conn, result Result, parse serverHelloParser) (readResult, error) {
	var handshakePayload []byte
	for i := 0; i < 8; i++ {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			result.Status = statusForNetworkError(err)
			result = withError(result, ErrorCodeReadFailed, stableNetworkError(err))
			return readResult{result: result}, nil
		}

		recordLength := int(binary.BigEndian.Uint16(header[3:5]))
		if recordLength == 0 || recordLength > 18432 {
			result.Status = StatusInconclusive
			result = withError(result, ErrorCodeInvalidRecordLength, fmt.Sprintf("invalid TLS record length %d", recordLength))
			return readResult{result: result}, nil
		}

		payload := make([]byte, recordLength)
		if _, err := io.ReadFull(conn, payload); err != nil {
			result.Status = statusForNetworkError(err)
			result = withError(result, ErrorCodeReadFailed, stableNetworkError(err))
			return readResult{result: result}, nil
		}

		switch header[0] {
		case 20:
			continue
		case 21:
			result.Status = StatusAlert
			result.Alert = describeAlert(payload)
			result.AlertLevel, result.AlertDescription = alertCodes(payload)
			return readResult{result: result}, nil
		case 22:
			handshakePayload = append(handshakePayload, payload...)
			read, needMore := parseHandshakePayloadWithMode(handshakePayload, result, true, parse)
			if needMore {
				continue
			}
			return read, nil
		default:
			result.Status = StatusInconclusive
			result = withError(result, ErrorCodeUnexpectedRecordType, fmt.Sprintf("unexpected TLS record type %d", header[0]))
			return readResult{result: result}, nil
		}
	}

	result.Status = StatusInconclusive
	result = withError(result, ErrorCodeNoServerHelloOrAlert, "server did not send a ServerHello or alert")
	return readResult{result: result}, nil
}

func parseHandshakePayload(payload []byte, result Result) readResult {
	read, _ := parseHandshakePayloadWithMode(payload, result, false, parseServerHello)
	return read
}

func parseHandshakePayloadWithMode(payload []byte, result Result, allowIncomplete bool, parse serverHelloParser) (readResult, bool) {
	for len(payload) >= 4 {
		handshakeType := payload[0]
		handshakeLength := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
		if handshakeLength > len(payload)-4 {
			if allowIncomplete {
				return readResult{result: result}, true
			}
			result.Status = StatusInconclusive
			result = withError(result, ErrorCodeIncompleteHandshake, "incomplete handshake message")
			return readResult{result: result}, false
		}
		body := payload[4 : 4+handshakeLength]
		payload = payload[4+handshakeLength:]

		if handshakeType != 2 {
			continue
		}
		return parse(body, result), false
	}

	if allowIncomplete {
		return readResult{result: result}, true
	}
	result.Status = StatusInconclusive
	result = withError(result, ErrorCodeServerHelloNotFound, "ServerHello not found")
	return readResult{result: result}, false
}

func parseServerHello(body []byte, result Result) readResult {
	if len(body) < 38 {
		result.Status = StatusInconclusive
		result = withError(result, ErrorCodeServerHelloTooShort, "ServerHello is too short")
		return readResult{result: result}
	}

	if bytes.Equal(body[2:34], helloRetryRequestRandom) {
		result.Status = StatusHelloRetryRequest
		result.HelloRetryRequest = true
		hrr, err := parseHelloRetryRequest(body)
		if err != nil {
			result = withError(result, ErrorCodeMalformedHRR, err.Error())
		}
		if hrr != nil {
			result.SelectedGroup = hrr.selectedGroup
			result.SelectedGroupName = keyShareGroupName(hrr.selectedGroup)
		}
		return readResult{result: result, hrr: hrr}
	}

	offset := 34
	sessionIDLength := int(body[offset])
	offset++
	if offset+sessionIDLength+3 > len(body) {
		result.Status = StatusInconclusive
		result = withError(result, ErrorCodeServerHelloTruncated, "ServerHello session ID is truncated")
		return readResult{result: result}
	}
	offset += sessionIDLength

	selectedCipher := binary.BigEndian.Uint16(body[offset : offset+2])
	offset += 2
	if offset >= len(body) {
		result.Status = StatusInconclusive
		result = withError(result, ErrorCodeCompressionMissing, "ServerHello compression method is missing")
		return readResult{result: result}
	}
	offset++
	if offset+2 <= len(body) {
		selectedGroup, err := parseServerHelloSelectedGroup(body[offset:])
		if err == nil && selectedGroup != 0 {
			result.SelectedGroup = selectedGroup
			result.SelectedGroupName = keyShareGroupName(selectedGroup)
		}
	}
	if selectedCipher == result.CipherSuite {
		result.Status = StatusSupported
		return readResult{result: result}
	}

	result.Status = StatusRejected
	result = withError(result, ErrorCodeRejectedCipher, fmt.Sprintf("server selected %s", CipherSuiteName(selectedCipher)))
	return readResult{result: result}
}

func withError(result Result, code ErrorCode, message string) Result {
	result.ErrorCode = code
	result.Error = message
	return result
}

func hrrErrorCode(err error) ErrorCode {
	if err == nil {
		return ""
	}
	if strings.Contains(err.Error(), "unsupported group") {
		return ErrorCodeUnsupportedHRRGroup
	}
	return ErrorCodeMalformedHRR
}

func parseHelloRetryRequest(body []byte) (*helloRetryRequest, error) {
	offset := 34
	sessionIDLength := int(body[offset])
	offset++
	if offset+sessionIDLength+3 > len(body) {
		return nil, errors.New("HelloRetryRequest session ID is truncated")
	}
	offset += sessionIDLength + 3
	if offset+2 > len(body) {
		return nil, errors.New("HelloRetryRequest extensions are missing")
	}
	extensionsLength := int(binary.BigEndian.Uint16(body[offset : offset+2]))
	offset += 2
	if offset+extensionsLength > len(body) {
		return nil, errors.New("HelloRetryRequest extensions are truncated")
	}

	hrr := &helloRetryRequest{}
	extensions := body[offset : offset+extensionsLength]
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return hrr, errors.New("HelloRetryRequest extension header is truncated")
		}
		extensionType := binary.BigEndian.Uint16(extensions[0:2])
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if extensionLength > len(extensions) {
			return hrr, errors.New("HelloRetryRequest extension data is truncated")
		}
		extensionData := extensions[:extensionLength]
		extensions = extensions[extensionLength:]

		switch extensionType {
		case extensionKeyShare:
			if len(extensionData) != 2 {
				return hrr, errors.New("HelloRetryRequest key_share extension is malformed")
			}
			hrr.selectedGroup = binary.BigEndian.Uint16(extensionData)
		case extensionCookie:
			hrr.cookie = append([]byte(nil), extensionData...)
		}
	}

	if hrr.selectedGroup == 0 {
		return hrr, errors.New("HelloRetryRequest selected group is missing")
	}
	return hrr, nil
}

func isSupportedKeyShareGroup(group uint16) bool {
	switch group {
	case GroupX25519, GroupP256, GroupP384, GroupP521:
		return true
	default:
		return false
	}
}

func isAllowedKeyShareGroup(group uint16, groups []uint16) bool {
	for _, allowed := range groups {
		if group == allowed {
			return true
		}
	}
	return false
}

func defaultKeyShareGroups() []uint16 {
	return []uint16{GroupX25519, GroupP256, GroupP384, GroupP521}
}

func normalizedKeyShareGroups(opts Options) []uint16 {
	if len(opts.KeyShareGroups) == 0 {
		return defaultKeyShareGroups()
	}
	return append([]uint16(nil), opts.KeyShareGroups...)
}

func keyShareGroupName(group uint16) string {
	switch group {
	case GroupX25519:
		return "X25519"
	case GroupP256:
		return "P-256"
	case GroupP384:
		return "P-384"
	case GroupP521:
		return "P-521"
	case 0:
		return ""
	default:
		if name, ok := catalogGroupName(group); ok {
			return name
		}
		return fmt.Sprintf("0x%04x", group)
	}
}

func parseServerHelloSelectedGroup(data []byte) (uint16, error) {
	if len(data) < 2 {
		return 0, errors.New("ServerHello extensions are missing")
	}
	extensionsLength := int(binary.BigEndian.Uint16(data[0:2]))
	data = data[2:]
	if extensionsLength > len(data) {
		return 0, errors.New("ServerHello extensions are truncated")
	}
	extensions := data[:extensionsLength]
	for len(extensions) > 0 {
		if len(extensions) < 4 {
			return 0, errors.New("ServerHello extension header is truncated")
		}
		extensionType := binary.BigEndian.Uint16(extensions[0:2])
		extensionLength := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if extensionLength > len(extensions) {
			return 0, errors.New("ServerHello extension data is truncated")
		}
		extensionData := extensions[:extensionLength]
		extensions = extensions[extensionLength:]
		if extensionType != extensionKeyShare {
			continue
		}
		if len(extensionData) < 2 {
			return 0, errors.New("ServerHello key_share extension is malformed")
		}
		return binary.BigEndian.Uint16(extensionData[0:2]), nil
	}
	return 0, nil
}

func statusForNetworkError(err error) Status {
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return StatusClosed
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StatusTimeout
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "connection reset by peer") ||
		strings.Contains(message, "use of closed network connection") {
		return StatusClosed
	}
	return StatusInconclusive
}

func stableNetworkError(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return "connection closed"
	}
	message := strings.ToLower(err.Error())
	if strings.Contains(message, "connection reset by peer") ||
		strings.Contains(message, "use of closed network connection") {
		return "connection closed"
	}
	return err.Error()
}

func describeAlert(payload []byte) string {
	if len(payload) < 2 {
		return "malformed alert"
	}
	return fmt.Sprintf("%s/%s", alertLevelName(payload[0]), alertDescriptionName(payload[1]))
}

func alertCodes(payload []byte) (uint8, uint8) {
	if len(payload) < 2 {
		return 0, 0
	}
	return payload[0], payload[1]
}

func alertLevelName(level byte) string {
	switch level {
	case 1:
		return "warning"
	case 2:
		return "fatal"
	default:
		return fmt.Sprintf("level-%d", level)
	}
}

func alertDescriptionName(description byte) string {
	switch description {
	case 0:
		return "close_notify"
	case 10:
		return "unexpected_message"
	case 20:
		return "bad_record_mac"
	case 22:
		return "record_overflow"
	case 40:
		return "handshake_failure"
	case 42:
		return "bad_certificate"
	case 43:
		return "unsupported_certificate"
	case 44:
		return "certificate_revoked"
	case 45:
		return "certificate_expired"
	case 46:
		return "certificate_unknown"
	case 47:
		return "illegal_parameter"
	case 48:
		return "unknown_ca"
	case 49:
		return "access_denied"
	case 50:
		return "decode_error"
	case 51:
		return "decrypt_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 86:
		return "inappropriate_fallback"
	case 90:
		return "user_canceled"
	case 109:
		return "missing_extension"
	case 110:
		return "unsupported_extension"
	case 112:
		return "unrecognized_name"
	case 115:
		return "unknown_psk_identity"
	case 116:
		return "certificate_required"
	case 120:
		return "no_application_protocol"
	default:
		return fmt.Sprintf("alert-%d", description)
	}
}

func appendExtension(dst []byte, extensionType uint16, data []byte) []byte {
	dst = appendUint16(dst, extensionType)
	return appendOpaque16(dst, data)
}

func appendOpaque8(dst []byte, data []byte) []byte {
	dst = append(dst, byte(len(data)))
	return append(dst, data...)
}

func appendOpaque16(dst []byte, data []byte) []byte {
	dst = appendUint16(dst, uint16(len(data)))
	return append(dst, data...)
}

func appendUint16(dst []byte, value uint16) []byte {
	return append(dst, byte(value>>8), byte(value))
}

func appendUint24(dst []byte, value int) []byte {
	return append(dst, byte(value>>16), byte(value>>8), byte(value))
}
