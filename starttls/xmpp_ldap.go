package starttls

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"strings"
)

const (
	xmppTLSNamespace = "urn:ietf:params:xml:ns:xmpp-tls"
	// maxXMLBytes bounds what is read while looking for the end of the stream
	// features or of the starttls answer.
	maxXMLBytes = 64 * 1024
)

// xmppNamespace is the content namespace of the stream: jabber:client for a
// client connection (port 5222) and jabber:server for a server-to-server one
// (port 5269).
func xmppNamespace(p Protocol) string {
	if p == XMPPServer {
		return "jabber:server"
	}
	return "jabber:client"
}

// readUntil reads one byte at a time until done reports that the data read so
// far is enough. Reading byte by byte guarantees that nothing past the answer,
// such as the first bytes of the TLS handshake, is consumed.
func readUntil(conn net.Conn, done func(data []byte) bool) ([]byte, error) {
	var data []byte
	buf := make([]byte, 1)
	for len(data) < maxXMLBytes {
		n, err := conn.Read(buf)
		if n == 1 {
			data = append(data, buf[0])
			if done(data) {
				return data, nil
			}
		}
		if err != nil {
			return data, err
		}
	}
	return data, errors.New("answer is too long")
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "'", "&apos;", `"`, "&quot;").Replace(s)
}

// upgradeXMPP opens a stream (RFC 6120 section 4.7), checks that the stream
// features offer STARTTLS and sends the starttls request (section 5.4.2). The
// server answers <proceed/> and the TLS handshake follows on the same
// connection. The stream header names the XMPP domain, which is the server
// name the caller passes; without it a server cannot tell which domain is
// meant.
func upgradeXMPP(conn net.Conn, p Protocol, serverName string) error {
	fail := func(msg string, err error) error { return &Error{Protocol: p, Message: msg, Err: err} }

	if serverName == "" {
		return fail("the stream header needs the XMPP domain; pass --sni or a host name", nil)
	}
	header := fmt.Sprintf("<?xml version='1.0'?><stream:stream to='%s' xmlns='%s' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>",
		xmlEscape(serverName), xmppNamespace(p))
	if _, err := conn.Write([]byte(header)); err != nil {
		return fail("send the stream header", err)
	}

	features, err := readUntil(conn, func(data []byte) bool {
		return bytes.Contains(data, []byte("</stream:features>")) ||
			bytes.Contains(data, []byte("</features>")) ||
			bytes.Contains(data, []byte("<stream:features/>")) ||
			bytes.Contains(data, []byte("</stream:error>"))
	})
	if err != nil {
		return fail("read the stream features", err)
	}
	if bytes.Contains(features, []byte("<stream:error")) {
		return fail(fmt.Sprintf("the server refused the stream (%s); name the XMPP domain with --sni", xmppErrorCondition(features)), nil)
	}
	if !bytes.Contains(features, []byte("<starttls")) || !bytes.Contains(features, []byte(xmppTLSNamespace)) {
		return fail("the server does not offer STARTTLS", nil)
	}

	if _, err := conn.Write([]byte("<starttls xmlns='" + xmppTLSNamespace + "'/>")); err != nil {
		return fail("send starttls", err)
	}
	answer, err := readUntil(conn, func(data []byte) bool {
		if bytes.Contains(data, []byte("<failure")) {
			return true
		}
		if i := bytes.Index(data, []byte("<proceed")); i >= 0 {
			return bytes.IndexByte(data[i:], '>') >= 0
		}
		return false
	})
	if err != nil {
		return fail("read the starttls answer", err)
	}
	if bytes.Contains(answer, []byte("<failure")) {
		return fail("STARTTLS was refused (the server answered <failure/>)", nil)
	}
	return nil
}

// xmppErrorCondition names the defined condition of a stream error, such as
// host-unknown, when the answer carries one.
func xmppErrorCondition(data []byte) string {
	text := string(data)
	i := strings.Index(text, "<stream:error")
	if i < 0 {
		return "stream error"
	}
	rest := text[i:]
	for _, condition := range []string{"host-unknown", "host-gone", "invalid-namespace", "unsupported-version", "improper-addressing", "not-authorized", "policy-violation", "bad-format", "bad-namespace-prefix", "internal-server-error", "see-other-host", "system-shutdown"} {
		if strings.Contains(rest, "<"+condition) {
			return condition
		}
	}
	return "stream error"
}

// ldapStartTLSRequest is the StartTLS extended operation (RFC 4511 section
// 4.14.1) as an LDAPMessage with messageID 1: an ExtendedRequest whose
// requestName is 1.3.6.1.4.1.1466.20037 and which has no requestValue.
var ldapStartTLSRequest = append([]byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16}, []byte("1.3.6.1.4.1.1466.20037")...)

const (
	berSequence         = 0x30
	berInteger          = 0x02
	berEnumerated       = 0x0a
	ldapExtendedRequest = 0x77
	ldapExtendedResult  = 0x78
	maxLDAPMessageBytes = 4096
)

// ldapResultNames are the result codes a StartTLS answer commonly carries
// (RFC 4511 section 4.1.9).
var ldapResultNames = map[int]string{
	1:  "operationsError",
	2:  "protocolError",
	7:  "authMethodNotSupported",
	8:  "strongerAuthRequired",
	50: "insufficientAccessRights",
	51: "busy",
	52: "unavailable",
	53: "unwillingToPerform",
}

// upgradeLDAP sends the StartTLS extended operation and checks that the
// server answers with resultCode success. No bind and no search is sent.
func upgradeLDAP(conn net.Conn) error {
	fail := func(msg string, err error) error { return &Error{Protocol: LDAP, Message: msg, Err: err} }

	if _, err := conn.Write(ldapStartTLSRequest); err != nil {
		return fail("send the StartTLS request", err)
	}
	message, err := readBER(conn, berSequence)
	if err != nil {
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return fail("read the StartTLS answer (no answer in time; a slow server may need a longer --timeout)", err)
		}
		return fail("read the StartTLS answer", err)
	}

	// LDAPMessage ::= SEQUENCE { messageID INTEGER, protocolOp, ... }
	id, rest, err := berElement(message, berInteger)
	if err != nil {
		return fail("the answer is not an LDAP message", err)
	}
	if len(id) != 1 || id[0] != 1 {
		// messageID 0 is an unsolicited notification, such as the notice of
		// disconnection a server sends when it cannot serve the request.
		if len(id) == 1 && id[0] == 0 {
			return fail("the server sent an unsolicited notification (notice of disconnection) instead of answering", nil)
		}
		return fail("the answer does not carry the messageID of the request", nil)
	}
	op, _, err := berElement(rest, ldapExtendedResult)
	if err != nil {
		return fail("the answer is not an ExtendedResponse (the server may not speak LDAP)", err)
	}
	// ExtendedResponse ::= [APPLICATION 24] SEQUENCE { resultCode ENUMERATED, ... }
	code, _, err := berElement(op, berEnumerated)
	if err != nil || len(code) != 1 {
		return fail("the ExtendedResponse has no resultCode", err)
	}
	if code[0] != 0 {
		name := ldapResultNames[int(code[0])]
		if name == "" {
			name = "unknown"
		}
		return fail(fmt.Sprintf("StartTLS was refused with LDAP result code %d (%s)", code[0], name), nil)
	}
	return nil
}

// readBER reads exactly one BER element with the given tag from conn and
// returns its content. It never reads past the element.
func readBER(conn net.Conn, tag byte) ([]byte, error) {
	header := make([]byte, 2)
	if _, err := readFull(conn, header); err != nil {
		return nil, err
	}
	if header[0] != tag {
		return nil, fmt.Errorf("unexpected tag 0x%02x, want 0x%02x", header[0], tag)
	}
	length := int(header[1])
	if length >= 0x80 {
		count := length & 0x7f
		if count == 0 || count > 2 {
			return nil, errors.New("unsupported BER length")
		}
		extra := make([]byte, count)
		if _, err := readFull(conn, extra); err != nil {
			return nil, err
		}
		length = 0
		for _, b := range extra {
			length = length<<8 | int(b)
		}
	}
	if length > maxLDAPMessageBytes {
		return nil, fmt.Errorf("message of %d bytes is too long", length)
	}
	content := make([]byte, length)
	if _, err := readFull(conn, content); err != nil {
		return nil, err
	}
	return content, nil
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			if total == len(buf) {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

// berElement parses the first BER element of data, which must have the given
// tag, and returns its content and what follows it.
func berElement(data []byte, tag byte) (content, rest []byte, err error) {
	if len(data) < 2 {
		return nil, nil, errors.New("truncated element")
	}
	if data[0] != tag {
		return nil, nil, fmt.Errorf("unexpected tag 0x%02x, want 0x%02x", data[0], tag)
	}
	length, offset := int(data[1]), 2
	if length >= 0x80 {
		count := length & 0x7f
		if count == 0 || count > 2 || len(data) < 2+count {
			return nil, nil, errors.New("unsupported BER length")
		}
		length = 0
		for _, b := range data[2 : 2+count] {
			length = length<<8 | int(b)
		}
		offset = 2 + count
	}
	if len(data) < offset+length {
		return nil, nil, errors.New("truncated element")
	}
	return data[offset : offset+length], data[offset+length:], nil
}
