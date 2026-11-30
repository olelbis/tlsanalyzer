package starttls

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"
)

// readUntilString reads from the client side of a scripted server until the
// data ends with suffix.
func readUntilString(t *testing.T, r *bufio.Reader, suffix string) string {
	t.Helper()
	var got []byte
	for !strings.HasSuffix(string(got), suffix) {
		b, err := r.ReadByte()
		if err != nil {
			t.Errorf("server read: %v (got %q, want suffix %q)", err, got, suffix)
			return string(got)
		}
		got = append(got, b)
	}
	return string(got)
}

const xmppStreamHeader = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' id='1' from='chat.example' version='1.0'>"

func TestUpgradeXMPP(t *testing.T) {
	for _, tc := range []struct {
		protocol  Protocol
		namespace string
	}{{XMPP, "xmlns='jabber:client'"}, {XMPPServer, "xmlns='jabber:server'"}} {
		t.Run(string(tc.protocol), func(t *testing.T) {
			client := script(t, func(r *bufio.Reader, w net.Conn) {
				header := readUntilString(t, r, ">")
				header += readUntilString(t, r, ">")
				if !strings.Contains(header, "to='chat.example'") || !strings.Contains(header, tc.namespace) || !strings.Contains(header, "version='1.0'") {
					t.Errorf("stream header = %q, want the domain, %s and version 1.0", header, tc.namespace)
				}
				send(w, xmppStreamHeader+"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms>"+
					"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls></stream:features>")
				if request := readUntilString(t, r, "/>"); request != "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>" {
					t.Errorf("starttls request = %q", request)
				}
				send(w, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>TLSBYTES")
			})
			if err := Upgrade(client, tc.protocol, 2*time.Second, WithServerName("chat.example")); err != nil {
				t.Fatalf("Upgrade() = %v", err)
			}
			readMarker(t, client, "TLSBYTES")
		})
	}
}

func TestUpgradeXMPPEscapesTheDomain(t *testing.T) {
	client := script(t, func(r *bufio.Reader, w net.Conn) {
		header := readUntilString(t, r, ">") + readUntilString(t, r, ">")
		if !strings.Contains(header, "to='a&apos;&gt;&lt;b'") || strings.Contains(header, "to='a'><b'") {
			t.Errorf("stream header = %q, want the domain escaped", header)
		}
		send(w, "<stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>")
	})
	_ = Upgrade(client, XMPP, time.Second, WithServerName("a'><b"))
}

func TestUpgradeXMPPFailures(t *testing.T) {
	tests := []struct {
		name       string
		serverName string
		reply      func(w net.Conn, r *bufio.Reader)
		want       string
	}{
		{"no server name", "", nil, "needs the XMPP domain"},
		{"stream error", "chat.example", func(w net.Conn, r *bufio.Reader) {
			send(w, "<stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error>")
		}, "refused the stream (host-unknown)"},
		{"no STARTTLS offered", "chat.example", func(w net.Conn, r *bufio.Reader) {
			send(w, xmppStreamHeader+"<stream:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>")
		}, "does not offer STARTTLS"},
		{"empty features", "chat.example", func(w net.Conn, r *bufio.Reader) {
			send(w, xmppStreamHeader+"<stream:features/>")
		}, "does not offer STARTTLS"},
		{"failure", "chat.example", func(w net.Conn, r *bufio.Reader) {
			send(w, xmppStreamHeader+"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>")
			readUntilString(t, r, "/>")
			send(w, "<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
		}, "answered <failure/>"},
		{"closed", "chat.example", func(w net.Conn, r *bufio.Reader) {}, "read the stream features"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := script(t, func(r *bufio.Reader, w net.Conn) {
				if tt.reply == nil {
					return
				}
				readUntilString(t, r, ">")
				readUntilString(t, r, ">")
				tt.reply(w, r)
			})
			err := Upgrade(client, XMPP, time.Second, WithServerName(tt.serverName))
			if err == nil || !IsError(err) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Upgrade() = %v, want a STARTTLS error containing %q", err, tt.want)
			}
		})
	}
}

func TestLDAPStartTLSRequestEncoding(t *testing.T) {
	// SEQUENCE { INTEGER 1, [APPLICATION 23] { [0] "1.3.6.1.4.1.1466.20037" } }
	want := "301d020101" + "7718" + "8016" + "312e332e362e312e342e312e313436362e3230303337"
	if got := hexString(ldapStartTLSRequest); got != want {
		t.Fatalf("request = %s, want %s", got, want)
	}
	if int(ldapStartTLSRequest[1]) != len(ldapStartTLSRequest)-2 {
		t.Fatalf("outer length %d does not match the content %d", ldapStartTLSRequest[1], len(ldapStartTLSRequest)-2)
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&0xf])
	}
	return string(out)
}

// ldapResponse builds an LDAPMessage with the given messageID that carries an
// ExtendedResponse with resultCode code and empty matchedDN and diagnostics.
func ldapResponse(messageID, code byte) []byte {
	op := []byte{0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00}
	message := []byte{0x02, 0x01, messageID, 0x78, byte(len(op))}
	message = append(message, op...)
	return append([]byte{0x30, byte(len(message))}, message...)
}

func TestUpgradeLDAP(t *testing.T) {
	client := script(t, func(r *bufio.Reader, w net.Conn) {
		request := make([]byte, len(ldapStartTLSRequest))
		if _, err := r.Read(request); err != nil || string(request) != string(ldapStartTLSRequest) {
			t.Errorf("server read %x, %v, want the StartTLS request", request, err)
		}
		send(w, string(ldapResponse(1, 0))+"TLSBYTES")
	})
	if err := Upgrade(client, LDAP, 2*time.Second); err != nil {
		t.Fatalf("Upgrade() = %v", err)
	}
	readMarker(t, client, "TLSBYTES")
}

func TestUpgradeLDAPLongFormLength(t *testing.T) {
	// A server may add a responseName (the StartTLS OID, [10]) and use the
	// long length form for the outer sequence.
	oid := "1.3.6.1.4.1.1466.20037"
	op := append([]byte{0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x8a, byte(len(oid))}, oid...)
	body := append([]byte{0x02, 0x01, 0x01, 0x78, byte(len(op))}, op...)
	message := append([]byte{0x30, 0x81, byte(len(body))}, body...)
	client := script(t, func(r *bufio.Reader, w net.Conn) {
		_, _ = r.Read(make([]byte, 64))
		send(w, string(message)+"TLSBYTES")
	})
	if err := Upgrade(client, LDAP, 2*time.Second); err != nil {
		t.Fatalf("Upgrade() = %v", err)
	}
	readMarker(t, client, "TLSBYTES")
}

func TestUpgradeLDAPFailures(t *testing.T) {
	tests := []struct {
		name  string
		reply []byte
		want  string
	}{
		{"protocol error", ldapResponse(1, 2), "result code 2 (protocolError)"},
		{"unavailable", ldapResponse(1, 52), "result code 52 (unavailable)"},
		{"unknown code", ldapResponse(1, 99), "result code 99 (unknown)"},
		{"notice of disconnection", ldapResponse(0, 52), "unsolicited notification"},
		{"another message", ldapResponse(7, 0), "does not carry the messageID"},
		{"not LDAP", []byte("HTTP/1.1 400 Bad Request\r\n\r\n"), "read the StartTLS answer"},
		{"not an ExtendedResponse", []byte{0x30, 0x05, 0x02, 0x01, 0x01, 0x65, 0x00}, "not an ExtendedResponse"},
		{"oversized", []byte{0x30, 0x82, 0x40, 0x00}, "too long"},
		{"closed", nil, "read the StartTLS answer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := script(t, func(r *bufio.Reader, w net.Conn) {
				_, _ = r.Read(make([]byte, 64))
				send(w, string(tt.reply))
			})
			err := Upgrade(client, LDAP, time.Second)
			if err == nil || !IsError(err) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Upgrade() = %v, want a STARTTLS error containing %q", err, tt.want)
			}
		})
	}
}

func TestDialContextPassesTheServerName(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	seen := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		header := readUntilString(t, r, ">") + readUntilString(t, r, ">")
		seen <- header
		send(conn, "<stream:error><host-unknown/></stream:error>")
	}()
	dial := DialContext(XMPP, time.Second, nil, WithServerName("im.example"))
	if _, err := dial(t.Context(), "tcp", listener.Addr().String()); err == nil {
		t.Fatal("dial succeeded against a server that refuses the stream")
	}
	if header := <-seen; !strings.Contains(header, "to='im.example'") {
		t.Fatalf("stream header = %q, want the server name", header)
	}
}

func TestUpgradeLDAPTimeoutSuggestsLongerTimeout(t *testing.T) {
	client := script(t, func(r *bufio.Reader, w net.Conn) {
		_, _ = r.Read(make([]byte, 64))
		time.Sleep(500 * time.Millisecond)
	})
	err := Upgrade(client, LDAP, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "longer --timeout") {
		t.Fatalf("Upgrade() = %v, want a hint about --timeout", err)
	}
}
