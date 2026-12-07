package tlsprobe

import "fmt"

// signatureSchemeNames names the TLS 1.2 SignatureAndHashAlgorithm values
// (RFC 5246 section 7.4.1.4.1) and the TLS 1.3 SignatureScheme values (RFC
// 8446 section 4.2.3) a server can use to sign its ServerKeyExchange.
var signatureSchemeNames = map[uint16]string{
	0x0101: "rsa_pkcs1_md5",
	0x0102: "dsa_md5",
	0x0103: "ecdsa_md5",
	0x0201: "rsa_pkcs1_sha1",
	0x0202: "dsa_sha1",
	0x0203: "ecdsa_sha1",
	0x0301: "rsa_pkcs1_sha224",
	0x0302: "dsa_sha224",
	0x0303: "ecdsa_sha224",
	0x0401: "rsa_pkcs1_sha256",
	0x0402: "dsa_sha256",
	0x0403: "ecdsa_secp256r1_sha256",
	0x0501: "rsa_pkcs1_sha384",
	0x0502: "dsa_sha384",
	0x0503: "ecdsa_secp384r1_sha384",
	0x0601: "rsa_pkcs1_sha512",
	0x0602: "dsa_sha512",
	0x0603: "ecdsa_secp521r1_sha512",
	0x0804: "rsa_pss_rsae_sha256",
	0x0805: "rsa_pss_rsae_sha384",
	0x0806: "rsa_pss_rsae_sha512",
	0x0807: "ed25519",
	0x0808: "ed448",
	0x0809: "rsa_pss_pss_sha256",
	0x080a: "rsa_pss_pss_sha384",
	0x080b: "rsa_pss_pss_sha512",
}

// SignatureSchemeName returns the IANA name of a TLS signature scheme, or its
// hex value when the scheme is unknown.
func SignatureSchemeName(id uint16) string {
	if name, ok := signatureSchemeNames[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", id)
}

// SignatureSchemeHashIsWeak reports whether a signature scheme hashes with MD5
// or SHA-1, which no longer resist collisions.
func SignatureSchemeHashIsWeak(id uint16) bool {
	hash := id >> 8
	return id < 0x0700 && (hash == 1 || hash == 2)
}
