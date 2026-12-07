package tlsprobe

import (
	"crypto/sha256"
	"encoding/hex"
)

// DHGroup is a well-known finite-field Diffie-Hellman group: a safe prime
// published in an RFC, which many servers and libraries share.
type DHGroup struct {
	// Name is the group with the RFC that defines it.
	Name string
	// Bits is the size of the prime.
	Bits int
	// SHA256 is the hex SHA-256 of the prime as big-endian bytes without
	// leading zeros.
	SHA256 string
}

// dhGroups lists the standardized groups a server can announce. The primes are
// not embedded: a ServerKeyExchange prime is recognised by its SHA-256, and
// the test of this package recomputes every prime from the formula of its RFC
// (the digits of pi for RFC 2409 and RFC 3526, of e for RFC 7919) and checks
// that it is a safe prime with this hash.
var dhGroups = []DHGroup{
	{"RFC 2409 Oakley group 1 (768-bit MODP)", 768, "b52ba6a3026520a6c49d37e4587601801bee500123b3259b6bf03e7cecc3e63d"},
	{"RFC 2409 Oakley group 2 (1024-bit MODP)", 1024, "3f35a3f5f6c4376a744acad409bb22f8d897f949d2311d885adaa890981b67a0"},
	{"RFC 3526 group 5 (1536-bit MODP)", 1536, "64fcc83ec403930bf18393dbc883ccaa1fbb08ac876f77f7aa99748ca945019b"},
	{"RFC 3526 group 14 (2048-bit MODP)", 2048, "d66436f79bbd6b2e38c0ffbd079be904d2641415e2e67140e09448be9a60890e"},
	{"RFC 3526 group 15 (3072-bit MODP)", 3072, "48cf8b092fbce4359d9871abf74f98e25b6163379eaa15cd9087e800c6d1c55c"},
	{"RFC 3526 group 16 (4096-bit MODP)", 4096, "4ee95187682bcb230ad26a95205f6920e84708f6251b3894329b09ec23919e33"},
	{"RFC 3526 group 17 (6144-bit MODP)", 6144, "d1bfe6d0925ce7e4da262b62861514a7755e35831e429f343e7b864848657efd"},
	{"RFC 3526 group 18 (8192-bit MODP)", 8192, "39ab4feab950a3128fb71accb9fc3965d857012e081998a85996e3ea8b3c3bcf"},
	{"RFC 7919 ffdhe2048", 2048, "9cd3b7f336872f46c09428d1bbc19877a4d440512cda8d1c1cf0cd6e33698966"},
	{"RFC 7919 ffdhe3072", 3072, "0eaf67db3a839156d5013494a5318a772b5697d270d721f37f092efc69ea5a17"},
	{"RFC 7919 ffdhe4096", 4096, "4648414224ac881b3d0dc59b466f96d06a558278776807797ecf1f66ff397b3e"},
	{"RFC 7919 ffdhe6144", 6144, "227ac9066b3ddd9e193670cda2388fa884f65ba0cf98b742d1fe77a6687c79c7"},
	{"RFC 7919 ffdhe8192", 8192, "770b14efaf6f049929c523113b3fa99a8d11dab1b18af3609590122075d19833"},
}

// DHGroups returns the well-known groups the probe recognises.
func DHGroups() []DHGroup {
	return append([]DHGroup(nil), dhGroups...)
}

// DHPrimeSHA256 is the hex SHA-256 of a Diffie-Hellman prime given as
// big-endian bytes, ignoring leading zero bytes. Two servers that announce the
// same prime have the same value, whether or not the prime is a known group.
func DHPrimeSHA256(prime []byte) string {
	for len(prime) > 0 && prime[0] == 0 {
		prime = prime[1:]
	}
	sum := sha256.Sum256(prime)
	return hex.EncodeToString(sum[:])
}

// IdentifyDHPrime returns the well-known group whose prime is prime, if any.
func IdentifyDHPrime(prime []byte) (DHGroup, bool) {
	fingerprint := DHPrimeSHA256(prime)
	for _, group := range dhGroups {
		if group.SHA256 == fingerprint {
			return group, true
		}
	}
	return DHGroup{}, false
}
