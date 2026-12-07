package tlsprobe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"math/big"
	"testing"
	"time"
)

// arctanInv returns floor-ish(arctan(1/x) * 2^prec) by the Taylor series.
func arctanInv(x int64, prec uint) *big.Int {
	one := new(big.Int).Lsh(big.NewInt(1), prec)
	x2 := big.NewInt(x * x)
	term := new(big.Int).Div(one, big.NewInt(x))
	total := new(big.Int).Set(term)
	for n, sign := int64(3), int64(-1); term.Sign() != 0; n, sign = n+2, -sign {
		term.Div(term, x2)
		part := new(big.Int).Div(term, big.NewInt(n))
		if sign < 0 {
			total.Sub(total, part)
		} else {
			total.Add(total, part)
		}
	}
	return total
}

// piFixed returns floor(pi * 2^prec) (computed with 64 guard bits).
func piFixed(prec uint) *big.Int {
	const guard = 64
	p := prec + guard
	v := new(big.Int).Mul(big.NewInt(16), arctanInv(5, p))
	v.Sub(v, new(big.Int).Mul(big.NewInt(4), arctanInv(239, p)))
	return v.Rsh(v, guard)
}

// eFixed returns floor(e * 2^prec) (computed with 64 guard bits).
func eFixed(prec uint) *big.Int {
	const guard = 64
	p := prec + guard
	term := new(big.Int).Lsh(big.NewInt(1), p)
	total := new(big.Int).Set(term)
	for k := int64(1); term.Sign() != 0; k++ {
		term.Div(term, big.NewInt(k))
		total.Add(total, term)
	}
	return total.Rsh(total, guard)
}

// modpPrime is 2^n - 2^(n-64) - 1 + 2^64 * (floor(2^(n-130) * pi) + c), the
// formula of RFC 2409 and RFC 3526.
func modpPrime(n uint, c int64) *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), n)
	p.Sub(p, new(big.Int).Lsh(big.NewInt(1), n-64))
	p.Sub(p, big.NewInt(1))
	inner := piFixed(n - 130)
	inner.Add(inner, big.NewInt(c))
	return p.Add(p, inner.Lsh(inner, 64))
}

// ffdhePrime is 2^n - 2^(n-64) + (floor(2^(n-130) * e) + x) * 2^64 - 1, the
// formula of RFC 7919.
func ffdhePrime(n uint, x int64) *big.Int {
	p := new(big.Int).Lsh(big.NewInt(1), n)
	p.Sub(p, new(big.Int).Lsh(big.NewInt(1), n-64))
	inner := eFixed(n - 130)
	inner.Add(inner, big.NewInt(x))
	p.Add(p, inner.Lsh(inner, 64))
	return p.Sub(p, big.NewInt(1))
}

// TestDHGroupTableMatchesTheRFCFormulas recomputes every well-known prime from
// the formula of the RFC that defines it, checks that it is a safe prime, and
// checks that the table holds the SHA-256 of exactly that prime.
func TestDHGroupTableMatchesTheRFCFormulas(t *testing.T) {
	primes := map[string]*big.Int{
		"RFC 2409 Oakley group 1 (768-bit MODP)":  modpPrime(768, 149686),
		"RFC 2409 Oakley group 2 (1024-bit MODP)": modpPrime(1024, 129093),
		"RFC 3526 group 5 (1536-bit MODP)":        modpPrime(1536, 741804),
		"RFC 3526 group 14 (2048-bit MODP)":       modpPrime(2048, 124476),
		"RFC 3526 group 15 (3072-bit MODP)":       modpPrime(3072, 1690314),
		"RFC 3526 group 16 (4096-bit MODP)":       modpPrime(4096, 240904),
		"RFC 3526 group 17 (6144-bit MODP)":       modpPrime(6144, 929484),
		"RFC 3526 group 18 (8192-bit MODP)":       modpPrime(8192, 4743158),
		"RFC 7919 ffdhe2048":                      ffdhePrime(2048, 560316),
		"RFC 7919 ffdhe3072":                      ffdhePrime(3072, 2625351),
		"RFC 7919 ffdhe4096":                      ffdhePrime(4096, 5736041),
		"RFC 7919 ffdhe6144":                      ffdhePrime(6144, 15705020),
		"RFC 7919 ffdhe8192":                      ffdhePrime(8192, 10965728),
	}
	if len(primes) != len(dhGroups) {
		t.Fatalf("the test knows %d groups, the table %d", len(primes), len(dhGroups))
	}
	for _, group := range dhGroups {
		group := group
		p, ok := primes[group.Name]
		if !ok {
			t.Fatalf("group %q has no formula in this test", group.Name)
		}
		t.Run(group.Name, func(t *testing.T) {
			t.Parallel()
			if p.BitLen() != group.Bits {
				t.Errorf("prime has %d bits, table says %d", p.BitLen(), group.Bits)
			}
			sum := sha256.Sum256(p.Bytes())
			if got := hex.EncodeToString(sum[:]); got != group.SHA256 {
				t.Errorf("SHA-256 = %s, table has %s", got, group.SHA256)
			}
			if testing.Short() && group.Bits > 4096 {
				return // the primality test of the largest groups takes seconds
			}
			q := new(big.Int).Rsh(new(big.Int).Sub(p, big.NewInt(1)), 1)
			if !p.ProbablyPrime(0) || !q.ProbablyPrime(0) {
				t.Errorf("the prime from the RFC formula is not a safe prime")
			}
		})
	}
}

func TestIdentifyDHPrime(t *testing.T) {
	ffdhe2048 := ffdhePrime(2048, 560316).Bytes()
	if group, ok := IdentifyDHPrime(ffdhe2048); !ok || group.Name != "RFC 7919 ffdhe2048" || group.Bits != 2048 {
		t.Fatalf("IdentifyDHPrime(ffdhe2048) = %+v, %t", group, ok)
	}
	// Leading zero bytes do not matter.
	if _, ok := IdentifyDHPrime(append([]byte{0, 0}, ffdhe2048...)); !ok {
		t.Fatal("a prime with leading zero bytes must still be recognised")
	}
	// A different prime of the same size is not a known group, and a prime that
	// differs in one bit is not either.
	altered := append([]byte(nil), ffdhe2048...)
	altered[len(altered)-1] ^= 1
	if _, ok := IdentifyDHPrime(altered); ok {
		t.Fatal("a prime that differs by one bit must not be recognised")
	}
	if DHPrimeSHA256(altered) == DHPrimeSHA256(ffdhe2048) {
		t.Fatal("different primes must have different fingerprints")
	}
	if len(DHGroups()) != len(dhGroups) {
		t.Fatal("DHGroups must list every group")
	}
}

// dhExchangeWithPrime builds a DHE ServerKeyExchange that announces prime.
func dhExchangeWithPrime(prime []byte) []byte {
	var out []byte
	out = appendOpaque16(out, prime)
	out = appendOpaque16(out, []byte{2})
	out = appendOpaque16(out, make([]byte, len(prime)))
	return append(out, make([]byte, 40)...) // signature
}

func TestSelectDHParametersNamesAWellKnownPrime(t *testing.T) {
	oakley2 := modpPrime(1024, 129093).Bytes()
	custom := append([]byte{0xC0}, make([]byte, 127)...) // a 1024-bit number that is no known group
	for _, tc := range []struct {
		name      string
		prime     []byte
		wantGroup string
	}{
		{"Oakley group 2", oakley2, "RFC 2409 Oakley group 2 (1024-bit MODP)"},
		{"ffdhe3072", ffdhePrime(3072, 2625351).Bytes(), "RFC 7919 ffdhe3072"},
		{"custom prime", custom, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suite := DHECipherSuites(tls.VersionTLS12)[0]
			address, _ := dhFixture(t, tls.VersionTLS12, suite, dhExchangeWithPrime(tc.prime))
			result := SelectDHParameters(context.Background(), Options{Address: address, Timeout: time.Second}, tls.VersionTLS12)
			if result.Status != StatusSupported {
				t.Fatalf("result = %+v", result)
			}
			if result.DHGroup != tc.wantGroup {
				t.Errorf("DHGroup = %q, want %q", result.DHGroup, tc.wantGroup)
			}
			if result.DHPrimeSHA256 != DHPrimeSHA256(tc.prime) || len(result.DHPrimeSHA256) != 64 {
				t.Errorf("DHPrimeSHA256 = %q, want the fingerprint of the announced prime", result.DHPrimeSHA256)
			}
		})
	}
}
