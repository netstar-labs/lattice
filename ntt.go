// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

// The number-theoretic transform over Zq[x]/(x^256+1) (FIPS 204 §7.5).
//
// q ≡ 1 (mod 512), so Zq contains a primitive 512th root of unity ζ = 1753
// and x^256+1 factors completely into 256 linear terms. The NTT evaluates a
// polynomial at the odd powers of ζ, turning ring multiplication into 256
// independent coefficient products — an FFT over a finite field.
//
// The twiddle factors ζ^brv(k) are computed at init from their definition
// rather than pasted in as a 256-entry table: nothing to mistype, and the
// derivation is the documentation.

const zeta = 1753 // primitive 512th root of unity mod q

var (
	zetas  [n]int32 // zetas[k] = ζ^brv8(k) mod q
	inv256 int32    // n⁻¹ mod q, the inverse-NTT scale factor
)

func init() {
	for k := range zetas {
		zetas[k] = powQ(zeta, uint32(brv8(uint8(k))))
	}
	inv256 = powQ(n, q-2) // Fermat: a⁻¹ = a^(q−2) mod q
}

// brv8 reverses the bits of an 8-bit value.
func brv8(x uint8) uint8 {
	x = x>>4 | x<<4
	x = (x&0xcc)>>2 | (x&0x33)<<2
	x = (x&0xaa)>>1 | (x&0x55)<<1
	return x
}

// powQ computes base^exp mod q by square-and-multiply.
func powQ(base int32, exp uint32) int32 {
	r := int64(1)
	b := int64(base)
	for ; exp > 0; exp >>= 1 {
		if exp&1 == 1 {
			r = r * b % q
		}
		b = b * b % q
	}
	return int32(r)
}

// ntt transforms a into the NTT domain in place (FIPS 204 Algorithm 41):
// the standard iterative Cooley–Tukey butterfly, halving the stride each
// layer, consuming zetas[1..255] in order.
func (a *poly) ntt() {
	k := 0
	for length := n / 2; length > 0; length >>= 1 {
		for start := 0; start < n; start += 2 * length {
			k++
			z := int64(zetas[k])
			for j := start; j < start+length; j++ {
				t := modQ(z * int64(a[j+length]))
				a[j+length] = modQ(int64(a[j]) - int64(t))
				a[j] = modQ(int64(a[j]) + int64(t))
			}
		}
	}
}

// invNTT is the inverse transform (FIPS 204 Algorithm 42): Gentleman–Sande
// butterflies walking the zetas table backward and negated, then a final
// scale by n⁻¹.
func (a *poly) invNTT() {
	k := n
	for length := 1; length < n; length <<= 1 {
		for start := 0; start < n; start += 2 * length {
			k--
			z := int64(q - zetas[k]) // −ζ^brv(k) mod q
			for j := start; j < start+length; j++ {
				t := a[j]
				a[j] = modQ(int64(t) + int64(a[j+length]))
				a[j+length] = modQ(z * (int64(t) - int64(a[j+length])))
			}
		}
	}
	for i := range a {
		a[i] = modQ(int64(a[i]) * int64(inv256))
	}
}
