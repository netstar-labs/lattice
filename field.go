// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

// Arithmetic mod q and the rounding/hint machinery of FIPS 204 §7.4.
//
// Every polynomial coefficient in this package is kept fully reduced in
// [0, q). Products are taken in int64 (coefficients are < 2^23, so a product
// is < 2^46) and reduced with modQ — deliberately plain arithmetic instead of
// Montgomery form: an educational implementation optimizes for "matches the
// spec on sight", not cycles.

// modQ reduces a into [0, q).
func modQ(a int64) int32 {
	r := int32(a % q)
	if r < 0 {
		r += q
	}
	return r
}

// centeredQ maps a fully reduced value to its representative in
// [−(q−1)/2, (q−1)/2].
func centeredQ(a int32) int32 {
	if a > (q-1)/2 {
		a -= q
	}
	return a
}

// centered returns a mod± m: the representative of a (mod m) in (−m/2, m/2],
// for even m (FIPS 204 §2.3).
func centered(a, m int32) int32 {
	r := a % m
	if r < 0 {
		r += m
	}
	if r > m/2 {
		r -= m
	}
	return r
}

// power2Round splits a fully reduced r into r1·2^d + r0 with
// r0 ∈ (−2^(d−1), 2^(d−1)] (FIPS 204 Algorithm 35).
func power2Round(r int32) (r1, r0 int32) {
	r0 = centered(r, 1<<d)
	r1 = (r - r0) >> d
	return
}

// decompose splits a fully reduced r into r1·(2γ2) + r0 with
// r0 ∈ (−γ2, γ2], patching the single wrap-around case at q−1 so that
// r1 ∈ [0, 16) always (FIPS 204 Algorithm 36).
func decompose(r int32) (r1, r0 int32) {
	const alpha = 2 * gamma2
	r0 = centered(r, alpha)
	if r-r0 == q-1 {
		return 0, r0 - 1
	}
	return (r - r0) / alpha, r0
}

// highBits and lowBits are the two halves of decompose (Algorithms 37, 38).
func highBits(r int32) int32 { r1, _ := decompose(r); return r1 }
func lowBits(r int32) int32  { _, r0 := decompose(r); return r0 }

// makeHint reports whether adding z to r changes the high bits — the one bit
// of information the verifier needs to recover HighBits(r+z) without knowing
// z (FIPS 204 Algorithm 39). Both inputs are fully reduced.
func makeHint(z, r int32) bool {
	return highBits(modQ(int64(r)+int64(z))) != highBits(r)
}

// useHint recovers HighBits(r+z) from the hint produced by makeHint, valid
// whenever ‖z‖∞ ≤ γ2 (FIPS 204 Algorithm 40 and Lemma 1).
func useHint(h bool, r int32) int32 {
	const m = (q - 1) / (2 * gamma2) // 16
	r1, r0 := decompose(r)
	if !h {
		return r1
	}
	if r0 > 0 {
		return (r1 + 1) % m
	}
	return (r1 - 1 + m) % m
}
