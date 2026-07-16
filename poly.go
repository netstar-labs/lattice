// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

// Polynomials and the module vectors built from them. ML-DSA works over a
// module: vectors and matrices whose entries are ring elements. ML-DSA-65
// uses a 6×5 matrix A, length-5 vectors (s1, y, z) and length-6 vectors
// (s2, t, w, h).

// poly is a ring element: 256 coefficients, each fully reduced in [0, q).
type poly [n]int32

// vecL is a length-ℓ (5) vector of polynomials.
type vecL [lRank]poly

// vecK is a length-k (6) vector of polynomials.
type vecK [kRank]poly

// matA is the public k×ℓ matrix, always held in the NTT domain.
type matA [kRank][lRank]poly

func (c *poly) add(a, b *poly) {
	for i := range c {
		c[i] = modQ(int64(a[i]) + int64(b[i]))
	}
}

func (c *poly) sub(a, b *poly) {
	for i := range c {
		c[i] = modQ(int64(a[i]) - int64(b[i]))
	}
}

// mulHat is coefficient-wise multiplication in the NTT domain — because
// x^256+1 splits completely mod q, this IS ring multiplication there.
func (c *poly) mulHat(a, b *poly) {
	for i := range c {
		c[i] = modQ(int64(a[i]) * int64(b[i]))
	}
}

// normExceeds reports whether any centered coefficient satisfies
// |c| ≥ bound. Signing uses this for the rejection conditions; verification
// for the z range check.
func (a *poly) normExceeds(bound int32) bool {
	for i := range a {
		c := centeredQ(a[i])
		if c < 0 {
			c = -c
		}
		if c >= bound {
			return true
		}
	}
	return false
}

func (v *vecL) ntt() {
	for i := range v {
		v[i].ntt()
	}
}

func (v *vecK) ntt() {
	for i := range v {
		v[i].ntt()
	}
}

func (v *vecK) invNTT() {
	for i := range v {
		v[i].invNTT()
	}
}

// mulMat computes ŵ = Â∘ŷ in the NTT domain: each row of A dotted with y.
func (w *vecK) mulMat(a *matA, y *vecL) {
	var t poly
	for i := range w {
		w[i] = poly{}
		for j := range y {
			t.mulHat(&a[i][j], &y[j])
			w[i].add(&w[i], &t)
		}
	}
}

// mulScalarHat multiplies every element of the vector by ĉ in the NTT domain
// and inverts the transform — the c·s1, c·s2, c·t0 products of sign/verify.
func mulScalarHatL(cHat *poly, v *vecL) (out vecL) {
	for i := range v {
		out[i].mulHat(cHat, &v[i])
		out[i].invNTT()
	}
	return
}

func mulScalarHatK(cHat *poly, v *vecK) (out vecK) {
	for i := range v {
		out[i].mulHat(cHat, &v[i])
		out[i].invNTT()
	}
	return
}
