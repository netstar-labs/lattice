// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

import (
	"math/rand"
	"testing"
)

// TestNTTRoundTrip: invNTT(NTT(a)) == a for random polynomials.
func TestNTTRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for trial := 0; trial < 50; trial++ {
		var a, orig poly
		for i := range a {
			a[i] = int32(rng.Intn(q))
		}
		orig = a
		a.ntt()
		a.invNTT()
		if a != orig {
			t.Fatalf("trial %d: NTT round trip mismatch", trial)
		}
	}
}

// TestNTTMultiplication: pointwise NTT-domain multiplication must equal
// schoolbook negacyclic convolution in Zq[x]/(x^256+1). This pins down the
// twiddle table, the transform direction, and the full-splitting claim all
// at once — if any of them were wrong, random polynomials would disagree.
func TestNTTMultiplication(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for trial := 0; trial < 10; trial++ {
		var a, b poly
		for i := range a {
			a[i] = int32(rng.Intn(q))
			b[i] = int32(rng.Intn(q))
		}

		// schoolbook: x^256 ≡ −1
		var want poly
		for i := 0; i < n; i++ {
			for j := 0; j < n; j++ {
				v := int64(a[i]) * int64(b[j]) % q
				k := i + j
				if k >= n {
					want[k-n] = modQ(int64(want[k-n]) - v)
				} else {
					want[k] = modQ(int64(want[k]) + v)
				}
			}
		}

		aHat, bHat := a, b
		aHat.ntt()
		bHat.ntt()
		var got poly
		got.mulHat(&aHat, &bHat)
		got.invNTT()
		if got != want {
			t.Fatalf("trial %d: NTT multiplication != schoolbook", trial)
		}
	}
}

// TestPower2Round: reconstruction and range for every residue near the
// interesting boundaries plus random values.
func TestPower2Round(t *testing.T) {
	check := func(r int32) {
		r1, r0 := power2Round(r)
		if modQ(int64(r1)<<d+int64(r0)) != r {
			t.Fatalf("power2Round(%d): reconstruction failed", r)
		}
		if r0 <= -(1<<(d-1)) || r0 > 1<<(d-1) {
			t.Fatalf("power2Round(%d): r0=%d out of range", r, r0)
		}
		if r1 < 0 || r1 > 1023 {
			t.Fatalf("power2Round(%d): r1=%d out of 10-bit range", r, r1)
		}
	}
	rng := rand.New(rand.NewSource(3))
	for i := int32(0); i < 3*(1<<d); i++ {
		check(i)
		check(q - 1 - i)
	}
	for i := 0; i < 100000; i++ {
		check(int32(rng.Intn(q)))
	}
}

// TestDecompose: reconstruction, range, and the q−1 wrap case.
func TestDecompose(t *testing.T) {
	const alpha = 2 * gamma2
	check := func(r int32) {
		r1, r0 := decompose(r)
		if modQ(int64(r1)*alpha+int64(r0)) != r {
			t.Fatalf("decompose(%d): reconstruction failed", r)
		}
		if r1 < 0 || r1 > 15 {
			t.Fatalf("decompose(%d): r1=%d out of range", r, r1)
		}
	}
	rng := rand.New(rand.NewSource(4))
	for i := int32(0); i < 3*alpha; i++ {
		check(i)
		check(q - 1 - i)
	}
	for i := 0; i < 100000; i++ {
		check(int32(rng.Intn(q)))
	}
}

// TestHintLemma is the correctness core of the whole scheme (FIPS 204
// Lemma 1): for any r and any z with ‖z‖∞ ≤ γ2,
// UseHint(MakeHint(z, r), r) == HighBits(r + z).
func TestHintLemma(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	check := func(r, zc int32) {
		z := modQ(int64(zc))
		h := makeHint(z, r)
		want := highBits(modQ(int64(r) + int64(z)))
		if got := useHint(h, r); got != want {
			t.Fatalf("hint lemma: r=%d z=%d got=%d want=%d", r, zc, got, want)
		}
	}
	for i := 0; i < 500000; i++ {
		check(int32(rng.Intn(q)), int32(rng.Intn(2*gamma2+1))-gamma2)
	}
	// boundary sweep
	for _, r := range []int32{0, 1, gamma2 - 1, gamma2, gamma2 + 1, q - gamma2, q - 2, q - 1} {
		for _, z := range []int32{-gamma2, -1, 0, 1, gamma2} {
			check(r, z)
		}
	}
}

// TestPackRoundTrips: every codec must invert exactly on its valid range.
func TestPackRoundTrips(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	var buf [polyZSize]byte

	var a, b poly
	for i := range a {
		a[i] = int32(rng.Intn(1024)) // t1: 10-bit
	}
	packT1(buf[:], &a)
	unpackT1(buf[:], &b)
	if a != b {
		t.Fatal("t1 round trip failed")
	}

	for i := range a {
		a[i] = modQ(int64(rng.Intn(1<<d)) - (1<<(d-1) - 1)) // t0 range
	}
	packT0(buf[:], &a)
	unpackT0(buf[:], &b)
	if a != b {
		t.Fatal("t0 round trip failed")
	}

	for i := range a {
		a[i] = modQ(int64(rng.Intn(2*eta+1) - eta)) // s range
	}
	packEta(buf[:], &a)
	if err := unpackEta(buf[:], &b); err != nil || a != b {
		t.Fatal("eta round trip failed")
	}

	for i := range a {
		a[i] = modQ(int64(rng.Intn(2*gamma1)) - (gamma1 - 1)) // z range
	}
	packZ(buf[:], &a)
	unpackZ(buf[:], &b)
	if a != b {
		t.Fatal("z round trip failed")
	}
}

// TestHintCodec: pack/unpack round trip, and strict rejection of
// non-canonical encodings.
func TestHintCodec(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for trial := 0; trial < 200; trial++ {
		var h, g [kRank][n]bool
		count := 0
		for count < omega-rng.Intn(omega) {
			i, j := rng.Intn(kRank), rng.Intn(n)
			if !h[i][j] {
				h[i][j] = true
				count++
			}
		}
		var buf [omega + kRank]byte
		hintPack(buf[:], &h)
		if err := hintUnpack(buf[:], &g); err != nil {
			t.Fatalf("valid hint rejected: %v", err)
		}
		if h != g {
			t.Fatal("hint round trip mismatch")
		}
	}

	// non-canonical: unused position byte must be zero
	var h [kRank][n]bool
	h[0][3] = true
	var buf [omega + kRank]byte
	hintPack(buf[:], &h)
	buf[omega-1] = 7
	var g [kRank][n]bool
	if hintUnpack(buf[:], &g) == nil {
		t.Fatal("non-canonical hint accepted")
	}
}
