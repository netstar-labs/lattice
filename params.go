// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

// ML-DSA-65 parameter set (FIPS 204, Table 1). This package implements the one
// parameter set NIST recommends for general use (security category 3); the
// constants are named as in the standard so the code reads against the spec.
const (
	n = 256     // polynomial degree: ring is Zq[x]/(x^256+1)
	q = 8380417 // modulus: 2^23 − 2^13 + 1, prime, q ≡ 1 (mod 512) so the NTT fully splits

	d      = 13           // dropped bits: t = t1·2^d + t0
	tau    = 49           // challenge weight: c has τ coefficients in {−1,+1}, the rest 0
	lambda = 192          // collision strength of c̃ in bits; c̃ is λ/4 bytes
	gamma1 = 1 << 19      // y-coefficient range: y ∈ (−γ1, γ1]
	gamma2 = (q - 1) / 32 // low-order rounding range; α = 2γ2 divides q−1
	kRank  = 6            // rows of the matrix A (and length of t, s2, w)
	lRank  = 5            // columns of A (and length of s1, y, z)
	eta    = 4            // secret-coefficient range: s1, s2 ∈ [−η, η]
	beta   = tau * eta    // ‖c·s‖∞ bound used in the rejection conditions
	omega  = 55           // maximum number of 1s in the hint h
)

// Packed sizes (bytes). Each polynomial packs 256 coefficients at a fixed bit
// width; the widths follow from the coefficient ranges above.
const (
	polyT1Size  = n * 10 / 8 // t1 coefficients are 10 bits: (q−1)/2^d < 2^10
	polyT0Size  = n * 13 / 8 // t0 ∈ (−2^12, 2^12], stored as 2^12 − t0 in 13 bits
	polyEtaSize = n * 4 / 8  // s ∈ [−4, 4], stored as 4 − s in 4 bits
	polyZSize   = n * 20 / 8 // z ∈ (−γ1, γ1], stored as γ1 − z in 20 bits
	polyW1Size  = n * 4 / 8  // w1 ∈ [0, 15]: (q−1)/(2γ2) = 16 values in 4 bits

	// PublicKeySize is ρ plus the packed t1 vector: 1952 bytes.
	PublicKeySize = 32 + kRank*polyT1Size
	// PrivateKeySize is ρ‖K‖tr plus packed s1, s2, t0: 4032 bytes.
	PrivateKeySize = 32 + 32 + 64 + lRank*polyEtaSize + kRank*polyEtaSize + kRank*polyT0Size
	// SignatureSize is c̃ plus packed z plus the hint: 3309 bytes.
	SignatureSize = lambda/4 + lRank*polyZSize + omega + kRank
)
