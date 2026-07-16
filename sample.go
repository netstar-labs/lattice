// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

// Sampling: every polynomial in ML-DSA that isn't computed is squeezed out of
// SHAKE. Four samplers, four distributions (FIPS 204 §7.3):
//
//   expandA      SHAKE128 → uniform mod q, directly in the NTT domain
//   expandS      SHAKE256 → uniform in [−η, η] (the secrets)
//   expandMask   SHAKE256 → uniform in (−γ1, γ1] (the per-signature mask y)
//   sampleInBall SHAKE256 → τ coefficients of ±1 placed by a Fisher–Yates walk
//
// Rejection sampling does the uniformity work: squeeze bytes, keep the ones
// that land in range, squeeze more until full. The XOF stream position after
// a rejection depends only on public data in expandA and on the seed streams
// elsewhere — the retries themselves are part of the specified algorithm.

import "crypto/sha3"

// expandA derives the public matrix Â from ρ. Entry (r,s) comes from its own
// SHAKE128 stream seeded ρ‖s‖r (column byte first — FIPS 204 Algorithm 32),
// so the matrix can be regenerated anywhere from 32 bytes.
func expandA(rho *[32]byte) *matA {
	a := new(matA)
	for r := 0; r < kRank; r++ {
		for s := 0; s < lRank; s++ {
			xof := sha3.NewSHAKE128()
			xof.Write(rho[:])
			xof.Write([]byte{byte(s), byte(r)})
			rejNTTPoly(xof, &a[r][s])
		}
	}
	return a
}

// rejNTTPoly fills p with uniform values mod q: squeeze 3 bytes, mask to 23
// bits, keep if < q (Algorithm 30). Acceptance ≈ 0.9995, so this barely loops.
func rejNTTPoly(xof *sha3.SHAKE, p *poly) {
	var b [3]byte
	for i := 0; i < n; {
		xof.Read(b[:])
		v := int32(b[0]) | int32(b[1])<<8 | int32(b[2]&0x7f)<<16
		if v < q {
			p[i] = v
			i++
		}
	}
}

// expandS derives the secret vectors s1, s2 from ρ′: each polynomial from
// SHAKE256(ρ′‖nonce), nonces 0..ℓ−1 then ℓ..ℓ+k−1 (Algorithm 33).
func expandS(rhoPrime *[64]byte) (s1 vecL, s2 vecK) {
	for i := 0; i < lRank; i++ {
		rejBoundedPoly(rhoPrime, uint16(i), &s1[i])
	}
	for i := 0; i < kRank; i++ {
		rejBoundedPoly(rhoPrime, uint16(lRank+i), &s2[i])
	}
	return
}

// rejBoundedPoly fills p with uniform values in [−η, η] for η = 4: split each
// byte into nibbles, keep z < 9, map to 4 − z (Algorithm 31).
func rejBoundedPoly(rhoPrime *[64]byte, nonce uint16, p *poly) {
	xof := sha3.NewSHAKE256()
	xof.Write(rhoPrime[:])
	xof.Write([]byte{byte(nonce), byte(nonce >> 8)})
	var b [1]byte
	for i := 0; i < n; {
		xof.Read(b[:])
		for _, z := range [2]int32{int32(b[0] & 15), int32(b[0] >> 4)} {
			if z < 9 && i < n {
				p[i] = modQ(int64(eta - z))
				i++
			}
		}
	}
}

// expandMask derives the fresh commitment mask y for one signing attempt:
// polynomial r from 640 bytes of SHAKE256(ρ″‖(κ+r)), each coefficient a
// 20-bit value v mapped to γ1 − v ∈ (−γ1, γ1] (Algorithm 34). κ advances by
// ℓ every retry so no mask is ever reused.
func expandMask(rhoPP *[64]byte, kappa uint16) (y vecL) {
	buf := make([]byte, polyZSize)
	for r := 0; r < lRank; r++ {
		xof := sha3.NewSHAKE256()
		xof.Write(rhoPP[:])
		nonce := kappa + uint16(r)
		xof.Write([]byte{byte(nonce), byte(nonce >> 8)})
		xof.Read(buf)
		unpackBits(buf, 20, func(i int, v uint32) {
			y[r][i] = modQ(int64(gamma1) - int64(v))
		})
	}
	return
}

// sampleInBall expands the challenge hash c̃ into the sparse polynomial c:
// exactly τ coefficients of ±1 (signs from the first 8 squeezed bytes),
// positioned by an in-place Fisher–Yates shuffle driven by rejection-sampled
// indices (Algorithm 29). Sparseness keeps ‖c·s‖∞ ≤ τη = β small.
func sampleInBall(cTilde []byte) (c poly) {
	xof := sha3.NewSHAKE256()
	xof.Write(cTilde)
	var b [8]byte
	xof.Read(b[:])
	var signs uint64
	for i, v := range b {
		signs |= uint64(v) << (8 * i)
	}
	var j [1]byte
	for i := n - tau; i < n; i++ {
		for {
			xof.Read(j[:])
			if int(j[0]) <= i {
				break
			}
		}
		c[i] = c[j[0]]
		if signs&1 == 1 {
			c[j[0]] = q - 1 // −1 mod q
		} else {
			c[j[0]] = 1
		}
		signs >>= 1
	}
	return
}
