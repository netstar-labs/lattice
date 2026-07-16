// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

// Bit-packing (FIPS 204 §7.1). Every codec here is the same move at a
// different width: 256 coefficients written LSB-first into a byte stream.
// Signed ranges are stored as an offset from the top of the range (b − w for
// range [−a, b]), exactly as the standard's BitPack does.

import "errors"

// packBits writes 256 values of the given bit width, little-endian bit order.
func packBits(dst []byte, bits uint, get func(i int) uint32) {
	var acc uint64
	var nbits uint
	o := 0
	for i := 0; i < n; i++ {
		acc |= uint64(get(i)) << nbits
		nbits += bits
		for nbits >= 8 {
			dst[o] = byte(acc)
			o++
			acc >>= 8
			nbits -= 8
		}
	}
}

// unpackBits reads 256 values of the given bit width, little-endian bit order.
func unpackBits(src []byte, bits uint, set func(i int, v uint32)) {
	var acc uint64
	var nbits uint
	o := 0
	mask := uint32(1)<<bits - 1
	for i := 0; i < n; i++ {
		for nbits < bits {
			acc |= uint64(src[o]) << nbits
			o++
			nbits += 8
		}
		set(i, uint32(acc)&mask)
		acc >>= bits
		nbits -= bits
	}
}

// t1: unsigned 10-bit coefficients (public key).
func packT1(dst []byte, p *poly) {
	packBits(dst, 10, func(i int) uint32 { return uint32(p[i]) })
}
func unpackT1(src []byte, p *poly) {
	unpackBits(src, 10, func(i int, v uint32) { p[i] = int32(v) })
}

// t0 ∈ (−2^12, 2^12]: stored as 2^12 − t0 in 13 bits (private key).
func packT0(dst []byte, p *poly) {
	packBits(dst, 13, func(i int) uint32 { return uint32(1<<(d-1) - centeredQ(p[i])) })
}
func unpackT0(src []byte, p *poly) {
	unpackBits(src, 13, func(i int, v uint32) { p[i] = modQ(int64(1<<(d-1)) - int64(v)) })
}

// s ∈ [−η, η]: stored as η − s in 4 bits (private key).
func packEta(dst []byte, p *poly) {
	packBits(dst, 4, func(i int) uint32 { return uint32(eta - centeredQ(p[i])) })
}
func unpackEta(src []byte, p *poly) error {
	var bad bool
	unpackBits(src, 4, func(i int, v uint32) {
		if v > 2*eta {
			bad = true
			return
		}
		p[i] = modQ(int64(eta) - int64(v))
	})
	if bad {
		return errors.New("lattice: secret coefficient out of range")
	}
	return nil
}

// z ∈ (−γ1, γ1]: stored as γ1 − z in 20 bits (signature).
func packZ(dst []byte, p *poly) {
	packBits(dst, 20, func(i int) uint32 { return uint32(int64(gamma1) - int64(centeredQ(p[i]))) })
}
func unpackZ(src []byte, p *poly) {
	unpackBits(src, 20, func(i int, v uint32) { p[i] = modQ(int64(gamma1) - int64(v)) })
}

// w1 ∈ [0, 15]: unsigned 4-bit coefficients, the value the challenge hash
// commits to. w1Encode is its concatenation across the vector (Algorithm 28).
func w1Encode(w1 *vecK) []byte {
	out := make([]byte, kRank*polyW1Size)
	for i := range w1 {
		packBits(out[i*polyW1Size:], 4, func(j int) uint32 { return uint32(w1[i][j]) })
	}
	return out
}

// hintPack encodes the hint vector in ω+k bytes: the positions of the 1s,
// then per-polynomial cumulative counts (FIPS 204 Algorithm 20).
func hintPack(dst []byte, h *[kRank][n]bool) {
	idx := 0
	for i := 0; i < kRank; i++ {
		for j := 0; j < n; j++ {
			if h[i][j] {
				dst[idx] = byte(j)
				idx++
			}
		}
		dst[omega+i] = byte(idx)
	}
}

// hintUnpack decodes and strictly validates the hint: counts must be
// monotone and ≤ ω, positions strictly increasing within each polynomial,
// and all unused position bytes zero (Algorithm 21). The strictness makes
// the encoding canonical — one valid byte string per hint — closing the
// signature-malleability gap.
func hintUnpack(src []byte, h *[kRank][n]bool) error {
	idx := 0
	for i := 0; i < kRank; i++ {
		end := int(src[omega+i])
		if end < idx || end > omega {
			return errors.New("lattice: malformed hint")
		}
		first := idx
		for ; idx < end; idx++ {
			if idx > first && src[idx] <= src[idx-1] {
				return errors.New("lattice: malformed hint")
			}
			h[i][src[idx]] = true
		}
	}
	for j := idx; j < omega; j++ {
		if src[j] != 0 {
			return errors.New("lattice: malformed hint")
		}
	}
	return nil
}
