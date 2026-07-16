// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

// Package lattice implements the ML-DSA-65 lattice signature scheme of NIST
// FIPS 204 (the standardized Dilithium) in pure Go, using only the standard
// library.
//
// This is an EDUCATIONAL implementation, written to be read against the
// standard: plain arithmetic instead of Montgomery form, derived constants
// instead of pasted tables, and names that follow the spec. It is
// deliberately NOT hardened: no constant-time guarantees, no side-channel
// audit, no FIPS validation. Study it, prototype with it — but sign things
// that matter with an audited implementation (crypto/mldsa when the standard
// library ships it, or github.com/cloudflare/circl today).
//
// The scheme is "Fiat–Shamir with aborts" over module lattices: the signer
// commits to a masked value, derives a challenge by hashing, answers with a
// response that mixes mask and secret — and restarts whenever the response
// would leak anything about the secret. See docs/introduction.md for the
// scenic route.
package lattice

import (
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"errors"
)

// PublicKey verifies ML-DSA-65 signatures. It caches the expanded matrix Â
// and the NTT of t1·2^d, so parsing once and verifying many times is cheap.
type PublicKey struct {
	rho   [32]byte
	t1    vecK
	aHat  *matA
	t1Hat vecK     // NTT(t1·2^d)
	tr    [64]byte // SHAKE256(packed public key, 64)
	raw   []byte
}

// PrivateKey signs. It holds the secrets in NTT form plus everything needed
// to rebuild the public half.
type PrivateKey struct {
	rho          [32]byte
	k            [32]byte
	tr           [64]byte
	s1Hat        vecL
	s2Hat, t0Hat vecK
	aHat         *matA
	pub          *PublicKey
	raw          []byte
}

// GenerateKey returns a new key pair from crypto/rand.
func GenerateKey() (*PrivateKey, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, err
	}
	return NewKeyFromSeed(seed), nil
}

// NewKeyFromSeed derives a key pair deterministically from the 32-byte seed ξ
// (FIPS 204 Algorithm 6, ML-DSA.KeyGen_internal). The same seed always yields
// the same key pair.
func NewKeyFromSeed(seed [32]byte) *PrivateKey {
	// (ρ, ρ′, K) ← H(ξ‖k‖ℓ): the parameter-set bytes domain-separate the
	// seed so one ξ never yields related keys across parameter sets.
	h := sha3.NewSHAKE256()
	h.Write(seed[:])
	h.Write([]byte{kRank, lRank})
	var buf [128]byte
	h.Read(buf[:])

	priv := new(PrivateKey)
	copy(priv.rho[:], buf[0:32])
	var rhoPrime [64]byte
	copy(rhoPrime[:], buf[32:96])
	copy(priv.k[:], buf[96:128])

	// A from ρ; secrets s1, s2 from ρ′; then t = A·s1 + s2.
	priv.aHat = expandA(&priv.rho)
	s1, s2 := expandS(&rhoPrime)

	priv.s1Hat = s1
	priv.s1Hat.ntt()
	var t vecK
	t.mulMat(priv.aHat, &priv.s1Hat)
	t.invNTT()
	for i := range t {
		t[i].add(&t[i], &s2[i])
	}

	// Split t: the top bits t1 become the public key, the dropped bits t0
	// stay secret (they still matter — c·t0 is corrected by the hint).
	pub := &PublicKey{rho: priv.rho, aHat: priv.aHat}
	var t0 vecK
	for i := range t {
		for j := range t[i] {
			r1, r0 := power2Round(t[i][j])
			pub.t1[i][j] = r1
			t0[i][j] = modQ(int64(r0))
		}
	}

	pub.finish()
	priv.tr = pub.tr
	priv.pub = pub

	priv.s2Hat = s2
	priv.s2Hat.ntt()
	priv.t0Hat = t0
	priv.t0Hat.ntt()

	// Pack the private key: ρ‖K‖tr‖s1‖s2‖t0.
	raw := make([]byte, 0, PrivateKeySize)
	raw = append(raw, priv.rho[:]...)
	raw = append(raw, priv.k[:]...)
	raw = append(raw, priv.tr[:]...)
	var pp [polyT0Size]byte
	for i := range s1 {
		packEta(pp[:polyEtaSize], &s1[i])
		raw = append(raw, pp[:polyEtaSize]...)
	}
	for i := range s2 {
		packEta(pp[:polyEtaSize], &s2[i])
		raw = append(raw, pp[:polyEtaSize]...)
	}
	for i := range t0 {
		packT0(pp[:], &t0[i])
		raw = append(raw, pp[:]...)
	}
	priv.raw = raw
	return priv
}

// finish packs the public key bytes, hashes tr, and caches NTT(t1·2^d).
func (pub *PublicKey) finish() {
	raw := make([]byte, 0, PublicKeySize)
	raw = append(raw, pub.rho[:]...)
	var pp [polyT1Size]byte
	for i := range pub.t1 {
		packT1(pp[:], &pub.t1[i])
		raw = append(raw, pp[:]...)
	}
	pub.raw = raw

	h := sha3.NewSHAKE256()
	h.Write(raw)
	h.Read(pub.tr[:])

	for i := range pub.t1 {
		for j := range pub.t1[i] {
			pub.t1Hat[i][j] = modQ(int64(pub.t1[i][j]) << d)
		}
		pub.t1Hat[i].ntt()
	}
}

// PublicKey returns the public half of the key pair.
func (priv *PrivateKey) PublicKey() *PublicKey { return priv.pub }

// Bytes returns the 4032-byte FIPS 204 private key encoding.
func (priv *PrivateKey) Bytes() []byte { return append([]byte(nil), priv.raw...) }

// Bytes returns the 1952-byte FIPS 204 public key encoding.
func (pub *PublicKey) Bytes() []byte { return append([]byte(nil), pub.raw...) }

// ParsePublicKey decodes a 1952-byte public key.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, errors.New("lattice: bad public key size")
	}
	pub := new(PublicKey)
	copy(pub.rho[:], b[:32])
	for i := range pub.t1 {
		unpackT1(b[32+i*polyT1Size:], &pub.t1[i])
	}
	pub.aHat = expandA(&pub.rho)
	pub.finish()
	return pub, nil
}

// ParsePrivateKey decodes a 4032-byte private key, recomputing the public
// half (t = A·s1 + s2) and checking it against the stored tr so a corrupted
// key is rejected rather than silently producing bad signatures.
func ParsePrivateKey(b []byte) (*PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, errors.New("lattice: bad private key size")
	}
	priv := new(PrivateKey)
	copy(priv.rho[:], b[:32])
	copy(priv.k[:], b[32:64])
	copy(priv.tr[:], b[64:128])
	o := 128

	var s1 vecL
	var s2, t0 vecK
	for i := range s1 {
		if err := unpackEta(b[o:], &s1[i]); err != nil {
			return nil, err
		}
		o += polyEtaSize
	}
	for i := range s2 {
		if err := unpackEta(b[o:], &s2[i]); err != nil {
			return nil, err
		}
		o += polyEtaSize
	}
	for i := range t0 {
		unpackT0(b[o:], &t0[i])
		o += polyT0Size
	}

	priv.aHat = expandA(&priv.rho)
	priv.s1Hat = s1
	priv.s1Hat.ntt()
	priv.s2Hat = s2
	priv.s2Hat.ntt()
	priv.t0Hat = t0
	priv.t0Hat.ntt()

	// Rebuild t1 from the secrets and reconstruct the public key.
	var t vecK
	t.mulMat(priv.aHat, &priv.s1Hat)
	t.invNTT()
	pub := &PublicKey{rho: priv.rho, aHat: priv.aHat}
	for i := range t {
		t[i].add(&t[i], &s2[i])
		for j := range t[i] {
			r1, _ := power2Round(t[i][j])
			pub.t1[i][j] = r1
		}
	}
	pub.finish()
	if subtle.ConstantTimeCompare(pub.tr[:], priv.tr[:]) != 1 {
		return nil, errors.New("lattice: private key inconsistent")
	}
	priv.pub = pub
	priv.raw = append([]byte(nil), b...)
	return priv, nil
}

// Sign produces a hedged ML-DSA-65 signature (FIPS 204 Algorithm 2): fresh
// randomness is mixed into the per-signature nonce, so even a repeated
// message never repeats a mask. ctx is the optional domain-separation
// context, at most 255 bytes (use nil for none).
func (priv *PrivateKey) Sign(msg, ctx []byte) ([]byte, error) {
	var rnd [32]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	return priv.sign(msg, ctx, rnd)
}

// SignDeterministic produces the deterministic variant: the same key,
// message, and context always yield the identical signature. Useful for
// reproducibility and tests; the hedged Sign is the safer default against
// fault attacks.
func (priv *PrivateKey) SignDeterministic(msg, ctx []byte) ([]byte, error) {
	return priv.sign(msg, ctx, [32]byte{})
}

func (priv *PrivateKey) sign(msg, ctx []byte, rnd [32]byte) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("lattice: context longer than 255 bytes")
	}

	// μ binds message to key: H(tr ‖ 0 ‖ len(ctx) ‖ ctx ‖ msg). The 0 marks
	// the pure (non-pre-hashed) variant.
	var mu [64]byte
	h := sha3.NewSHAKE256()
	h.Write(priv.tr[:])
	h.Write([]byte{0, byte(len(ctx))})
	h.Write(ctx)
	h.Write(msg)
	h.Read(mu[:])

	// ρ″ seeds every mask of this signing session: H(K ‖ rnd ‖ μ).
	var rhoPP [64]byte
	h = sha3.NewSHAKE256()
	h.Write(priv.k[:])
	h.Write(rnd[:])
	h.Write(mu[:])
	h.Read(rhoPP[:])

	// Fiat–Shamir with aborts (Algorithm 7). Each pass: commit (w from a
	// fresh mask y), challenge (c̃ from hashing w1), respond (z = y + c·s1) —
	// then abort and retry unless every leak-prevention bound holds. On
	// average ~4 passes for ML-DSA-65.
	sig := make([]byte, SignatureSize)
	for kappa := uint16(0); ; kappa += lRank {
		y := expandMask(&rhoPP, kappa)
		yHat := y
		yHat.ntt()
		var w vecK
		w.mulMat(priv.aHat, &yHat)
		w.invNTT()

		// w1 is the coarse shape of w — all the verifier will reconstruct.
		var w1 vecK
		for i := range w {
			for j := range w[i] {
				w1[i][j] = highBits(w[i][j])
			}
		}

		cTilde := sig[:lambda/4]
		h = sha3.NewSHAKE256()
		h.Write(mu[:])
		h.Write(w1Encode(&w1))
		h.Read(cTilde)
		c := sampleInBall(cTilde)
		cHat := c
		cHat.ntt()

		// z = y + c·s1 must stay well inside the mask range, or its
		// distribution would lean toward the secret. ‖z‖∞ ≥ γ1 − β → abort.
		cs1 := mulScalarHatL(&cHat, &priv.s1Hat)
		var z vecL
		reject := false
		for i := range z {
			z[i].add(&y[i], &cs1[i])
			if z[i].normExceeds(gamma1 - beta) {
				reject = true
				break
			}
		}
		if reject {
			continue
		}

		// The verifier reconstructs w1 from w − c·s2 (+ hint); that only
		// equals HighBits(w) if the low half stays clear of the rounding
		// boundary. ‖LowBits(w − c·s2)‖∞ ≥ γ2 − β → abort.
		cs2 := mulScalarHatK(&cHat, &priv.s2Hat)
		var r vecK
		for i := range r {
			r[i].sub(&w[i], &cs2[i])
			for j := range r[i] {
				r0 := lowBits(r[i][j])
				if r0 < 0 {
					r0 = -r0
				}
				if r0 >= gamma2-beta {
					reject = true
					break
				}
			}
			if reject {
				break
			}
		}
		if reject {
			continue
		}

		// The hint corrects the verifier's c·t0 offset; it only works while
		// ‖c·t0‖∞ < γ2, and the encoding only fits ≤ ω ones.
		ct0 := mulScalarHatK(&cHat, &priv.t0Hat)
		var hint [kRank][n]bool
		count := 0
		for i := range ct0 {
			if ct0[i].normExceeds(gamma2) {
				reject = true
				break
			}
			for j := range ct0[i] {
				negCT0 := modQ(-int64(ct0[i][j]))
				rr := modQ(int64(r[i][j]) + int64(ct0[i][j]))
				if makeHint(negCT0, rr) {
					hint[i][j] = true
					count++
				}
			}
		}
		if reject || count > omega {
			continue
		}

		o := lambda / 4
		for i := range z {
			packZ(sig[o:], &z[i])
			o += polyZSize
		}
		hintPack(sig[o:], &hint)
		return sig, nil
	}
}

// Verify reports whether sig is a valid ML-DSA-65 signature over msg with the
// given context (FIPS 204 Algorithm 3, ML-DSA.Verify).
func (pub *PublicKey) Verify(sig, msg, ctx []byte) bool {
	if len(sig) != SignatureSize || len(ctx) > 255 {
		return false
	}

	cTilde := sig[:lambda/4]
	var z vecL
	o := lambda / 4
	for i := range z {
		unpackZ(sig[o:], &z[i])
		if z[i].normExceeds(gamma1 - beta) {
			return false
		}
		o += polyZSize
	}
	var hint [kRank][n]bool
	if hintUnpack(sig[o:], &hint) != nil {
		return false
	}

	var mu [64]byte
	h := sha3.NewSHAKE256()
	h.Write(pub.tr[:])
	h.Write([]byte{0, byte(len(ctx))})
	h.Write(ctx)
	h.Write(msg)
	h.Read(mu[:])

	c := sampleInBall(cTilde)
	cHat := c
	cHat.ntt()

	// w′ = A·z − c·t1·2^d = w − c·s2 + c·t0: the signer's commitment shifted
	// by the small c·t0 the hint corrects. UseHint recovers w1 exactly.
	zHat := z
	zHat.ntt()
	var w vecK
	w.mulMat(pub.aHat, &zHat)
	var ct1 poly
	var w1 vecK
	for i := range w {
		ct1.mulHat(&cHat, &pub.t1Hat[i])
		w[i].sub(&w[i], &ct1)
		w[i].invNTT()
		for j := range w[i] {
			w1[i][j] = useHint(hint[i][j], w[i][j])
		}
	}

	var cCheck [lambda / 4]byte
	h = sha3.NewSHAKE256()
	h.Write(mu[:])
	h.Write(w1Encode(&w1))
	h.Read(cCheck[:])
	return subtle.ConstantTimeCompare(cTilde, cCheck[:]) == 1
}
