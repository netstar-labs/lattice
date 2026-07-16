// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

package lattice

import (
	"bytes"
	"testing"
)

// TestSizes: the packed encodings must land exactly on the FIPS 204 sizes.
func TestSizes(t *testing.T) {
	if PublicKeySize != 1952 || PrivateKeySize != 4032 || SignatureSize != 3309 {
		t.Fatalf("sizes = %d/%d/%d, want 1952/4032/3309",
			PublicKeySize, PrivateKeySize, SignatureSize)
	}
}

// TestSignVerify: the fundamental round trip, hedged and deterministic, with
// and without context.
func TestSignVerify(t *testing.T) {
	priv, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.PublicKey()
	msg := []byte("the fleet's references live here")

	sig, err := priv.Sign(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("signature size %d, want %d", len(sig), SignatureSize)
	}
	if !pub.Verify(sig, msg, nil) {
		t.Fatal("valid signature rejected")
	}

	ctx := []byte("refs/core-zone")
	sig2, err := priv.SignDeterministic(msg, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(sig2, msg, ctx) {
		t.Fatal("valid contextual signature rejected")
	}
	if pub.Verify(sig2, msg, nil) {
		t.Fatal("signature verified under the wrong context")
	}
}

// TestTamper: any bit of message, signature, or key flips → reject.
func TestTamper(t *testing.T) {
	priv := NewKeyFromSeed([32]byte{1, 2, 3})
	pub := priv.PublicKey()
	msg := []byte("immutable bytes")
	sig, _ := priv.SignDeterministic(msg, nil)

	bad := append([]byte(nil), msg...)
	bad[0] ^= 1
	if pub.Verify(sig, bad, nil) {
		t.Fatal("tampered message accepted")
	}

	for _, i := range []int{0, lambda / 4, lambda/4 + 100, SignatureSize - 1} {
		s := append([]byte(nil), sig...)
		s[i] ^= 1
		if pub.Verify(s, msg, nil) {
			t.Fatalf("tampered signature (byte %d) accepted", i)
		}
	}

	pk := pub.Bytes()
	pk[40] ^= 1
	other, err := ParsePublicKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	if other.Verify(sig, msg, nil) {
		t.Fatal("signature accepted under a different public key")
	}
}

// TestSeedDeterminism: the same seed must reproduce the identical key pair,
// and the deterministic signer the identical signature.
func TestSeedDeterminism(t *testing.T) {
	seed := [32]byte{42}
	a, b := NewKeyFromSeed(seed), NewKeyFromSeed(seed)
	if !bytes.Equal(a.Bytes(), b.Bytes()) {
		t.Fatal("private keys differ for the same seed")
	}
	if !bytes.Equal(a.PublicKey().Bytes(), b.PublicKey().Bytes()) {
		t.Fatal("public keys differ for the same seed")
	}
	m := []byte("reproducible")
	s1, _ := a.SignDeterministic(m, nil)
	s2, _ := b.SignDeterministic(m, nil)
	if !bytes.Equal(s1, s2) {
		t.Fatal("deterministic signatures differ")
	}
}

// TestParseRoundTrip: Bytes → Parse must reproduce working keys, and the
// parsed private key must sign signatures the original public key accepts.
func TestParseRoundTrip(t *testing.T) {
	priv := NewKeyFromSeed([32]byte{9, 9, 9})
	pub := priv.PublicKey()

	pub2, err := ParsePublicKey(pub.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(pub2.Bytes(), pub.Bytes()) {
		t.Fatal("public key parse round trip mismatch")
	}

	priv2, err := ParsePrivateKey(priv.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(priv2.Bytes(), priv.Bytes()) {
		t.Fatal("private key parse round trip mismatch")
	}

	msg := []byte("parsed and signing")
	sig, err := priv2.SignDeterministic(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pub.Verify(sig, msg, nil) {
		t.Fatal("signature from parsed key rejected by original public key")
	}

	// corrupted private key must be rejected by the tr consistency check
	raw := priv.Bytes()
	raw[200] ^= 1
	if _, err := ParsePrivateKey(raw); err == nil {
		t.Fatal("corrupted private key accepted")
	}

	if _, err := ParsePublicKey(make([]byte, 10)); err == nil {
		t.Fatal("short public key accepted")
	}
	if _, err := ParsePrivateKey(make([]byte, 10)); err == nil {
		t.Fatal("short private key accepted")
	}
}

// TestContextLimit: FIPS 204 caps ctx at 255 bytes.
func TestContextLimit(t *testing.T) {
	priv := NewKeyFromSeed([32]byte{7})
	if _, err := priv.Sign([]byte("m"), make([]byte, 256)); err == nil {
		t.Fatal("oversized context accepted")
	}
	if priv.PublicKey().Verify(make([]byte, SignatureSize), []byte("m"), make([]byte, 256)) {
		t.Fatal("oversized context accepted on verify")
	}
}

func BenchmarkKeyGen(b *testing.B) {
	seed := [32]byte{1}
	for i := 0; i < b.N; i++ {
		NewKeyFromSeed(seed)
	}
}

func BenchmarkSign(b *testing.B) {
	priv := NewKeyFromSeed([32]byte{1})
	msg := []byte("benchmark message")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := priv.SignDeterministic(msg, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerify(b *testing.B) {
	priv := NewKeyFromSeed([32]byte{1})
	pub := priv.PublicKey()
	msg := []byte("benchmark message")
	sig, _ := priv.SignDeterministic(msg, nil)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !pub.Verify(sig, msg, nil) {
			b.Fatal("verify failed")
		}
	}
}
