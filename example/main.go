// Copyright (C) 2026 zxdev
// SPDX-License-Identifier: GPL-3.0-or-later

// A minimal ML-DSA-65 walk-through: generate, sign, verify, tamper.
package main

import (
	"fmt"

	"github.com/netstar-labs/lattice"
)

func main() {
	priv, err := lattice.GenerateKey()
	if err != nil {
		panic(err)
	}
	pub := priv.PublicKey()

	msg := []byte("the fleet's references live here")
	ctx := []byte("example")

	sig, err := priv.Sign(msg, ctx)
	if err != nil {
		panic(err)
	}

	fmt.Printf("public key  %5d bytes\n", len(pub.Bytes()))
	fmt.Printf("private key %5d bytes\n", len(priv.Bytes()))
	fmt.Printf("signature   %5d bytes\n", len(sig))
	fmt.Printf("verify(msg)          = %v\n", pub.Verify(sig, msg, ctx))

	msg[0] ^= 1
	fmt.Printf("verify(tampered msg) = %v\n", pub.Verify(sig, msg, ctx))
	msg[0] ^= 1
	sig[100] ^= 1
	fmt.Printf("verify(tampered sig) = %v\n", pub.Verify(sig, msg, ctx))
}
