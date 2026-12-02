// Copyright (c) 2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package ecdsa

import (
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// TestGooseOrderAsFieldValEquiv ensures makeOrderAsFieldVal, and so the package
// variable orderAsFieldVal, holds exactly the limbs the original initializer
// computed from the math/big group order.
func TestGooseOrderAsFieldValEquiv(t *testing.T) {
	var want secp256k1.FieldVal
	want.SetByteSlice(secp256k1.Params().N.Bytes())
	if got := makeOrderAsFieldVal(); got != want {
		t.Fatalf("makeOrderAsFieldVal: got %v, want %v", got, want)
	}
	if orderAsFieldVal != want {
		t.Fatalf("orderAsFieldVal: got %v, want %v", orderAsFieldVal, want)
	}
}
