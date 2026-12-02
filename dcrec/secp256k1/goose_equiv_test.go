// Copyright (c) 2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package secp256k1

import (
	"math/rand"
	"testing"
	"time"
)

// The tests in this file check that the rewrites made so that the package
// translates with Goose (the Go to Perennial translator used to verify the
// code) preserve behavior.  Each compares the rewritten code with the code it
// replaced, kept here verbatim where it still compiles.

// fieldSetOrig is FieldVal.Set as it was before the rewrite.
func fieldSetOrig(f, val *FieldVal) *FieldVal {
	*f = *val
	return f
}

// modNScalarSetOrig is ModNScalar.Set as it was before the rewrite.
func modNScalarSetOrig(s, val *ModNScalar) *ModNScalar {
	*s = *val
	return s
}

// TestGooseFieldSetEquiv ensures FieldVal.Set copies every limb, including
// limbs of unnormalized values with arbitrary magnitude, returns its receiver,
// and is a no-op when the receiver and argument alias, exactly as the original
// struct copy did.
func TestGooseFieldSetEquiv(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	for i := 0; i < 10000; i++ {
		var val, dst, dstOrig FieldVal
		for j := range val.n {
			val.n[j] = rng.Uint32()
			dst.n[j] = rng.Uint32()
		}
		dstOrig = dst
		if got := dst.Set(&val); got != &dst {
			t.Fatal("Set did not return its receiver")
		}
		if fieldSetOrig(&dstOrig, &val); dst != dstOrig || dst != val {
			t.Fatalf("Set mismatch: got %x, want %x", dst.n, dstOrig.n)
		}

		// Aliased receiver and argument.
		alias := val
		alias.Set(&alias)
		if alias != val {
			t.Fatalf("aliased Set changed the value: got %x, want %x",
				alias.n, val.n)
		}
	}
}

// TestGooseModNScalarSetEquiv ensures ModNScalar.Set copies every limb,
// including limbs of values that are not reduced, returns its receiver, and is
// a no-op when the receiver and argument alias, exactly as the original struct
// copy did.
func TestGooseModNScalarSetEquiv(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	for i := 0; i < 10000; i++ {
		var val, dst, dstOrig ModNScalar
		for j := range val.n {
			val.n[j] = rng.Uint32()
			dst.n[j] = rng.Uint32()
		}
		dstOrig = dst
		if got := dst.Set(&val); got != &dst {
			t.Fatal("Set did not return its receiver")
		}
		if modNScalarSetOrig(&dstOrig, &val); dst != dstOrig || dst != val {
			t.Fatalf("Set mismatch: got %x, want %x", dst.n, dstOrig.n)
		}

		alias := val
		alias.Set(&alias)
		if alias != val {
			t.Fatalf("aliased Set changed the value: got %x, want %x",
				alias.n, val.n)
		}
	}
}
