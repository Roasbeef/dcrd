// Copyright (c) 2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package secp256k1

import (
	"compress/zlib"
	"encoding/base64"
	"io"
	"math/big"
	"math/rand"
	"strings"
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

// inverseValNonConstOrig is ModNScalar.InverseValNonConst as it was before the
// rewrite, through math/big.
func inverseValNonConstOrig(s, val *ModNScalar) *ModNScalar {
	valBytes := val.Bytes()
	bigVal := new(big.Int).SetBytes(valBytes[:])
	bigVal.ModInverse(bigVal, curveParams.N)
	s.SetByteSlice(bigVal.Bytes())
	return s
}

// checkInverseEquiv fails the test unless the rewritten InverseValNonConst and
// InverseNonConst agree with the original on val, limb for limb.
func checkInverseEquiv(t *testing.T, val *ModNScalar) {
	t.Helper()

	var want, got ModNScalar
	inverseValNonConstOrig(&want, val)
	if r := got.InverseValNonConst(val); r != &got {
		t.Fatal("InverseValNonConst did not return its receiver")
	}
	if got != want {
		t.Fatalf("InverseValNonConst(%x): got %x, want %x", val.n, got.n,
			want.n)
	}

	// In place, with the receiver aliasing the argument.
	inPlace := *val
	inPlace.InverseNonConst()
	if inPlace != want {
		t.Fatalf("InverseNonConst(%x): got %x, want %x", val.n, inPlace.n,
			want.n)
	}
}

// TestGooseInverseValNonConstEquiv ensures the math/big-free InverseValNonConst
// returns the same limbs as the original math/big implementation on edge values
// (zero, one, n-1, n-2, the half order, powers of two), on values whose limbs
// are not reduced below the group order, and on many random scalars.
func TestGooseInverseValNonConstEquiv(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	// Edge values given in hex, set through the public API, so reduced.
	edges := []string{
		"0", "1", "2", "3",
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140", // n-1
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f", // n-2
		"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0", // (n-1)/2
		"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1", // (n+1)/2
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // 2^256-1 mod n
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", // n, reduces to 0
	}
	for _, h := range edges {
		checkInverseEquiv(t, new(ModNScalar).SetHex(h))
	}
	for k := 0; k < 256; k++ {
		var b [32]byte
		b[31-k/8] = 1 << (k % 8)
		var s ModNScalar
		s.SetBytes(&b)
		checkInverseEquiv(t, &s)
	}

	// Limbs that are not reduced below n: n itself, n+1, 2^256-1, and random
	// values at or above n.  The API never produces these, but both
	// implementations accept them.
	unreduced := []ModNScalar{
		{n: [8]uint32{orderWordZero, orderWordOne, orderWordTwo,
			orderWordThree, orderWordFour, orderWordFive, orderWordSix,
			orderWordSeven}},
		{n: [8]uint32{orderWordZero + 1, orderWordOne, orderWordTwo,
			orderWordThree, orderWordFour, orderWordFive, orderWordSix,
			orderWordSeven}},
		{n: [8]uint32{^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0),
			^uint32(0), ^uint32(0), ^uint32(0), ^uint32(0)}},
	}
	for i := 0; i < 1000; i++ {
		s := ModNScalar{n: [8]uint32{rng.Uint32(), rng.Uint32(),
			rng.Uint32(), rng.Uint32(), ^uint32(0), ^uint32(0), ^uint32(0),
			^uint32(0)}}
		unreduced = append(unreduced, s)
	}
	for i := range unreduced {
		checkInverseEquiv(t, &unreduced[i])
	}

	// Random scalars.
	for i := 0; i < 100000; i++ {
		checkInverseEquiv(t, randModNScalar(t, rng))
	}
}

// TestGooseJacobianGEquiv ensures makeJacobianG returns exactly the limbs the
// original initializer of the package variable jacobianG computed from the
// math/big curve parameters.  The variable is gone: scalarBaseMultNonConstSlow
// and computeBytePoints call makeJacobianG where they need the point, which
// TestGooseScalarBaseMultSlow and TestGooseBytePointsEquiv exercise.
func TestGooseJacobianGEquiv(t *testing.T) {
	var want JacobianPoint
	bigAffineToJacobian(curveParams.Gx, curveParams.Gy, &want)
	if got := makeJacobianG(); got != want {
		t.Fatalf("makeJacobianG: got %v, want %v", got, want)
	}
}

// TestGooseScalarBaseMultSlow ensures scalarBaseMultNonConstSlow, which the
// tinygo build uses and which now builds G with makeJacobianG, agrees with the
// table-driven scalarBaseMultNonConstFast on edge and random scalars.
func TestGooseScalarBaseMultSlow(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	scalars := inverseEdgeScalars()
	for i := 0; i < 1000; i++ {
		scalars = append(scalars, *randModNScalar(t, rng))
	}
	for _, k := range scalars {
		var slow, fast JacobianPoint
		scalarBaseMultNonConstSlow(&k, &slow)
		scalarBaseMultNonConstFast(&k, &fast)
		if !slow.EquivalentNonConst(&fast) {
			t.Fatalf("k = %x: slow %v, fast %v", k.Bytes(), slow, fast)
		}
	}
}

// inverseEdgeScalars returns reduced edge values for the inversion tests:
// zero, small values, n-1, n-2, the half order and its successor, and every
// power of two.
func inverseEdgeScalars() []ModNScalar {
	var out []ModNScalar
	for _, h := range []string{
		"0", "1", "2", "3",
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140",
		"fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd036413f",
		"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0",
		"7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1",
	} {
		out = append(out, *new(ModNScalar).SetHex(h))
	}
	for k := 0; k < 256; k++ {
		var b [32]byte
		b[31-k/8] = 1 << (k % 8)
		var s ModNScalar
		s.SetBytes(&b)
		out = append(out, s)
	}
	return out
}

// TestGooseInverseFermatEquiv ensures the Fermat fallback alone returns the
// same limbs as the original math/big implementation on edge values and random
// scalars, both into a fresh result and in place.
func TestGooseInverseFermatEquiv(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	vals := inverseEdgeScalars()
	for i := 0; i < 2000; i++ {
		vals = append(vals, *randModNScalar(t, rng))
	}
	for i := range vals {
		val := vals[i]
		var want, got ModNScalar
		inverseValNonConstOrig(&want, &val)
		inverseFermat(&val, &got)
		if got != want {
			t.Fatalf("inverseFermat(%x): got %x, want %x", val.n, got.n,
				want.n)
		}
		inPlace := val
		inverseFermat(&inPlace, &inPlace)
		if inPlace != want {
			t.Fatalf("aliased inverseFermat(%x): got %x, want %x", val.n,
				inPlace.n, want.n)
		}
	}
}

// TestGooseInverseValCheckedFallback ensures the check-then-fall-back step
// returns the true inverse for wrong candidates (zero, one, random bytes, the
// true inverse plus one, values at or above the group order) as well as for the
// right one, and with the receiver aliasing the argument.
func TestGooseInverseValCheckedFallback(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	vals := inverseEdgeScalars()
	for i := 0; i < 300; i++ {
		vals = append(vals, *randModNScalar(t, rng))
	}
	for i := range vals {
		val := vals[i]
		var want ModNScalar
		inverseValNonConstOrig(&want, &val)
		wantBytes := want.Bytes()
		wantBig := new(big.Int).SetBytes(wantBytes[:])

		var random [32]byte
		if _, err := rng.Read(random[:]); err != nil {
			t.Fatalf("failed to read random: %v", err)
		}
		var plusOne, plusOrder, allOnes [32]byte
		new(big.Int).Add(wantBig, big.NewInt(1)).FillBytes(plusOne[:])
		// The true inverse plus n, unreduced, when it fits in 32 bytes; n
		// itself otherwise.
		unreduced := new(big.Int).Add(wantBig, curveParams.N)
		if unreduced.BitLen() > 256 {
			unreduced.Set(curveParams.N)
		}
		unreduced.FillBytes(plusOrder[:])
		for j := range allOnes {
			allOnes[j] = 0xff
		}
		var zero, one [32]byte
		one[31] = 1
		candidates := [][32]byte{zero, one, random, plusOne, plusOrder,
			allOnes, wantBytes}
		for _, c := range candidates {
			c := c
			var got ModNScalar
			if r := got.inverseValChecked(&val, &c); r != &got {
				t.Fatal("inverseValChecked did not return its receiver")
			}
			if got != want {
				t.Fatalf("inverseValChecked(%x, %x): got %x, want %x",
					val.n, c, got.n, want.n)
			}
			inPlace := val
			inPlace.inverseValChecked(&inPlace, &c)
			if inPlace != want {
				t.Fatalf("aliased inverseValChecked(%x, %x): got %x, "+
					"want %x", val.n, c, inPlace.n, want.n)
			}
		}
	}
}

// decodeBytePointsOrig is the body of the closure that loaded the byte point
// table before the rewrite, kept verbatim except that it reads the compressed
// table from its argument and returns the table rather than storing it.
func decodeBytePointsOrig(bp string) *bytePointTable {
	// Decompress the pre-computed table used to accelerate scalar base
	// multiplication.
	decoder := base64.NewDecoder(base64.StdEncoding, strings.NewReader(bp))
	r, err := zlib.NewReader(decoder)
	if err != nil {
		panic(err)
	}
	serialized, err := io.ReadAll(r)
	if err != nil {
		panic(err)
	}

	// Deserialize the precomputed byte points and set the memory table to
	// them.
	offset := 0
	var bytePoints bytePointTable
	for byteNum := 0; byteNum < len(bytePoints); byteNum++ {
		// All points in this window.
		for i := 0; i < len(bytePoints[byteNum]); i++ {
			p := &bytePoints[byteNum][i]
			p.X.SetByteSlice(serialized[offset:])
			offset += 32
			p.Y.SetByteSlice(serialized[offset:])
			offset += 32
			p.Z.SetInt(1)
		}
	}
	return &bytePoints
}

// TestGooseBytePointsEquiv ensures the byte point table computed from the group
// operations holds, limb for limb, every entry of the table the package decoded
// from its embedded compressed constant before the rewrite, and that
// s256BytePoints returns that table.
func TestGooseBytePointsEquiv(t *testing.T) {
	want := decodeBytePointsOrig(compressedBytePoints)

	var got bytePointTable
	computeBytePoints(&got)

	compared := 0
	for byteNum := range want {
		for i := range want[byteNum] {
			if got[byteNum][i] != want[byteNum][i] {
				t.Fatalf("entry [%d][%d]: got %v, want %v", byteNum, i,
					got[byteNum][i], want[byteNum][i])
			}
			compared++
		}
	}
	if compared != 32*256 {
		t.Fatalf("compared %d entries, want %d", compared, 32*256)
	}

	if *s256BytePoints() != *want {
		t.Fatal("s256BytePoints does not return the original table")
	}
}

// BenchmarkGooseBytePointsCompute measures the one-time cost of computing the
// byte point table from the group operations.
func BenchmarkGooseBytePointsCompute(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		var table bytePointTable
		computeBytePoints(&table)
	}
}

// BenchmarkGooseBytePointsDecodeOrig measures the one-time cost of decoding the
// byte point table from the embedded compressed constant, as the package did
// before the rewrite.
func BenchmarkGooseBytePointsDecodeOrig(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		decodeBytePointsOrig(compressedBytePoints)
	}
}
