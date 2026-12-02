// Copyright (c) 2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package ecdsa

import (
	"math/rand"
	"testing"
	"time"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// TestGooseOrderAsFieldValEquiv ensures makeOrderAsFieldVal returns exactly the
// limbs the original initializer of the package variable orderAsFieldVal
// computed from the math/big group order.  The variable is gone: Verify and
// RecoverCompact call makeOrderAsFieldVal where they need the value, which
// TestGooseVerifyROverflow exercises.
func TestGooseOrderAsFieldValEquiv(t *testing.T) {
	var want secp256k1.FieldVal
	want.SetByteSlice(secp256k1.Params().N.Bytes())
	if got := makeOrderAsFieldVal(); got != want {
		t.Fatalf("makeOrderAsFieldVal: got %v, want %v", got, want)
	}
}

// overflowPoint returns the first point on the curve, with even y, whose x
// coordinate is above the group order, so that a signature with R equal to it
// has r = x - N (nonzero) and is only accepted by the steps that add N back to
// r.
func overflowPoint(t *testing.T) secp256k1.JacobianPoint {
	t.Helper()

	var x secp256k1.FieldVal
	x.SetByteSlice(secp256k1.Params().N.Bytes())
	for i := 0; i < 1000; i++ {
		x.AddInt(1).Normalize()
		var y secp256k1.FieldVal
		if secp256k1.DecompressY(&x, false, &y) {
			var p secp256k1.JacobianPoint
			p.X.Set(&x)
			p.Y.Set(&y).Normalize()
			p.Z.SetInt(1)
			return p
		}
	}
	t.Fatal("no point with x > N found")
	return secp256k1.JacobianPoint{}
}

// TestGooseVerifyROverflow ensures Verify accepts a signature whose nonce point
// R has an x coordinate at or above the group order, which needs the order as
// a field value (step 10 of Verify), rejects it when r or the hash is changed,
// and that RecoverCompact with the overflow bit set recovers the public key
// from it (step 3 of RecoverCompact).
//
// Such a signature cannot be made by signing, since that would need the
// discrete logarithm of R, so the test instead picks R and s and solves for the
// public key: Q = u2^-1 * (R - u1*G) with u1 = e/s and u2 = r/s.
func TestGooseVerifyROverflow(t *testing.T) {
	seed := time.Now().Unix()
	rng := rand.New(rand.NewSource(seed))
	defer func() {
		if t.Failed() {
			t.Logf("random seed: %d", seed)
		}
	}()

	R := overflowPoint(t)
	var xBytes [32]byte
	R.X.PutBytes(&xBytes)
	var r secp256k1.ModNScalar
	if overflow := r.SetBytes(&xBytes); overflow != 1 || r.IsZero() {
		t.Fatal("x coordinate of R is not above the group order")
	}

	for iter := 0; iter < 20; iter++ {
		var hash, sBytes [32]byte
		rng.Read(hash[:])
		rng.Read(sBytes[:])
		var e, s secp256k1.ModNScalar
		e.SetBytes(&hash)
		s.SetBytes(&sBytes)
		if s.IsZero() {
			continue
		}

		// Q = u2^-1 * (R - u1*G).
		var w, u1, u2, u2Inv secp256k1.ModNScalar
		w.InverseValNonConst(&s)
		u1.Mul2(&e, &w)
		u2.Mul2(&r, &w)
		u2Inv.InverseValNonConst(&u2)
		var u1G, diff, Q secp256k1.JacobianPoint
		secp256k1.ScalarBaseMultNonConst(&u1, &u1G)
		u1G.ToAffine()
		u1G.Y.Negate(1).Normalize()
		secp256k1.AddNonConst(&R, &u1G, &diff)
		secp256k1.ScalarMultNonConst(&u2Inv, &diff, &Q)
		Q.ToAffine()
		pubKey := secp256k1.NewPublicKey(&Q.X, &Q.Y)

		sig := NewSignature(&r, &s)
		if !sig.Verify(hash[:], pubKey) {
			t.Fatalf("Verify rejects a signature with R.x >= N (hash %x, s %x)",
				hash, sBytes)
		}

		// A different r or hash must be rejected.
		var rPlusOne secp256k1.ModNScalar
		rPlusOne.Set(&r).Add(new(secp256k1.ModNScalar).SetInt(1))
		if NewSignature(&rPlusOne, &s).Verify(hash[:], pubKey) {
			t.Fatal("Verify accepts r + 1")
		}
		badHash := hash
		badHash[0] ^= 1
		if sig.Verify(badHash[:], pubKey) {
			t.Fatal("Verify accepts a changed hash")
		}

		// The recovery code for an overflowed R with even y, compressed key.
		var compact [compactSigSize]byte
		compact[0] = compactSigMagicOffset + compactSigCompPubKey +
			pubKeyRecoveryCodeOverflowBit
		r.PutBytesUnchecked(compact[1:33])
		s.PutBytesUnchecked(compact[33:])
		recovered, wasCompressed, err := RecoverCompact(compact[:], hash[:])
		if err != nil {
			t.Fatalf("RecoverCompact: %v", err)
		}
		if !wasCompressed || !recovered.IsEqual(pubKey) {
			t.Fatalf("RecoverCompact: got %x, want %x",
				recovered.SerializeCompressed(), pubKey.SerializeCompressed())
		}
	}
}
