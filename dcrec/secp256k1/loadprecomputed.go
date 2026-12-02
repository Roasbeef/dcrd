// Copyright 2015 The btcsuite developers
// Copyright (c) 2015-2022 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package secp256k1

import (
	"sync"
)

// The generator writes the compressed table the tests compare
// computeBytePoints against.
//go:generate go run genprecomps.go

// bytePointTable describes a table used to house pre-computed values for
// accelerating scalar base multiplication.
type bytePointTable [32][256]JacobianPoint

// computeBytePoints fills the provided zero-valued table with the pre-computed
// values used to accelerate scalar base multiplication.
//
// Entry i of window byteNum is the point i*256^(31-byteNum)*G in affine form
// (Z = 1) with normalized coordinates, so that window byteNum holds the
// multiples of G for the byte of a big-endian scalar at that index.  Entry 0
// of every window is left as X = Y = 0, Z = 1, which AddNonConst treats as the
// point at infinity.
//
// The base point of the last window is G itself, and the base point of the
// window before a window is entry 255 of that window plus its base point, which
// is 256 times its base point.
//
// The table is computed from the group operations rather than decoded from a
// compressed constant, so that it is fully determined by code the Goose
// translator used to formally verify the package accepts.
func computeBytePoints(table *bytePointTable) {
	base := makeJacobianG()
	for byteNum := len(table) - 1; byteNum >= 0; byteNum-- {
		window := &table[byteNum]
		computeWindow(window, &base)
		if byteNum > 0 {
			var next JacobianPoint
			AddNonConst(&window[len(window)-1], &base, &next)
			next.ToAffine()
			base.Set(&next)
		}
	}
}

// computeWindow fills the provided zero-valued window with the multiples
// i*base for i from 1 to 255 in affine form (Z = 1) with normalized
// coordinates, and leaves entry 0 as X = Y = 0, Z = 1.  The base point must be
// in affine form with normalized coordinates, and none of its multiples i*base
// for i from 1 to 255 may be the point at infinity.
//
// Entry i is computed as entry i-1 plus the base point, all in Jacobian
// coordinates, and the entries are then converted to affine form together with
// a single field inversion (see windowToAffine).  The running sum is kept in a
// local so that every step touches a single entry of the window.
func computeWindow(window *[256]JacobianPoint, base *JacobianPoint) {
	window[0].Z.SetInt(1)
	window[1].Set(base)
	var acc JacobianPoint
	acc.Set(base)
	for i := 2; i < len(window); i++ {
		AddNonConst(&acc, base, &window[i])
		acc.Set(&window[i])
	}
	windowToAffine(window)
}

// windowToAffine converts entries 2 through 255 of the provided window to
// affine form (Z = 1) with normalized coordinates.  Every one of those entries
// must have normalized coordinates and a nonzero Z.
//
// It uses Montgomery's trick to need a single field inversion: with prefix[i]
// the product of the Z values of entries 2 through i (and prefix[1] = 1), the
// inverse of the Z value of entry i is the inverse of prefix[i] times
// prefix[i-1], and the inverse of prefix[i-1] is the inverse of prefix[i] times
// the Z value of entry i.
func windowToAffine(window *[256]JacobianPoint) {
	var prefix [256]FieldVal
	var acc FieldVal
	acc.SetInt(1)
	for i := 2; i < len(window); i++ {
		prefix[i-1].Set(&acc)
		acc.Mul(&window[i].Z)
	}

	// inv is the inverse of prefix[i] at the start of each iteration.
	var inv FieldVal
	inv.Set(&acc).Inverse()
	for i := len(window) - 1; i >= 2; i-- {
		var zInv, zInv2 FieldVal
		zInv.Mul2(&inv, &prefix[i-1]) // zInv = 1/Z_i
		inv.Mul(&window[i].Z)         // inv = 1/prefix[i-1]
		zInv2.SquareVal(&zInv)        // zInv2 = 1/Z_i^2
		p := &window[i]
		p.X.Mul(&zInv2).Normalize()           // X = X/Z_i^2
		p.Y.Mul(zInv2.Mul(&zInv)).Normalize() // Y = Y/Z_i^3
		p.Z.SetInt(1)
	}
}

// s256BytePointsData houses the pre-computed values used to accelerate scalar
// base multiplication once they have been computed on first use.
var s256BytePointsData *bytePointTable

// s256BytePointsOnce guards the computation of s256BytePointsData.
var s256BytePointsOnce sync.Once

// loadBytePoints computes the pre-computed values used to accelerate scalar
// base multiplication and stores them in s256BytePointsData.
func loadBytePoints() {
	table := new(bytePointTable)
	computeBytePoints(table)
	s256BytePointsData = table
}

// s256BytePoints returns the pre-computed values used to accelerate scalar base
// multiplication, computing them on first use.
//
// This is done on first use rather than at package initialization because the
// table takes a non-trivial amount of memory and time to compute, and
// initializing it unconditionally would cause anything that imports the
// package, either directly, or indirectly via transitive deps, to pay that cost
// even if the caller never accesses any parts of the package that actually
// need it.
func s256BytePoints() *bytePointTable {
	s256BytePointsOnce.Do(loadBytePoints)
	return s256BytePointsData
}
