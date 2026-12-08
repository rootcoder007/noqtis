// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

package noqtis

import (
	"bytes"
	"testing"
)

// FrodoKEM, eFrodoKEM, X-Wing and the FrodoKEM hybrids: names and sizes,
// the first X-Wing vector of draft-connolly-cfrg-xwing-kem-11, sealing.
func TestFrodo(t *testing.T) {
	want := map[string][4]int{
		"FrodoKEM-640-AES":          {9616, 19888, 9752, 16},
		"FrodoKEM-976-SHAKE":        {15632, 31296, 15792, 24},
		"FrodoKEM-1344-AES":         {21520, 43088, 21696, 32},
		"eFrodoKEM-640-SHAKE":       {9616, 19888, 9720, 16},
		"eFrodoKEM-1344-SHAKE":      {21520, 43088, 21632, 32},
		"X-Wing":                    {1216, 32, 1120, 32},
		"X25519-FrodoKEM-640-SHAKE": {9648, 64, 9784, 16},
		"X448-FrodoKEM-976-SHAKE":   {15688, 96, 15848, 24},
		"X448-FrodoKEM-1344-SHAKE":  {21576, 112, 21752, 32},
	}
	n := 0
	for _, a := range Algs() {
		if a.Kind == "kem" {
			n++
		}
		if w, ok := want[a.Name]; ok && (a.PK != w[0] || a.SK != w[1] || a.CT != w[2] || a.SS != w[3]) {
			t.Fatal(a.Name, "sizes")
		}
	}
	if n != 25 {
		t.Fatal("KEMs:", n)
	}
	sk0 := unhex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
	es := unhex("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2" +
		"35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2")
	ss0 := unhex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384")
	pk, sk := must2(t)(KEMKeyGen("X-Wing", sk0))
	ct, ss := must2(t)(Encap("X-Wing", pk, es))
	if !bytes.Equal(sk, sk0) || !bytes.Equal(ss, ss0) || !bytes.Equal(must(Decap("X-Wing", sk, ct)), ss0) {
		t.Fatal("X-Wing vector")
	}
	msg := bytes.Repeat([]byte("lattice "), 400)
	for _, a := range []string{"FrodoKEM-640-SHAKE", "X25519-FrodoKEM-640-SHAKE"} {
		pk, sk := must2(t)(KEMKeyGen(a, nil))
		s := must(KSeal(a, pk, msg, []byte("c")))
		if !bytes.Equal(must(KOpen(a, sk, s, []byte("c"))), msg) {
			t.Fatal(a, "seal")
		}
		var w, back bytes.Buffer
		if err := Box(a, pk, bytes.NewReader(msg), &w, nil, 1024); err != nil {
			t.Fatal(a, err)
		}
		if err := Unbox(a, sk, bytes.NewReader(w.Bytes()), &back, nil); err != nil || !bytes.Equal(back.Bytes(), msg) {
			t.Fatal(a, "box", err)
		}
		w.Reset()
		back.Reset()
		mpk, msk := must2(t)(KEMKeyGen("ML-KEM-768", nil))
		if err := BoxTo([]Rcp{{a, pk}, {"ML-KEM-768", mpk}}, nil, bytes.NewReader(msg), &w, nil, 1024); err != nil {
			t.Fatal(a, err)
		}
		if _, err := UnboxFrom("ML-KEM-768", msk, nil, bytes.NewReader(w.Bytes()), &back, nil); err != nil || !bytes.Equal(back.Bytes(), msg) {
			t.Fatal(a, "box to two", err)
		}
	}
	epk, _ := must2(t)(KEMKeyGen("eFrodoKEM-640-AES", nil))
	if _, err := KSeal("eFrodoKEM-640-AES", epk, msg, nil); err == nil {
		t.Fatal("sealed to an eFrodoKEM key")
	}
}
