// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

// The Go peers of dev/bench/run.sh: the standard library's crypto
// packages and Cloudflare's CIRCL. Each operation runs for BENCH_SECS
// seconds (at least once) and prints the line of JSON
// dev/bench/bench.h prints.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	ckem "github.com/cloudflare/circl/kem"
	kems "github.com/cloudflare/circl/kem/schemes"
	sigs "github.com/cloudflare/circl/sign/schemes"
	"github.com/cloudflare/circl/dh/x25519"
	"github.com/cloudflare/circl/dh/x448"
)

var (
	secs = 1.0
	algs []string
	msg  = bytes.Repeat([]byte{0x5a}, 32)
	buf  = bytes.Repeat([]byte{0xa5}, 16384)
	sink byte // hash outputs land here, so no call is optimised away
)

func want(a string) bool {
	if len(algs) == 0 {
		return true
	}
	for _, x := range algs {
		if x == a {
			return true
		}
	}
	return false
}

func t(lib, ver, alg, op string, f func() bool) {
	// once untimed: first-use set-up
	if !f() {
		fmt.Fprintf(os.Stderr, "%s: %s %s failed\n", lib, alg, op)
		return
	}
	t0 := time.Now()
	n := 0
	var e float64
	for {
		if !f() {
			fmt.Fprintf(os.Stderr, "%s: %s %s failed\n", lib, alg, op)
			return
		}
		n++
		e = time.Since(t0).Seconds()
		if e >= secs {
			break
		}
	}
	fmt.Printf("{\"lib\":\"%s\",\"version\":\"%s\",\"alg\":\"%s\",\"op\":\"%s\",\"ops_per_s\":%.2f}\n",
		lib, ver, alg, op, float64(n)/e)
}

func stdlib() {
	l, v := "Go", strings.TrimPrefix(runtime.Version(), "go")
	if want("ML-KEM-768") {
		t(l, v, "ML-KEM-768", "keygen", func() bool { _, err := mlkem.GenerateKey768(); return err == nil })
		dk, _ := mlkem.GenerateKey768()
		ek := dk.EncapsulationKey()
		k1, ct := ek.Encapsulate()
		t(l, v, "ML-KEM-768", "encaps", func() bool { ek.Encapsulate(); return true })
		t(l, v, "ML-KEM-768", "decaps", func() bool { k, err := dk.Decapsulate(ct); return err == nil && bytes.Equal(k, k1) })
	}
	if want("ML-KEM-1024") {
		t(l, v, "ML-KEM-1024", "keygen", func() bool { _, err := mlkem.GenerateKey1024(); return err == nil })
		dk, _ := mlkem.GenerateKey1024()
		ek := dk.EncapsulationKey()
		k1, ct := ek.Encapsulate()
		t(l, v, "ML-KEM-1024", "encaps", func() bool { ek.Encapsulate(); return true })
		t(l, v, "ML-KEM-1024", "decaps", func() bool { k, err := dk.Decapsulate(ct); return err == nil && bytes.Equal(k, k1) })
	}
	for _, p := range []struct {
		n string
		p mldsa.Parameters
	}{{"ML-DSA-44", mldsa.MLDSA44()}, {"ML-DSA-65", mldsa.MLDSA65()}, {"ML-DSA-87", mldsa.MLDSA87()}} {
		if !want(p.n) {
			continue
		}
		t(l, v, p.n, "keygen", func() bool { _, err := mldsa.GenerateKey(p.p); return err == nil })
		sk, _ := mldsa.GenerateKey(p.p)
		o := &mldsa.Options{}
		sig, _ := sk.Sign(nil, msg, o)
		t(l, v, p.n, "sign", func() bool { _, err := sk.Sign(nil, msg, o); return err == nil })
		pk := sk.PublicKey()
		t(l, v, p.n, "verify", func() bool { return mldsa.Verify(pk, msg, sig, o) == nil })
	}
	if want("Ed25519") {
		t(l, v, "Ed25519", "keygen", func() bool { _, _, err := ed25519.GenerateKey(nil); return err == nil })
		pk, sk, _ := ed25519.GenerateKey(nil)
		sig := ed25519.Sign(sk, msg)
		t(l, v, "Ed25519", "sign", func() bool { return len(ed25519.Sign(sk, msg)) == 64 })
		t(l, v, "Ed25519", "verify", func() bool { return ed25519.Verify(pk, msg, sig) })
	}
	if want("X25519") {
		c := ecdh.X25519()
		t(l, v, "X25519", "keygen", func() bool { _, err := c.GenerateKey(rand.Reader); return err == nil })
		a, _ := c.GenerateKey(rand.Reader)
		b, _ := c.GenerateKey(rand.Reader)
		p := b.PublicKey()
		t(l, v, "X25519", "derive", func() bool { _, err := a.ECDH(p); return err == nil })
	}
	if want("SHA-256") {
		t(l, v, "SHA-256", "hash", func() bool { h := sha256.Sum256(buf); sink ^= h[0]; return true })
	}
	if want("SHA-512") {
		t(l, v, "SHA-512", "hash", func() bool { h := sha512.Sum512(buf); sink ^= h[0]; return true })
	}
	if want("SHA3-256") {
		t(l, v, "SHA3-256", "hash", func() bool { h := sha3.Sum256(buf); sink ^= h[0]; return true })
	}
	if want("SHAKE128") {
		t(l, v, "SHAKE128", "hash", func() bool { sink ^= sha3.SumSHAKE128(buf, 32)[0]; return true })
	}
	if want("SHAKE256") {
		t(l, v, "SHAKE256", "hash", func() bool { sink ^= sha3.SumSHAKE256(buf, 64)[0]; return true })
	}
}

func circl() {
	l, v := "CIRCL", "?"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/cloudflare/circl" {
				v = strings.TrimPrefix(d.Version, "v")
			}
		}
	}
	for _, n := range []string{"ML-KEM-512", "ML-KEM-768", "ML-KEM-1024",
		"FrodoKEM-640-SHAKE", "X-Wing"} {
		s := kems.ByName(n)
		if s == nil || !want(n) {
			continue
		}
		t(l, v, n, "keygen", func() bool { _, _, err := s.GenerateKeyPair(); return err == nil })
		pk, sk, _ := s.GenerateKeyPair()
		ct, k1, _ := s.Encapsulate(pk)
		t(l, v, n, "encaps", func() bool { _, _, err := s.Encapsulate(pk); return err == nil })
		t(l, v, n, "decaps", func() bool { k, err := s.Decapsulate(sk, ct); return err == nil && bytes.Equal(k, k1) })
		var _ ckem.Scheme = s
	}
	for _, n := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
		"SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256s",
		"SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s", "Ed25519", "Ed448"} {
		s := sigs.ByName(n)
		if s == nil || !want(n) {
			continue
		}
		t(l, v, n, "keygen", func() bool { _, _, err := s.GenerateKey(); return err == nil })
		pk, sk, _ := s.GenerateKey()
		sig := s.Sign(sk, msg, nil)
		t(l, v, n, "sign", func() bool { return len(s.Sign(sk, msg, nil)) > 0 })
		t(l, v, n, "verify", func() bool { return s.Verify(pk, msg, sig, nil) })
	}
	if want("X25519") {
		var a, b, pa, pb, s x25519.Key
		rand.Read(a[:])
		rand.Read(b[:])
		x25519.KeyGen(&pb, &b)
		t(l, v, "X25519", "keygen", func() bool { x25519.KeyGen(&pa, &a); return true })
		t(l, v, "X25519", "derive", func() bool { return x25519.Shared(&s, &a, &pb) })
	}
	if want("X448") {
		var a, b, pa, pb, s x448.Key
		rand.Read(a[:])
		rand.Read(b[:])
		x448.KeyGen(&pb, &b)
		t(l, v, "X448", "keygen", func() bool { x448.KeyGen(&pa, &a); return true })
		t(l, v, "X448", "derive", func() bool { return x448.Shared(&s, &a, &pb) })
	}
}

func main() {
	if s, err := strconv.ParseFloat(os.Getenv("BENCH_SECS"), 64); err == nil && s > 0 {
		secs = s
	}
	algs = strings.Fields(os.Getenv("BENCH_ALGS"))
	which := strings.Join(os.Args[1:], " ")
	if which == "" || strings.Contains(which, "go") {
		stdlib()
	}
	if which == "" || strings.Contains(which, "circl") {
		circl()
	}
}
