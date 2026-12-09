// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

// Stream objects and the garbage collector, and stream objects shared by
// goroutines: a context must not be freed by its finalizer while C still
// uses it, and concurrent calls on one object must not corrupt it.
package noqtis

import (
	"bytes"
	"errors"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

// gcloop runs runtime.GC until the returned stop is called.
func gcloop() func() {
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		for !stop.Load() {
			runtime.GC()
		}
		close(done)
	}()
	return func() { stop.Store(true); <-done }
}

// Each object's last use is a call that takes a while in C; a GC during
// it must not run the finalizer (a SIGSEGV or an -asan report otherwise).
func TestStreamFinalizerDuringCall(t *testing.T) {
	big := bytes.Repeat([]byte{7}, 4<<20)
	pk, sk, err := SignKeyGen("ML-DSA-44", nil)
	if err != nil {
		t.Fatal(err)
	}
	kpk, ksk, err := KEMKeyGen("ML-KEM-768", nil)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := Hash("SHA3-256", big)
	defer gcloop()()
	var wg sync.WaitGroup
	var bad atomic.Int64
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 6; i++ {
				if h, err := NewHasher("SHA3-256"); err == nil {
					h.Write(big)
				}
				if h, err := NewHasher("SHA3-256"); err == nil {
					h.Write(big)
					if d, err := h.Sum(0); err != nil || !bytes.Equal(d, want) {
						bad.Add(1)
					}
				}
				if k, err := NewKT(128); err == nil {
					k.Write(big)
				}
				if s, err := NewSigner("ML-DSA-44", sk, nil); err == nil {
					s.Write(big)
				}
				if v, err := NewVerifier("ML-DSA-44", pk, nil); err == nil {
					v.Write(big)
				}
				if b, err := NewBoxer("ML-KEM-768", kpk, nil, 1<<20); err == nil {
					if c, err := b.Seal(big[:1<<20]); err == nil {
						if u, err := NewUnboxer("ML-KEM-768", ksk, b.Header, nil); err == nil {
							u.Open(c)
						}
					}
				}
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d wrong digests", bad.Load())
	}
}

// One Signer, Verifier, Hasher and KT written from 16 goroutines: the
// result is the one over all the bytes written.
func TestStreamShared(t *testing.T) {
	pk, sk, err := SignKeyGen("ML-DSA-44", nil)
	if err != nil {
		t.Fatal(err)
	}
	s, _ := NewSigner("ML-DSA-44", sk, nil)
	h, _ := NewHasher("SHA-256")
	k, _ := NewKT(128)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				s.Write([]byte("x"))
				h.Write([]byte("x"))
				k.Write([]byte("x"))
			}
		}()
	}
	wg.Wait()
	msg := bytes.Repeat([]byte("x"), 8000)
	sig, err := s.Sum(nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := Verify("ML-DSA-44", pk, msg, sig, nil); !ok || err != nil {
		t.Fatalf("shared Signer: %v %v", ok, err)
	}
	d, _ := h.Sum(0)
	if w, _ := Hash("SHA-256", msg); !bytes.Equal(d, w) {
		t.Fatal("shared Hasher: wrong digest")
	}
	kd, _ := k.Sum(nil, 32)
	if w, _ := KT128(msg, nil, 32); !bytes.Equal(kd, w) {
		t.Fatal("shared KT: wrong output")
	}
	v, _ := NewVerifier("ML-DSA-44", pk, nil)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				v.Write([]byte("x"))
			}
		}()
	}
	wg.Wait()
	if ok, err := v.Check(sig); !ok || err != nil {
		t.Fatalf("shared Verifier: %v %v", ok, err)
	}
	// a second Sum after the context is gone is ErrState, from any goroutine
	if _, err := s.Sum(nil); err == nil {
		t.Fatal("Sum after Sum: no error")
	}
}

// An empty signature does not verify: (false, nil), as documented, and as
// a 1-byte one; hash names in every spelling.
func TestEmptySignatureAndNames(t *testing.T) {
	pk, _, err := SignKeyGen("ML-DSA-44", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sig := range [][]byte{nil, {}, {1}} {
		if ok, err := Verify("ML-DSA-44", pk, []byte("m"), sig, nil); ok || err != nil {
			t.Fatalf("signature %x: %v %v", sig, ok, err)
		}
	}
	v, _ := NewVerifier("ML-DSA-44", pk, nil)
	v.Write([]byte("m"))
	if ok, err := v.Check(nil); ok || err != nil {
		t.Fatalf("streaming, empty signature: %v %v", ok, err)
	}
	for _, n := range []string{"SHA-512", "sha512", "Sha_512", "SHA-512/224", "sha512-224", "sha3_256"} {
		if _, err := Hash(n, []byte("abc")); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

// A Token used from several goroutines: signatures made at once all
// verify, and Close racing the calls leaves them ErrState, never a freed
// handle in use. Without NQTOKPATH, the closed (zero) Token alone, under
// -race.
func TestTokenShared(t *testing.T) {
	var z Token
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			z.Why()
			z.Close()
			if _, err := z.Tokens(); err == nil {
				t.Error("Tokens on a closed Token: no error")
			}
		}()
	}
	wg.Wait()
	mod := os.Getenv("NQTOKPATH")
	if mod == "" {
		t.Skip("NQTOKPATH is not set")
	}
	tk, err := OpenToken(mod)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := tk.Tokens()
	if err != nil || len(ts) != 1 {
		t.Fatalf("Tokens: %v %v", ts, err)
	}
	if err := tk.Login(ts[0].Slot, "1234"); err != nil {
		t.Fatal(err)
	}
	k, err := tk.Generate("ML-DSA-44", "go-shared")
	if err != nil {
		t.Fatal(err)
	}
	pk, err := tk.PublicKey(k)
	if err != nil {
		t.Fatal(err)
	}
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			msg := []byte{byte(g)}
			for i := 0; i < 5; i++ {
				sig, err := tk.Sign(k, msg, nil)
				if g == 7 && i == 4 {
					tk.Close()
				}
				if err != nil {
					if !errors.Is(err, ErrState) {
						t.Errorf("Sign: %v", err)
					}
					return
				}
				if ok, err := Verify("ML-DSA-44", pk, msg, sig, nil); !ok || err != nil {
					t.Errorf("a signature made beside others: %v %v", ok, err)
				}
			}
		}(g)
	}
	wg.Wait()
	tk.Close()
}
