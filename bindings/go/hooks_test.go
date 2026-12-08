// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

package noqtis

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
)

func hcap(t *testing.T) string {
	d := t.TempDir()
	must(0, os.WriteFile(filepath.Join(d, "a.txt"), []byte("a result"), 0o644))
	must(0, os.WriteFile(filepath.Join(d, "b.bin"), ptn(40000), 0o644))
	return d
}

func TestHooksProgressTmpStop(t *testing.T) {
	d := hcap(t)
	pk, sk := must2(t)(SignKeyGen("ML-DSA-65", nil))
	var mu sync.Mutex
	var st, ev []string
	var last [2]uint64
	h := Hooks{
		Progress: func(s string, a, b uint64) {
			mu.Lock()
			st = append(st, s)
			last = [2]uint64{a, b}
			mu.Unlock()
		},
		Tmp: func(e, p string) {
			if p == "" {
				t.Error("an empty path")
			}
			ev = append(ev, e)
		},
	}
	if err := WithHooks(h, func() error { return Seal(d, "ML-DSA-65", sk, pk, "") }); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(st, "hash") || last[0] != last[1] {
		t.Fatal("progress", st, last)
	}
	for _, e := range []string{"pre", "new", "end"} {
		if !slices.Contains(ev, e) {
			t.Fatal("tmp", ev)
		}
	}
	// set back when WithHooks returns
	st = nil
	if r := must(Check(d, &CheckOpts{Trust: pk})); !r.OK() || len(st) != 0 {
		t.Fatal("hooks left set")
	}
	no := Hooks{Stop: func() bool { return false }}
	if err := WithHooks(no, func() error { _, err := Check(d, &CheckOpts{Trust: pk}); return err }); err != nil {
		t.Fatal(err)
	}
	yes := Hooks{Stop: func() bool { return true }}
	if err := WithHooks(yes, func() error { _, err := Check(d, &CheckOpts{Trust: pk}); return err }); !errors.Is(err, ErrStopped) {
		t.Fatal("stop", err)
	}
	must(0, os.Remove(filepath.Join(d, "noqtis.json")))
	must(0, os.Remove(filepath.Join(d, "noqtis.sig")))
	if err := WithHooks(yes, func() error { return Seal(d, "ML-DSA-65", sk, pk, "") }); !errors.Is(err, ErrStopped) {
		t.Fatal("stop", err)
	}
	if _, err := os.Stat(filepath.Join(d, "noqtis.sig")); err == nil {
		t.Fatal("a stopped seal wrote")
	}
	// the stages of an SLH-DSA signature
	_, ssk := must2(t)(SignKeyGen("SLH-DSA-SHA2-128f", nil))
	st = nil
	WithHooks(Hooks{Progress: func(s string, a, b uint64) { st = append(st, s) }}, func() error {
		_, err := Sign("SLH-DSA-SHA2-128f", ssk, []byte("m"), nil)
		return err
	})
	if !slices.Contains(st, "sign") {
		t.Fatal("no sign stage", st)
	}
}

func TestHooksPanic(t *testing.T) {
	d := hcap(t)
	pk, sk := must2(t)(SignKeyGen("ML-DSA-65", nil))
	boom := func() { panic("boom") }
	for i, h := range []Hooks{
		{Progress: func(string, uint64, uint64) { boom() }},
		{Stop: func() bool { boom(); return false }},
		{Tmp: func(string, string) { boom() }},
	} {
		var err error
		func() {
			defer func() {
				if p := recover(); p != "boom" {
					t.Fatal("no panic", i, p)
				}
			}()
			WithHooks(h, func() error { err = Seal(d, "ML-DSA-65", sk, pk, ""); return err })
		}()
		if i < 2 {
			if !errors.Is(err, ErrStopped) {
				t.Fatal("not stopped", i, err)
			}
			if _, e := os.Stat(filepath.Join(d, "noqtis.sig")); e == nil {
				t.Fatal("a stopped seal wrote")
			}
		} else if err != nil || !must(Check(d, &CheckOpts{Trust: pk})).OK() {
			// the temporary files come after the hashing: the seal is made
			t.Fatal("tmp", err)
		}
	}
	// a panic of f itself goes on
	func() {
		defer func() {
			if p := recover(); p != "own" {
				t.Fatal(p)
			}
		}()
		WithHooks(Hooks{}, func() error { panic("own") })
	}()
}

func TestHooksRand(t *testing.T) {
	fixed := Hooks{Rand: func(b []byte) error {
		for i := range b {
			b[i] = byte(i)
		}
		return nil
	}}
	var r []byte
	if err := WithHooks(fixed, func() (err error) { r, err = Random(4); return }); err != nil || !bytes.Equal(r, []byte{0, 1, 2, 3}) {
		t.Fatal(r, err)
	}
	var a, b []byte
	WithHooks(fixed, func() (err error) { a, _, err = SignKeyGen("ML-DSA-65", nil); return })
	WithHooks(fixed, func() (err error) { b, _, err = SignKeyGen("ML-DSA-65", nil); return })
	if !bytes.Equal(a, b) {
		t.Fatal("not the same key")
	}
	if bytes.Equal(must(Random(16)), must(Random(16))) {
		t.Fatal("the hook stayed")
	}
	bad := errors.New("no entropy")
	err := WithHooks(Hooks{Rand: func([]byte) error { return bad }}, func() error { _, err := Random(4); return err })
	if !errors.Is(err, ErrRand) || !errors.Is(err, bad) {
		t.Fatal(err)
	}
	func() {
		defer func() {
			if p := recover(); p != "none" {
				t.Fatal(p)
			}
		}()
		WithHooks(Hooks{Rand: func([]byte) error { panic("none") }}, func() error { _, err := Random(4); return err })
	}()
	// nested: the outer hooks come back
	zero := Hooks{Rand: func(b []byte) error { clear(b); return nil }}
	WithHooks(fixed, func() error {
		WithHooks(zero, func() (err error) { r, err = Random(2); return })
		if !bytes.Equal(r, []byte{0, 0}) {
			t.Fatal(r)
		}
		r, _ = Random(2)
		return nil
	})
	if !bytes.Equal(r, []byte{0, 1}) {
		t.Fatal("outer hooks", r)
	}
	if err := WithHooks(fixed, func() (err error) { r, err = Random(0); return }); err != nil || len(r) != 0 {
		t.Fatal(err)
	}
}
