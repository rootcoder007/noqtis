// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

package noqtis

/*
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "noqtis.h"
#include "nqd.h"
extern void nqgoprog(int, uint64_t, uint64_t, void *);
extern int nqgostop(void *);
extern void nqgotmp(int, char *, void *);
extern int nqgorng(uint8_t *, size_t, void *);
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

// Hooks are functions the library calls during a call; each nil when
// not wanted. WithHooks sets them for the time a function runs.
//
// Progress is told how far a long call has gone (without one, the library
// draws its own bar on standard error when that is a terminal): stage
// "kdf" for an Argon2id derivation, "data" for bytes encrypted, "hash" for the
// bytes of the files Seal and Check hash, "sign" for the trees of an
// SLH-DSA signature, with done from 0 to total. Stop is asked as the
// files are hashed; true ends the call with ErrStopped, and a seal then
// writes nothing. It must be quick and must not call noqtis. Tmp is told
// of each temporary file a seal, a timestamp or a data record is
// written through: "pre" before it is made, then "new" or "not", and
// "end" once it is renamed into place or removed. Rand fills b with
// random bytes and replaces the library's random source; an error from
// it makes the call fail with ErrRand, and the library never falls back
// to another source.
//
// Rand is for tests and deterministic test vectors only: every key,
// signature, salt and nonce made while it is set comes from it. The
// allocation hook (nqsetal) is not offered: Go manages its own memory,
// and the library's allocator is the one it wipes.
type Hooks struct {
	Progress func(stage string, done, total uint64)
	Stop     func() bool
	Tmp      func(event, path string)
	Rand     func(b []byte) error
}

// the hooks set, and the first panic or Rand error of one; no Go
// pointer is given to C: the C side gets the exported functions and a
// nil user pointer, and they read this under its lock
var hk struct {
	sync.Mutex
	h   *Hooks
	bad bool
	pv  any
	err error
}

func hcur() *Hooks {
	hk.Lock()
	defer hk.Unlock()
	if hk.bad {
		return nil
	}
	return hk.h
}

func hkeep(p any, err error) {
	hk.Lock()
	defer hk.Unlock()
	if !hk.bad {
		hk.pv, hk.err = p, err
	}
	hk.bad = true
}

// hrun runs f, keeping a panic; false after one
func hrun(f func()) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			hkeep(p, nil)
			ok = false
		}
	}()
	f()
	return true
}

//export nqgoprog
func nqgoprog(stage C.int, done, total C.uint64_t, _ unsafe.Pointer) {
	if h := hcur(); h != nil && h.Progress != nil {
		s := "hash"
		switch stage {
		case C.NQPSIGN:
			s = "sign"
		case C.NQPKDF:
			s = "kdf"
		case C.NQPDATA:
			s = "data"
		}
		hrun(func() { h.Progress(s, uint64(done), uint64(total)) })
	}
}

//export nqgostop
func nqgostop(_ unsafe.Pointer) C.int {
	h := hcur()
	if h == nil {
		return 1 // a hook failed
	}
	stop := false
	if h.Stop != nil && !hrun(func() { stop = h.Stop() }) {
		stop = true
	}
	if stop {
		return 1
	}
	return 0
}

//export nqgotmp
func nqgotmp(ev C.int, path *C.char, _ unsafe.Pointer) {
	if h := hcur(); h != nil && h.Tmp != nil {
		e := [...]string{"pre", "new", "not", "end"}[min(max(int(ev), 0), 3)]
		p := C.GoString(path)
		hrun(func() { h.Tmp(e, p) })
	}
}

//export nqgorng
func nqgorng(buf *C.uint8_t, n C.size_t, _ unsafe.Pointer) C.int {
	h := hcur()
	if h == nil || h.Rand == nil {
		return 1
	}
	b := make([]byte, int(n))
	var err error
	if !hrun(func() { err = h.Rand(b) }) {
		return 1
	}
	if err != nil {
		hkeep(nil, err)
		return 1
	}
	if n > 0 {
		C.memcpy(unsafe.Pointer(buf), unsafe.Pointer(&b[0]), n)
		clear(b)
	}
	return 0
}

func hinstall(h *Hooks) {
	var p C.nqprogfn
	var s C.nqstopfn
	var t C.nqtmpfn
	var r C.nqrngfn
	if h != nil {
		if h.Progress != nil {
			p = C.nqprogfn(C.nqgoprog)
		}
		if h.Progress != nil || h.Stop != nil || h.Tmp != nil || h.Rand != nil {
			s = C.nqstopfn(C.nqgostop)
		}
		if h.Tmp != nil {
			t = C.nqtmpfn(C.nqgotmp)
		}
		if h.Rand != nil {
			r = C.nqrngfn(C.nqgorng)
		}
	}
	C.nqsetprog(p, nil)
	C.nqsetstop(s, nil)
	C.nqsettmp(t, nil)
	C.nqdsettmp(t, nil)
	C.nqsetrng(r, nil)
}

// WithHooks runs f with the hooks h set, then sets the ones before back.
// The hooks are those of the whole process: a call made from another
// goroutine while f runs uses them too. A hook never unwinds through
// the library: a panic in one is recovered, the library is asked to stop
// at its next check, and WithHooks panics with it again once f has
// returned. An error from Rand is joined to f's error.
func WithHooks(h Hooks, f func() error) (err error) {
	hk.Lock()
	old := hk.h
	hk.h, hk.bad, hk.pv, hk.err = &h, false, nil, nil
	hk.Unlock()
	hinstall(&h)
	defer func() {
		hk.Lock()
		pv, herr := hk.pv, hk.err
		hk.h, hk.bad, hk.pv, hk.err = old, false, nil, nil
		hk.Unlock()
		hinstall(old)
		if p := recover(); p != nil {
			panic(p)
		}
		if pv != nil {
			panic(pv)
		}
		if herr != nil {
			err = errors.Join(err, herr)
		}
	}()
	return f()
}
