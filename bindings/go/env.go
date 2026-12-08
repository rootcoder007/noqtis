// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

package noqtis

/*
#include <stdlib.h>
#include "nqd.h"
*/
import "C"

import (
	"encoding/json"
	"strings"
	"unsafe"
)

// Flags of EnvSnapshot, EnvPut and SealEnv: parts that are off unless
// asked for, and parts to leave out (as a config's "skip" does).
const (
	EnvHost   = 1 // the host name
	EnvUnits  = 2 // systemd units
	EnvNet    = 4 // listening sockets
	EnvNoPkg  = 0x100
	EnvNoSys  = 0x200
	EnvNoCfg  = 0x400
	EnvNoEnv  = 0x800
	EnvNoUnit = 0x1000
	EnvNoNet  = 0x2000
	EnvNoMnt  = 0x4000
)

// EnvFile is the snapshot's file name in a capsule folder.
const EnvFile = "noqtis.env.json"

// EnvDiffRow is one difference between two snapshots: the part, the key
// within it, and the value in each (nil where one has none).
type EnvDiffRow struct {
	Section string  `json:"section"`
	Key     string  `json:"key"`
	Was     *string `json:"was"`
	Now     *string `json:"now"`
}

// envgrow calls f with a growing buffer until the text fits: a machine
// can change between two calls.
func envgrow(f func(o *C.char, cp C.size_t, n *C.size_t, w *C.char) C.int) (string, error) {
	w := (*C.char)(C.calloc(600, 1))
	defer C.free(unsafe.Pointer(w))
	cp := C.size_t(1 << 20)
	var rc C.int
	for k := 0; k < 4; k++ {
		o := (*C.char)(C.malloc(cp))
		if o == nil {
			return "", ErrMem
		}
		var n C.size_t
		rc = f(o, cp, &n, w)
		if rc == 0 {
			s := C.GoStringN(o, C.int(n))
			C.free(unsafe.Pointer(o))
			return s, nil
		}
		C.free(unsafe.Pointer(o))
		if rc != -2 {
			break
		}
		cp = n + n/4 + 4096
	}
	return "", dfail(rc, w)
}

// nstr is NULL for "", else s in C memory.
func (m *cmem) nstr(s string) (*C.char, error) {
	if s == "" {
		return nil, nil
	}
	return m.str(s)
}

// EnvSnapshot is a snapshot of this machine (noqtis-env-1, noqtis-env(5))
// as canonical JSON: on Linux the host and its OS release, packages,
// sysctls, the SHA-256 of /etc/os-release and of the files config names,
// the environment variables config names, and mounts; elsewhere the
// system, its version and the machine, with notes saying what was not
// read. config is "" or JSON text with config_paths, env_keys and skip;
// flags any of the Env constants.
func EnvSnapshot(config string, flags uint) (string, error) {
	return EnvSnapshotAt("", config, flags)
}

// EnvSnapshotAt is EnvSnapshot with every file read under root (a copy of
// a machine's /proc and /etc); no program is run then. root "" is /.
func EnvSnapshotAt(root, config string, flags uint) (string, error) {
	var m cmem
	defer m.free()
	r, err := m.nstr(root)
	if err != nil {
		return "", err
	}
	c, err := m.nstr(config)
	if err != nil {
		return "", err
	}
	cn := C.size_t(len(config))
	return envgrow(func(o *C.char, cp C.size_t, n *C.size_t, w *C.char) C.int {
		return C.nqdenv(r, c, cn, C.uint(flags), o, cp, n, w, 600)
	})
}

// EnvPut writes the snapshot into the folder dir as noqtis.env.json, so
// that a seal made next covers it.
func EnvPut(dir, config string, flags uint) error {
	var m cmem
	defer m.free()
	d, err := m.str(dir)
	if err != nil {
		return err
	}
	c, err := m.nstr(config)
	if err != nil {
		return err
	}
	w := (*C.char)(C.calloc(600, 1))
	defer C.free(unsafe.Pointer(w))
	if rc := C.nqdenvput(d, nil, c, C.size_t(len(config)), C.uint(flags), w, 600); rc != 0 {
		return dfail(rc, w)
	}
	return nil
}

// SealEnv writes the snapshot into dir (EnvPut) and seals it (Seal), so
// that the seal covers the snapshot with the results.
func SealEnv(dir, alg string, sk, pk []byte, meta, config string, flags uint) error {
	if err := EnvPut(dir, config, flags); err != nil {
		return err
	}
	return Seal(dir, alg, sk, pk, meta)
}

// EnvLike is a snapshot of this machine (under root, "" for /) taken as
// recorded was: the same parts, files and variables.
func EnvLike(recorded, root string) (string, error) {
	var m cmem
	defer m.free()
	a, err := m.str(recorded)
	if err != nil {
		return "", err
	}
	r, err := m.nstr(root)
	if err != nil {
		return "", err
	}
	an := C.size_t(len(recorded))
	return envgrow(func(o *C.char, cp C.size_t, n *C.size_t, w *C.char) C.int {
		return C.nqdenvlike(a, an, r, o, cp, n, w, 600)
	})
}

// EnvDiff lists what differs between snapshots a and b; nil when nothing
// does.
func EnvDiff(a, b string) ([]EnvDiffRow, error) {
	var m cmem
	defer m.free()
	ac, err := m.str(a)
	if err != nil {
		return nil, err
	}
	bc, err := m.str(b)
	if err != nil {
		return nil, err
	}
	an, bn := C.size_t(len(a)), C.size_t(len(b))
	s, err := envgrow(func(o *C.char, cp C.size_t, n *C.size_t, w *C.char) C.int {
		return C.nqdenvdiff(ac, an, bc, bn, o, cp, n, w, 600)
	})
	if err != nil {
		return nil, err
	}
	var rows []EnvDiffRow
	if err := json.Unmarshal([]byte(s), &rows); err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return rows, nil
}

// EnvCheckConfig checks a config as EnvSnapshot reads it and returns its
// warnings (an unknown key); an error for one that is refused.
func EnvCheckConfig(config string) ([]string, error) {
	var m cmem
	defer m.free()
	c, err := m.str(config)
	if err != nil {
		return nil, err
	}
	w := (*C.char)(C.calloc(600, 1))
	defer C.free(unsafe.Pointer(w))
	if rc := C.nqdenvcfg(c, C.size_t(len(config)), w, 600); rc != 0 {
		return nil, dfail(rc, w)
	}
	if s := C.GoString(w); s != "" {
		return strings.Split(s, "; "), nil
	}
	return nil, nil
}
