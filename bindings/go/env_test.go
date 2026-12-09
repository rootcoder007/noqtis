// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

package noqtis

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// envMachine writes a mocked Linux machine (its /proc and /etc) under a
// new folder.
func envMachine(t *testing.T) string {
	m := t.TempDir()
	files := map[string]string{
		"proc/sys/kernel/ostype":    "Linux\n",
		"proc/sys/kernel/osrelease": "6.1.0\n",
		"proc/sys/kernel/arch":      "aarch64\n",
		"proc/sys/kernel/hostname":  "box\n",
		"proc/sys/vm/swappiness":    "60\n",
		"etc/os-release":            "ID=alpine\nVERSION_ID=3.22.0\n",
		"etc/app.conf":              "hello\n",
		"var/lib/dpkg/status":       "Package: zlib\nStatus: install ok installed\nVersion: 1.3\n",
		"proc/mounts":               "none / tmpfs rw 0 0\n",
	}
	for k, v := range files {
		p := filepath.Join(m, filepath.FromSlash(k))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return m
}

func TestEnvSnapshot(t *testing.T) {
	m := envMachine(t)
	s, err := EnvSnapshotAt(m, `{"config_paths":["/etc/app.conf"]}`, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"host":{"arch":"aarch64","kernel":"Linux","kernel_release":"6.1.0","os":"linux","os_id":"alpine","os_version":"3.22.0"}`,
		`{"path":"/etc/app.conf","sha256":"5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03","size":6}`,
		`"packages":[{"from":"dpkg","name":"zlib","version":"1.3"}]`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("no %s in %s", want, s)
		}
	}
	if strings.Contains(s, "box") {
		t.Fatal("the host name without EnvHost")
	}
	h, err := EnvSnapshotAt(m, "", EnvHost|EnvNoMnt)
	if err != nil || !strings.Contains(h, `"hostname":"box"`) ||
		strings.Contains(h, `"mounts"`) {
		t.Fatal(h, err)
	}
}

func TestEnvConfig(t *testing.T) {
	w, err := EnvCheckConfig(`{"env_keys":["LANG"],"x":1}`)
	if err != nil || len(w) != 1 || w[0] != `config: unknown key "x" left out` {
		t.Fatal(w, err)
	}
	for _, bad := range []string{`{"env_keys":["API_TOKEN"]}`,
		`{"config_paths":["rel"]}`, `{"skip":[],"skip":[]}`, `[]`} {
		if _, err := EnvCheckConfig(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
	if _, err := EnvSnapshot("", 1<<20); err == nil {
		t.Fatal("an unknown flag")
	}
}

func TestEnvDiff(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("on Windows the snapshot walks no /proc tree, so a changed sysctl is not seen")
	}
	m := envMachine(t)
	t.Setenv("NQGOENV", "a")
	a, err := EnvSnapshotAt(m, `{"env_keys":["NQGOENV"]}`, 0)
	if err != nil {
		t.Fatal(err)
	}
	if d, err := EnvDiff(a, a); err != nil || d != nil {
		t.Fatal(d, err)
	}
	t.Setenv("NQGOENV", "b")
	if err := os.WriteFile(filepath.Join(m, "proc/sys/vm/swappiness"), []byte("10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := EnvLike(a, m)
	if err != nil {
		t.Fatal(err)
	}
	d, err := EnvDiff(a, b)
	// under a root the variables, this machine's, are not read
	if err != nil || len(d) != 1 || d[0].Key != "vm.swappiness" ||
		*d[0].Was != "60" || *d[0].Now != "10" {
		t.Fatal(d, err)
	}
}

func TestSealEnv(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	pk, sk, err := SignKeyGen("ML-DSA-44", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SealEnv(dir, "ML-DSA-44", sk, pk, "", `{"skip":["packages"]}`, 0); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, EnvFile))
	if err != nil || !strings.Contains(string(b), `"format":"noqtis-env-1"`) ||
		strings.Contains(string(b), `"packages"`) {
		t.Fatal(string(b), err)
	}
	r, err := Check(dir, &CheckOpts{Trust: pk})
	if err != nil || !r.OK() {
		t.Fatal(r, err)
	}
}
