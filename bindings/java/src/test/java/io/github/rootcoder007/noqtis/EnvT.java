// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static io.github.rootcoder007.noqtis.Tests.eq;
import static io.github.rootcoder007.noqtis.Tests.fails;
import static io.github.rootcoder007.noqtis.Tests.mk;
import static io.github.rootcoder007.noqtis.Tests.ok;

import io.github.rootcoder007.noqtis.NoqtisException.Code;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/** Environment snapshots: a mocked machine read exactly, configs, differences, a sealed capsule. */
final class EnvT {
  private EnvT() {}

  static Path machine() throws Exception {
    Path m = mk("nqjenv");
    Map<String, String> files =
        Map.of(
            "proc/sys/kernel/ostype", "Linux\n",
            "proc/sys/kernel/osrelease", "6.1.0\n",
            "proc/sys/kernel/arch", "aarch64\n",
            "proc/sys/kernel/hostname", "box\n",
            "proc/sys/vm/swappiness", "60\n",
            "etc/os-release", "ID=alpine\nVERSION_ID=3.22.0\n",
            "etc/app.conf", "hello\n",
            "var/lib/dpkg/status", "Package: zlib\nStatus: install ok installed\nVersion: 1.3\n",
            "proc/mounts", "none / tmpfs rw 0 0\n");
    for (var e : files.entrySet()) {
      Path p = m.resolve(e.getKey());
      Files.createDirectories(p.getParent());
      Files.writeString(p, e.getValue());
    }
    return m;
  }

  static void run() throws Exception {
    Path m = machine();
    String s = Env.snapshot(m, "{\"config_paths\":[\"/etc/app.conf\"]}", 0);
    ok(
        s.contains(
            "\"host\":{\"arch\":\"aarch64\",\"kernel\":\"Linux\",\"kernel_release\":\"6.1.0\","
                + "\"os\":\"linux\",\"os_id\":\"alpine\",\"os_version\":\"3.22.0\"}"),
        "the host");
    ok(
        s.contains(
            "{\"path\":\"/etc/app.conf\",\"sha256\":\"5891b5b522d5df086d0ff0b110fbd9d21bb4fc71"
                + "63af34d08286a2e846f6be03\",\"size\":6}"),
        "a config file hashed");
    ok(s.contains("\"packages\":[{\"from\":\"dpkg\",\"name\":\"zlib\",\"version\":\"1.3\"}]"), "packages");
    ok(!s.contains("box"), "no host name by default");
    String h = Env.snapshot(m, null, Env.HOST | Env.NO_MNT);
    ok(h.contains("\"hostname\":\"box\"") && !h.contains("\"mounts\""), "flags");

    eq(Env.checkConfig("{\"env_keys\":[\"LANG\"],\"x\":1}"), List.of("config: unknown key \"x\" left out"), "a warning");
    eq(fails(() -> Env.checkConfig("{\"env_keys\":[\"API_TOKEN\"]}")), Code.DECODE, "a secret's name");
    eq(fails(() -> Env.checkConfig("[]")), Code.DECODE, "not an object");
    eq(fails(() -> Env.snapshot(null, 1 << 20)), Code.ARG, "an unknown flag");

    eq(Env.diff(s, s), List.of(), "no difference from itself");
    // case-insensitive, and anywhere in the name: a runner image reports
    // os.name as "Windows Server 2025" on one host and "windows-2025" on
    // another, and the exact-case prefix test let the second through, so
    // the block below ran on Windows and failed with [] (2026-12-02)
    if (!System.getProperty("os.name")
        .toLowerCase(java.util.Locale.ROOT)
        .contains("windows")) {
      // on Windows the snapshot walks no /proc tree, so a changed sysctl is not seen
      Files.writeString(m.resolve("proc/sys/vm/swappiness"), "10\n");
      eq(
          Env.diff(s, Env.like(s, m)),
          List.of(new Env.DiffRow("sysctls", "vm.swappiness", "60", "10")),
          "a changed sysctl");
    }

    Path d = mk("nqjenvcap");
    Files.writeString(d.resolve("a.txt"), "1\n");
    Sign.KeyPair k = Sign.keygen("ML-DSA-44");
    Env.seal(d, "ML-DSA-44", k.sk(), k.pk(), null, "{\"skip\":[\"packages\"]}", 0);
    String r = Files.readString(d.resolve(Env.FILE));
    ok(r.contains("\"format\":\"noqtis-env-1\"") && !r.contains("\"packages\""), "the snapshot");
    ok(Capsule.check(d).ok(), "the capsule checks");
  }
}
