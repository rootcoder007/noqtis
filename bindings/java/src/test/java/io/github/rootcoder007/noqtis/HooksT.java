// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static io.github.rootcoder007.noqtis.Tests.b;
import static io.github.rootcoder007.noqtis.Tests.eq;
import static io.github.rootcoder007.noqtis.Tests.fails;
import static io.github.rootcoder007.noqtis.Tests.mk;
import static io.github.rootcoder007.noqtis.Tests.ok;

import io.github.rootcoder007.noqtis.NoqtisException.Code;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** The hooks: progress, a stop request, temporary files, the random source. */
@SuppressWarnings("try") // the hooks are set for the block, not used in it
final class HooksT {
  private HooksT() {}

  private static Path cap() throws Exception {
    Path d = mk("nqjhk");
    Files.writeString(d.resolve("a.txt"), "a result");
    byte[] big = new byte[40000];
    for (int i = 0; i < big.length; i++) {
      big[i] = (byte) (i % 251);
    }
    Files.write(d.resolve("b.bin"), big);
    return d;
  }

  private static Capsule.Opts trust(byte[] pk) {
    return Capsule.Opts.none().withTrust(pk);
  }

  static void hooks() throws Exception {
    Path d = cap();
    Sign.KeyPair k = Sign.keygen("ML-DSA-65");
    List<String> st = Collections.synchronizedList(new ArrayList<>());
    List<String> ev = Collections.synchronizedList(new ArrayList<>());
    long[] last = new long[2];
    try (Hooks h =
        Hooks.set(
            (s, a, t) -> {
              st.add(s);
              last[0] = a;
              last[1] = t;
            },
            null,
            (e, p) -> {
              ok(!p.isEmpty(), "a path");
              ev.add(e);
            },
            null)) {
      Capsule.seal(d, "ML-DSA-65", k.sk(), k.pk(), null);
    }
    ok(st.contains("hash") && last[0] == last[1], "progress " + st);
    ok(ev.containsAll(List.of("pre", "new", "end")), "tmp " + ev);
    ok(Capsule.check(d, trust(k.pk())).ok(), "sealed");
    st.clear();
    Capsule.check(d, trust(k.pk()));
    ok(st.isEmpty(), "set back");
    try (Hooks h = Hooks.set(null, () -> false, null, null)) {
      ok(Capsule.check(d, trust(k.pk())).ok(), "no stop");
    }
    try (Hooks h = Hooks.set(null, () -> true, null, null)) {
      eq(fails(() -> Capsule.check(d, trust(k.pk()))), Code.STOPPED, "stop");
      Files.delete(d.resolve("noqtis.json"));
      Files.delete(d.resolve("noqtis.sig"));
      eq(fails(() -> Capsule.seal(d, "ML-DSA-65", k.sk(), k.pk(), null)), Code.STOPPED, "stop");
    }
    ok(!Files.exists(d.resolve("noqtis.sig")), "nothing written");
    Sign.KeyPair s = Sign.keygen("SLH-DSA-SHA2-128f");
    st.clear();
    try (Hooks h = Hooks.set((g, a, t) -> st.add(g), null, null, null)) {
      Sign.sign("SLH-DSA-SHA2-128f", s.sk(), b("m"));
    }
    ok(st.contains("sign"), "sign stage");

    // a hook that throws: the call stops, close() throws it
    RuntimeException boom = new RuntimeException("boom");
    Hooks.Progress pb = (g, a, t) -> {
      throw boom;
    };
    for (int w = 0; w < 3; w++) {
      Hooks h =
          w == 0
              ? Hooks.set(pb, null, null, null)
              : w == 1
                  ? Hooks.set(null, () -> {
                      throw boom;
                    }, null, null)
                  : Hooks.set(null, null, (e, p) -> {
                      throw boom;
                    }, null);
      Code c = null;
      try {
        Capsule.seal(d, "ML-DSA-65", k.sk(), k.pk(), null);
      } catch (NoqtisException e) {
        c = e.kind();
      }
      try {
        h.close();
        ok(false, "close threw nothing");
      } catch (RuntimeException e) {
        ok(e == boom, "the hook's exception");
      }
      if (w < 2) {
        eq(c, Code.STOPPED, "stopped " + w);
        ok(!Files.exists(d.resolve("noqtis.sig")), "nothing written " + w);
      } else {
        // the temporary files come after the hashing: the seal is made
        ok(c == null && Capsule.check(d, trust(k.pk())).ok(), "sealed despite tmp");
      }
      h.close(); // a second close does nothing
    }
    Error err = new AssertionError("err");
    Hooks he = Hooks.set(null, () -> {
      throw err;
    }, null, null);
    fails(() -> Capsule.check(d, trust(k.pk())));
    try {
      he.close();
    } catch (AssertionError e) {
      ok(e == err, "an Error comes back as it is");
    }

    // the random source
    Hooks.Rng fixed = b -> {
      for (int i = 0; i < b.length; i++) {
        b[i] = (byte) i;
      }
    };
    byte[] a1;
    try (Hooks h = Hooks.set(null, null, null, fixed)) {
      ok(Arrays.equals(Noqtis.random(4), new byte[] {0, 1, 2, 3}), "fixed");
      a1 = Sign.keygen("ML-DSA-65").pk();
      ok(Noqtis.random(0).length == 0, "empty");
    }
    try (Hooks h = Hooks.set(null, null, null, fixed)) {
      ok(Arrays.equals(Sign.keygen("ML-DSA-65").pk(), a1), "the same key");
      try (Hooks z = Hooks.set(null, null, null, b -> Arrays.fill(b, (byte) 0))) {
        ok(Arrays.equals(Noqtis.random(2), new byte[2]), "inner");
      }
      ok(Arrays.equals(Noqtis.random(2), new byte[] {0, 1}), "outer back");
    }
    ok(!Arrays.equals(Noqtis.random(16), Noqtis.random(16)), "the OS source back");
    Exception none = new java.io.IOException("no entropy");
    Hooks hr = Hooks.set(null, null, null, b -> {
      throw none;
    });
    eq(fails(() -> Noqtis.random(4)), Code.RAND, "fails closed");
    try {
      hr.close();
      ok(false, "close threw nothing");
    } catch (IllegalStateException e) {
      ok(e.getCause() == none, "a checked exception as the cause");
    }
  }
}
