// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static io.github.rootcoder007.noqtis.Tests.ok;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Stream objects shared by threads (synchronized), close racing an
 * update, an empty signature (false, as documented) and hash names in
 * every spelling.
 */
final class Threads {
  private Threads() {}

  static final int N = 2000, T = 8;

  static void hammer(Runnable r) throws InterruptedException {
    hammer(r, N);
  }

  static void hammer(Runnable r, int n) throws InterruptedException {
    List<Thread> ts = new ArrayList<>();
    for (int i = 0; i < T; i++) {
      Thread t =
          new Thread(
              () -> {
                for (int j = 0; j < n; j++) {
                  r.run();
                }
              });
      ts.add(t);
      t.start();
    }
    for (Thread t : ts) {
      t.join();
    }
  }

  static void run() throws Exception {
    byte[] x = {'x'}, all = new byte[N * T];
    Arrays.fill(all, (byte) 'x');
    Sign.KeyPair k = Sign.keygen("ML-DSA-44");
    byte[] sig;
    try (Signer s = new Signer("ML-DSA-44", k.sk(), Sign.Opts.none())) {
      hammer(() -> s.update(x));
      sig = s.sign(Sign.Opts.none());
    }
    ok(Sign.verify("ML-DSA-44", k.pk(), all, sig), "shared Signer");
    try (Verifier v = new Verifier("ML-DSA-44", k.pk(), Sign.Opts.none())) {
      hammer(() -> v.update(x));
      ok(v.verify(sig), "shared Verifier");
    }
    try (Hasher h = new Hasher("SHA3-256")) {
      hammer(() -> h.update(x));
      ok(Arrays.equals(h.digest(), Noqtis.hash("SHA3-256", all)), "shared Hasher");
    }
    try (Kt h = new Kt(128)) {
      hammer(() -> h.update(x));
      ok(Arrays.equals(h.digest(null, 32), Noqtis.kt128(all, null, 32)), "shared Kt");
    }
    // close racing updates: each update runs whole or sees a closed
    // signer (STATE); close itself never fails
    for (int i = 0; i < 20; i++) {
      Signer s = new Signer("ML-DSA-44", k.sk(), Sign.Opts.none());
      Thread t =
          new Thread(
              () -> {
                try {
                  for (; ; ) {
                    s.update(x);
                  }
                } catch (NoqtisException e) {
                  // closed
                }
              });
      t.start();
      s.close();
      t.join();
    }
    // an empty signature does not verify: false, not an exception
    ok(!Sign.verify("ML-DSA-44", k.pk(), all, new byte[0]), "empty signature");
    ok(!Sign.verify("ML-DSA-44", k.pk(), all, new byte[1]), "1-byte signature");
    try (Verifier v = new Verifier("ML-DSA-44", k.pk(), Sign.Opts.none())) {
      ok(!v.verify(new byte[0]), "empty signature, streaming");
    }
    for (String n : new String[] {"SHA-512", "sha512", "Sha_512", "SHA-512/224", "sha512-224", "sha3_256"}) {
      ok(Noqtis.hash(n, x).length > 0, "hash name " + n);
    }
    // a Token shared by threads (with NQTOKPATH, the software token of
    // tests/p11): signatures made at once all verify
    String mod = System.getenv("NQTOKPATH");
    if (mod != null && !mod.isEmpty()) {
      try (Token t = Token.open(java.nio.file.Path.of(mod))) {
        t.login(t.tokens().get(0).slot(), "1234");
        Token.Key tk = t.generate("ML-DSA-44", "java-shared");
        byte[] tpk = t.publicKey(tk);
        java.util.concurrent.atomic.AtomicInteger bad = new java.util.concurrent.atomic.AtomicInteger();
        hammer(
            () -> {
              byte[] m = {(byte) Thread.currentThread().threadId()};
              if (!Sign.verify("ML-DSA-44", tpk, m, t.sign(tk, m, null))) {
                bad.incrementAndGet();
              }
            },
            10);
        ok(bad.get() == 0, "token signatures made at once");
      }
    }
  }
}
