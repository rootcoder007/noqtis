// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static io.github.rootcoder007.noqtis.Tests.HEX;
import static io.github.rootcoder007.noqtis.Tests.b;
import static io.github.rootcoder007.noqtis.Tests.fails;
import static io.github.rootcoder007.noqtis.Tests.ok;

import java.util.Arrays;

/**
 * FrodoKEM, eFrodoKEM, X-Wing and the FrodoKEM hybrids: the first X-Wing
 * vector of draft-connolly-cfrg-xwing-kem-11, round trips, implicit
 * rejection, sealing, and the refusal to seal to an eFrodoKEM key.
 */
final class Frodo {
  private Frodo() {}

  static void frodo() {
    byte[] sk0 = HEX.parseHex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");
    byte[] es = HEX.parseHex("3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2"
        + "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2");
    byte[] ss0 = HEX.parseHex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
    Sign.KeyPair x = Kem.keygen("X-Wing", sk0);
    ok(Arrays.equals(x.sk(), sk0) && x.pk().length == 1216, "X-Wing key pair");
    Kem.Encap xe = Kem.encap("X-Wing", x.pk(), es);
    ok(Arrays.equals(xe.ss(), ss0), "X-Wing vector");
    ok(Arrays.equals(Kem.decap("X-Wing", x.sk(), xe.ct()), ss0), "X-Wing decap");
    byte[] msg = b("lattice ".repeat(200));
    for (String n : new String[] {"FrodoKEM-640-SHAKE", "eFrodoKEM-640-AES",
        "X25519-FrodoKEM-640-SHAKE", "X448-FrodoKEM-976-SHAKE"}) {
      Sign.KeyPair k = Kem.keygen(n);
      Kem.Encap e = Kem.encap(n, k.pk());
      ok(Arrays.equals(Kem.decap(n, k.sk(), e.ct()), e.ss()), n);
      byte[] bad = e.ct().clone();
      bad[0] ^= 1;
      ok(!Arrays.equals(Kem.decap(n, k.sk(), bad), e.ss()), n + " implicit rejection");
      if (n.startsWith("e")) {
        fails(() -> Kem.seal(n, k.pk(), msg, b("")));
        continue;
      }
      byte[] s = Kem.seal(n, k.pk(), msg, b("c"));
      ok(Arrays.equals(Kem.open(n, k.sk(), s, b("c")), msg), n + " seal");
    }
    ok(Noqtis.algs().stream().filter(a -> a.name().equals("FrodoKEM-1344-AES")
        && a.pk() == 21520 && a.sk() == 43088 && a.ct() == 21696 && a.ss() == 32)
        .count() == 1, "FrodoKEM-1344-AES sizes");
  }
}
