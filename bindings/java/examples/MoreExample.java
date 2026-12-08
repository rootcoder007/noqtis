// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
import io.github.rootcoder007.noqtis.Capsule;
import io.github.rootcoder007.noqtis.Data;
import io.github.rootcoder007.noqtis.Hooks;
import io.github.rootcoder007.noqtis.Kt;
import io.github.rootcoder007.noqtis.Noqtis;
import io.github.rootcoder007.noqtis.Sign;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;

public class MoreExample {
  public static void main(String[] args) throws Exception {
    // chunk digests of a large file, then the whole file checked against them
    Path d = Files.createTempDirectory("noqtis-java-big");
    Files.write(d.resolve("big.bin"),
        "0123456789abcdef".repeat(65536).getBytes(StandardCharsets.US_ASCII));
    Data.chunks(d, "big.bin", 4096);
    System.out.println("whole file: " + Data.whole(d, "big.bin").ok());

    // KangarooTwelve of data given in pieces
    byte[] h;
    try (Kt k = new Kt(128)) {
      k.update("ab".getBytes(StandardCharsets.UTF_8));
      k.update("c".getBytes(StandardCharsets.UTF_8));
      h = k.digest(null, 32);
    }
    byte[] abc = "abc".getBytes(StandardCharsets.UTF_8);
    System.out.println("kt128 in pieces: " + Arrays.equals(h, Noqtis.kt128(abc, null, 32)));

    // the progress of a seal, through the hooks
    Sign.KeyPair kp = Sign.keygen("ML-DSA-65");
    AtomicBoolean seen = new AtomicBoolean();
    Hooks hk = Hooks.set((stage, done, total) -> {
      if (stage.equals("hash")) {
        seen.set(true);
      }
    }, null, null, null);
    try {
      Capsule.seal(d, "ML-DSA-65", kp.sk(), kp.pk(), null);
    } finally {
      hk.close();
    }
    System.out.println("progress: " + seen.get());
    try (var w = Files.walk(d)) {
      for (Path p : w.sorted(java.util.Comparator.reverseOrder()).toList()) {
        Files.delete(p);
      }
    }
  }
}
