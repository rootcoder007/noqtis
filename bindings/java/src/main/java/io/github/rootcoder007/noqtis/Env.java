// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Environment snapshots (noqtis-env-1, noqtis-env(5)): the machine results were made on. {@link
 * #snapshot} takes one, {@link #put} writes one into a capsule folder as noqtis.env.json for a seal
 * to cover ({@link #seal} does both), {@link #like} takes one the way a recorded one was taken, and
 * {@link #diff} lists what differs between two.
 *
 * <p>On Linux a snapshot holds the host and its OS release, packages (dpkg, pacman, rpm), sysctls,
 * the SHA-256 of /etc/os-release and of the files a config names, the environment variables it
 * names, and mounts; elsewhere the system, its version and the machine, with notes saying what was
 * not read. The host name, systemd units and listening sockets are off unless a flag asks for them;
 * no environment variable is recorded unless the config names it, and files are only hashed.
 */
public final class Env {
  private Env() {}

  /** The host name. */
  public static final int HOST = 1;

  /** Systemd units. */
  public static final int UNITS = 2;

  /** Listening sockets. */
  public static final int NET = 4;

  /** Leave out packages. */
  public static final int NO_PKG = 0x100;

  /** Leave out sysctls. */
  public static final int NO_SYS = 0x200;

  /** Leave out the hashed files. */
  public static final int NO_CFG = 0x400;

  /** Leave out environment variables. */
  public static final int NO_ENV = 0x800;

  /** Leave out units. */
  public static final int NO_UNIT = 0x1000;

  /** Leave out listening sockets. */
  public static final int NO_NET = 0x2000;

  /** Leave out mounts. */
  public static final int NO_MNT = 0x4000;

  /** The snapshot's file name in a capsule folder. */
  public static final String FILE = "noqtis.env.json";

  /**
   * One difference between two snapshots.
   *
   * @param section the part: "host", "packages", "sysctls", ...
   * @param key the member or element's key ("" for a whole part)
   * @param was the value in the first snapshot, or null
   * @param now the value in the second snapshot, or null
   */
  public record DiffRow(String section, String key, String was, String now) {}

  private static final MemoryLayout I = JAVA_INT, Z = JAVA_LONG, P = ADDRESS;
  private static final int WHY = 600;

  private static final class N {
    private N() {}

    static final MethodHandle ENV = fn("nqdenv", I, P, P, Z, I, P, Z, P, P, Z);
    static final MethodHandle CFG = fn("nqdenvcfg", I, P, Z, P, Z);
    static final MethodHandle PUT = fn("nqdenvput", I, P, P, P, Z, I, P, Z);
    static final MethodHandle LIKE = fn("nqdenvlike", I, P, Z, P, P, Z, P, P, Z);
    static final MethodHandle DIFF = fn("nqdenvdiff", I, P, Z, P, Z, P, Z, P, P, Z);

    private static MethodHandle fn(String name, MemoryLayout ret, MemoryLayout... a) {
      return Native.fn(Data.N.LIB, name, ret, a);
    }
  }

  @FunctionalInterface
  private interface Out {
    int call(MemorySegment out, long cap, MemorySegment len, MemorySegment why) throws Throwable;
  }

  private static MemorySegment cs(Arena m, String s) {
    if (s == null) {
      return MemorySegment.NULL;
    }
    if (s.indexOf('\0') >= 0) {
      throw new NoqtisException(-1, "a NUL character in a string");
    }
    return m.allocateFrom(s);
  }

  private static long blen(String s) {
    return s == null ? 0 : s.getBytes(StandardCharsets.UTF_8).length;
  }

  /** Text from f, in a buffer grown until it fits: a machine can change between two calls. */
  private static String grow(Arena m, Out f) throws Throwable {
    MemorySegment n = m.allocate(JAVA_LONG), why = m.allocate(WHY);
    long cap = 1 << 20;
    int c = -2;
    for (int k = 0; k < 4; k++) {
      MemorySegment o = m.allocate(cap);
      c = f.call(o, cap, n, why);
      long l = n.get(JAVA_LONG, 0);
      if (c == 0) {
        return new String(o.asSlice(0, l).toArray(JAVA_BYTE), StandardCharsets.UTF_8);
      }
      if (c != -2) {
        break;
      }
      cap = l + l / 4 + 4096;
    }
    throw new NoqtisException(c, why.getString(0));
  }

  /**
   * The snapshot of this machine as canonical JSON.
   *
   * @param config null, or JSON text with config_paths, env_keys and skip
   * @param flags any of the constants of this class
   * @return the snapshot
   */
  public static String snapshot(String config, int flags) {
    return snapshot(null, config, flags);
  }

  /**
   * {@link #snapshot(String, int)} with every file read under root (a copy of a machine's /proc
   * and /etc); no program is run then.
   *
   * @param root the folder, or null for /
   * @param config null, or JSON text with config_paths, env_keys and skip
   * @param flags any of the constants of this class
   * @return the snapshot
   */
  public static String snapshot(Path root, String config, int flags) {
    try (Arena m = Arena.ofConfined()) {
      MemorySegment r = cs(m, root == null ? null : root.toString()), c = cs(m, config);
      long cn = blen(config);
      return grow(m, (o, cap, n, w) -> (int) N.ENV.invoke(r, c, cn, flags, o, cap, n, w, (long) WHY));
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }

  /**
   * Writes the snapshot into the folder dir as noqtis.env.json, so that a seal made next covers it.
   *
   * @param dir the capsule folder
   * @param config null, or JSON text with config_paths, env_keys and skip
   * @param flags any of the constants of this class
   */
  public static void put(Path dir, String config, int flags) {
    try (Arena m = Arena.ofConfined()) {
      MemorySegment why = m.allocate(WHY);
      int c =
          (int)
              N.PUT.invoke(
                  cs(m, dir.toString()),
                  MemorySegment.NULL,
                  cs(m, config),
                  blen(config),
                  flags,
                  why,
                  (long) WHY);
      if (c != 0) {
        throw new NoqtisException(c, why.getString(0));
      }
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }

  /**
   * Writes the snapshot into dir ({@link #put}) and seals it ({@link Capsule#seal}), so that the
   * seal covers it.
   *
   * @param dir the capsule folder
   * @param alg the signature algorithm
   * @param sk the secret key
   * @param pk the public key
   * @param meta null, or a JSON object of metadata
   * @param config null, or JSON text with config_paths, env_keys and skip
   * @param flags any of the constants of this class
   */
  public static void seal(
      Path dir, String alg, byte[] sk, byte[] pk, String meta, String config, int flags) {
    put(dir, config, flags);
    Capsule.seal(dir, alg, sk, pk, meta);
  }

  /**
   * A snapshot of this machine taken as recorded was: the same parts, files and variables.
   *
   * @param recorded the recorded snapshot
   * @param root the folder files are read under, or null for /
   * @return the snapshot
   */
  public static String like(String recorded, Path root) {
    try (Arena m = Arena.ofConfined()) {
      MemorySegment a = cs(m, recorded), r = cs(m, root == null ? null : root.toString());
      long an = blen(recorded);
      return grow(m, (o, cap, n, w) -> (int) N.LIKE.invoke(a, an, r, o, cap, n, w, (long) WHY));
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }

  /**
   * What differs between snapshots a and b.
   *
   * @param a the first snapshot
   * @param b the second snapshot
   * @return the differences, empty when there are none
   */
  public static List<DiffRow> diff(String a, String b) {
    String s;
    try (Arena m = Arena.ofConfined()) {
      MemorySegment x = cs(m, a), y = cs(m, b);
      long xn = blen(a), yn = blen(b);
      s = grow(m, (o, cap, n, w) -> (int) N.DIFF.invoke(x, xn, y, yn, o, cap, n, w, (long) WHY));
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
    return rows(s);
  }

  /** The rows of nqdenvdiff's canonical array. */
  private static List<DiffRow> rows(String s) {
    String[] f = {"{\"key\":", ",\"now\":", ",\"section\":", ",\"was\":"};
    List<DiffRow> out = new ArrayList<>();
    int[] p = {1};
    while (p[0] < s.length() && s.charAt(p[0]) == '{') {
      String[] v = new String[4];
      for (int i = 0; i < 4; i++) {
        if (!s.startsWith(f[i], p[0])) {
          throw new NoqtisException(-4, "a difference that does not parse");
        }
        p[0] += f[i].length();
        v[i] = jsv(s, p);
      }
      out.add(new DiffRow(v[2], v[0], v[3], v[1]));
      p[0]++; // }
      if (p[0] < s.length() && s.charAt(p[0]) == ',') {
        p[0]++;
      }
    }
    return out;
  }

  /** A JSON string (or null) at p[0], decoded; p[0] moves past it. */
  private static String jsv(String s, int[] p) {
    if (s.startsWith("null", p[0])) {
      p[0] += 4;
      return null;
    }
    StringBuilder b = new StringBuilder();
    int i = p[0] + 1;
    for (; i < s.length() && s.charAt(i) != '"'; i++) {
      char c = s.charAt(i);
      if (c != '\\') {
        b.append(c);
        continue;
      }
      char e = s.charAt(++i);
      switch (e) {
        case 'b' -> b.append('\b');
        case 'f' -> b.append('\f');
        case 'n' -> b.append('\n');
        case 'r' -> b.append('\r');
        case 't' -> b.append('\t');
        case 'u' -> {
          b.append((char) Integer.parseInt(s.substring(i + 1, i + 5), 16));
          i += 4;
        }
        default -> b.append(e);
      }
    }
    p[0] = i + 1;
    return b.toString();
  }

  /**
   * Checks a config as {@link #snapshot} reads it.
   *
   * @param config JSON text
   * @return its warnings (an unknown key)
   */
  public static List<String> checkConfig(String config) {
    try (Arena m = Arena.ofConfined()) {
      MemorySegment why = m.allocate(WHY);
      int c = (int) N.CFG.invoke(cs(m, config), blen(config), why, (long) WHY);
      if (c != 0) {
        throw new NoqtisException(c, why.getString(0));
      }
      String w = why.getString(0);
      return w.isEmpty() ? List.of() : List.of(w.split("; "));
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }
}
