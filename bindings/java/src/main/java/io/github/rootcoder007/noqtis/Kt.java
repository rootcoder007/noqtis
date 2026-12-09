// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;

/**
 * KangarooTwelve of data given in pieces, as {@link Noqtis#kt128} and
 * {@link Noqtis#kt256} give it for the whole: {@link #update} any number
 * of times, then {@link #digest} once, with the customization string and
 * the output length. {@link #close} wipes and frees it. Safe to share
 * between threads: its methods are synchronized.
 *
 * <pre>{@code
 * try (Kt h = new Kt(128)) {
 *   h.update(part1);
 *   h.update(part2);
 *   byte[] d = h.digest(null, 32);
 * }
 * }</pre>
 */
public final class Kt implements AutoCloseable {
  private static final MethodHandle INI = Native.fn("nqktini", Native.I, Native.P, Native.I);
  private static final MethodHandle UPD =
      Native.fn("nqktupd", Native.I, Native.P, Native.P, Native.Z);
  private static final MethodHandle FIN =
      Native.fn("nqktfin", Native.I, Native.P, Native.P, Native.Z, Native.P, Native.Z);

  private final Arena m = Arena.ofShared();
  private final MemorySegment c = m.allocate(62 * 8, 8);

  /**
   * Starts a KangarooTwelve.
   *
   * @param bits 128 (KT128) or 256 (KT256)
   */
  public Kt(int bits) {
    try {
      Native.rc((int) INI.invoke(c, bits));
    } catch (Throwable t) {
      m.close();
      throw Native.wrap(t);
    }
  }

  /**
   * Adds data.
   *
   * @param data the next piece
   * @param off where it starts in data
   * @param len its length
   */
  public synchronized void update(byte[] data, int off, int len) {
    try (Arena a = Arena.ofConfined()) {
      MemorySegment s = Native.out(a, len).copyFrom(MemorySegment.ofArray(data).asSlice(off, len));
      Native.rc((int) UPD.invoke(c, s, (long) len));
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }

  /**
   * Adds data.
   *
   * @param data the next piece
   */
  public void update(byte[] data) {
    update(data, 0, data.length);
  }

  /**
   * The output. It ends the hash: a second call throws STATE.
   *
   * @param custom the customization string, or null for none
   * @param len the bytes wanted, 1 or more
   * @return them
   */
  public synchronized byte[] digest(byte[] custom, int len) {
    try (Arena a = Arena.ofConfined()) {
      MemorySegment o = Native.out(a, len);
      Native.rc(
          (int) FIN.invoke(c, Native.in(a, custom), Mail.len(custom), o, (long) len));
      return Native.bytes(o, len);
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }

  /** Wipes and frees the context. */
  @Override
  public synchronized void close() {
    if (m.scope().isAlive()) {
      Native.wipe(c, c.byteSize());
      m.close();
    }
  }
}
