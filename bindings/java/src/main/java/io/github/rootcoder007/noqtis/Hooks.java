// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.Arrays;
import java.util.function.BooleanSupplier;

/**
 * Functions the library calls during a call, set until {@link #close}:
 * progress, a stop request, the temporary files it writes through, and
 * the random source. Each may be null.
 *
 * <p>The progress function is told how far a long call has gone: stage
 * "hash" for the bytes of the files a seal and a check hash, "sign" for
 * the trees of an SLH-DSA signature. The stop function is asked as the
 * files are hashed; true ends the call with STOPPED, and a seal then
 * writes nothing; it must be quick and must not call noqtis. The
 * temporary file function is told "pre" before a file is made, then
 * "new" or "not", and "end" once it is renamed into place or removed.
 * The random source fills its array; it replaces the library's, and when
 * it throws the call fails with RAND: the library never falls back to
 * another source.
 *
 * <p>A function runs on the thread doing the work. An exception it
 * throws never crosses the library: the first one is kept, the library
 * is asked to stop at its next check, and {@link #close} throws it (a
 * try-with-resources block adds it as suppressed to the exception the
 * block throws). The hooks are those of the whole process, every thread
 * included; {@link #close} sets back the ones before.
 *
 * <p>The random source is for tests and deterministic test vectors only:
 * every key, signature, salt and nonce made while it is set comes from
 * it. The allocation hook (nqsetal) is not offered: the JVM manages its
 * own memory, and the library's allocator is the one it wipes.
 *
 * <pre>{@code
 * try (Hooks h = Hooks.set((stage, done, total) -> bar(done, total), null, null, null)) {
 *   Capsule.seal(dir, "ML-DSA-65", sk, pk, null);
 * }
 * }</pre>
 */
@SuppressWarnings("restricted") // the upcalls this class exists to make
public final class Hooks implements AutoCloseable {
  /** Told how far a long call has gone. */
  @FunctionalInterface
  public interface Progress {
    /**
     * One step.
     *
     * @param stage "hash", "sign", "kdf" (an Argon2id derivation) or "data"
     * @param done the work done, from 0 to total
     * @param total the work in all
     */
    void step(String stage, long done, long total);
  }

  /** Told of a temporary file. */
  @FunctionalInterface
  public interface Tmp {
    /**
     * One event.
     *
     * @param event "pre", "new", "not" or "end"
     * @param path the file
     */
    void event(String event, String path);
  }

  /** A random source. */
  @FunctionalInterface
  public interface Rng {
    /**
     * Fills b with random bytes.
     *
     * @param b the array to fill
     * @throws Exception when it cannot
     */
    void fill(byte[] b) throws Exception;
  }

  private static final MethodHandle SETPROG = Native.fn("nqsetprog", Native.I, Native.P, Native.P);
  private static final MethodHandle SETSTOP = Native.fn("nqsetstop", Native.I, Native.P, Native.P);
  private static final MethodHandle SETTMP = Native.fn("nqsettmp", Native.I, Native.P, Native.P);
  private static final MethodHandle SETRNG = Native.fn("nqsetrng", Native.I, Native.P, Native.P);
  private static final MethodHandle DSETTMP =
      Native.fn(Data.N.LIB, "nqdsettmp", Native.I, Native.P, Native.P);
  private static final String[] EVS = {"pre", "new", "not", "end"};

  // the upcall stubs live as long as the process: the library may call
  // one on another thread after the hooks have changed
  private static final MemorySegment PROG =
      stub("prog", FunctionDescriptor.ofVoid(JAVA_INT, JAVA_LONG, JAVA_LONG, ADDRESS));
  private static final MemorySegment STOP = stub("stop", FunctionDescriptor.of(JAVA_INT, ADDRESS));
  private static final MemorySegment TMP =
      stub("tmp", FunctionDescriptor.ofVoid(JAVA_INT, ADDRESS, ADDRESS));
  private static final MemorySegment RNG =
      stub("rng", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, ADDRESS));

  private static final Object LOCK = new Object();
  private static Hooks cur;
  private static boolean bad;
  private static Throwable thrown;

  private final Progress progress;
  private final BooleanSupplier stop;
  private final Tmp tmp;
  private final Rng rng;
  private final Hooks prev;
  private boolean closed;

  private Hooks(Progress p, BooleanSupplier s, Tmp t, Rng r, Hooks prev) {
    progress = p;
    stop = s;
    tmp = t;
    rng = r;
    this.prev = prev;
  }

  private static MemorySegment stub(String name, FunctionDescriptor d) {
    try {
      MethodHandle h =
          MethodHandles.lookup().findStatic(Hooks.class, name, d.toMethodType());
      return Native.L.upcallStub(h, d, Arena.global());
    } catch (ReflectiveOperationException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Sets the hooks until {@link #close}.
   *
   * @param progress the progress function, or null
   * @param stop the stop function, or null
   * @param tmp the temporary file function, or null
   * @param rng the random source, or null
   * @return the hooks, to close
   */
  public static Hooks set(Progress progress, BooleanSupplier stop, Tmp tmp, Rng rng) {
    Hooks h;
    synchronized (LOCK) {
      h = new Hooks(progress, stop, tmp, rng, cur);
      cur = h;
      bad = false;
      thrown = null;
    }
    install(h);
    return h;
  }

  private static void install(Hooks h) {
    boolean any = h != null && (h.progress != null || h.stop != null || h.tmp != null || h.rng != null);
    MemorySegment n = MemorySegment.NULL;
    try {
      SETPROG.invoke(h != null && h.progress != null ? PROG : n, n);
      SETSTOP.invoke(any ? STOP : n, n);
      MemorySegment t = h != null && h.tmp != null ? TMP : n;
      SETTMP.invoke(t, n);
      DSETTMP.invoke(t, n);
      SETRNG.invoke(h != null && h.rng != null ? RNG : n, n);
    } catch (Throwable e) {
      throw Native.wrap(e);
    }
  }

  /**
   * Sets back the hooks before, and throws the first exception a hook
   * threw while these were set.
   */
  @Override
  public void close() {
    Throwable t;
    synchronized (LOCK) {
      if (closed) {
        return;
      }
      closed = true;
      t = thrown;
      cur = prev;
      bad = false;
      thrown = null;
    }
    install(prev);
    if (t instanceof RuntimeException r) {
      throw r;
    }
    if (t instanceof Error e) {
      throw e;
    }
    if (t != null) {
      throw new IllegalStateException("noqtis: a hook failed", t);
    }
  }

  // the hooks set, or null once one has failed
  private static Hooks live() {
    synchronized (LOCK) {
      return bad ? null : cur;
    }
  }

  private static void keep(Throwable t) {
    synchronized (LOCK) {
      if (!bad) {
        thrown = t;
      }
      bad = true;
    }
  }

  private static void prog(int stage, long done, long total, MemorySegment u) {
    Hooks h = live();
    if (h != null && h.progress != null) {
      try {
        h.progress.step(stage == 2 ? "sign" : stage == 3 ? "kdf"
                        : stage == 4 ? "data" : "hash", done, total);
      } catch (Throwable t) {
        keep(t);
      }
    }
  }

  private static int stop(MemorySegment u) {
    Hooks h = live();
    if (h == null) {
      return 1; // a hook failed
    }
    if (h.stop == null) {
      return 0;
    }
    try {
      return h.stop.getAsBoolean() ? 1 : 0;
    } catch (Throwable t) {
      keep(t);
      return 1;
    }
  }

  private static void tmp(int ev, MemorySegment path, MemorySegment u) {
    Hooks h = live();
    if (h != null && h.tmp != null) {
      try {
        h.tmp.event(EVS[Math.min(Math.max(ev, 0), 3)], path.reinterpret(Long.MAX_VALUE).getString(0));
      } catch (Throwable t) {
        keep(t);
      }
    }
  }

  private static int rng(MemorySegment buf, long len, MemorySegment u) {
    Hooks h = live();
    if (h == null || h.rng == null || len > Integer.MAX_VALUE - 8) {
      return 1;
    }
    byte[] b = new byte[(int) len];
    try {
      h.rng.fill(b);
      MemorySegment.copy(MemorySegment.ofArray(b), 0, buf.reinterpret(len), 0, len);
      return 0;
    } catch (Throwable t) {
      keep(t);
      return 1;
    } finally {
      Arrays.fill(b, (byte) 0);
    }
  }
}
