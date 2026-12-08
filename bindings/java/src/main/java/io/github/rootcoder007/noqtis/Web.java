// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.MemorySegment;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/**
 * HTTPS requests with the library's own client ({@code nqhreq(3)}): TLS
 * 1.3, or TLS 1.2 with ECDHE and AES-GCM or ChaCha20-Poly1305 for a server
 * that has no TLS 1.3, the server's certificate checked against the
 * system's trust anchors or the caller's; one HTTP/1.1 request; redirects
 * followed on the same server only, never from https to http; an http://
 * proxy when asked for (CONNECT for https); no cookie or compression. A
 * failure is a {@link NoqtisException} whose message says why ({@code IO}
 * for the name, the connection or a timeout, {@code VERIFY} for the
 * certificate, ...). The raw TLS connection under the client ({@code
 * nqtlnew(3)}) is not offered: it needs two I/O callbacks per connection,
 * and {@link #request} covers HTTPS.
 */
@SuppressWarnings("restricted") // the reply is read from C memory
public final class Web {
  private Web() {}

  // nqhopt and nqhres of noqtis.h on a 64-bit platform (Native checks)
  private static final long OSZ = 112, RSZ = 4424;

  private static final MethodHandle NQHREQ = Native.fn("nqhreq", JAVA_INT, ADDRESS, ADDRESS, ADDRESS);
  private static final MethodHandle NQHFREE = Native.fn("nqhfree", null, ADDRESS);

  /**
   * The options of a request; {@link #opts()} gives the defaults (a GET).
   *
   * @param method null for GET; "HEAD", "POST", "PUT", "PATCH", "DELETE" or "OPTIONS"
   * @param headers lines "Name: value"; not Host or the framing headers
   * @param body the request body, or null
   * @param ca trust anchors (a PEM bundle or one DER certificate), or null for the system's
   * @param timeout seconds for the whole request; 0: 300
   * @param readTimeout seconds per read or write; 0: 30
   * @param max the largest body in bytes; 0: 64 MiB
   * @param redirects how many to follow; 0: 5; -1: none
   * @param plain allow http://
   * @param anyHost follow redirects to other hosts (the header lines stay behind)
   * @param tls13 refuse TLS 1.2
   * @param ems refuse TLS 1.2 without the extended master secret
   * @param proxy an http:// proxy, "http://[user:password@]host[:port]" (1080 when no port):
   *     https goes through CONNECT, the origin's certificate checked as without it, the user
   *     name and password to the proxy only; "" for none; null for none, or with {@code env}
   *     the environment's
   * @param noProxy the hosts reached directly: names (each also covers its subdomains),
   *     addresses or CIDR blocks, comma-separated, or "*"; null for none, or with {@code env}
   *     no_proxy / NO_PROXY
   * @param env take a null proxy from https_proxy / HTTPS_PROXY (https) or http_proxy (http)
   *     and a null noProxy from no_proxy / NO_PROXY; without it no variable is read
   */
  public record Opts(
      String method,
      List<String> headers,
      byte[] body,
      byte[] ca,
      int timeout,
      int readTimeout,
      long max,
      int redirects,
      boolean plain,
      boolean anyHost,
      boolean tls13,
      boolean ems,
      String proxy,
      String noProxy,
      boolean env) {}

  /**
   * The defaults: a GET, the system's trust anchors.
   *
   * @return the options
   */
  public static Opts opts() {
    return new Opts(null, List.of(), null, null, 0, 0, 0, 0, false, false, false, false, null, null, false);
  }

  /**
   * The final reply.
   *
   * @param status the HTTP status code (the caller judges it)
   * @param head the status line and header lines, CRLF ended
   * @param body the body
   * @param url the URL of the final request
   * @param tlsVersion the TLS version (0x0304, 0x0303; 0 for http://)
   * @param suite the cipher suite (TLS code point)
   * @param group the key exchange group (TLS code point)
   * @param ems whether TLS 1.2 used the extended master secret
   */
  public record Response(
      int status,
      String head,
      byte[] body,
      String url,
      int tlsVersion,
      int suite,
      int group,
      boolean ems) {
    /**
     * The first value of a header, in any case.
     *
     * @param name the header's name
     * @return its value, or null when there is none
     */
    public String header(String name) {
      String[] ls = head.split("\r\n");
      for (int i = 1; i < ls.length; i++) {
        int c = ls[i].indexOf(':');
        if (c > 0 && ls[i].substring(0, c).equalsIgnoreCase(name)) {
          return ls[i].substring(c + 1).strip();
        }
      }
      return null;
    }

    /**
     * Whether the status is 2xx.
     *
     * @return true for 200 to 299
     */
    public boolean ok() {
      return status >= 200 && status < 300;
    }
  }

  /**
   * A GET with the defaults.
   *
   * @param url an https:// URL
   * @return the final reply
   */
  public static Response get(String url) {
    return request(url, opts());
  }

  private static MemorySegment cs(Arena m, String s) {
    if (s.indexOf('\0') >= 0) {
      // the string is not repeated: it may be a proxy URL with a password
      throw new NoqtisException(-1, "a NUL character in a string argument");
    }
    return m.allocateFrom(s);
  }

  private static MemorySegment bs(Arena m, byte[] b) {
    if (b == null || b.length == 0) {
      return MemorySegment.NULL;
    }
    return m.allocateFrom(JAVA_BYTE, b);
  }

  /**
   * One request.
   *
   * @param url an https:// URL (http:// with {@code plain})
   * @param o the options
   * @return the final reply, of any status
   */
  public static Response request(String url, Opts o) {
    try (Arena m = Arena.ofConfined()) {
      MemorySegment op = m.allocate(OSZ, 8), r = m.allocate(RSZ, 8);
      op.set(ADDRESS, 0, o.method() == null ? MemorySegment.NULL : cs(m, o.method().toUpperCase(Locale.ROOT)));
      String h = o.headers() == null || o.headers().isEmpty() ? null : String.join("\r\n", o.headers()) + "\r\n";
      op.set(ADDRESS, 8, h == null ? MemorySegment.NULL : cs(m, h));
      op.set(ADDRESS, 16, bs(m, o.body()));
      op.set(JAVA_LONG, 24, o.body() == null ? 0 : o.body().length);
      op.set(ADDRESS, 32, bs(m, o.ca()));
      op.set(JAVA_LONG, 40, o.ca() == null ? 0 : o.ca().length);
      op.set(JAVA_LONG, 48, o.max());
      op.set(JAVA_INT, 56, 0); // csecs: the default
      op.set(JAVA_INT, 60, o.readTimeout());
      op.set(JAVA_INT, 64, o.timeout());
      op.set(JAVA_INT, 68, o.redirects());
      op.set(JAVA_INT, 72, (o.plain() ? 1 : 0) | (o.anyHost() ? 2 : 0) | (o.tls13() ? 4 : 0) | (o.ems() ? 8 : 0)
          | (o.env() ? 16 : 0));
      op.set(ADDRESS, 96, o.proxy() == null ? MemorySegment.NULL : cs(m, o.proxy()));
      op.set(ADDRESS, 104, o.noProxy() == null ? MemorySegment.NULL : cs(m, o.noProxy()));
      int rc = (int) NQHREQ.invoke(cs(m, url), op, r);
      try {
        if (rc != 0) {
          String why = r.getString(4168);
          throw new NoqtisException(rc, why.isEmpty() ? null : why);
        }
        MemorySegment b = r.get(ADDRESS, 8), hd = r.get(ADDRESS, 32);
        long n = r.get(JAVA_LONG, 16), hn = r.get(JAVA_LONG, 40);
        byte[] body = n == 0 ? new byte[0] : b.reinterpret(n).toArray(JAVA_BYTE);
        String head = hn == 0 ? "" : new String(hd.reinterpret(hn).toArray(JAVA_BYTE), StandardCharsets.ISO_8859_1);
        return new Response(r.get(JAVA_INT, 0), head, body, r.getString(72),
            r.get(JAVA_INT, 56), r.get(JAVA_INT, 60), r.get(JAVA_INT, 64), r.get(JAVA_INT, 68) != 0);
      } finally {
        NQHFREE.invoke(r);
      }
    } catch (NoqtisException e) {
      throw e;
    } catch (Throwable t) {
      throw Native.wrap(t);
    }
  }
}
