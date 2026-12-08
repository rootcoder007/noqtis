// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)
package io.github.rootcoder007.noqtis;

import static io.github.rootcoder007.noqtis.Tests.eq;
import static io.github.rootcoder007.noqtis.Tests.fails;
import static io.github.rootcoder007.noqtis.Tests.ok;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.github.rootcoder007.noqtis.NoqtisException.Code;
import java.io.ByteArrayInputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

/**
 * The HTTPS client (Web) against the JDK's own HTTPS server on the
 * loopback, with the repository's test PKI: no network.
 */
final class WebT {
  private WebT() {}

  static void web() throws Exception {
    Path p = Tests.REPO.resolve("tests/vectors/tls/pki");
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    List<Certificate> chain = new ArrayList<>();
    for (String f : List.of("rsa.pem", "inter.pem")) {
      chain.addAll(cf.generateCertificates(new ByteArrayInputStream(Files.readAllBytes(p.resolve(f)))));
    }
    String k = Files.readString(p.resolve("rsa.key")).replaceAll("-----[A-Z ]+-----|\\s", "");
    PrivateKey key = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(k)));
    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, null);
    ks.setKeyEntry("srv", key, new char[0], chain.toArray(new Certificate[0]));
    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(ks, new char[0]);
    SSLContext ctx = SSLContext.getInstance("TLS");
    ctx.init(kmf.getKeyManagers(), null, null);
    HttpsServer s = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    s.setHttpsConfigurator(new HttpsConfigurator(ctx));
    s.createContext("/", x -> {
      byte[] b;
      if (x.getRequestURI().getPath().equals("/moved")) {
        x.getResponseHeaders().add("Location", "/hello");
        x.sendResponseHeaders(302, -1);
        x.close();
        return;
      }
      if (x.getRequestMethod().equals("POST")) {
        b = x.getRequestBody().readAllBytes();
      } else if (x.getRequestHeaders().getFirst("Proxy-Authorization") != null) {
        // the proxy's credentials never reach the origin
        x.sendResponseHeaders(400, -1);
        x.close();
        return;
      } else {
        String t = x.getRequestHeaders().getFirst("X-Test");
        b = ("hello " + (t == null ? "" : t)).getBytes(StandardCharsets.UTF_8);
        x.getResponseHeaders().add("X-Echo", "yes");
      }
      x.sendResponseHeaders(200, b.length);
      x.getResponseBody().write(b);
      x.close();
    });
    s.start();
    try {
      byte[] root = Files.readAllBytes(p.resolve("root.pem"));
      String u = "https://localhost:" + s.getAddress().getPort();
      Web.Opts d = Web.opts();
      Web.Opts o = new Web.Opts(null, List.of("X-Test: there"), null, root, 30, 0, 0, 0, false, false, false, false, null, null, false);
      Web.Response r = Web.request(u + "/hello", o);
      proxy(u, root);
      eq(r.status(), 200, "status");
      eq(new String(r.body(), StandardCharsets.UTF_8), "hello there", "body");
      eq(r.header("x-echo"), "yes", "header");
      ok(r.header("nope") == null, "no header");
      ok(r.tlsVersion() == 0x0304 || r.tlsVersion() == 0x0303, "TLS version");
      o = new Web.Opts(null, null, null, root, 30, 0, 0, 0, false, false, false, false, null, null, false);
      r = Web.request(u + "/moved", o);
      eq(r.url(), u + "/hello", "redirect followed");
      o = new Web.Opts(null, null, null, root, 30, 0, 0, -1, false, false, false, false, null, null, false);
      eq(Web.request(u + "/moved", o).status(), 302, "no redirect");
      o = new Web.Opts("POST", null, new byte[] {'a', 'b', 'c'}, root, 30, 0, 0, 0, false, false, false, false, null, null, false);
      eq(new String(Web.request(u + "/echo", o).body(), StandardCharsets.UTF_8), "abc", "POST");
      eq(fails(() -> Web.get(u + "/")), Code.VERIFY, "the system anchors do not know the test root");
      eq(fails(() -> Web.request("http://localhost:1/", d)), Code.ARG, "http:// refused");
      Web.Opts hh = new Web.Opts(null, List.of("Host: x"), null, root, 30, 0, 0, 0, false, false, false, false, null, null, false);
      eq(fails(() -> Web.request(u + "/", hh)), Code.ARG, "Host is the client's");
    } finally {
      s.stop(0);
    }
    // a peer that never answers: the read times out
    try (ServerSocket l = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
      Web.Opts o = new Web.Opts(null, null, null, null, 0, 1, 0, 0, true, false, false, false, null, null, false);
      eq(fails(() -> Web.request("http://127.0.0.1:" + l.getLocalPort() + "/", o)), Code.IO, "timeout");
    }
  }

  /** A CONNECT proxy on the loopback: one tunnel at a time; the heads it got. */
  private static final class Pxy implements Runnable {
    final ServerSocket l;
    final List<String> heads = java.util.Collections.synchronizedList(new ArrayList<>());

    Pxy() throws java.io.IOException {
      l = new ServerSocket(0, 4, java.net.InetAddress.getLoopbackAddress());
    }

    @Override
    public void run() {
      while (true) {
        try (java.net.Socket c = l.accept()) {
          java.io.InputStream in = c.getInputStream();
          StringBuilder h = new StringBuilder();
          while (h.length() < 4 || !h.substring(h.length() - 4).equals("\r\n\r\n")) {
            int b = in.read();
            if (b < 0) {
              break;
            }
            h.append((char) b);
          }
          heads.add(h.toString());
          String t = h.toString().split(" ")[1];
          int port = Integer.parseInt(t.substring(t.lastIndexOf(':') + 1));
          try (java.net.Socket o = new java.net.Socket(java.net.InetAddress.getLoopbackAddress(), port)) {
            c.getOutputStream().write("HTTP/1.1 200 Connection established\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
            Thread back = new Thread(() -> {
              try {
                o.getInputStream().transferTo(c.getOutputStream());
                c.shutdownOutput();
              } catch (java.io.IOException e) {
                // the tunnel ended
              }
            });
            back.start();
            in.transferTo(o.getOutputStream());
            o.shutdownOutput();
            back.join();
          }
        } catch (java.io.IOException | InterruptedException e) {
          return;
        }
      }
    }
  }

  static void proxy(String u, byte[] root) throws Exception {
    Pxy px = new Pxy();
    Thread t = new Thread(px);
    t.setDaemon(true);
    t.start();
    try {
      String pu = "http://u:secret@127.0.0.1:" + px.l.getLocalPort();
      Web.Opts o = new Web.Opts(null, null, null, root, 30, 0, 0, 0, false, false, false, false, pu, null, false);
      Web.Response r = Web.request(u + "/hello", o);
      eq(r.status(), 200, "via the proxy (the origin refuses Proxy-Authorization)");
      String h = px.heads.get(0);
      ok(h.startsWith("CONNECT localhost:" + u.substring(u.lastIndexOf(':') + 1) + " HTTP/1.1\r\n"), "CONNECT");
      ok(h.contains("\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n"), "the credentials at the proxy");
      Web.Opts np = new Web.Opts(null, null, null, root, 30, 0, 0, 0, false, false, false, false,
          "http://127.0.0.1:1", "localhost", false);
      eq(Web.request(u + "/hello", np).status(), 200, "noProxy");
      Web.Opts bad = new Web.Opts(null, null, null, root, 30, 0, 0, 0, false, false, false, false,
          "http://u:secret@h/p", null, false);
      NoqtisException e = null;
      try {
        Web.request(u + "/", bad);
      } catch (NoqtisException x) {
        e = x;
      }
      ok(e != null && e.kind() == Code.ARG && !e.getMessage().contains("secret"), "a bad proxy URL, no password");
    } finally {
      px.l.close();
    }
  }
}
