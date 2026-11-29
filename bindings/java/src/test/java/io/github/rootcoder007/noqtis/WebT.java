// SPDX-License-Identifier: MIT OR Apache-2.0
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
      Web.Opts o = new Web.Opts(null, List.of("X-Test: there"), null, root, 30, 0, 0, 0, false, false, false, false);
      Web.Response r = Web.request(u + "/hello", o);
      eq(r.status(), 200, "status");
      eq(new String(r.body(), StandardCharsets.UTF_8), "hello there", "body");
      eq(r.header("x-echo"), "yes", "header");
      ok(r.header("nope") == null, "no header");
      ok(r.tlsVersion() == 0x0304 || r.tlsVersion() == 0x0303, "TLS version");
      o = new Web.Opts(null, null, null, root, 30, 0, 0, 0, false, false, false, false);
      r = Web.request(u + "/moved", o);
      eq(r.url(), u + "/hello", "redirect followed");
      o = new Web.Opts(null, null, null, root, 30, 0, 0, -1, false, false, false, false);
      eq(Web.request(u + "/moved", o).status(), 302, "no redirect");
      o = new Web.Opts("POST", null, new byte[] {'a', 'b', 'c'}, root, 30, 0, 0, 0, false, false, false, false);
      eq(new String(Web.request(u + "/echo", o).body(), StandardCharsets.UTF_8), "abc", "POST");
      eq(fails(() -> Web.get(u + "/")), Code.VERIFY, "the system anchors do not know the test root");
      eq(fails(() -> Web.request("http://localhost:1/", d)), Code.ARG, "http:// refused");
      Web.Opts hh = new Web.Opts(null, List.of("Host: x"), null, root, 30, 0, 0, 0, false, false, false, false);
      eq(fails(() -> Web.request(u + "/", hh)), Code.ARG, "Host is the client's");
    } finally {
      s.stop(0);
    }
    // a peer that never answers: the read times out
    try (ServerSocket l = new ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
      Web.Opts o = new Web.Opts(null, null, null, null, 0, 1, 0, 0, true, false, false, false);
      eq(fails(() -> Web.request("http://127.0.0.1:" + l.getLocalPort() + "/", o)), Code.IO, "timeout");
    }
  }
}
