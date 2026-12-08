// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

// The HTTPS client against a TLS server of Go's own (crypto/tls,
// net/http/httptest) on the loopback, with the repository's test PKI
// (tests/vectors/tls/pki): no network, except TestWebInternet with
// NQNET=1.
package noqtis

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func pki(t *testing.T) string {
	p := filepath.Join("..", "..", "tests", "vectors", "tls", "pki")
	if _, err := os.Stat(filepath.Join(p, "root.pem")); err != nil {
		t.Skip("no tests/vectors/tls/pki here")
	}
	return p
}

func websrv(t *testing.T) (string, []byte) {
	p := pki(t)
	leaf, err := os.ReadFile(filepath.Join(p, "rsa.pem"))
	if err != nil {
		t.Fatal(err)
	}
	inter, _ := os.ReadFile(filepath.Join(p, "inter.pem"))
	key, _ := os.ReadFile(filepath.Join(p, "rsa.key"))
	root, _ := os.ReadFile(filepath.Join(p, "root.pem"))
	cert, err := tls.X509KeyPair(append(leaf, inter...), key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, q *http.Request) {
			switch q.URL.Path {
			case "/moved":
				http.Redirect(w, q, "/hello", http.StatusFound)
			case "/echo":
				b, _ := io.ReadAll(q.Body)
				_, _ = w.Write(b)
			default:
				// the proxy's credentials never reach the origin
				if q.Header.Get("Proxy-Authorization") != "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("X-Echo", "yes")
				_, _ = w.Write([]byte("hello " + q.Header.Get("X-Test")))
			}
		}))
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.StartTLS()
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return "https://localhost:" + port, root
}

func TestWebGet(t *testing.T) {
	u, root := websrv(t)
	r, err := Request(u+"/hello", &RequestOpts{CA: root,
		Header: []string{"X-Test: there"}})
	if err != nil {
		t.Fatal(err)
	}
	if r.Status != 200 || string(r.Body) != "hello there" ||
		r.Header("x-echo") != "yes" || r.Header("nope") != "" {
		t.Fatalf("got %d %q %q", r.Status, r.Body, r.Head)
	}
	if r.TLSVersion != 0x0304 || r.URL != u+"/hello" {
		t.Fatalf("tls %04x url %s", r.TLSVersion, r.URL)
	}
	r, err = Request(u+"/moved", &RequestOpts{CA: root})
	if err != nil || r.Status != 200 || r.URL != u+"/hello" {
		t.Fatalf("redirect: %v %v", r, err)
	}
	r, err = Request(u+"/moved", &RequestOpts{CA: root, Redirects: -1})
	if err != nil || r.Status != 302 {
		t.Fatalf("no redirect: %v %v", r, err)
	}
	r, err = Request(u+"/echo", &RequestOpts{CA: root, Method: "POST",
		Body: []byte("abc")})
	if err != nil || string(r.Body) != "abc" {
		t.Fatalf("post: %v %v", r, err)
	}
}

func TestWebRefusals(t *testing.T) {
	u, root := websrv(t)
	if _, err := Get(u + "/"); !errors.Is(err, ErrVerify) {
		t.Fatalf("system anchors: %v", err)
	}
	if _, err := Get("http://localhost:1/"); !errors.Is(err, ErrArg) {
		t.Fatalf("http: %v", err)
	}
	_, err := Request(u+"/", &RequestOpts{CA: root, Header: []string{"Host: x"}})
	if !errors.Is(err, ErrArg) || !strings.Contains(err.Error(), "Host") {
		t.Fatalf("Host: %v", err)
	}
	// a peer that never answers: the read times out
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, err = Request("http://"+l.Addr().String()+"/",
		&RequestOpts{Plain: true, ReadTimeout: 1})
	if !errors.Is(err, ErrIO) {
		t.Fatalf("timeout: %v", err)
	}
}

// a CONNECT proxy on the loopback: the request heads it got, the tunnel
// to 127.0.0.1 at the port asked for
func webproxy(t *testing.T) (string, func() []string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	heads := []string{}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				h := ""
				for !strings.HasSuffix(h, "\r\n\r\n") {
					b, err := br.ReadByte()
					if err != nil {
						return
					}
					h += string(b)
				}
				mu.Lock()
				heads = append(heads, h)
				mu.Unlock()
				f := strings.Fields(h)
				_, port, _ := net.SplitHostPort(f[1])
				o, err := net.Dial("tcp", "127.0.0.1:"+port)
				if err != nil {
					return
				}
				defer o.Close()
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				go func() { _, _ = io.Copy(c, o); c.Close() }()
				_, _ = io.Copy(o, br)
			}(c)
		}
	}()
	return l.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), heads...)
	}
}

func TestWebProxy(t *testing.T) {
	u, root := websrv(t)
	px, heads := webproxy(t)
	r, err := Request(u+"/hello", &RequestOpts{CA: root,
		Proxy: "http://u:secret@" + px})
	if err != nil || r.Status != 200 || string(r.Body) != "hello " {
		t.Fatalf("via proxy: %v %v", r, err)
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(u, "https://"))
	h := heads()[0]
	if !strings.HasPrefix(h, "CONNECT localhost:"+port+" HTTP/1.1\r\n") ||
		!strings.Contains(h, "\r\nProxy-Authorization: Basic dTpzZWNyZXQ=\r\n") {
		t.Fatalf("CONNECT: %q", h)
	}
	// the environment only with Env
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	if _, err := Request(u+"/hello", &RequestOpts{CA: root}); err != nil {
		t.Fatalf("no Env: %v", err)
	}
	_, err = Request(u+"/hello", &RequestOpts{CA: root, Env: true})
	if !errors.Is(err, ErrIO) {
		t.Fatalf("Env: %v", err)
	}
	if _, err := Request(u+"/hello", &RequestOpts{CA: root, Env: true,
		NoProxy: "localhost"}); err != nil {
		t.Fatalf("NoProxy: %v", err)
	}
	_, err = Request(u+"/", &RequestOpts{CA: root, Proxy: "http://u:secret@h/p"})
	if !errors.Is(err, ErrArg) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("bad proxy URL: %v", err)
	}
}

func TestWebInternet(t *testing.T) {
	if os.Getenv("NQNET") != "1" {
		t.Skip("NQNET=1 only")
	}
	r, err := Get("https://data.ontario.ca/")
	if err != nil || r.Status != 200 {
		t.Fatalf("%v %v", r, err)
	}
}
