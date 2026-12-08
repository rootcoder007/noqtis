// SPDX-License-Identifier: MIT OR Apache-2.0 WITH LLVM-exception
// Copyright 2026 Vansh Singh Ruhela (rootcoder007)

package noqtis

/*
#include <stdlib.h>
#include "noqtis.h"
*/
import "C"

import (
	"strings"
	"unsafe"
)

// RequestOpts are the options of Request; the zero value is a GET with
// the defaults.
type RequestOpts struct {
	Method      string   // "" for GET; HEAD, POST, PUT, PATCH, DELETE, OPTIONS
	Header      []string // lines "Name: value"; not Host or the framing headers
	Body        []byte
	CA          []byte // trust anchors (PEM bundle or one DER certificate); nil: the system's
	Timeout     int    // seconds for the whole request; 0: 300
	ReadTimeout int    // seconds per read or write; 0: 30
	Max         uint64 // the largest body; 0: 64 MiB
	Redirects   int    // redirects followed; 0: 5; -1: none
	Plain       bool   // allow http://
	AnyHost     bool   // follow redirects to other hosts (Header stays behind)
	TLS13       bool   // refuse TLS 1.2
	EMS         bool   // refuse TLS 1.2 without the extended master secret
	// Proxy is an http:// proxy, "http://[user:password@]host[:port]"
	// (1080 when no port): https goes through CONNECT, the origin's
	// certificate checked as without it; the user name and password go
	// to the proxy only. "": none, or with Env the environment's.
	Proxy string
	// NoProxy lists the hosts reached directly: names (each also covers
	// its subdomains), addresses or CIDR blocks, comma-separated, or "*".
	// "": none, or with Env no_proxy / NO_PROXY.
	NoProxy string
	// Env takes an empty Proxy from https_proxy / HTTPS_PROXY (https) or
	// http_proxy (http), and an empty NoProxy from no_proxy / NO_PROXY
	// (NQHENV); without it no variable is read.
	Env bool
}

// Response is the final reply of Request. Status is the HTTP status
// (the caller judges it); Head the status line and header lines; URL the
// final request's; TLSVersion, Suite and Group the TLS code points (0 for
// http://), EMS whether the extended master secret was used.
type Response struct {
	Status     int
	Head       string
	Body       []byte
	URL        string
	TLSVersion int
	Suite      int
	Group      int
	EMS        bool
}

// Header gives the first value of the header name (any case), "" when
// there is none.
func (r *Response) Header(name string) string {
	ls := strings.Split(r.Head, "\r\n")
	for _, l := range ls[1:] {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.EqualFold(k, name) {
			return strings.Trim(v, " \t")
		}
	}
	return ""
}

// Request makes one HTTPS request with the library's client (nqhreq(3)):
// TLS 1.3, or TLS 1.2 with ECDHE and an AEAD for a server without 1.3,
// the certificate checked against the system's trust anchors or o.CA;
// redirects on the same server only, never from https to http; an
// http:// proxy when o.Proxy or o.Env asks for one; no cookie or
// compression. The error is an *Error whose Why is the client's reason
// (ErrIO for the name, connection or a timeout, ErrVerify for the
// certificate, ...).
func Request(url string, o *RequestOpts) (*Response, error) {
	if o == nil {
		o = &RequestOpts{}
	}
	if strings.IndexByte(url, 0) >= 0 || strings.IndexByte(o.Method, 0) >= 0 ||
		strings.IndexByte(o.Proxy, 0) >= 0 || strings.IndexByte(o.NoProxy, 0) >= 0 {
		return nil, why(-1, "a NUL byte in the URL, method or proxy options")
	}
	cu := C.CString(url)
	defer C.free(unsafe.Pointer(cu))
	var cm, ch *C.char
	if o.Method != "" {
		cm = C.CString(o.Method)
		defer C.free(unsafe.Pointer(cm))
	}
	if len(o.Header) > 0 {
		h := strings.Join(o.Header, "\r\n") + "\r\n"
		if strings.IndexByte(h, 0) >= 0 {
			return nil, why(-1, "a NUL byte in a header line")
		}
		ch = C.CString(h)
		defer C.free(unsafe.Pointer(ch))
	}
	var fl C.uint
	if o.Plain {
		fl |= C.NQHPLAIN
	}
	if o.AnyHost {
		fl |= C.NQHANY
	}
	if o.TLS13 {
		fl |= C.NQHV13
	}
	if o.EMS {
		fl |= C.NQHEMS
	}
	if o.Env {
		fl |= C.NQHENV
	}
	// the options in C memory, and in them only C pointers (cgocheck2):
	// the body and the anchors are copied
	op := (*C.nqhopt)(C.calloc(1, C.sizeof_nqhopt))
	r := (*C.nqhres)(C.calloc(1, C.sizeof_nqhres))
	defer C.free(unsafe.Pointer(op))
	defer C.free(unsafe.Pointer(r))
	if op == nil || r == nil {
		return nil, cerr(-6)
	}
	defer C.nqhfree(r)
	op.meth = cm
	op.hdr = ch
	if len(o.Body) > 0 {
		b := C.CBytes(o.Body)
		defer C.free(b)
		op.body = (*C.uint8_t)(b)
		op.bodyn = sz(o.Body)
	}
	if len(o.CA) > 0 {
		b := C.CBytes(o.CA)
		defer C.free(b)
		op.ca = (*C.uint8_t)(b)
		op.can = sz(o.CA)
	}
	op.secs = C.int(o.Timeout)
	op.rsecs = C.int(o.ReadTimeout)
	op.max = C.uint64_t(o.Max)
	op.hops = C.int(o.Redirects)
	op.fl = fl
	if o.Proxy != "" {
		cp := C.CString(o.Proxy)
		defer C.free(unsafe.Pointer(cp))
		op.proxy = cp
	}
	if o.NoProxy != "" {
		cn := C.CString(o.NoProxy)
		defer C.free(unsafe.Pointer(cn))
		op.noproxy = cn
	}
	c := C.nqhreq(cu, op, r)
	if c != 0 {
		return nil, why(int(c), "%s", C.GoString(&r.why[0]))
	}
	out := &Response{
		Status:     int(r.code),
		URL:        C.GoString(&r.url[0]),
		TLSVersion: int(r.tlsv),
		Suite:      int(r.suite),
		Group:      int(r.grp),
		EMS:        r.ems != 0,
	}
	if r.h != nil {
		out.Head = C.GoStringN(r.h, C.int(r.hn))
	}
	if r.b != nil && r.n > 0 {
		out.Body = C.GoBytes(unsafe.Pointer(r.b), C.int(r.n))
	} else {
		out.Body = []byte{}
	}
	return out, nil
}

// Get is Request(url, nil): one GET with the defaults.
func Get(url string) (*Response, error) { return Request(url, nil) }
