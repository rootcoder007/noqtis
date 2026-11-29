// SPDX-License-Identifier: MIT OR Apache-2.0

package noqtis

/*
#include <stdlib.h>
#include <string.h>
#include "noqtis.h"

// nqhreq with the options as arguments: the caller's buffers stay where
// they are and no Go pointer is stored in C memory
static int nqgoreq(const char *url, const char *meth, const char *hdr,
                   const uint8_t *body, size_t bn, const uint8_t *ca,
                   size_t cn, int secs, int rsecs, uint64_t max, int hops,
                   unsigned fl, nqhres *r) {
  nqhopt o;
  memset(&o, 0, sizeof o);
  o.meth = meth;
  o.hdr = hdr;
  o.body = body;
  o.bodyn = bn;
  o.ca = ca;
  o.can = cn;
  o.secs = secs;
  o.rsecs = rsecs;
  o.max = max;
  o.hops = hops;
  o.fl = fl;
  return nqhreq(url, &o, r);
}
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
// redirects on the same server only, never from https to http; no proxy,
// cookie or compression. The error is an *Error whose Why is the
// client's reason (ErrIO for the name, connection or a timeout,
// ErrVerify for the certificate, ...).
func Request(url string, o *RequestOpts) (*Response, error) {
	if o == nil {
		o = &RequestOpts{}
	}
	if strings.IndexByte(url, 0) >= 0 || strings.IndexByte(o.Method, 0) >= 0 {
		return nil, why(-1, "a NUL byte in the URL or method")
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
	r := (*C.nqhres)(C.calloc(1, C.sizeof_nqhres))
	if r == nil {
		return nil, cerr(-6)
	}
	defer C.free(unsafe.Pointer(r))
	defer C.nqhfree(r)
	c := C.nqgoreq(cu, cm, ch, u8(o.Body), sz(o.Body), u8(o.CA), sz(o.CA),
		C.int(o.Timeout), C.int(o.ReadTimeout), C.uint64_t(o.Max),
		C.int(o.Redirects), fl, r)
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
