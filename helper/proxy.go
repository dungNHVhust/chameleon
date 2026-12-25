package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	http "github.com/bogdanfinn/fhttp"
	"github.com/bogdanfinn/fhttp/http2"
	"github.com/klauspost/compress/zstd"
)

const controlHost = "chameleon.helper"

type stats struct {
	requests   atomic.Int64
	errors     atomic.Int64
	h2         atomic.Int64
	h1         atomic.Int64
	ws         atomic.Int64
	challenges atomic.Int64
	active     atomic.Int64
}

type server struct {
	store    *store
	pool     *pool
	token    string
	frontTLS *tls.Config
	st       stats
	started  time.Time
	debug    bool
	// keepBurpHeaders turns off restoreChrome, for comparing behaviour.
	keepBurpHeaders bool
}

// selfSigned makes the certificate shown to Burp. Burp does not validate
// upstream certificates by default, so one throwaway certificate serves all hosts.
func selfSigned() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "Chameleon helper (local)"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"*"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (s *server) authorised(r *request) bool {
	if s.token == "" {
		return true
	}
	if subtle.ConstantTimeCompare([]byte(getHeader(r.Headers, "X-Chameleon-Token")), []byte(s.token)) == 1 {
		return true
	}
	v := getHeader(r.Headers, "Proxy-Authorization")
	if len(v) > 6 && strings.EqualFold(v[:6], "basic ") {
		if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(v[6:])); err == nil {
			if i := bytes.IndexByte(b, ':'); i >= 0 {
				return subtle.ConstantTimeCompare(b[i+1:], []byte(s.token)) == 1
			}
		}
	}
	return false
}

func splitHostPort(hp, defPort string) (string, string) {
	if h, p, err := net.SplitHostPort(hp); err == nil {
		return h, p
	}
	return strings.Trim(hp, "[]"), defPort
}

func (s *server) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReaderSize(c, 32<<10)
	for {
		req, err := readRequest(br)
		if err != nil {
			return
		}
		if !s.authorised(req) {
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"chameleon\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		if req.Method == "CONNECT" {
			host, port := splitHostPort(req.Target, "443")
			if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
				return
			}
			first, err := br.Peek(1)
			if err != nil {
				return
			}
			if first[0] == 0x16 {
				tc := tls.Server(&bufConn{Conn: c, r: br}, s.frontTLS)
				_ = tc.SetDeadline(time.Now().Add(20 * time.Second))
				if err := tc.Handshake(); err != nil {
					return
				}
				_ = tc.SetDeadline(time.Time{})
				s.serve(tc, bufio.NewReaderSize(tc, 32<<10), target{https: true, host: host, port: port})
				// Ends the TLS session properly; a response delimited by the end of the
				// connection would otherwise look cut short to the client.
				_ = tc.SetWriteDeadline(time.Now().Add(3 * time.Second))
				_ = tc.Close()
			} else {
				s.serve(c, br, target{host: host, port: port})
			}
			return
		}
		// Plain proxy request in absolute form.
		u, err := url.Parse(req.Target)
		if err != nil || u.Host == "" {
			writeSimple(c, 400, "Bad Request", "chameleon-helper: expected an absolute URL or CONNECT\n")
			return
		}
		if strings.EqualFold(u.Hostname(), controlHost) {
			if !s.control(c, req, u) {
				return
			}
			continue
		}
		host, port := splitHostPort(u.Host, "80")
		req.Target = u.RequestURI()
		if !s.forward(c, br, target{https: u.Scheme == "https", host: host, port: port}, req) {
			return
		}
	}
}

func (s *server) serve(c net.Conn, br *bufio.Reader, tgt target) {
	for {
		req, err := readRequest(br)
		if err != nil {
			return
		}
		if !s.forward(c, br, tgt, req) {
			return
		}
	}
}

func isUpgrade(r *request) bool {
	return hasToken(r.Headers, "Connection", "upgrade") && getHeader(r.Headers, "Upgrade") != ""
}

// forward sends one request upstream and relays the response. It reports
// whether the client connection can carry another request.
func (s *server) forward(c net.Conn, br *bufio.Reader, tgt target, req *request) bool {
	s.st.requests.Add(1)
	s.st.active.Add(1)
	defer s.st.active.Add(-1)
	start := time.Now()
	tpl := s.store.pick(getHeader(req.Headers, "User-Agent"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	w := bufio.NewWriterSize(c, 32<<10)
	clientClose := hasToken(req.Headers, "Connection", "close")
	var keep bool
	var status int
	var proto string
	var err error
	if isUpgrade(req) {
		s.st.ws.Add(1)
		status, err = s.upgrade(ctx, c, br, w, tgt, tpl, req)
		proto, keep = "ws", false
	} else {
		for attempt := 0; attempt < 2; attempt++ {
			var cc *http2.ClientConn
			var hc *h1Conn
			var key string
			cc, hc, key, err = s.pool.acquire(ctx, tgt, tpl, attempt > 0)
			if err != nil {
				break
			}
			var wrote, retry bool
			if cc != nil {
				proto = "h2"
				status, keep, wrote, retry, err = s.roundTripH2(ctx, w, cc, tgt, tpl, req)
				if err != nil {
					s.pool.dropH2(key, cc)
				}
			} else {
				proto = "h1"
				var reuse bool
				status, keep, reuse, wrote, err = s.roundTripH1(w, hc, tgt, req)
				retry = err != nil && hc.reused && !wrote
				if err == nil && reuse {
					s.pool.putH1(key, hc)
				} else {
					hc.c.Close()
				}
			}
			if err == nil || wrote || !retry {
				if err != nil && wrote {
					keep = false
				}
				break
			}
		}
		if proto == "h2" {
			s.st.h2.Add(1)
		} else if proto == "h1" {
			s.st.h1.Add(1)
		}
	}
	if err != nil {
		if status != 0 {
			// The response had started; usually the client went away mid-stream.
			if s.debug {
				logf("debug", "%s %s%s -> %d, then %v", req.Method, tgt.addr(), req.Target, status, err)
			}
			return false
		}
		s.st.errors.Add(1)
		logf("warn", "%s %s%s -> %v", req.Method, tgt.addr(), req.Target, err)
		writeSimple(c, 502, "Bad Gateway", "chameleon-helper could not reach "+tgt.addr()+"\n\n"+err.Error()+"\n")
		return false
	}
	if s.debug {
		logf("debug", "%s %s%s -> %d %s [%s] %dms", req.Method, tgt.addr(), req.Target, status, proto, tpl.ID, time.Since(start).Milliseconds())
	}
	return keep && !clientClose
}

var hopHeaders = map[string]bool{"host": true, "connection": true, "keep-alive": true, "proxy-connection": true, "proxy-authorization": true, "transfer-encoding": true, "upgrade": true, "content-length": true, "x-chameleon-token": true}

func isRetryableH2(err error) bool {
	m := err.Error()
	for _, s := range []string{"conn not usable", "GOAWAY", "REFUSED_STREAM", "no cached connection", "connection is shut down", "client conn is closed"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// testBufferAll is set only in test builds (build tag burpemu).
var testBufferAll bool

// testUnpackHook is set only in test builds (build tag burpemu).
var testUnpackHook func(encoding string, r io.Reader) io.Reader

// testRequestHook is set only in test builds (build tag burpemu).
var testRequestHook func(order []string, hdr http.Header) []string

// burpAcceptEncoding is what Burp leaves of Chrome's Accept-Encoding after
// removing the encodings it cannot decode itself.
const burpAcceptEncoding = "gzip, deflate, br"

// restoreChrome undoes the two changes Burp makes to a Chrome request on its
// way through: it moves Cookie up to follow Host, and it drops zstd from
// Accept-Encoding. Both make the request differ from what the browser sends.
// It reports whether zstd was put back, in which case a zstd response has to
// be decoded before Burp sees it.
func restoreChrome(order []string, hdr http.Header) ([]string, bool) {
	if len(order) > 1 && order[0] == "cookie" {
		at := len(order)
		for i, n := range order {
			if n == "priority" {
				at = i
			}
		}
		moved := make([]string, 0, len(order))
		moved = append(moved, order[1:at]...)
		moved = append(moved, "cookie")
		moved = append(moved, order[at:]...)
		order = moved
	}
	zstdAdded := false
	if v := hdr["accept-encoding"]; len(v) == 1 && v[0] == burpAcceptEncoding {
		hdr["accept-encoding"] = []string{burpAcceptEncoding + ", zstd"}
		zstdAdded = true
	}
	return order, zstdAdded
}

func (s *server) roundTripH2(ctx context.Context, w *bufio.Writer, cc *http2.ClientConn, tgt target, tpl *template, req *request) (status int, keep, wrote, retry bool, err error) {
	authority := getHeader(req.Headers, "Host")
	if authority == "" {
		authority = tgt.host
		if tgt.port != "443" {
			authority = tgt.addr()
		}
	}
	hdr := http.Header{}
	var order []string
	seen := map[string]bool{}
	sawUA := false
	for _, h := range req.Headers {
		if h.Name == "" {
			continue
		}
		n := strings.ToLower(h.Name)
		if n == "content-length" {
			if !seen[n] {
				seen[n] = true
				order = append(order, n)
			}
			continue
		}
		if hopHeaders[n] || (n == "te" && !strings.EqualFold(h.Value, "trailers")) {
			continue
		}
		if n == "user-agent" {
			sawUA = true
		}
		hdr[n] = append(hdr[n], h.Value)
		if !seen[n] {
			seen[n] = true
			order = append(order, n)
		}
	}
	if !sawUA {
		hdr["user-agent"] = []string{""} // keeps the library from inventing one
	}
	if testRequestHook != nil {
		order = testRequestHook(order, hdr)
	}
	zstdAdded := false
	if tpl != nil && tpl.Family == famChrome && !s.keepBurpHeaders {
		order, zstdAdded = restoreChrome(order, hdr)
	}
	hdr[http.HeaderOrderKey] = order
	target := req.Target
	if target == "" {
		target = "/"
	}
	hr := &http.Request{
		Method:     req.Method,
		URL:        &url.URL{Scheme: "https", Host: authority, Opaque: "//" + authority + target},
		Host:       authority,
		Header:     hdr,
		Proto:      "HTTP/2.0",
		ProtoMajor: 2,
	}
	if len(req.Body) > 0 {
		body := req.Body
		hr.Body = io.NopCloser(bytes.NewReader(body))
		hr.ContentLength = int64(len(body))
		hr.GetBody = func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(body)), nil }
	} else {
		hr.Body = http.NoBody
	}
	resp, err := cc.RoundTrip(hr.WithContext(ctx))
	if err != nil {
		return 0, false, false, isRetryableH2(err), err
	}
	defer resp.Body.Close()
	if strings.EqualFold(resp.Header.Get("cf-mitigated"), "challenge") {
		s.st.challenges.Add(1)
	}
	status = resp.StatusCode
	var body io.Reader = resp.Body
	if testBufferAll {
		data, _ := io.ReadAll(resp.Body)
		body = bytes.NewReader(data)
	}
	// Burp did not ask for zstd, so it gets the decoded body.
	unzstd := zstdAdded && !noBodyStatus(req.Method, status) && strings.EqualFold(strings.TrimSpace(resp.Header.Get("content-encoding")), "zstd")
	hooked := false
	if !unzstd && testUnpackHook != nil && !noBodyStatus(req.Method, status) {
		if d := testUnpackHook(strings.ToLower(strings.TrimSpace(resp.Header.Get("content-encoding"))), body); d != nil {
			body = d
			unzstd = true // same header handling: encoding and length are dropped
			hooked = true
		}
	}
	var dec *zstd.Decoder // read and closed only by the body goroutine below
	if unzstd && !hooked {
		var derr error
		dec, derr = zstd.NewReader(body, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(64<<20))
		if derr != nil {
			return 0, false, false, false, derr
		}
		body = dec
	}
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	hasCL := false
	var cl int64
	for _, h := range resp.RawHeaders {
		n := strings.ToLower(h.Name)
		switch n {
		case "connection", "keep-alive", "transfer-encoding", "proxy-connection", "upgrade":
			continue
		case "content-encoding":
			if unzstd {
				continue
			}
		case "content-length":
			if unzstd {
				continue
			}
			if v, e := strconv.ParseInt(strings.TrimSpace(h.Value), 10, 64); e == nil && v >= 0 {
				hasCL, cl = true, v
			}
		}
		fmt.Fprintf(w, "%s: %s\r\n", http.CanonicalHeaderKey(h.Name), h.Value)
	}
	if noBodyStatus(req.Method, status) {
		w.WriteString("\r\n")
		return status, true, true, false, w.Flush()
	}
	if hasCL {
		w.WriteString("\r\n")
		if err := w.Flush(); err != nil {
			return status, false, true, false, err
		}
		n, err := copyFlush(w, body)
		if err != nil {
			return status, false, true, false, err
		}
		return status, n == cl, true, false, nil
	}
	// No length from the server. Short bodies are delivered with a length so the
	// client connection stays reusable; long or slow ones stream until close.
	chunks := make(chan []byte)
	errc := make(chan error, 1)
	go func() {
		defer close(chunks)
		if dec != nil {
			defer dec.Close()
		}
		for {
			buf := make([]byte, 32<<10)
			n, e := body.Read(buf)
			if n > 0 {
				select {
				case chunks <- buf[:n]:
				case <-ctx.Done():
					return
				}
			}
			if e != nil {
				if e != io.EOF {
					errc <- e
				}
				return
			}
		}
	}()
	var pending bytes.Buffer
	timer := time.NewTimer(200 * time.Millisecond)
	defer timer.Stop()
	streaming := strings.HasPrefix(strings.ToLower(resp.Header.Get("content-type")), "text/event-stream")
	for !streaming {
		select {
		case b, ok := <-chunks:
			if !ok {
				select {
				case e := <-errc:
					w.WriteString("Connection: close\r\n\r\n")
					w.Write(pending.Bytes())
					w.Flush()
					return status, false, true, false, e
				default:
				}
				fmt.Fprintf(w, "Content-Length: %d\r\n\r\n", pending.Len())
				w.Write(pending.Bytes())
				return status, true, true, false, w.Flush()
			}
			pending.Write(b)
			if pending.Len() > 1<<20 {
				streaming = true
			}
		case <-timer.C:
			streaming = true
		}
	}
	w.WriteString("Connection: close\r\n\r\n")
	w.Write(pending.Bytes())
	if err := w.Flush(); err != nil {
		return status, false, true, false, err
	}
	for b := range chunks {
		if _, err := w.Write(b); err != nil {
			return status, false, true, false, err
		}
		if err := w.Flush(); err != nil {
			return status, false, true, false, err
		}
	}
	select {
	case e := <-errc:
		return status, false, true, false, e
	default:
	}
	return status, false, true, false, nil
}

func copyFlush(w *bufio.Writer, r io.Reader) (int64, error) {
	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if _, werr := w.Write(buf[:n]); werr != nil {
				return total, werr
			}
			if werr := w.Flush(); werr != nil {
				return total, werr
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func writeH1Request(c io.Writer, req *request) error {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s %s\r\n", req.Method, req.Target, req.Proto)
	for _, h := range req.Headers {
		n := strings.ToLower(h.Name)
		if n == "proxy-connection" || n == "proxy-authorization" || n == "x-chameleon-token" {
			continue
		}
		b.WriteString(h.Raw)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	b.Write(req.RawBody)
	_, err := c.Write(b.Bytes())
	return err
}

func (s *server) roundTripH1(w *bufio.Writer, hc *h1Conn, tgt target, req *request) (status int, keep, reuse, wrote bool, err error) {
	if err = writeH1Request(hc.c, req); err != nil {
		return 0, false, false, false, err
	}
	var head *responseHead
	for {
		head, err = readResponseHead(hc.br)
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = fmt.Errorf("server closed the connection without a response: %w", err)
			}
			return 0, false, false, false, err
		}
		if head.Status >= 100 && head.Status < 200 && head.Status != 101 {
			continue // interim responses are not relayed
		}
		break
	}
	status = head.Status
	if strings.EqualFold(getHeader(head.Headers, "cf-mitigated"), "challenge") {
		s.st.challenges.Add(1)
	}
	w.WriteString(head.Line + "\r\n")
	for _, h := range head.Headers {
		w.WriteString(h.Raw + "\r\n")
	}
	w.WriteString("\r\n")
	serverClose := hasToken(head.Headers, "Connection", "close") || strings.HasPrefix(head.Line, "HTTP/1.0")
	switch {
	case noBodyStatus(req.Method, status):
		err = w.Flush()
		return status, err == nil, err == nil && !serverClose, true, err
	case hasToken(head.Headers, "Transfer-Encoding", "chunked"):
		if err = w.Flush(); err == nil {
			err = copyChunked(hc.br, flushWriter{w}, nil)
		}
		return status, err == nil, err == nil && !serverClose, true, err
	case getHeader(head.Headers, "Content-Length") != "":
		n, perr := strconv.ParseInt(strings.TrimSpace(getHeader(head.Headers, "Content-Length")), 10, 64)
		if perr != nil || n < 0 {
			w.Flush()
			return status, false, false, true, fmt.Errorf("bad Content-Length from server")
		}
		if err = w.Flush(); err == nil {
			_, err = copyFlush(w, io.LimitReader(hc.br, n))
		}
		return status, err == nil, err == nil && !serverClose, true, err
	default:
		if err = w.Flush(); err == nil {
			_, err = copyFlush(w, hc.br)
		}
		return status, false, false, true, err
	}
}

type flushWriter struct{ w *bufio.Writer }

func (f flushWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if err == nil {
		err = f.w.Flush()
	}
	return n, err
}

// upgrade handles WebSocket and other Upgrade requests: a dedicated
// connection that offers only http/1.1, then a raw two-way relay.
func (s *server) upgrade(ctx context.Context, c net.Conn, br *bufio.Reader, w *bufio.Writer, tgt target, tpl *template, req *request) (int, error) {
	var up net.Conn
	var err error
	if tgt.https {
		up, _, err = s.pool.dialTLS(ctx, tgt, tpl, true)
	} else {
		up, err = s.pool.d.dial(ctx, tgt.addr())
	}
	if err != nil {
		return 0, err
	}
	defer up.Close()
	if err := writeH1Request(up, req); err != nil {
		return 0, err
	}
	ubr := bufio.NewReaderSize(up, 32<<10)
	head, err := readResponseHead(ubr)
	if err != nil {
		return 0, err
	}
	w.WriteString(head.Line + "\r\n")
	for _, h := range head.Headers {
		w.WriteString(h.Raw + "\r\n")
	}
	w.WriteString("\r\n")
	if err := w.Flush(); err != nil {
		return head.Status, err
	}
	if head.Status != 101 {
		// Refused upgrade: relay whatever body follows, then close.
		if cl := getHeader(head.Headers, "Content-Length"); cl != "" {
			if n, e := strconv.ParseInt(strings.TrimSpace(cl), 10, 64); e == nil && n > 0 {
				io.CopyN(c, ubr, n)
			}
		} else if hasToken(head.Headers, "Transfer-Encoding", "chunked") {
			copyChunked(ubr, c, nil)
		}
		return head.Status, nil
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(up, br); done <- struct{}{} }()
	go func() { io.Copy(c, ubr); done <- struct{}{} }()
	<-done
	up.Close()
	c.Close()
	<-done
	return head.Status, nil
}
