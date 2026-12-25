package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bogdanfinn/fhttp/http2"
	utls "github.com/bogdanfinn/utls"
	"golang.org/x/net/proxy"
)

type target struct {
	https bool
	host  string
	port  string
}

func (t target) addr() string { return net.JoinHostPort(t.host, t.port) }

// dialer opens TCP connections to targets, directly or through a parent proxy.
type dialer struct {
	parent  *url.URL
	timeout time.Duration
}

func newDialer(parent string) (*dialer, error) {
	d := &dialer{timeout: 20 * time.Second}
	if parent == "" {
		return d, nil
	}
	if !strings.Contains(parent, "://") {
		parent = "http://" + parent
	}
	u, err := url.Parse(parent)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "http", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("unsupported upstream scheme %q (use http:// or socks5://)", u.Scheme)
	}
	if u.Port() == "" {
		return nil, errors.New("upstream proxy needs a port")
	}
	d.parent = u
	return d, nil
}

func (d *dialer) dial(ctx context.Context, addr string) (net.Conn, error) {
	nd := &net.Dialer{Timeout: d.timeout, KeepAlive: 30 * time.Second}
	if d.parent == nil {
		return nd.DialContext(ctx, "tcp", addr)
	}
	if strings.HasPrefix(d.parent.Scheme, "socks5") {
		var auth *proxy.Auth
		if d.parent.User != nil {
			pw, _ := d.parent.User.Password()
			auth = &proxy.Auth{User: d.parent.User.Username(), Password: pw}
		}
		sd, err := proxy.SOCKS5("tcp", d.parent.Host, auth, nd)
		if err != nil {
			return nil, err
		}
		return sd.(proxy.ContextDialer).DialContext(ctx, "tcp", addr)
	}
	c, err := nd.DialContext(ctx, "tcp", d.parent.Host)
	if err != nil {
		return nil, fmt.Errorf("upstream proxy: %w", err)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if d.parent.User != nil {
		pw, _ := d.parent.User.Password()
		sb.WriteString("Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(d.parent.User.Username()+":"+pw)) + "\r\n")
	}
	sb.WriteString("\r\n")
	_ = c.SetDeadline(time.Now().Add(d.timeout))
	if _, err := c.Write([]byte(sb.String())); err != nil {
		c.Close()
		return nil, err
	}
	br := bufio.NewReader(c)
	h, err := readResponseHead(br)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream proxy: %w", err)
	}
	if h.Status/100 != 2 {
		c.Close()
		return nil, fmt.Errorf("upstream proxy refused CONNECT: %s", h.Line)
	}
	_ = c.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufConn{Conn: c, r: br}, nil
	}
	return c, nil
}

// bufConn reads through a bufio.Reader that already holds bytes of the stream.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// h1Conn is one HTTP/1.1 connection to a target.
type h1Conn struct {
	c      net.Conn
	br     *bufio.Reader
	reused bool
	idleAt time.Time
}

type pool struct {
	d      *dialer
	verify bool

	mu     sync.Mutex
	h2     map[string][]*http2.ClientConn
	h1     map[string][]*h1Conn
	proto  map[string]string
	dialMu map[string]*sync.Mutex
	tr     map[string]*http2.Transport

	handshakes atomic.Int64
}

func newPool(d *dialer, verify bool) *pool {
	p := &pool{d: d, verify: verify, h2: map[string][]*http2.ClientConn{}, h1: map[string][]*h1Conn{}, proto: map[string]string{}, dialMu: map[string]*sync.Mutex{}, tr: map[string]*http2.Transport{}}
	go p.reap()
	return p
}

func (p *pool) reap() {
	for range time.Tick(30 * time.Second) {
		p.mu.Lock()
		for k, list := range p.h1 {
			keep := list[:0]
			for _, c := range list {
				if time.Since(c.idleAt) > 60*time.Second {
					c.c.Close()
				} else {
					keep = append(keep, c)
				}
			}
			if len(keep) == 0 {
				delete(p.h1, k)
			} else {
				p.h1[k] = keep
			}
		}
		for k, list := range p.h2 {
			keep := list[:0]
			for _, c := range list {
				if c.CanTakeNewRequest() {
					keep = append(keep, c)
				}
			}
			if len(keep) == 0 {
				delete(p.h2, k)
			} else {
				p.h2[k] = keep
			}
		}
		p.mu.Unlock()
	}
}

func (p *pool) transport(family string) *http2.Transport {
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.tr[family]
	if t == nil {
		t = newH2Transport(family)
		p.tr[family] = t
	}
	return t
}

func (p *pool) keyLock(key string) *sync.Mutex {
	p.mu.Lock()
	defer p.mu.Unlock()
	m := p.dialMu[key]
	if m == nil {
		m = &sync.Mutex{}
		p.dialMu[key] = m
	}
	return m
}

func (p *pool) getH2(key string) *http2.ClientConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.h2[key]
	keep := list[:0]
	var found *http2.ClientConn
	for _, c := range list {
		if c.CanTakeNewRequest() {
			keep = append(keep, c)
			if found == nil {
				found = c
			}
		}
	}
	p.h2[key] = keep
	return found
}

func (p *pool) dropH2(key string, cc *http2.ClientConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.h2[key]
	for i, c := range list {
		if c == cc {
			p.h2[key] = append(list[:i:i], list[i+1:]...)
			break
		}
	}
}

func (p *pool) getH1(key string) *h1Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.h1[key]
	for len(list) > 0 {
		c := list[len(list)-1]
		list = list[:len(list)-1]
		p.h1[key] = list
		if time.Since(c.idleAt) < 55*time.Second {
			c.reused = true
			return c
		}
		c.c.Close()
	}
	return nil
}

func (p *pool) putH1(key string, c *h1Conn) {
	c.idleAt = time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.h1[key]) >= 8 {
		c.c.Close()
		return
	}
	p.h1[key] = append(p.h1[key], c)
}

// dialTLS performs the browser-shaped handshake and reports the ALPN result.
func (p *pool) dialTLS(ctx context.Context, tgt target, tpl *template, h1only bool) (*utls.UConn, string, error) {
	raw, err := p.d.dial(ctx, tgt.addr())
	if err != nil {
		return nil, "", err
	}
	sni := net.ParseIP(tgt.host) == nil
	spec, err := tpl.spec(tgt.host, sni, h1only)
	if err != nil {
		raw.Close()
		return nil, "", err
	}
	cfg := &utls.Config{InsecureSkipVerify: !p.verify || !sni}
	if sni {
		cfg.ServerName = tgt.host
	}
	uc := utls.UClient(raw, cfg, utls.HelloCustom, false, false, true)
	if err := uc.ApplyPreset(spec); err != nil {
		raw.Close()
		return nil, "", fmt.Errorf("building ClientHello: %w", err)
	}
	hctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if err := uc.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, "", fmt.Errorf("TLS handshake with %s: %w", tgt.addr(), err)
	}
	p.handshakes.Add(1)
	return uc, uc.ConnectionState().NegotiatedProtocol, nil
}

// acquire returns either an HTTP/2 connection or an HTTP/1.1 connection for
// the target. fresh forces a new connection (used on retry).
func (p *pool) acquire(ctx context.Context, tgt target, tpl *template, fresh bool) (*http2.ClientConn, *h1Conn, string, error) {
	key := tgt.addr() + "|" + tpl.ID
	if !tgt.https {
		if !fresh {
			if c := p.getH1(key); c != nil {
				return nil, c, key, nil
			}
		}
		c, err := p.d.dial(ctx, tgt.addr())
		if err != nil {
			return nil, nil, key, err
		}
		return nil, &h1Conn{c: c, br: bufio.NewReaderSize(c, 32<<10)}, key, nil
	}
	if !fresh {
		if cc := p.getH2(key); cc != nil {
			return cc, nil, key, nil
		}
		if c := p.getH1(key); c != nil {
			return nil, c, key, nil
		}
	}
	p.mu.Lock()
	known := p.proto[key]
	p.mu.Unlock()
	if known == "h1" {
		// Servers without h2 get one connection per in-flight request, as in a browser.
		uc, _, err := p.dialTLS(ctx, tgt, tpl, false)
		if err != nil {
			return nil, nil, key, err
		}
		return nil, &h1Conn{c: uc, br: bufio.NewReaderSize(uc, 32<<10)}, key, nil
	}
	// Unknown or h2: serialise dialing so parallel requests share one connection.
	lk := p.keyLock(key)
	lk.Lock()
	defer lk.Unlock()
	if !fresh {
		if cc := p.getH2(key); cc != nil {
			return cc, nil, key, nil
		}
	}
	uc, alpn, err := p.dialTLS(ctx, tgt, tpl, false)
	if err != nil {
		return nil, nil, key, err
	}
	if alpn == "h2" {
		cc, err := p.transport(tpl.Family).NewClientConn(uc)
		if err != nil {
			uc.Close()
			return nil, nil, key, fmt.Errorf("HTTP/2 setup: %w", err)
		}
		p.mu.Lock()
		p.proto[key] = "h2"
		p.h2[key] = append(p.h2[key], cc)
		p.mu.Unlock()
		return cc, nil, key, nil
	}
	p.mu.Lock()
	p.proto[key] = "h1"
	p.mu.Unlock()
	return nil, &h1Conn{c: uc, br: bufio.NewReaderSize(uc, 32<<10)}, key, nil
}
