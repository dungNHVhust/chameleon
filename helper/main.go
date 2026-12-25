// chameleon-helper is a local forwarding proxy that re-originates requests
// with the TLS ClientHello and HTTP/2 behaviour of a real browser.
//
// Burp is pointed at it as an upstream proxy. Burp's own (Java) TLS ends here;
// the connection to the target is opened with a ClientHello replayed from one
// captured from the tester's browser, so the target sees the same network
// fingerprint it would see from that browser directly.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	http "github.com/bogdanfinn/fhttp"
)

var version = "1.0.2"

var (
	logJSON bool
	logMu   sync.Mutex
)

func logf(level, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	logMu.Lock()
	defer logMu.Unlock()
	if logJSON {
		b, _ := json.Marshal(map[string]string{"ev": "log", "lvl": level, "msg": msg})
		os.Stdout.Write(append(b, '\n'))
		return
	}
	fmt.Fprintf(os.Stdout, "%s [%s] %s\n", time.Now().Format("15:04:05"), level, msg)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address to listen on")
	upstream := flag.String("upstream", "", "parent proxy for outgoing connections (http://[user:pass@]host:port or socks5://...)")
	token := flag.String("token", os.Getenv("CHAMELEON_TOKEN"), "secret required from clients (proxy password); empty disables the check")
	state := flag.String("state", "", "file used to remember captured browser fingerprints")
	fallback := flag.String("default", famChrome, "identity for requests whose User-Agent is not a known browser: chrome, firefox or safari")
	verify := flag.Bool("verify-tls", false, "verify target certificates (off by default, as in Burp)")
	withParent := flag.Bool("exit-with-parent", false, "exit when stdin closes")
	debug := flag.Bool("debug", false, "log every request")
	rawHeaders := flag.Bool("raw-headers", false, "send Chrome requests exactly as Burp passes them on, without restoring cookie position and zstd")
	flag.BoolVar(&logJSON, "json", false, "write log lines as JSON")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return
	}

	d, err := newDialer(*upstream)
	if err != nil {
		fmt.Fprintln(os.Stderr, "chameleon-helper:", err)
		os.Exit(2)
	}
	cert, err := selfSigned()
	if err != nil {
		fmt.Fprintln(os.Stderr, "chameleon-helper:", err)
		os.Exit(1)
	}
	s := &server{
		store:           newStore(*state, *fallback),
		pool:            newPool(d, *verify),
		token:           *token,
		frontTLS:        &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}},
		started:         time.Now(),
		debug:           *debug,
		keepBurpHeaders: *rawHeaders,
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "chameleon-helper:", err)
		os.Exit(1)
	}
	if logJSON {
		b, _ := json.Marshal(map[string]string{"ev": "ready", "proxy": ln.Addr().String(), "version": version})
		logMu.Lock()
		os.Stdout.Write(append(b, '\n'))
		logMu.Unlock()
	} else {
		logf("info", "chameleon-helper %s listening on %s", version, ln.Addr())
	}
	if *withParent {
		go func() {
			io.Copy(io.Discard, os.Stdin)
			os.Exit(0)
		}()
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			logf("error", "accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go s.handle(c)
	}
}

// ---- control endpoint -------------------------------------------------------

func writeJSON(c net.Conn, status int, v any) bool {
	b, _ := json.Marshal(v)
	_, err := fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", status, http.StatusText(status), len(b), b)
	return err == nil
}

// control serves http://chameleon.helper/... requests sent through the proxy port.
func (s *server) control(c net.Conn, req *request, u *url.URL) bool {
	switch u.Path {
	case "/status":
		type tv struct {
			ID     string `json:"id"`
			UA     string `json:"ua"`
			Family string `json:"family"`
			JA4    string `json:"ja4"`
			Source string `json:"source"`
		}
		var ts []tv
		for _, t := range s.store.list() {
			ts = append(ts, tv{t.ID, t.UA, t.Family, t.JA4, t.Source})
		}
		up := ""
		if s.pool.d.parent != nil {
			up = s.pool.d.parent.Scheme + "://" + s.pool.d.parent.Host
		}
		return writeJSON(c, 200, map[string]any{
			"version": version, "uptime": int(time.Since(s.started).Seconds()), "upstream": up,
			"requests": s.st.requests.Load(), "errors": s.st.errors.Load(), "active": s.st.active.Load(),
			"h2": s.st.h2.Load(), "h1": s.st.h1.Load(), "ws": s.st.ws.Load(),
			"challenges": s.st.challenges.Load(), "handshakes": s.pool.handshakes.Load(), "templates": ts,
		})
	case "/hello":
		ua := u.Query().Get("ua")
		t, err := s.store.learn(ua, req.Body)
		if err != nil {
			return writeJSON(c, 400, map[string]string{"error": err.Error()})
		}
		logf("info", "mirroring %s ClientHello, JA4 %s, for UA %q", t.Family, t.JA4, ua)
		return writeJSON(c, 200, map[string]string{"id": t.ID, "family": t.Family, "ja4": t.JA4})
	case "/probe":
		target := u.Query().Get("url")
		if target == "" {
			target = "https://tls.peet.ws/api/clean"
		}
		body, err := s.probe(target, u.Query().Get("ua"))
		if err != nil {
			return writeJSON(c, 502, map[string]string{"error": err.Error()})
		}
		_, werr := fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		return werr == nil
	}
	return writeJSON(c, 404, map[string]string{"error": "unknown control path"})
}

// probe fetches a URL through the normal forwarding path and returns the raw response.
func (s *server) probe(raw, ua string) ([]byte, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("bad url %q", raw)
	}
	if ua == "" {
		ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
	}
	defPort := "80"
	if u.Scheme == "https" {
		defPort = "443"
	}
	host, port := splitHostPort(u.Host, defPort)
	req := &request{Method: "GET", Target: u.RequestURI(), Proto: "HTTP/1.1"}
	for _, h := range [][2]string{
		{"Host", u.Host}, {"User-Agent", ua}, {"Accept", "*/*"}, {"Accept-Encoding", "identity"}, {"Accept-Language", "en-US,en;q=0.9"},
	} {
		req.Headers = append(req.Headers, header{Name: h[0], Value: h[1], Raw: h[0] + ": " + h[1]})
	}
	a, b := net.Pipe()
	out := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(io.LimitReader(b, 4<<20))
		out <- data
	}()
	_ = a.SetDeadline(time.Now().Add(30 * time.Second))
	s.forward(a, bufio.NewReader(strings.NewReader("")), target{https: u.Scheme == "https", host: host, port: port}, req)
	a.Close()
	data := <-out
	b.Close()
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("no response from %s", u.Host)
	}
	_ = context.Background
	return data, nil
}
