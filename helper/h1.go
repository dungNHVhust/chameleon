package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// header keeps a header exactly as it arrived so that order and case survive.
type header struct {
	Name  string
	Value string
	Raw   string // the original line without CRLF
}

type request struct {
	Method  string
	Target  string
	Proto   string
	Headers []header
	Body    []byte // decoded body
	RawBody []byte // body as framed on the wire (chunked framing kept)
}

const maxHeadBytes = 1 << 20
const maxBodyBytes = 512 << 20

func readLine(br *bufio.Reader, budget *int) (string, error) {
	line, err := br.ReadString('\n')
	if err != nil {
		return "", err
	}
	*budget -= len(line)
	if *budget < 0 {
		return "", errors.New("message head too large")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

func readHeaders(br *bufio.Reader, budget *int) ([]header, error) {
	var hs []header
	for {
		line, err := readLine(br, budget)
		if err != nil {
			return nil, err
		}
		if line == "" {
			return hs, nil
		}
		h := header{Raw: line}
		if i := strings.IndexByte(line, ':'); i > 0 {
			h.Name = strings.TrimSpace(line[:i])
			h.Value = strings.TrimSpace(line[i+1:])
		}
		hs = append(hs, h)
	}
}

func getHeader(hs []header, name string) string {
	for _, h := range hs {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

func hasToken(hs []header, name, token string) bool {
	for _, h := range hs {
		if !strings.EqualFold(h.Name, name) {
			continue
		}
		for _, p := range strings.Split(h.Value, ",") {
			if strings.EqualFold(strings.TrimSpace(p), token) {
				return true
			}
		}
	}
	return false
}

func readRequest(br *bufio.Reader) (*request, error) {
	budget := maxHeadBytes
	var line string
	var err error
	for { // tolerate stray blank lines between requests
		line, err = readLine(br, &budget)
		if err != nil {
			return nil, err
		}
		if line != "" {
			break
		}
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("malformed request line %q", line)
	}
	r := &request{Method: parts[0], Target: parts[1], Proto: "HTTP/1.1"}
	if len(parts) == 3 {
		// A request target may itself contain spaces when a tester sends one on purpose.
		if j := strings.LastIndex(line, " HTTP/"); j > len(parts[0]) {
			r.Target = line[len(parts[0])+1 : j]
			r.Proto = line[j+1:]
		}
	}
	if r.Headers, err = readHeaders(br, &budget); err != nil {
		return nil, err
	}
	if r.Method == "CONNECT" {
		return r, nil
	}
	if hasToken(r.Headers, "Transfer-Encoding", "chunked") {
		var raw, dec bytes.Buffer
		if err := copyChunked(br, &raw, &dec); err != nil {
			return nil, fmt.Errorf("chunked request body: %w", err)
		}
		r.RawBody, r.Body = raw.Bytes(), dec.Bytes()
	} else if cl := getHeader(r.Headers, "Content-Length"); cl != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64)
		if err != nil || n < 0 || n > maxBodyBytes {
			return nil, fmt.Errorf("bad Content-Length %q", cl)
		}
		r.Body = make([]byte, n)
		if _, err := io.ReadFull(br, r.Body); err != nil {
			return nil, fmt.Errorf("request body: %w", err)
		}
		r.RawBody = r.Body
	}
	return r, nil
}

// copyChunked relays one chunked body from br. raw receives the bytes exactly
// as framed; dec (optional) receives the decoded payload.
func copyChunked(br *bufio.Reader, raw io.Writer, dec io.Writer) error {
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if _, err := io.WriteString(raw, line); err != nil {
			return err
		}
		sz := strings.TrimSpace(line)
		if i := strings.IndexByte(sz, ';'); i >= 0 {
			sz = strings.TrimSpace(sz[:i])
		}
		n, err := strconv.ParseInt(sz, 16, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("bad chunk size %q", sz)
		}
		if n == 0 {
			for { // trailers up to the blank line
				t, err := br.ReadString('\n')
				if err != nil {
					return err
				}
				if _, err := io.WriteString(raw, t); err != nil {
					return err
				}
				if strings.TrimRight(t, "\r\n") == "" {
					return nil
				}
			}
		}
		w := raw
		if dec != nil {
			w = io.MultiWriter(raw, dec)
		}
		if _, err := io.CopyN(w, br, n); err != nil {
			return err
		}
		crlf, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if _, err := io.WriteString(raw, crlf); err != nil {
			return err
		}
	}
}

type responseHead struct {
	Line    string
	Status  int
	Headers []header
}

func readResponseHead(br *bufio.Reader) (*responseHead, error) {
	budget := maxHeadBytes
	line, err := readLine(br, &budget)
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/") {
		return nil, fmt.Errorf("malformed status line %q", line)
	}
	st, err := strconv.Atoi(parts[1])
	if err != nil {
		return nil, fmt.Errorf("malformed status line %q", line)
	}
	h := &responseHead{Line: line, Status: st}
	if h.Headers, err = readHeaders(br, &budget); err != nil {
		return nil, err
	}
	return h, nil
}

func noBodyStatus(method string, status int) bool {
	return method == "HEAD" || status == 204 || status == 304 || (status >= 100 && status < 200)
}

func writeSimple(w io.Writer, status int, reason, body string) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nX-Chameleon-Helper: error\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", status, reason, len(body), body)
}
