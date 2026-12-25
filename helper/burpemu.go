//go:build burpemu

package main

import (
	"compress/gzip"
	"io"
	"os"
	"strings"

	"github.com/andybalholm/brotli"
	http "github.com/bogdanfinn/fhttp"
	"github.com/klauspost/compress/zstd"
)

// Test builds only: changes each request the way Burp's proxy does before it
// reaches the helper, so the effect can be measured without Burp in the chain.
// CHAMELEON_EMU lists what to apply: zstd (drop it from Accept-Encoding),
// cookie (move Cookie up to follow Host), unpack (decompress responses and
// drop Content-Encoding, as Burp's "unpack compressed responses" does).
func init() {
	emu := os.Getenv("CHAMELEON_EMU")
	// buffer: hand the response over only once all of it has arrived, as Burp's proxy does.
	testBufferAll = strings.Contains(emu, "buffer")
	if strings.Contains(emu, "unpack") {
		testUnpackHook = func(enc string, r io.Reader) io.Reader {
			switch enc {
			case "gzip":
				if z, err := gzip.NewReader(r); err == nil {
					return z
				}
			case "br":
				return brotli.NewReader(r)
			case "zstd":
				if z, err := zstd.NewReader(r, zstd.WithDecoderConcurrency(1)); err == nil {
					return z
				}
			}
			return nil
		}
	}
	testRequestHook = func(order []string, hdr http.Header) []string {
		if strings.Contains(emu, "zstd") {
			if v := hdr["accept-encoding"]; len(v) == 1 {
				hdr["accept-encoding"] = []string{strings.TrimSuffix(v[0], ", zstd")}
			}
		}
		// prio: add the Priority header Chrome sends over HTTP/2 (it sends none over
		// HTTP/1.1, which is what it speaks to the helper when there is no Burp between).
		if strings.Contains(emu, "prio") && len(hdr["priority"]) == 0 {
			v := "u=1, i"
			if m := hdr["sec-fetch-mode"]; len(m) == 1 && m[0] == "navigate" {
				v = "u=0, i"
			}
			hdr["priority"] = []string{v}
			order = append(order, "priority")
		}
		if strings.Contains(emu, "cookie") {
			for i, n := range order {
				if n == "cookie" && i > 0 {
					moved := append([]string{"cookie"}, order[:i]...)
					order = append(moved, order[i+1:]...)
					break
				}
			}
		}
		return order
	}
}
