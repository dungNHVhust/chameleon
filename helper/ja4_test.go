package main

import "testing"

func TestJA4DefaultChrome(t *testing.T) {
	h, err := parseHello(defaultChromeHello)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("exts=%x sig=%x alpn=%v", h.exts, h.sigalgs, h.alpn)
	// Value reported by tls.peet.ws for the same browser build.
	if got, want := h.ja4(), "t13d1518h2_8daaf6152771_4980c97edce0"; got != want {
		t.Fatalf("ja4 = %s, want %s", got, want)
	}
}
