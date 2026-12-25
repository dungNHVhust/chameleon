package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/bogdanfinn/fhttp/http2"
	utls "github.com/bogdanfinn/utls"
)

//go:embed default_chrome.bin
var defaultChromeHello []byte

const (
	famChrome  = "chrome"
	famFirefox = "firefox"
	famSafari  = "safari"
)

// template is one browser identity: the ClientHello shape to replay and the
// HTTP/2 behaviour that belongs to the same browser family.
type template struct {
	ID      string
	UA      string
	Family  string
	Raw     []byte // TLS record holding a ClientHello that offers h2
	RawH1   []byte // optional ClientHello that offers only http/1.1 (WebSocket)
	JA4     string
	Source  string // "mirrored" or "builtin"
	Builtin *utls.ClientHelloID
	Added   time.Time
}

func familyOf(ua string) string {
	switch {
	case strings.Contains(ua, "Firefox/") && !strings.Contains(ua, "Seamonkey/"):
		return famFirefox
	case strings.Contains(ua, "Chrome/"), strings.Contains(ua, "Chromium/"), strings.Contains(ua, "CriOS/"):
		return famChrome
	case strings.Contains(ua, "Safari/") && strings.Contains(ua, "Version/"):
		return famSafari
	}
	return ""
}

// spec builds a fresh ClientHelloSpec. A spec is consumed by one handshake, so
// this runs for every new connection.
func (t *template) spec(host string, sni bool, h1only bool) (*utls.ClientHelloSpec, error) {
	var spec *utls.ClientHelloSpec
	if t.Builtin != nil {
		s, err := utls.UTLSIdToSpec(*t.Builtin)
		if err != nil {
			return nil, err
		}
		spec = &s
	} else {
		raw := t.Raw
		usedH1 := false
		if h1only && len(t.RawH1) > 0 {
			raw, usedH1 = t.RawH1, true
		}
		f := &utls.Fingerprinter{AllowBluntMimicry: true}
		s, err := f.FingerprintClientHello(raw)
		if err != nil {
			return nil, fmt.Errorf("replaying captured ClientHello: %w", err)
		}
		spec = s
		if usedH1 {
			h1only = false // already the right shape
		}
	}
	exts := make([]utls.TLSExtension, 0, len(spec.Extensions))
	for _, e := range spec.Extensions {
		switch x := e.(type) {
		case utls.PreSharedKeyExtension:
			continue // resumption state belongs to another connection
		case *utls.SNIExtension:
			if !sni {
				continue
			}
			x.ServerName = host
		case *utls.ALPNExtension:
			if h1only {
				x.AlpnProtocols = []string{"http/1.1"}
			}
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			if h1only {
				continue // browsers send ALPS only alongside h2
			}
		}
		exts = append(exts, e)
	}
	if t.Family == famChrome && t.Builtin == nil {
		exts = utls.ShuffleChromeTLSExtensions(exts) // Chrome permutes per connection
	}
	spec.Extensions = exts
	return spec, nil
}

// h2Transport returns the HTTP/2 settings a browser family sends.
func newH2Transport(family string) *http2.Transport {
	t := &http2.Transport{
		DisableCompression:        true,
		CaptureRawResponseHeaders: true,
		IdleConnTimeout:           4 * time.Minute,
	}
	switch family {
	case famFirefox:
		t.Settings = map[http2.SettingID]uint32{
			http2.SettingHeaderTableSize:   65536,
			http2.SettingEnablePush:        0,
			http2.SettingInitialWindowSize: 131072,
			http2.SettingMaxFrameSize:      16384,
		}
		t.SettingsOrder = []http2.SettingID{http2.SettingHeaderTableSize, http2.SettingEnablePush, http2.SettingInitialWindowSize, http2.SettingMaxFrameSize}
		t.ConnectionFlow = 12517377
		t.PseudoHeaderOrder = []string{":method", ":path", ":authority", ":scheme"}
		t.HeaderPriority = &http2.PriorityParam{StreamDep: 0, Exclusive: false, Weight: 41}
	case famSafari:
		t.Settings = map[http2.SettingID]uint32{
			http2.SettingEnablePush:           0,
			http2.SettingMaxConcurrentStreams: 100,
			http2.SettingInitialWindowSize:    2097152,
			http2.SettingID(9):                1,
		}
		t.SettingsOrder = []http2.SettingID{http2.SettingEnablePush, http2.SettingMaxConcurrentStreams, http2.SettingInitialWindowSize, http2.SettingID(9)}
		t.ConnectionFlow = 10420225
		t.PseudoHeaderOrder = []string{":method", ":scheme", ":authority", ":path"}
	default:
		t.Settings = map[http2.SettingID]uint32{
			http2.SettingHeaderTableSize:   65536,
			http2.SettingEnablePush:        0,
			http2.SettingInitialWindowSize: 6291456,
			http2.SettingMaxHeaderListSize: 262144,
		}
		t.SettingsOrder = []http2.SettingID{http2.SettingHeaderTableSize, http2.SettingEnablePush, http2.SettingInitialWindowSize, http2.SettingMaxHeaderListSize}
		t.ConnectionFlow = 15663105
		t.PseudoHeaderOrder = []string{":method", ":authority", ":scheme", ":path"}
		t.HeaderPriority = &http2.PriorityParam{StreamDep: 0, Exclusive: true, Weight: 255}
	}
	return t
}

// ---- store ----------------------------------------------------------------

type store struct {
	mu       sync.RWMutex
	byUA     map[string]*template
	latest   map[string]*template // newest mirrored template per family
	builtin  map[string]*template
	fallback string
	file     string
}

func newStore(file, fallback string) *store {
	s := &store{byUA: map[string]*template{}, latest: map[string]*template{}, builtin: map[string]*template{}, fallback: fallback, file: file}
	ja4, _ := ja4Of(defaultChromeHello)
	s.builtin[famChrome] = &template{ID: "builtin-chrome", Family: famChrome, Raw: defaultChromeHello, JA4: ja4, Source: "builtin"}
	ff, sf := utls.HelloFirefox_Auto, utls.HelloSafari_Auto
	s.builtin[famFirefox] = &template{ID: "builtin-firefox", Family: famFirefox, Builtin: &ff, Source: "builtin", JA4: "(utls " + ff.Str() + ")"}
	s.builtin[famSafari] = &template{ID: "builtin-safari", Family: famSafari, Builtin: &sf, Source: "builtin", JA4: "(utls " + sf.Str() + ")"}
	if _, ok := s.builtin[fallback]; !ok {
		s.fallback = famChrome
	}
	s.load()
	return s
}

// pick chooses the identity for a request from its User-Agent.
func (s *store) pick(ua string) *template {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if t, ok := s.byUA[ua]; ok {
		return t
	}
	fam := familyOf(ua)
	if fam == "" {
		fam = s.fallback
	}
	if t, ok := s.latest[fam]; ok {
		return t
	}
	return s.builtin[fam]
}

type savedTemplate struct {
	UA     string `json:"ua"`
	Family string `json:"family"`
	Raw    string `json:"raw"`
	RawH1  string `json:"raw_h1,omitempty"`
	Added  int64  `json:"added"`
}

// learn records a ClientHello captured from a real browser.
func (s *store) learn(ua string, raw []byte) (*template, error) {
	info, err := parseHello(raw)
	if err != nil {
		return nil, err
	}
	if info.hasPSK {
		return nil, errors.New("ClientHello carries a resumption PSK; send a fresh one")
	}
	f := &utls.Fingerprinter{AllowBluntMimicry: true}
	if _, err := f.FingerprintClientHello(raw); err != nil {
		return nil, fmt.Errorf("cannot replay this ClientHello: %w", err)
	}
	fam := familyOf(ua)
	if fam == "" {
		if info.grease {
			fam = famChrome
		} else {
			fam = s.fallback
		}
	}
	h2 := false
	for _, p := range info.alpn {
		if p == "h2" {
			h2 = true
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	t := s.byUA[ua]
	if t == nil || t.Family != fam {
		t = &template{UA: ua, Family: fam, Source: "mirrored"}
	} else {
		c := *t // copy on write: connections may still hold the old one
		t = &c
	}
	t.Added = time.Now()
	if h2 || len(info.alpn) == 0 {
		t.Raw = raw
		t.JA4 = info.ja4()
	} else {
		t.RawH1 = raw
		if len(t.Raw) == 0 {
			// Only an http/1.1 hello so far: usable, and replaced once an h2 one arrives.
			t.Raw = raw
			t.JA4 = info.ja4()
		}
	}
	sum := sha256.Sum256([]byte(fam + "|" + t.JA4 + "|" + ua))
	t.ID = "m-" + hex.EncodeToString(sum[:5])
	s.byUA[ua] = t
	s.latest[fam] = t
	s.saveLocked()
	return t, nil
}

func (s *store) list() []*template {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*template, 0, len(s.byUA)+3)
	for _, t := range s.byUA {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Added.After(out[j].Added) })
	for _, f := range []string{famChrome, famFirefox, famSafari} {
		out = append(out, s.builtin[f])
	}
	return out
}

func (s *store) saveLocked() {
	if s.file == "" {
		return
	}
	var out []savedTemplate
	for _, t := range s.byUA {
		st := savedTemplate{UA: t.UA, Family: t.Family, Raw: base64.StdEncoding.EncodeToString(t.Raw), Added: t.Added.Unix()}
		if len(t.RawH1) > 0 {
			st.RawH1 = base64.StdEncoding.EncodeToString(t.RawH1)
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Added > out[j].Added })
	if len(out) > 64 {
		out = out[:64]
	}
	b, _ := json.MarshalIndent(out, "", " ")
	tmp := s.file + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, s.file)
	}
}

func (s *store) load() {
	if s.file == "" {
		return
	}
	b, err := os.ReadFile(s.file)
	if err != nil {
		return
	}
	var in []savedTemplate
	if json.Unmarshal(b, &in) != nil {
		return
	}
	sort.Slice(in, func(i, j int) bool { return in[i].Added < in[j].Added })
	for _, st := range in {
		raw, err := base64.StdEncoding.DecodeString(st.Raw)
		if err != nil {
			continue
		}
		info, err := parseHello(raw)
		if err != nil {
			continue
		}
		t := &template{UA: st.UA, Family: st.Family, Raw: raw, JA4: info.ja4(), Source: "mirrored", Added: time.Unix(st.Added, 0)}
		if st.RawH1 != "" {
			t.RawH1, _ = base64.StdEncoding.DecodeString(st.RawH1)
		}
		sum := sha256.Sum256([]byte(t.Family + "|" + t.JA4 + "|" + t.UA))
		t.ID = "m-" + hex.EncodeToString(sum[:5])
		s.byUA[t.UA] = t
		s.latest[t.Family] = t
	}
}

// ---- ClientHello parsing and JA4 -------------------------------------------

type helloInfo struct {
	ciphers []uint16
	exts    []uint16
	sigalgs []uint16
	alpn    []string
	version uint16
	sni     bool
	hasPSK  bool
	grease  bool
}

func isGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

type rd struct {
	b   []byte
	err bool
}

func (r *rd) take(n int) []byte {
	if r.err || n < 0 || len(r.b) < n {
		r.err = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}
func (r *rd) u8() int {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return int(b[0])
}
func (r *rd) u16() int {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return int(b[0])<<8 | int(b[1])
}

// parseHello accepts a TLS record or a bare handshake message.
func parseHello(raw []byte) (*helloInfo, error) {
	b := raw
	if len(b) > 5 && b[0] == 0x16 {
		n := int(b[3])<<8 | int(b[4])
		if len(b) < 5+n {
			return nil, errors.New("truncated TLS record")
		}
		b = b[5 : 5+n]
	}
	if len(b) < 4 || b[0] != 0x01 {
		return nil, errors.New("not a ClientHello")
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b) < 4+n {
		return nil, errors.New("truncated ClientHello")
	}
	r := &rd{b: b[4 : 4+n]}
	h := &helloInfo{}
	h.version = uint16(r.u16())
	r.take(32)
	r.take(r.u8())
	cs := &rd{b: r.take(r.u16())}
	for len(cs.b) >= 2 {
		v := uint16(cs.u16())
		if isGREASE(v) {
			h.grease = true
			continue
		}
		h.ciphers = append(h.ciphers, v)
	}
	r.take(r.u8())
	if r.err {
		return nil, errors.New("malformed ClientHello")
	}
	if len(r.b) == 0 {
		return h, nil
	}
	ex := &rd{b: r.take(r.u16())}
	for len(ex.b) >= 4 {
		id := uint16(ex.u16())
		body := &rd{b: ex.take(ex.u16())}
		if ex.err {
			return nil, errors.New("malformed extension block")
		}
		if isGREASE(id) {
			h.grease = true
			continue
		}
		h.exts = append(h.exts, id)
		switch id {
		case 0:
			h.sni = true
		case 41:
			h.hasPSK = true
		case 13:
			l := &rd{b: body.take(body.u16())}
			for len(l.b) >= 2 {
				if v := uint16(l.u16()); !isGREASE(v) {
					h.sigalgs = append(h.sigalgs, v)
				}
			}
		case 16:
			l := &rd{b: body.take(body.u16())}
			for len(l.b) > 0 && !l.err {
				h.alpn = append(h.alpn, string(l.take(l.u8())))
			}
		case 43:
			l := &rd{b: body.take(body.u8())}
			for len(l.b) >= 2 {
				v := uint16(l.u16())
				if !isGREASE(v) && v > h.version {
					h.version = v
				}
			}
		}
	}
	return h, nil
}

func (h *helloInfo) ja4() string {
	ver := map[uint16]string{0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}[h.version]
	if ver == "" {
		ver = "00"
	}
	sni := "i"
	if h.sni {
		sni = "d"
	}
	alpn := "00"
	if len(h.alpn) > 0 && len(h.alpn[0]) > 0 {
		a := h.alpn[0]
		alpn = string(a[0]) + string(a[len(a)-1])
	}
	hexList := func(v []uint16, sorted bool) string {
		s := make([]string, len(v))
		for i, x := range v {
			s[i] = fmt.Sprintf("%04x", x)
		}
		if sorted {
			sort.Strings(s)
		}
		return strings.Join(s, ",")
	}
	trunc := func(s string) string {
		if s == "" {
			return "000000000000"
		}
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:])[:12]
	}
	var ext []uint16
	for _, e := range h.exts {
		if e != 0 && e != 16 {
			ext = append(ext, e)
		}
	}
	c := hexList(ext, true)
	if len(h.sigalgs) > 0 {
		c += "_" + hexList(h.sigalgs, false)
	}
	nc, ne := len(h.ciphers), len(h.exts)
	if nc > 99 {
		nc = 99
	}
	if ne > 99 {
		ne = 99
	}
	return fmt.Sprintf("t%s%s%02d%02d%s_%s_%s", ver, sni, nc, ne, alpn, trunc(hexList(h.ciphers, true)), trunc(c))
}

func ja4Of(raw []byte) (string, error) {
	h, err := parseHello(raw)
	if err != nil {
		return "", err
	}
	return h.ja4(), nil
}
