package main

// Fuzz tests for everything that reads input lugh doesn't control: the configuration file, client
// headers, host names and request paths. Each runs its seeds as an ordinary test; to fuzz one:
//
//	go test -run '^$' -fuzz FuzzClientIP -fuzztime 1m

import (
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Any file either loads or is refused with an error; none panics, and one that loads is valid.
func FuzzParseConfig(f *testing.F) {
	for _, seed := range []string{
		"",
		"locations: [{path: /, proxy_pass: 'http://127.0.0.1:3000'}]",
		`server:
  listen: ":80"
  trusted_proxies: [10.0.0.0/8]
  tls: {listen: ":443", acme: {email: a@example.com}, redirect_http: true}
locations:
  - {hosts: [a.example.com, "*.example.com"], path: /api, backends: ["http://a", "http://b"],
     health_check: {path: /healthz}, rate_limit: {requests_per_second: 10, per_ip: {requests_per_second: 1}},
     waf: {exclude_rules: [942100, "920000-920999"]}}
waf: {enabled: true, mode: detect, paranoia_level: 2}`,
		"server: {max_body_bytes: -1, body_read_timeout: 1h}\nlocations: [{path: /x, proxy_pass: 'https://h/p'}]",
		"waf: {exclude_rules: [{}]}",
		"locations: [{path: /, proxy_pass: 'http://x', hosts: ['a b']}]",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		c, err := parseConfig(data, "fuzz.yaml")
		if err != nil {
			return
		}
		if err := c.validate(); err != nil {
			t.Fatalf("loaded config doesn't validate: %v", err)
		}
		if len(c.Locations) == 0 {
			t.Fatal("loaded config has no locations")
		}
	})
}

// The client address is always an IP: the peer's own, or one from X-Forwarded-For when the peer
// is trusted. An untrusted peer can never choose it.
func FuzzClientIP(f *testing.F) {
	f.Add("10.0.1.20:4000", "198.51.100.4")
	f.Add("10.0.1.20:4000", "1.2.3.4, 198.51.100.4, 10.0.0.1")
	f.Add("203.0.113.7:51000", "1.2.3.4")
	f.Add("[2001:db8::1]:443", "::1, fe80::1%eth0")
	f.Add("10.0.1.20:4000", ",,, ,")
	f.Add("garbage", "")
	trusted, err := parseTrustedProxies([]string{"10.0.0.0/8", "::1"})
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, remote, xff string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		got := trusted.clientIP(r)
		if trusted.fromTrusted(r) {
			if net.ParseIP(got) == nil {
				t.Fatalf("trusted peer %q, XFF %q: client %q is not an IP", remote, xff, got)
			}
			return
		}
		if got != hostOnly(remote) {
			t.Fatalf("untrusted peer %q chose its address with XFF %q: got %q", remote, xff, got)
		}
	})
}

// A rule ID or range parses to a sensible range and prints back to something that parses the same.
func FuzzParseRuleRange(f *testing.F) {
	for _, s := range []string{"942100", "942100-942199", " 1 - 2 ", "0", "-1", "5-4", "a", "1-", "99999999999999999999"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, err := parseRuleRange(s)
		if err != nil {
			return
		}
		if r.start <= 0 || r.end < r.start {
			t.Fatalf("%q parsed to %v", s, r)
		}
		again, err := parseRuleRange(r.String())
		if err != nil || again != r {
			t.Fatalf("%q -> %v -> %q -> %v, %v", s, r, r.String(), again, err)
		}
	})
}

// Every request gets a location, or nil for a host no location serves; a path matched by a prefix
// is on a segment boundary.
func FuzzRouterMatch(f *testing.F) {
	f.Add("bingo.example.com", "/api/v2/rooms")
	f.Add("X.EXAMPLE.COM:8443", "/apix")
	f.Add("", "/")
	f.Add("[::1]:80", "/app/src/main.js")
	f.Add("a..example.com", "//api")
	config := Config{Locations: []LocationConfig{
		{Hosts: []string{"bingo.example.com"}, Path: "/api", ProxyPass: "http://a"},
		{Hosts: []string{"*.example.com"}, Path: "/", ProxyPass: "http://b"},
		{Hosts: []string{"only.test"}, Path: "/x/", ProxyPass: "http://c"},
	}}
	config.applyDefaults()
	p, err := newProxy(config, newWAFHolder(nil), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, host, path string) {
		r := &http.Request{Method: http.MethodGet, Host: host, URL: &url.URL{Path: path}, Header: http.Header{}}
		rt := p.router.match(r)
		if rt == nil {
			if g := p.router.forHost(normaliseHost(host)); g != nil {
				t.Fatalf("host %q has locations but matched none", host)
			}
			return
		}
		if rt.prefix != "" && path != rt.prefix && !strings.HasPrefix(path, rt.prefix+"/") {
			// Not a prefix match, so it must be the host's fallback.
			g := p.router.forHost(normaliseHost(host))
			if rt != g.root && rt != g.first && rt != g.app {
				t.Fatalf("%q%q matched %s, not on a segment boundary", host, path, rt.name)
			}
		}
	})
}

// The HTTPS redirect stays on the request's own host: no Host header turns it into an open
// redirect elsewhere.
func FuzzHTTPSRedirect(f *testing.F) {
	f.Add("bingo.example.com", "/play?x=1")
	f.Add("evil.test@good.test", "/")
	f.Add("good.test", "//evil.test/x")
	f.Add("good.test:80", "/\\evil.test")
	f.Add("[::1]:8080", "/a")
	h := httpsRedirect(":443")
	f.Fuzz(func(t *testing.T, host, path string) {
		if !strings.HasPrefix(path, "/") {
			return
		}
		u, err := url.ParseRequestURI(path)
		if err != nil {
			return
		}
		r := &http.Request{Method: http.MethodGet, Host: host, URL: u, Header: http.Header{}}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusMovedPermanently {
			return
		}
		// The query is passed through as sent, so only the start of the URL is checked.
		loc := w.Header().Get("Location")
		want := strings.ToLower(hostOnly(host))
		if strings.Contains(want, ":") && !strings.HasPrefix(want, "[") {
			want = "[" + want + "]"
		}
		if got := strings.ToLower(loc); !strings.HasPrefix(got, "https://"+want+"/") {
			t.Fatalf("host %q path %q redirected to %q", host, path, loc)
		}
	})
}
