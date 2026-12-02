package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

// logBuffer collects log output, safe for the goroutines a test starts.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLogs sends the default logger's output to a buffer until the test ends.
func captureLogs(t *testing.T) *logBuffer {
	t.Helper()
	buf := &logBuffer{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(old) })
	return buf
}

func get(t *testing.T, h http.Handler, host, path string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	r.Header.Set("User-Agent", "Mozilla/5.0")
	r.Header.Set("Accept", "*/*")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// --- Host routing ---

func TestHostRouting(t *testing.T) {
	a, b, c, d := namedBackend(t, "a", nil), namedBackend(t, "b", nil), namedBackend(t, "c", nil), namedBackend(t, "d", nil)
	config := Config{Locations: []LocationConfig{
		{Hosts: []string{"Bingo.Example.com"}, Path: "/", ProxyPass: a.URL},
		{Hosts: []string{"bingo.example.com"}, Path: "/api", ProxyPass: b.URL},
		{Hosts: []string{"*.example.com"}, Path: "/", ProxyPass: c.URL},
		{Path: "/", ProxyPass: d.URL},
	}}
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	p, err := newProxy(config, newWAFHolder(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()

	for _, tc := range []struct{ host, path, want string }{
		{"bingo.example.com", "/", "a"},
		{"BINGO.example.com:8080", "/x", "a"}, // case and port don't matter
		{"bingo.example.com.", "/api/rooms", "b"},
		{"other.example.com", "/api/rooms", "c"}, // the wildcard has no /api; its root takes it
		{"a.b.example.com", "/", "c"},
		{"example.com", "/", "d"}, // *.example.com doesn't cover the bare name
		{"unknown.test", "/", "d"},
		{"198.51.100.1", "/", "d"},
	} {
		w := get(t, p, tc.host, tc.path)
		if got := strings.Fields(w.Body.String()); len(got) == 0 || got[0] != tc.want {
			t.Errorf("%s%s: got %q, want %s", tc.host, tc.path, w.Body.String(), tc.want)
		}
	}
}

func TestUnknownHostWithoutDefaultIsMisdirected(t *testing.T) {
	a := namedBackend(t, "a", nil)
	config := Config{Locations: []LocationConfig{{Hosts: []string{"bingo.example.com"}, Path: "/", ProxyPass: a.URL}}}
	config.applyDefaults()
	m := newMetrics()
	p, err := newProxy(config, newWAFHolder(nil), m)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if w := get(t, p, "evil.test", "/"); w.Code != http.StatusMisdirectedRequest {
		t.Fatalf("unknown host: %d, want 421", w.Code)
	}
	if w := get(t, p, "bingo.example.com", "/"); w.Code != http.StatusOK {
		t.Fatalf("known host: %d", w.Code)
	}
	body := scrape(t, m)
	for _, want := range []string{
		`lugh_requests_total{location="(no site)",code="421"} 1`,
		`lugh_requests_total{location="bingo.example.com/",code="200"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestHostValidation(t *testing.T) {
	bad := map[string][]LocationConfig{
		"same path, same host": {
			{Hosts: []string{"a.example.com"}, Path: "/", ProxyPass: "http://x"},
			{Hosts: []string{"A.example.com"}, Path: "/", ProxyPass: "http://y"},
		},
		"bad host":       {{Hosts: []string{"a b.example.com"}, Path: "/", ProxyPass: "http://x"}},
		"bad wildcard":   {{Hosts: []string{"*example.com"}, Path: "/", ProxyPass: "http://x"}},
		"duplicate name": {{Name: "x", Path: "/a", ProxyPass: "http://x"}, {Name: "x", Path: "/b", ProxyPass: "http://x"}},
	}
	for name, locs := range bad {
		c := Config{Locations: locs}
		c.applyDefaults()
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	good := Config{Locations: []LocationConfig{
		{Hosts: []string{"a.example.com"}, Path: "/", ProxyPass: "http://x"},
		{Hosts: []string{"b.example.com", "*.example.org", "localhost", "127.0.0.1"}, Path: "/", ProxyPass: "http://y"},
		{Path: "/", ProxyPass: "http://z"},
	}}
	good.applyDefaults()
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	if n := good.Locations[1].Name; n != "b.example.com,*.example.org,localhost,127.0.0.1/" {
		t.Errorf("default name %q", n)
	}
}

// --- Access log ---

func TestAccessLog(t *testing.T) {
	logs := captureLogs(t)
	backend := echoBackend(t)
	h := newTestHandler(t, Config{
		Server:    ServerConfig{AccessLog: true},
		Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}},
	}, nil)
	get(t, h, "bingo.test", "/api/v2/rooms?token=secret")

	line := logs.String()
	for _, want := range []string{"msg=request", "method=GET", "host=bingo.test", "path=/api/v2/rooms", "status=200", "location=/", "bytes="} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %q in %s", want, line)
		}
	}
	if strings.Contains(line, "secret") {
		t.Errorf("query string logged: %s", line)
	}
}

// --- WAF tuning and logs ---

var (
	wafCacheMu sync.Mutex
	wafCache   = map[string]*wafHolder{}
)

// crsWAF compiles the Core Rule Set once per settings for the whole test run.
func crsWAF(t *testing.T, s WAFSettings) *wafHolder {
	t.Helper()
	if testing.Short() {
		t.Skip("compiles the Core Rule Set")
	}
	s.Enabled = true
	config := Config{WAF: s}
	config.applyDefaults()
	key := fmt.Sprint(config.WAF)
	wafCacheMu.Lock()
	defer wafCacheMu.Unlock()
	if h := wafCache[key]; h != nil {
		return h
	}
	waf, err := initializeWAF(config.WAF, defaultMaxBodyBytes)
	if err != nil {
		t.Fatal(err)
	}
	h := newWAFHolder(waf)
	wafCache[key] = h
	return h
}

func wafProxy(t *testing.T, waf *wafHolder, locs ...LocationConfig) *proxy {
	t.Helper()
	backend := echoBackend(t)
	for i := range locs {
		locs[i].ProxyPass = backend.URL
	}
	config := Config{Locations: locs}
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	p, err := newProxy(config, waf, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	return p
}

const sqli = "?id=1%27%20OR%201%3D1--"

func TestWAFLogsMatchedRules(t *testing.T) {
	for _, tc := range []struct{ mode, want string }{
		{"block", "WAF blocked request"},
		{"detect", "WAF would block request (detect mode)"},
	} {
		logs := captureLogs(t)
		p := wafProxy(t, crsWAF(t, WAFSettings{Mode: tc.mode}), LocationConfig{Path: "/"})
		get(t, p, "bingo.test", "/rooms"+sqli)
		out := logs.String()
		if !strings.Contains(out, tc.want) || !strings.Contains(out, "942100") || !strings.Contains(out, "SQL Injection") {
			t.Errorf("%s mode: log lacks the matched rules:\n%s", tc.mode, out)
		}
	}

	// An ordinary request logs nothing.
	logs := captureLogs(t)
	p := wafProxy(t, crsWAF(t, WAFSettings{}), LocationConfig{Path: "/"})
	if w := get(t, p, "bingo.test", "/api/v2/rooms/K7Q2M/me"); w.Code != http.StatusOK {
		t.Fatalf("ordinary request: %d", w.Code)
	}
	if out := logs.String(); strings.Contains(out, "WAF") {
		t.Errorf("ordinary request logged: %s", out)
	}
}

func TestWAFExcludeRulesGlobally(t *testing.T) {
	p := wafProxy(t, crsWAF(t, WAFSettings{ExcludeRules: []ruleRange{{942000, 942999}}}), LocationConfig{Path: "/"})
	if w := get(t, p, "bingo.test", "/rooms"+sqli); w.Code != http.StatusOK {
		t.Fatalf("SQL injection rules excluded, still %d", w.Code)
	}
	if w := get(t, p, "bingo.test", "/rooms?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"); w.Code != http.StatusForbidden {
		t.Fatalf("other rules still apply: %d, want 403", w.Code)
	}
}

func TestWAFExcludeRulesPerLocation(t *testing.T) {
	if _, ok := any(mustTx(t)).(ruleRemover); !ok {
		t.Fatal("Coraza's transaction no longer has RemoveRuleByID: per-location exclusions don't work")
	}
	p := wafProxy(t, crsWAF(t, WAFSettings{}),
		LocationConfig{Path: "/search", WAF: LocationWAF{ExcludeRules: []ruleRange{{942000, 942999}, {949110, 949110}}}},
		LocationConfig{Path: "/"},
	)
	if w := get(t, p, "bingo.test", "/search"+sqli); w.Code != http.StatusOK {
		t.Errorf("excluded location: %d, want 200", w.Code)
	}
	if w := get(t, p, "bingo.test", "/rooms"+sqli); w.Code != http.StatusForbidden {
		t.Errorf("other location: %d, want 403", w.Code)
	}
}

// Custom rules are read from waf.custom_rules_path on disk. They used to be Included, which opened
// the path in the WAF's embedded rule-set filesystem and failed, so any rules file stopped lugh
// starting. Both kinds of custom rule are checked: one that blocks, and one that takes a target
// away from the Core Rule Set (the load balancer's cookies, which are random and sometimes look
// like a command).
func TestWAFLoadsCustomRulesFromDisk(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the Core Rule Set")
	}
	dir := t.TempDir()
	rules := `SecRule REQUEST_HEADERS:User-Agent "@contains evilbot" "id:10000,phase:1,deny,status:403,log,msg:'evilbot'"
SecRuleUpdateTargetByTag "OWASP_CRS" "!REQUEST_COOKIES:AWSALB"
`
	if err := os.WriteFile(filepath.Join(dir, "custom.conf"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	settings := WAFSettings{Enabled: true, CustomRulesPath: dir}
	config := Config{WAF: settings}
	config.applyDefaults() // block mode, paranoia 1, threshold 5, as a config file gets
	waf, err := initializeWAF(config.WAF, defaultMaxBodyBytes)
	if err != nil {
		t.Fatalf("a rules file on disk: %v", err)
	}
	p := wafProxy(t, newWAFHolder(waf), LocationConfig{Path: "/"})

	send := func(ua, cookie string) int {
		r := httptest.NewRequest(http.MethodGet, "http://bingo.test/api/v2/rooms/K7Q2M/me", nil)
		r.Header.Set("User-Agent", ua)
		r.Header.Set("Accept", "*/*")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code
	}
	if code := send("evilbot/1.0", ""); code != http.StatusForbidden {
		t.Errorf("the custom deny rule: %d, want 403", code)
	}
	// A real AWSALB value, random base64, that rule 932250 reads as a shell command: one of 2,000
	// random values tried, 2026-12-02, blocked exactly like this.
	attack := "Wfo+tZJ5HbCO3PBvbUoVr3fiLTbwjWMVjGRRekuinblInPLMO/qgJueoAKCKSswphxcoKLaVBgyS/q7/QFZwXuDjXUfFscjDSGkhQODHznCxxN5je0zbtoWNsF/fD"
	if code := send("Mozilla/5.0", "other="+attack); code != http.StatusForbidden {
		t.Errorf("an attack in an ordinary cookie: %d, want 403", code)
	}
	if code := send("Mozilla/5.0", "AWSALB="+attack); code != http.StatusOK {
		t.Errorf("the same value in the excluded AWSALB cookie: %d, want 200", code)
	}
}

func TestWAFInspectBodyPerLocation(t *testing.T) {
	off := false
	p := wafProxy(t, crsWAF(t, WAFSettings{}),
		LocationConfig{Path: "/api", WAF: LocationWAF{InspectBody: &off}},
		LocationConfig{Path: "/"},
	)
	// A book theme as the host application sends it: a picture as a data URL, which the rule set
	// reads as command injection, XSS and a PHP data: attack.
	body := `{"looks":[{"background":"data:image/jpeg;base64,/9j/4AAQSkZJRgABAQEAYABgAAD/2wBD"}]}`
	post := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPut, "http://bingo.test"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "*/*")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w
	}
	if w := post("/api/v2/rooms/K7Q2M/looks"); w.Code != http.StatusOK || w.Body.String() != body {
		t.Errorf("body not inspected: %d %q, want 200 and the body passed on whole", w.Code, w.Body.String())
	}
	if w := post("/rooms/looks"); w.Code != http.StatusForbidden {
		t.Errorf("body inspected: %d, want 403", w.Code)
	}
	// The URL is still checked where the body isn't.
	if w := get(t, p, "bingo.test", "/api/rooms"+sqli); w.Code != http.StatusForbidden {
		t.Errorf("URL on a location without body inspection: %d, want 403", w.Code)
	}
}

// An event stream must not hold its WAF transaction (and everything its rules cached) open for as
// long as it lasts: the transaction is finished, and its matches logged, before the response is.
func TestWAFReleasesTransactionBeforeResponse(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	started := make(chan struct{}, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		started <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(backend.Close)

	config := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}
	config.applyDefaults()
	p, err := newProxy(config, crsWAF(t, WAFSettings{}), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.close)
	front := httptest.NewServer(p)
	t.Cleanup(front.Close)

	logs := captureLogs(t)
	// A numeric Host (the test server's 127.0.0.1) scores below the blocking threshold, so
	// finishing the transaction logs rule 920350.
	req, _ := http.NewRequest(http.MethodGet, front.URL+"/events", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-started

	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(logs.String(), "920350") {
		if time.Now().After(deadline) {
			t.Fatalf("stream still open and its WAF transaction not finished; logs:\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func mustTx(t *testing.T) any {
	t.Helper()
	return crsWAF(t, WAFSettings{}).Load().NewTransaction()
}

func TestWAFAnomalyThreshold(t *testing.T) {
	p := wafProxy(t, crsWAF(t, WAFSettings{AnomalyThreshold: 1000}), LocationConfig{Path: "/"})
	if w := get(t, p, "bingo.test", "/rooms"+sqli); w.Code != http.StatusOK {
		t.Fatalf("threshold 1000: %d, want 200", w.Code)
	}
}

func TestWAFParanoiaLevelsLoad(t *testing.T) {
	for level := 1; level <= 4; level++ {
		p := wafProxy(t, crsWAF(t, WAFSettings{ParanoiaLevel: level}), LocationConfig{Path: "/"})
		if w := get(t, p, "bingo.test", "/rooms"+sqli); w.Code != http.StatusForbidden {
			t.Errorf("paranoia %d: %d, want 403", level, w.Code)
		}
	}
}

func TestRuleRangeYAML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lugh.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`
locations:
  - path: /
    proxy_pass: http://127.0.0.1:1
    waf:
      exclude_rules: [920350, "942100-942199"]
waf:
  enabled: true
  exclude_rules: [ 931130 ]
  paranoia_level: 2
`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Locations[0].WAF.ExcludeRules; !slices.Equal(got, []ruleRange{{920350, 920350}, {942100, 942199}}) {
		t.Errorf("location exclusions %v", got)
	}
	if got := c.WAF.ExcludeRules; !slices.Equal(got, []ruleRange{{931130, 931130}}) || c.WAF.ParanoiaLevel != 2 || c.WAF.AnomalyThreshold != 5 {
		t.Errorf("waf %+v", c.WAF)
	}

	for _, bad := range []string{`[abc]`, `["10-5"]`, `[0]`, `[{a: 1}]`} {
		write("locations: [{path: /, proxy_pass: 'http://x'}]\nwaf: {exclude_rules: " + bad + "}\n")
		if _, err := loadConfig(path); err == nil {
			t.Errorf("exclude_rules %s accepted", bad)
		}
	}
	write("locations: [{path: /, proxy_pass: 'http://x'}]\nwaf: {paranoia_level: 5}\n")
	if _, err := loadConfig(path); err == nil {
		t.Error("paranoia_level 5 accepted")
	}
}

// --- ACME ---

// cacheACMECert puts a certificate for name in an autocert cache, as autocert would after getting
// it from the CA, so tests never need to reach one.
func cacheACMECert(t *testing.T, ca *testCA, dir, name string) {
	t.Helper()
	issued := ca.issue(t, t.TempDir(), 7, name)
	keyPEM, _ := os.ReadFile(issued.KeyFile)
	certPEM, _ := os.ReadFile(issued.CertFile)
	block, _ := pem.Decode(keyPEM)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	data := append(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecKey}), certPEM...)
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func acmeConfig(t *testing.T, ca *testCA, static ...CertificateConfig) (Config, string) {
	t.Helper()
	cache := t.TempDir()
	cacheACMECert(t, ca, cache, "auto.example.com")
	backend := echoBackend(t)
	config := Config{
		Server: ServerConfig{Listen: "127.0.0.1:0", TLS: &TLSConfig{
			Certificates: static,
			// Renewals of the short-lived test certificate fail fast against a closed port.
			ACME: &ACMEConfig{CacheDir: cache, DirectoryURL: "https://127.0.0.1:1/directory"},
		}},
		Locations: []LocationConfig{
			{Hosts: []string{"auto.example.com", "*.example.com"}, Path: "/", ProxyPass: backend.URL},
			{Path: "/", ProxyPass: backend.URL},
		},
	}
	resetACMEIssuer(t)
	return config, cache
}

func resetACMEIssuer(t *testing.T) {
	acmeIssuers.Lock()
	acmeIssuers.current = nil
	acmeIssuers.Unlock()
	t.Cleanup(func() {
		acmeIssuers.Lock()
		acmeIssuers.current = nil
		acmeIssuers.Unlock()
	})
}

func handshake(t *testing.T, addr, name string, ca *testCA) (*x509.Certificate, error) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: name, RootCAs: ca.pool})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

func TestACMEServesCachedCertificate(t *testing.T) {
	ca := newTestCA(t)
	static := ca.issue(t, t.TempDir(), 3, "static.example.com")
	config, _ := acmeConfig(t, ca, static)
	var active atomic.Pointer[runtime]
	addr := startTLS(t, config, &active)

	if got := active.Load().certs.acme.m.HostPolicy(context.Background(), "auto.example.com"); got != nil {
		t.Fatalf("domains not taken from hosts: %v", got)
	}

	leaf, err := handshake(t, addr, "auto.example.com", ca)
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "auto.example.com" {
		t.Errorf("auto.example.com got %s", leaf.Subject.CommonName)
	}
	// A configured certificate wins for its own names.
	if leaf, err := handshake(t, addr, "static.example.com", ca); err != nil || leaf.Subject.CommonName != "static.example.com" {
		t.Errorf("static.example.com: %v %v", leaf, err)
	}
	// A name ACME may not issue for gets the configured certificate, not a request to the CA.
	if leaf, err := handshake(t, addr, "evil.test", ca); err == nil {
		t.Errorf("evil.test verified with %s", leaf.Subject.CommonName)
	}

	if _, ok := active.Load().certs.expiries()["auto.example.com"]; !ok {
		t.Errorf("no expiry recorded for the ACME certificate: %v", active.Load().certs.expiries())
	}
}

func TestACMEOnlyRefusesUnknownNames(t *testing.T) {
	ca := newTestCA(t)
	config, _ := acmeConfig(t, ca)
	var active atomic.Pointer[runtime]
	addr := startTLS(t, config, &active)
	if _, err := handshake(t, addr, "auto.example.com", ca); err != nil {
		t.Fatal(err)
	}
	if _, err := handshake(t, addr, "other.test", ca); err == nil {
		t.Fatal("handshake for a name not in domains succeeded")
	}
}

func TestACMEIssuerKeptAcrossReloads(t *testing.T) {
	ca := newTestCA(t)
	config, _ := acmeConfig(t, ca)
	config.applyDefaults()
	first, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer first.close()
	second, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer second.close()
	if first.certs.acme != second.certs.acme {
		t.Fatal("a reload with the same ACME settings built a new issuer (its renewal timers would run twice)")
	}

	config.Server.TLS.ACME.Email = "ops@example.com"
	third, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer third.close()
	if third.certs.acme == first.certs.acme {
		t.Fatal("changed settings kept the old issuer")
	}
}

func TestACMEHTTPChallengeHandler(t *testing.T) {
	ca := newTestCA(t)
	config, _ := acmeConfig(t, ca)
	config.Server.TLS.RedirectHTTP = true
	config.Server.TLS.Listen = "127.0.0.1:0"
	config.applyDefaults()
	rt, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()

	w := get(t, rt.plain, "auto.example.com", acmeChallengePrefix+"unknown-token")
	if w.Code != http.StatusNotFound && w.Code != http.StatusForbidden {
		t.Errorf("unknown challenge token: %d", w.Code)
	}
	w = get(t, rt.plain, "auto.example.com", "/play")
	if w.Code != http.StatusMovedPermanently {
		t.Errorf("ordinary request on plain HTTP: %d, want the redirect", w.Code)
	}
}

func TestACMEValidation(t *testing.T) {
	cache := t.TempDir()
	for name, tls := range map[string]*TLSConfig{
		"no domains anywhere": {Listen: ":443", ACME: &ACMEConfig{CacheDir: cache}},
		"wildcard":            {Listen: ":443", ACME: &ACMEConfig{CacheDir: cache, Domains: []string{"*.example.com"}}},
		"ip":                  {Listen: ":443", ACME: &ACMEConfig{CacheDir: cache, Domains: []string{"192.0.2.1"}}},
		"http directory":      {Listen: ":443", ACME: &ACMEConfig{CacheDir: cache, Domains: []string{"a.example.com"}, DirectoryURL: "http://ca.test/dir"}},
	} {
		c := Config{Server: ServerConfig{Listen: ":80", TLS: tls}, Locations: []LocationConfig{{Path: "/", ProxyPass: "http://x"}}}
		c.applyDefaults()
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	c := Config{
		Server:    ServerConfig{Listen: ":80", TLS: &TLSConfig{Listen: ":443", ACME: &ACMEConfig{}}},
		Locations: []LocationConfig{{Hosts: []string{"a.example.com", "*.example.com", "B.example.com"}, Path: "/", ProxyPass: "http://x"}},
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if got := c.Server.TLS.ACME.Domains; !slices.Equal(got, []string{"a.example.com", "b.example.com"}) {
		t.Errorf("domains from hosts: %v", got)
	}
	if c.Server.TLS.ACME.CacheDir != defaultACMECacheDir {
		t.Errorf("cache dir %q", c.Server.TLS.ACME.CacheDir)
	}
	if !slices.Contains(newTLSConfig(c.Server.TLS, nil).NextProtos, acme.ALPNProto) {
		t.Error("TLS-ALPN-01 not offered")
	}
}

func TestACMECacheDirMustBeWritable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anywhere")
	}
	resetACMEIssuer(t)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if _, err := acmeIssuerFor(&ACMEConfig{CacheDir: dir, Domains: []string{"a.example.com"}}); err == nil {
		t.Fatal("read-only cache dir accepted")
	}
}

// The example configuration stays loadable as the settings change.
func TestExampleConfigLoads(t *testing.T) {
	c, err := loadConfig("examples/config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Server.TLS.ACME.Domains; !slices.Equal(got, []string{"example.com", "www.example.com"}) {
		t.Errorf("ACME domains from hosts: %v", got)
	}
	if c.WAF.Mode != "block" {
		t.Errorf("waf mode %q", c.WAF.Mode)
	}
}

// An API's writes get through the WAF by default: the rule set's own policy (GET, HEAD, POST and
// OPTIONS) would block every PUT, which is what broke a host application's pushes in production.
func TestWAFAllowsAPIMethodsByDefault(t *testing.T) {
	p := wafProxy(t, crsWAF(t, WAFSettings{}), LocationConfig{Path: "/"})
	send := func(method string) int {
		r := httptest.NewRequest(method, "http://bingo.test/api/v2/rooms/ABCDE/state", strings.NewReader(`{"round":1,"called":["Song"]}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("User-Agent", "MusicBingo/1.0")
		r.Header.Set("Accept", "application/json")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		return w.Code
	}
	for _, method := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		if code := send(method); code != http.StatusOK {
			t.Errorf("%s: %d, want 200", method, code)
		}
	}
	if code := send("PROPFIND"); code != http.StatusForbidden {
		t.Errorf("PROPFIND: %d, want 403", code)
	}
}

func TestWAFAllowedMethodsSetting(t *testing.T) {
	p := wafProxy(t, crsWAF(t, WAFSettings{AllowedMethods: []string{"GET", "HEAD", "POST"}}), LocationConfig{Path: "/"})
	r := httptest.NewRequest(http.MethodPut, "http://bingo.test/x", strings.NewReader(`{}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("User-Agent", "MusicBingo/1.0")
	r.Header.Set("Accept", "*/*")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("PUT with only GET, HEAD and POST allowed: %d, want 403", w.Code)
	}

	for _, bad := range [][]string{{"put"}, {"PU T"}, {"GET'"}, {""}} {
		c := Config{WAF: WAFSettings{Enabled: true, AllowedMethods: bad}, Locations: []LocationConfig{{Path: "/", ProxyPass: "http://x"}}}
		c.applyDefaults()
		if err := c.validate(); err == nil {
			t.Errorf("allowed_methods %q accepted", bad)
		}
	}
	c := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: "http://x"}}}
	c.applyDefaults()
	if !slices.Equal(c.WAF.AllowedMethods, defaultAllowedMethods) {
		t.Errorf("default allowed methods %v", c.WAF.AllowedMethods)
	}
}
