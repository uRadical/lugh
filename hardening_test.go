package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// Requests closer together than one token's worth of time must still refill the bucket: before
// fractional tokens, 1 ms apart at 200/s each refilled nothing and the bucket stayed empty.
func TestRateLimiterRefillsUnderSteadyLoad(t *testing.T) {
	clock := time.Unix(0, 0)
	l := newRateLimiterAt(200, 10, func() time.Time { return clock })

	for i := 0; i < 10; i++ {
		if !l.Allow() {
			t.Fatalf("burst request %d refused", i+1)
		}
	}
	allowed := 0
	for i := 0; i < 1000; i++ { // one second of requests every 1 ms
		clock = clock.Add(time.Millisecond)
		if l.Allow() {
			allowed++
		}
	}
	if allowed < 199 || allowed > 201 {
		t.Fatalf("allowed %d of 1000 requests over 1 s at 200/s, want about 200", allowed)
	}
}

func TestRateLimiterWait(t *testing.T) {
	clock := time.Unix(0, 0)
	l := newRateLimiterAt(2, 1, func() time.Time { return clock })
	l.Allow()
	ok, wait := l.take()
	if ok || wait != 500*time.Millisecond {
		t.Fatalf("take = %v, %v; want refused, 500ms", ok, wait)
	}
}

func TestKeyedLimiter(t *testing.T) {
	clock := time.Unix(0, 0)
	k := newKeyedLimiter(1, 2, func() time.Time { return clock })

	for i := 0; i < 2; i++ {
		if ok, _ := k.take("a"); !ok {
			t.Fatalf("a request %d refused", i+1)
		}
	}
	if ok, _ := k.take("a"); ok {
		t.Fatal("a's third request allowed")
	}
	if ok, _ := k.take("b"); !ok {
		t.Fatal("b refused because of a")
	}

	// Once refilled, buckets are swept away.
	clock = clock.Add(limiterSweepEvery)
	k.take("c")
	if n := k.len(); n != 1 {
		t.Fatalf("%d buckets after sweep, want 1 (c)", n)
	}
}

func TestRouterLongestPrefixOnSegmentBoundary(t *testing.T) {
	config := Config{Locations: []LocationConfig{
		{Path: "/api", ProxyPass: "http://a"},
		{Path: "/api/v2", ProxyPass: "http://b"},
		{Path: "/app/", ProxyPass: "http://c"},
		{Path: "/", ProxyPass: "http://d"},
	}}
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	p, err := newProxy(config, newWAFHolder(nil), nil)
	if err != nil {
		t.Fatal(err)
	}

	tests := map[string]string{
		"/api":         "/api",
		"/api/":        "/api",
		"/api/v1/x":    "/api",
		"/api/v2":      "/api/v2",
		"/api/v2/x":    "/api/v2",
		"/api/v2x":     "/api",
		"/apix":        "/",
		"/app":         "/app/",
		"/app/x":       "/app/",
		"/":            "/",
		"/anything":    "/",
		"/api/v2/../x": "/api/v2", // routing is on the path as sent; the backend cleans it
	}
	for path, want := range tests {
		r := httptest.NewRequest(http.MethodGet, "http://lugh"+path, nil)
		if got := p.router.match(r).path; got != want {
			t.Errorf("%s routed to %s, want %s", path, got, want)
		}
	}
}

func TestViteAssetFromAppGoesToApp(t *testing.T) {
	config := Config{Locations: []LocationConfig{
		{Path: "/app", ProxyPass: "http://app"},
		{Path: "/", ProxyPass: "http://site"},
	}}
	config.applyDefaults()
	p, err := newProxy(config, newWAFHolder(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/src/main.js", nil)
	r.Header.Set("Referer", "https://example.com/app/")
	if got := p.router.match(r).path; got != "/app" {
		t.Fatalf("routed to %s, want /app", got)
	}
	r.Header.Set("Referer", "https://example.com/")
	if got := p.router.match(r).path; got != "/" {
		t.Fatalf("without an /app referer routed to %s, want /", got)
	}
}

func TestLoadConfigRejectsMistakes(t *testing.T) {
	tests := map[string]string{
		"unknown key": `
server: {listen: ":80", trusted_proxy: ["10.0.0.0/8"]}
locations: [{path: /, proxy_pass: "http://a"}]`,
		"bad proxy_pass": `
locations: [{path: /, proxy_pass: "a:3000"}]`,
		"relative path": `
locations: [{path: api, proxy_pass: "http://a"}]`,
		"duplicate path": `
locations: [{path: /api, proxy_pass: "http://a"}, {path: /api/, proxy_pass: "http://b"}]`,
		"bad trusted proxy": `
server: {trusted_proxies: ["nope"]}
locations: [{path: /, proxy_pass: "http://a"}]`,
		"bad waf mode": `
locations: [{path: /, proxy_pass: "http://a"}]
waf: {mode: enforce}`,
		"no locations": `
server: {listen: ":80"}`,
		"empty": ``,
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err == nil {
				t.Fatal("loaded without error")
			}
		})
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := `
locations:
  - path: /
    proxy_pass: "http://a"
    rate_limit:
      requests_per_second: 50
      per_ip: {requests_per_second: 5, burst: 10}
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if *c.Server.AdminListen != defaultAdminListen || c.Server.MaxBodyBytes != defaultMaxBodyBytes ||
		c.WAF.Mode != "block" || c.Locations[0].RateLimit.PerIP.Burst != 10 {
		t.Fatalf("defaults not applied: %+v", c)
	}
}

func echoBackend(t *testing.T) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

func TestBodyLimit(t *testing.T) {
	backend := echoBackend(t)
	config := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL, MaxBodyBytes: 10}}}
	h := newTestHandler(t, config, nil)

	send := func(body io.Reader, length int64) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", body)
		r.ContentLength = length
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := send(strings.NewReader("0123456789"), 10); w.Code != http.StatusOK || w.Body.String() != "0123456789" {
		t.Errorf("body at the limit: %d %q", w.Code, w.Body.String())
	}
	if w := send(strings.NewReader("0123456789x"), 11); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("declared length over the limit: %d", w.Code)
	}
	// Chunked (no declared length): caught while reading.
	if w := send(strings.NewReader("0123456789x"), -1); w.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("chunked body over the limit: %d", w.Code)
	}
}

func TestPerIPRateLimit(t *testing.T) {
	backend := echoBackend(t)
	config := Config{
		Server: ServerConfig{TrustedProxies: []string{"10.0.0.0/8"}},
		Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL,
			RateLimit: RateLimitConfig{PerIP: &BucketConfig{RequestsPerSecond: 1, Burst: 2}}}},
	}
	h := newTestHandler(t, config, nil)

	get := func(client string) int {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = "10.0.1.20:40000" // the load balancer
		r.Header.Set("X-Forwarded-For", client)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") == "" {
			t.Error("429 without Retry-After")
		}
		return w.Code
	}
	for i := 0; i < 2; i++ {
		if code := get("198.51.100.4"); code != http.StatusOK {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	if code := get("198.51.100.4"); code != http.StatusTooManyRequests {
		t.Fatalf("third request from one client: %d, want 429", code)
	}
	if code := get("198.51.100.5"); code != http.StatusOK {
		t.Fatalf("another client behind the same balancer: %d, want 200", code)
	}
}

// A chunked body (no Content-Length) used to skip the WAF entirely.
func TestWAFInspectsChunkedBodies(t *testing.T) {
	backend := echoBackend(t)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRequestBodyAccess().WithDirectives(`
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/x-www-form-urlencoded" "id:1999,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED"
SecRule ARGS_POST:q "@contains evil" "id:2000,phase:2,deny,status:403"
`))
	if err != nil {
		t.Fatal(err)
	}
	config := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}
	h := newTestHandler(t, config, waf)

	post := func(body string, length int64) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.ContentLength = length
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	for _, length := range []int64{-1, 6} {
		if w := post("q=evil", length); w.Code != http.StatusForbidden {
			t.Errorf("content-length %d: %d, want 403", length, w.Code)
		}
	}

	// A clean body still reaches the backend whole, after the WAF has buffered it.
	if w := post("q=all+good", -1); w.Code != http.StatusOK || w.Body.String() != "q=all+good" {
		t.Fatalf("clean body: %d %q", w.Code, w.Body.String())
	}
}

// Phase 2 rules apply to requests without a body too.
func TestWAFRunsPhaseTwoWithoutBody(t *testing.T) {
	backend := echoBackend(t)
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:2001,phase:2,deny,status:403"
`))
	if err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}, waf)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/?q=attack", nil))
	if w.Code != http.StatusForbidden {
		t.Fatalf("GET with a phase 2 match: %d, want 403", w.Code)
	}
}

// The full rule set loads in both modes, and detect mode doesn't block what block mode does.
func TestWAFModes(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the Core Rule Set")
	}
	backend := echoBackend(t)
	attack := "/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"

	for mode, want := range map[string]int{"detect": http.StatusOK, "block": http.StatusForbidden} {
		waf, err := initializeWAF(WAFSettings{Enabled: true, Mode: mode}, defaultMaxBodyBytes)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		h := newTestHandler(t, Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}, waf)

		r := httptest.NewRequest(http.MethodGet, attack, nil)
		r.Header.Set("User-Agent", "test")
		r.Header.Set("Accept", "*/*")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s mode: %d, want %d", mode, w.Code, want)
		}

		// An ordinary request passes in both.
		r = httptest.NewRequest(http.MethodGet, "/api/v2/rooms/K7Q2M/card?round=1", nil)
		r.Header.Set("User-Agent", "Mozilla/5.0")
		r.Header.Set("Accept", "application/json")
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("%s mode, ordinary request: %d", mode, w.Code)
		}
	}
}

func TestTrailingSlashAdded(t *testing.T) {
	var got string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.URL.Path }))
	defer backend.Close()
	h := newTestHandler(t, Config{Locations: []LocationConfig{{Path: "/app", ProxyPass: backend.URL}}}, nil)

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/app", nil))
	if got != "/app/" {
		t.Fatalf("backend saw %q, want /app/", got)
	}
}

func TestBadGatewayWhenBackendDown(t *testing.T) {
	backend := httptest.NewServer(http.NotFoundHandler())
	url := backend.URL
	backend.Close()
	h := newTestHandler(t, Config{Locations: []LocationConfig{{Path: "/", ProxyPass: url}}}, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("%d, want 502", w.Code)
	}
}

// Many concurrent requests through one proxy, to give the race detector something to look at.
func TestConcurrentRequests(t *testing.T) {
	backend := echoBackend(t)
	config := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL,
		RateLimit: RateLimitConfig{RequestsPerSecond: 1e6, PerIP: &BucketConfig{RequestsPerSecond: 1e6}}}}}
	server := httptest.NewServer(newTestHandler(t, config, nil))
	defer server.Close()

	errs := make(chan error, 200)
	for i := 0; i < 200; i++ {
		go func() {
			resp, err := http.Post(server.URL+"/", "text/plain", strings.NewReader("hello"))
			if err == nil {
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					err = io.ErrUnexpectedEOF
				}
			}
			errs <- err
		}()
	}
	for i := 0; i < 200; i++ {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// Server-sent events reach the client as they're written, not when the stream ends.
func TestEventStreamFlushes(t *testing.T) {
	release := make(chan struct{})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
	}))
	defer backend.Close()
	defer close(release)

	server := httptest.NewServer(newTestHandler(t, Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}, nil))
	defer server.Close()

	resp, err := http.Get(server.URL + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	got := make(chan string, 1)
	go func() {
		buf := make([]byte, 64)
		n, _ := resp.Body.Read(buf)
		got <- string(buf[:n])
	}()
	select {
	case s := <-got:
		if !strings.Contains(s, "data: first") {
			t.Fatalf("got %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("first event not delivered while the stream is open")
	}
}

// The body deadline covers sending the body, not waiting for the answer: a backend that takes
// longer than body_read_timeout to reply, after the body has arrived, must not be cut off.
func TestBodyDeadlineLiftedAfterBody(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		time.Sleep(400 * time.Millisecond)
		io.WriteString(w, "done")
	}))
	defer backend.Close()

	config := Config{
		Server:    ServerConfig{BodyReadTimeout: 100 * time.Millisecond},
		Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}},
	}
	server := httptest.NewServer(newTestHandler(t, config, nil))
	defer server.Close()

	resp, err := http.Post(server.URL+"/", "text/plain", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "done" {
		t.Fatalf("%d %q", resp.StatusCode, body)
	}
}

// A client that stops sending its body part-way is cut off at the deadline.
func TestSlowBodyCutOff(t *testing.T) {
	backend := echoBackend(t)
	config := Config{
		Server:    ServerConfig{BodyReadTimeout: 200 * time.Millisecond},
		Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}},
	}
	server := httptest.NewServer(newTestHandler(t, config, nil))
	defer server.Close()

	pr, pw := io.Pipe()
	defer pw.Close()
	go pw.Write([]byte("partial")) // then nothing more

	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, server.URL+"/", pr)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestTimeout {
		t.Fatalf("stalled body: %d, want 408", resp.StatusCode)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("took %v to give up on a stalled body", elapsed)
	}
}
