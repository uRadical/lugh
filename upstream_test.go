package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// namedBackend answers with its name; /healthz answers with whatever status health holds.
func namedBackend(t *testing.T, name string, health *atomic.Int32) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			code := http.StatusOK
			if health != nil {
				code = int(health.Load())
			}
			w.WriteHeader(code)
			return
		}
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, name+" "+r.URL.Path)
	}))
	t.Cleanup(s.Close)
	return s
}

func newPoolProxy(t *testing.T, loc LocationConfig) (*proxy, context.CancelFunc) {
	t.Helper()
	config := Config{Locations: []LocationConfig{loc}}
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	p, err := newProxy(config, newWAFHolder(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.startHealthChecks(ctx)
	t.Cleanup(func() { cancel(); p.close() })
	return p, cancel
}

func hits(t *testing.T, h http.Handler, method string, n int) map[string]int {
	t.Helper()
	counts := make(map[string]int)
	for i := 0; i < n; i++ {
		var body io.Reader
		if method == http.MethodPost {
			body = strings.NewReader("payload")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "/api/x", body))
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: %d %s", i, w.Code, w.Body.String())
		}
		counts[strings.Fields(w.Body.String())[0]]++
	}
	return counts
}

func TestRoundRobin(t *testing.T) {
	a, b := namedBackend(t, "a", nil), namedBackend(t, "b", nil)
	p, _ := newPoolProxy(t, LocationConfig{Path: "/api", Backends: []string{a.URL, b.URL}})

	if got := hits(t, p, http.MethodGet, 10); got["a"] != 5 || got["b"] != 5 {
		t.Fatalf("spread %v, want 5 each", got)
	}
}

// A backend that refuses connections costs nothing: the request goes to another, whatever its
// method, because nothing reached the first.
func TestRetryOnConnectionFailure(t *testing.T) {
	a := namedBackend(t, "a", nil)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	p, _ := newPoolProxy(t, LocationConfig{Path: "/api", Backends: []string{a.URL, deadURL}})

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		if got := hits(t, p, method, 6); got["a"] != 6 {
			t.Fatalf("%s spread %v, want all on a", method, got)
		}
	}
}

func TestHealthCheckTakesBackendOutAndBack(t *testing.T) {
	var bHealth atomic.Int32
	bHealth.Store(http.StatusOK)
	a, b := namedBackend(t, "a", nil), namedBackend(t, "b", &bHealth)
	p, _ := newPoolProxy(t, LocationConfig{
		Path:     "/api",
		Backends: []string{a.URL, b.URL},
		HealthCheck: &HealthCheckConfig{
			Path: "/healthz", Interval: 20 * time.Millisecond, Timeout: time.Second,
			HealthyAfter: 2, UnhealthyAfter: 2,
		},
	})
	pool := p.router.all[0].pool

	waitFor := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(3 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	bHealth.Store(http.StatusServiceUnavailable)
	waitFor("b marked down", func() bool { return !pool.backends[1].healthy.Load() })
	if got := hits(t, p, http.MethodGet, 6); got["b"] != 0 {
		t.Fatalf("down backend still used: %v", got)
	}

	bHealth.Store(http.StatusOK)
	waitFor("b back up", func() bool { return pool.backends[1].healthy.Load() })
	if got := hits(t, p, http.MethodGet, 6); got["b"] == 0 {
		t.Fatalf("recovered backend not used: %v", got)
	}
}

// When every backend is marked down, requests still go out: the checks might be what's wrong.
func TestPoolFailsOpen(t *testing.T) {
	a, b := namedBackend(t, "a", nil), namedBackend(t, "b", nil)
	p, _ := newPoolProxy(t, LocationConfig{Path: "/api", Backends: []string{a.URL, b.URL}})
	for _, be := range p.router.all[0].pool.backends {
		be.healthy.Store(false)
	}
	if got := hits(t, p, http.MethodGet, 4); got["a"]+got["b"] != 4 {
		t.Fatalf("spread %v", got)
	}
}

func TestBackendsShareThePath(t *testing.T) {
	var seen atomic.Value
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.URL.Path + " " + r.Host)
	}))
	defer backend.Close()
	host := strings.TrimPrefix(backend.URL, "http://")
	p, _ := newPoolProxy(t, LocationConfig{Path: "/api", Backends: []string{backend.URL + "/base", "http://127.0.0.1:1/base"}})

	for i := 0; i < 2; i++ { // whichever comes first, the live one answers
		p.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/x", nil))
	}
	if got := seen.Load(); got != "/base/api/x "+host {
		t.Fatalf("backend saw %v", got)
	}
}

func TestBackendsValidation(t *testing.T) {
	bad := map[string]LocationConfig{
		"both":            {Path: "/", ProxyPass: "http://a", Backends: []string{"http://b"}},
		"neither":         {Path: "/"},
		"different paths": {Path: "/", Backends: []string{"http://a/x", "http://b/y"}},
		"duplicate":       {Path: "/", Backends: []string{"http://a", "http://a"}},
		"bad scheme":      {Path: "/", Backends: []string{"http://a", "ftp://b"}},
		"health path":     {Path: "/", Backends: []string{"http://a"}, HealthCheck: &HealthCheckConfig{Path: "healthz"}},
	}
	for name, loc := range bad {
		c := Config{Locations: []LocationConfig{loc}}
		c.applyDefaults()
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	c := Config{Locations: []LocationConfig{{Path: "/", Backends: []string{"http://a", "https://b"},
		HealthCheck: &HealthCheckConfig{Path: "/healthz"}}}}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	if hc := c.Locations[0].HealthCheck; hc.Interval != 5*time.Second || hc.HealthyAfter != 2 || hc.UnhealthyAfter != 3 {
		t.Fatalf("defaults %+v", hc)
	}
}

func TestBackendUpMetric(t *testing.T) {
	a, b := namedBackend(t, "a", nil), namedBackend(t, "b", nil)
	config := Config{Locations: []LocationConfig{{Path: "/api", Backends: []string{a.URL, b.URL}}}}
	config.applyDefaults()
	m := newMetrics()
	rt, err := newRuntime(context.Background(), config, m)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	rt.proxy.router.all[0].pool.backends[1].healthy.Store(false)
	m.addCollector(rt.collect)

	body := scrape(t, m)
	aHost, bHost := strings.TrimPrefix(a.URL, "http://"), strings.TrimPrefix(b.URL, "http://")
	for _, want := range []string{
		`lugh_backend_up{location="/api",backend="` + aHost + `"} 1`,
		`lugh_backend_up{location="/api",backend="` + bHost + `"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}
