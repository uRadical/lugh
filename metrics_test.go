package main

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/corazawaf/coraza/v3"
)

func scrape(t *testing.T, m *metricsRegistry) string {
	t.Helper()
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Errorf("content type %q", ct)
	}
	return w.Body.String()
}

// Every line is a comment or a well-formed sample.
var sampleLine = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? (\+Inf|-Inf|NaN|[-+0-9.eE]+)$`)

func checkExposition(t *testing.T, body string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		if strings.HasPrefix(line, "# HELP ") || strings.HasPrefix(line, "# TYPE ") {
			continue
		}
		if !sampleLine.MatchString(line) {
			t.Errorf("malformed line: %q", line)
		}
	}
}

func TestMetrics(t *testing.T) {
	backend := echoBackend(t)
	down := httptest.NewServer(http.NotFoundHandler())
	downURL := down.URL
	down.Close()

	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDirectives(`
SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:2001,phase:1,deny,status:403"
`))
	if err != nil {
		t.Fatal(err)
	}

	config := Config{Locations: []LocationConfig{
		{Path: "/api", ProxyPass: backend.URL, RateLimit: RateLimitConfig{PerIP: &BucketConfig{RequestsPerSecond: 0.001, Burst: 2}}},
		{Path: "/down", ProxyPass: downURL},
	}}
	config.applyDefaults()
	m := newMetrics()
	p, err := newProxy(config, newWAFHolder(waf), m)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()

	get := func(path string) {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
	}
	get("/api/a")
	get("/api/b")
	get("/api/c")          // 429: per-ip burst of 2 spent
	get("/down/x")         // 502
	get("/down/?q=attack") // 403 from the WAF

	m.reload(true)
	m.reload(false)
	body := scrape(t, m)
	checkExposition(t, body)

	for _, want := range []string{
		`lugh_requests_total{location="/api",code="200"} 2`,
		`lugh_requests_total{location="/api",code="429"} 1`,
		`lugh_requests_total{location="/down",code="502"} 1`,
		`lugh_requests_total{location="/down",code="403"} 1`,
		`lugh_rate_limited_total{location="/api",scope="ip"} 1`,
		`lugh_waf_blocked_total{location="/down"} 1`,
		`lugh_backend_errors_total{location="/down"} 1`,
		`lugh_config_reloads_total{result="failure"} 1`,
		`lugh_config_reloads_total{result="success"} 1`,
		`lugh_request_duration_seconds_count{location="/api"} 3`,
		`lugh_request_duration_seconds_bucket{location="/api",le="+Inf"} 3`,
		`lugh_requests_in_flight 0`,
		`lugh_build_info{version="dev",go="`,
		`go_goroutines `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestRuntimeCollectsCertificatesAndClients(t *testing.T) {
	ca := newTestCA(t)
	config := Config{
		Server: ServerConfig{Listen: "127.0.0.1:0", TLS: &TLSConfig{Listen: "127.0.0.1:0",
			Certificates: []CertificateConfig{ca.issue(t, t.TempDir(), 2, "lugh.test")}}},
		Locations: []LocationConfig{{Path: "/", ProxyPass: "http://127.0.0.1:1",
			RateLimit: RateLimitConfig{PerIP: &BucketConfig{RequestsPerSecond: 1}}}},
	}
	config.applyDefaults()
	m := newMetrics()
	rt, err := newRuntime(context.Background(), config, m)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	var active atomic.Pointer[runtime]
	active.Store(rt)
	m.addCollector(func(e *expo) { active.Load().collect(e) })

	rt.proxy.router.all[0].perIP.take("198.51.100.4")
	body := scrape(t, m)
	checkExposition(t, body)
	for _, want := range []string{
		`lugh_tls_certificate_expiry_timestamp_seconds{name="lugh.test"} `,
		`lugh_rate_limit_tracked_clients{location="/"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q in\n%s", want, body)
		}
	}
}

func TestLabelEscaping(t *testing.T) {
	if got := labels("a", `x"y\z`+"\n"); got != `a="x\"y\\z\n"` {
		t.Fatalf("got %s", got)
	}
}

// A protocol upgrade (WebSocket) still works through the status recorder, and counts as 101.
func TestUpgradeThroughProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") != "echo" {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return
		}
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		brw.Flush()
		io.Copy(conn, brw) // echo until the client closes
	}))
	defer backend.Close()

	config := Config{Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}}}
	config.applyDefaults()
	m := newMetrics()
	p, err := newProxy(config, newWAFHolder(nil), m)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	server := httptest.NewServer(p)
	defer server.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(server.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: lugh\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status %d", resp.StatusCode)
	}
	io.WriteString(conn, "ping\n")
	line, err := br.ReadString('\n')
	if err != nil || line != "ping\n" {
		t.Fatalf("echo %q, %v", line, err)
	}
	conn.Close()

	// The request is counted once the proxy's handler returns.
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(scrape(t, m), `lugh_requests_total{location="/",code="101"} 1`) {
		if time.Now().After(deadline) {
			t.Fatalf("upgrade not counted as 101:\n%s", scrape(t, m))
		}
		time.Sleep(20 * time.Millisecond)
	}
}
