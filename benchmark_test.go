package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/corazawaf/coraza/v3"
)

// Test payloads
var (
	smallPayload  = []byte(`{"status":"ok","message":"small payload"}`)
	mediumPayload = make([]byte, 10*1024)  // 10KB
	largePayload  = make([]byte, 100*1024) // 100KB
)

func init() {
	// Initialize payloads with patterns
	for i := range mediumPayload {
		mediumPayload[i] = byte(i % 256)
	}
	for i := range largePayload {
		largePayload[i] = byte(i % 256)
	}
}

// setupBackend creates a test backend server
func setupBackend(payload []byte) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(payload)
	}))
}

// setupProxy creates a Lugh proxy with or without WAF
func setupProxy(b testing.TB, backend *httptest.Server, enableWAF bool) *httptest.Server {
	config := Config{
		Server: ServerConfig{Listen: "localhost:0"},
		Locations: []LocationConfig{{
			Path:      "/api",
			ProxyPass: backend.URL,
			// High limit to avoid affecting benchmarks
			RateLimit: RateLimitConfig{RequestsPerSecond: 1000, Burst: 1000},
		}},
		WAF: WAFSettings{Enabled: enableWAF},
	}

	// Initialize WAF if enabled
	var waf coraza.WAF
	if enableWAF {
		var err error
		// Use minimal WAF config for benchmarking
		waf, err = coraza.NewWAF(coraza.NewWAFConfig().
			WithDirectives(`
				SecRuleEngine On
				SecRule REQUEST_URI "@rx .*" "id:1000,phase:1,pass"
			`))
		if err != nil {
			panic(err) // For benchmark setup only
		}
	}

	// Create and return proxy server
	return httptest.NewServer(newTestHandler(b, config, waf))
}

// benchmarkRequest performs a single request and returns the response
func benchmarkRequest(b *testing.B, url string) {
	resp, err := http.Get(url)
	if err != nil {
		b.Fatalf("Request failed: %v", err)
	}
	defer resp.Body.Close()

	// Read and discard response body
	io.Copy(io.Discard, resp.Body)
}

// BenchmarkSmallNoWAF benchmarks small payload without WAF
func BenchmarkSmallNoWAF(b *testing.B) {
	backend := setupBackend(smallPayload)
	defer backend.Close()

	proxy := setupProxy(b, backend, false)
	defer proxy.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkRequest(b, proxy.URL+"/api")
	}
}

// BenchmarkSmallWithWAF benchmarks small payload with WAF
func BenchmarkSmallWithWAF(b *testing.B) {
	backend := setupBackend(smallPayload)
	defer backend.Close()

	proxy := setupProxy(b, backend, true)
	defer proxy.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkRequest(b, proxy.URL+"/api")
	}
}

// BenchmarkMediumNoWAF benchmarks medium payload without WAF
func BenchmarkMediumNoWAF(b *testing.B) {
	backend := setupBackend(mediumPayload)
	defer backend.Close()

	proxy := setupProxy(b, backend, false)
	defer proxy.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkRequest(b, proxy.URL+"/api")
	}
}

// BenchmarkMediumWithWAF benchmarks medium payload with WAF
func BenchmarkMediumWithWAF(b *testing.B) {
	backend := setupBackend(mediumPayload)
	defer backend.Close()

	proxy := setupProxy(b, backend, true)
	defer proxy.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkRequest(b, proxy.URL+"/api")
	}
}

// BenchmarkLargeNoWAF benchmarks large payload without WAF
func BenchmarkLargeNoWAF(b *testing.B) {
	backend := setupBackend(largePayload)
	defer backend.Close()

	proxy := setupProxy(b, backend, false)
	defer proxy.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkRequest(b, proxy.URL+"/api")
	}
}

// BenchmarkLargeWithWAF benchmarks large payload with WAF
func BenchmarkLargeWithWAF(b *testing.B) {
	backend := setupBackend(largePayload)
	defer backend.Close()

	proxy := setupProxy(b, backend, true)
	defer proxy.Close()

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		benchmarkRequest(b, proxy.URL+"/api")
	}
}
