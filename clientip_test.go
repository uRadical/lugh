package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	trusted, err := parseTrustedProxies([]string{"10.0.0.0/8", "172.31.5.9"})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		remote string
		xff    []string
		want   string
	}{
		{"direct client", "203.0.113.7:51000", nil, "203.0.113.7"},
		{"direct client forging XFF", "203.0.113.7:51000", []string{"1.2.3.4"}, "203.0.113.7"},
		{"via load balancer", "10.0.1.20:40000", []string{"198.51.100.4"}, "198.51.100.4"},
		{"client-written entries ignored", "10.0.1.20:40000", []string{"1.2.3.4, 198.51.100.4"}, "198.51.100.4"},
		{"two trusted hops", "172.31.5.9:40000", []string{"198.51.100.4, 10.0.1.20"}, "198.51.100.4"},
		{"repeated headers", "10.0.1.20:40000", []string{"1.2.3.4", "198.51.100.4"}, "198.51.100.4"},
		{"trusted peer, no XFF", "10.0.1.20:40000", nil, "10.0.1.20"},
		{"garbage hop stops the walk", "10.0.1.20:40000", []string{"1.2.3.4, nonsense"}, "10.0.1.20"},
		{"ipv6 client", "10.0.1.20:40000", []string{"2001:db8::1"}, "2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tt.remote
			for _, v := range tt.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := trusted.clientIP(r); got != tt.want {
				t.Errorf("clientIP = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestParseTrustedProxiesRejectsNonsense(t *testing.T) {
	if _, err := parseTrustedProxies([]string{"not-an-ip"}); err == nil {
		t.Fatal("want an error")
	}
}

// Behind a trusted load balancer the backend gets the real client in X-Real-IP, without a port,
// and the balancer's X-Forwarded-Proto. A forged X-Forwarded-For from an untrusted peer is dropped.
func TestForwardedHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"real":  r.Header.Get("X-Real-IP"),
			"xff":   r.Header.Get("X-Forwarded-For"),
			"proto": r.Header.Get("X-Forwarded-Proto"),
		})
	}))
	defer backend.Close()

	run := func(trustedProxies []string, xff, proto string) map[string]string {
		t.Helper()
		config := mockConfig()
		config.Server.TrustedProxies = trustedProxies
		config.Locations[0].ProxyPass = backend.URL
		h := newTestHandler(t, config, nil)
		r := httptest.NewRequest(http.MethodGet, "/api/x", nil)
		r.RemoteAddr = "10.0.1.20:40000"
		if xff != "" {
			r.Header.Set("X-Forwarded-For", xff)
		}
		if proto != "" {
			r.Header.Set("X-Forwarded-Proto", proto)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var got map[string]string
		if err := json.NewDecoder(w.Body).Decode(&got); err != nil {
			t.Fatalf("decode %q: %v", w.Body.String(), err)
		}
		return got
	}

	got := run([]string{"10.0.0.0/8"}, "198.51.100.4", "https")
	if got["real"] != "198.51.100.4" || got["proto"] != "https" || got["xff"] != "198.51.100.4, 10.0.1.20" {
		t.Errorf("trusted: got %v", got)
	}

	got = run(nil, "198.51.100.4", "https")
	if got["real"] != "10.0.1.20" || got["proto"] != "http" || got["xff"] != "10.0.1.20" {
		t.Errorf("untrusted: got %v", got)
	}
}
