package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testCA signs certificates for tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "lugh test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

// issue writes a certificate for names, and its key, into dir, returning the config for them.
func (ca *testCA) issue(t *testing.T, dir string, serial int64, names ...string) CertificateConfig {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: names[0]},
		DNSNames:     names,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	c := CertificateConfig{
		CertFile: filepath.Join(dir, names[0]+".crt"),
		KeyFile:  filepath.Join(dir, names[0]+".key"),
	}
	writePEM(t, c.CertFile, "CERTIFICATE", der)
	writePEM(t, c.KeyFile, "PRIVATE KEY", keyDER)
	return c
}

func writePEM(t *testing.T, path, typ string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

// startTLS runs lugh's HTTPS listener for config on a free port and returns its address.
func startTLS(t *testing.T, config Config, active *atomic.Pointer[runtime]) string {
	t.Helper()
	config.Server.TLS.Listen = "127.0.0.1:0"
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	active.Store(rt)
	t.Cleanup(func() { active.Load().close() })

	srv := newServers(config.Server, active).secure
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeTLS(ln, "", "")
	t.Cleanup(func() { srv.Close() })
	return ln.Addr().String()
}

func tlsClient(pool *x509.CertPool, serverName string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: serverName},
		ForceAttemptHTTP2: true,
	}}
}

func TestTLSTermination(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"proto": r.Header.Get("X-Forwarded-Proto"),
			"real":  r.Header.Get("X-Real-IP"),
		})
	}))
	defer backend.Close()

	config := Config{
		Server: ServerConfig{Listen: "127.0.0.1:0", TLS: &TLSConfig{
			Certificates: []CertificateConfig{ca.issue(t, dir, 2, "lugh.test")},
			HSTSMaxAge:   365 * 24 * time.Hour,
		}},
		Locations: []LocationConfig{{Path: "/", ProxyPass: backend.URL}},
	}
	var active atomic.Pointer[runtime]
	addr := startTLS(t, config, &active)

	resp, err := tlsClient(ca.pool, "lugh.test").Get("https://" + addr + "/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got map[string]string
	json.NewDecoder(resp.Body).Decode(&got)

	if resp.StatusCode != http.StatusOK || got["proto"] != "https" || got["real"] != "127.0.0.1" {
		t.Errorf("status %d, backend saw %v", resp.StatusCode, got)
	}
	if resp.ProtoMajor != 2 {
		t.Errorf("negotiated %s, want HTTP/2", resp.Proto)
	}
	if h := resp.Header.Get("Strict-Transport-Security"); h != "max-age=31536000" {
		t.Errorf("HSTS %q", h)
	}

	// TLS 1.1 is refused.
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: ca.pool, ServerName: "lugh.test", MaxVersion: tls.VersionTLS11})
	if err == nil {
		conn.Close()
		t.Error("TLS 1.1 handshake succeeded")
	}
}

func servedNames(t *testing.T, addr, serverName string) []string {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{ServerName: serverName, InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].DNSNames
}

func TestTLSChoosesCertificateByName(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	config := Config{
		Server: ServerConfig{Listen: "127.0.0.1:0", TLS: &TLSConfig{Certificates: []CertificateConfig{
			ca.issue(t, dir, 2, "a.test"),
			ca.issue(t, dir, 3, "b.test", "www.b.test"),
		}}},
		Locations: []LocationConfig{{Path: "/", ProxyPass: "http://127.0.0.1:1"}},
	}
	var active atomic.Pointer[runtime]
	addr := startTLS(t, config, &active)

	for name, want := range map[string]string{"a.test": "a.test", "www.b.test": "b.test", "other.test": "a.test"} {
		if got := servedNames(t, addr, name); got[0] != want {
			t.Errorf("%s: served %v, want %s", name, got, want)
		}
	}
}

// A renewed certificate is picked up by building a new runtime (what SIGHUP does), with no
// listener restart.
func TestTLSCertificateReload(t *testing.T) {
	ca := newTestCA(t)
	dir := t.TempDir()
	cert := ca.issue(t, dir, 2, "lugh.test")
	config := Config{
		Server:    ServerConfig{Listen: "127.0.0.1:0", TLS: &TLSConfig{Certificates: []CertificateConfig{cert}}},
		Locations: []LocationConfig{{Path: "/", ProxyPass: "http://127.0.0.1:1"}},
	}
	var active atomic.Pointer[runtime]
	addr := startTLS(t, config, &active)

	serial := func() int64 {
		conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: ca.pool, ServerName: "lugh.test"})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.Int64()
	}
	if s := serial(); s != 2 {
		t.Fatalf("serial %d before renewal", s)
	}

	ca.issue(t, dir, 7, "lugh.test") // the renewal overwrites the same files
	config.Server.TLS.Listen = "127.0.0.1:0"
	config.applyDefaults()
	next, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	active.Swap(next).close()

	if s := serial(); s != 7 {
		t.Fatalf("serial %d after reload, want the renewed 7", s)
	}
}

func TestLoadCertificatesFailsOnBadFile(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "x.crt"), []byte("not a cert"), 0o600)
	_, err := loadCertificates(&TLSConfig{Certificates: []CertificateConfig{{
		CertFile: filepath.Join(dir, "x.crt"), KeyFile: filepath.Join(dir, "x.key"),
	}}})
	if err == nil {
		t.Fatal("loaded a broken certificate")
	}
}

func TestHTTPSRedirect(t *testing.T) {
	cfg := ServerConfig{TLS: &TLSConfig{Listen: ":443", RedirectHTTP: true}}
	h := plainHandler(cfg, nil, http.NotFoundHandler())

	tests := []struct {
		method, target, host string
		listen               string
		code                 int
		location             string
	}{
		{"GET", "/play/K7Q2M?invite=X", "musicbingo.live", ":443", 301, "https://musicbingo.live/play/K7Q2M?invite=X"},
		{"GET", "/", "musicbingo.live:80", ":443", 301, "https://musicbingo.live/"},
		{"POST", "/api/v2/rooms", "musicbingo.live", ":443", 308, "https://musicbingo.live/api/v2/rooms"},
		{"GET", "/x", "lugh.test", ":8443", 301, "https://lugh.test:8443/x"},
	}
	for _, tt := range tests {
		cfg.TLS.Listen = tt.listen
		h = plainHandler(cfg, nil, http.NotFoundHandler())
		r := httptest.NewRequest(tt.method, tt.target, nil)
		r.Host = tt.host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.code || w.Header().Get("Location") != tt.location {
			t.Errorf("%s %s%s: %d %s, want %d %s", tt.method, tt.host, tt.target, w.Code, w.Header().Get("Location"), tt.code, tt.location)
		}
	}
}

func TestACMEChallengeServedOverPlainHTTP(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "sub"), 0o755)
	os.WriteFile(filepath.Join(dir, "token123"), []byte("token123.thumbprint"), 0o644)
	secret := filepath.Join(filepath.Dir(dir), "secret")
	os.WriteFile(secret, []byte("nope"), 0o644)

	cfg := ServerConfig{TLS: &TLSConfig{Listen: ":443", RedirectHTTP: true, ACMEChallengeDir: dir}}
	h := plainHandler(cfg, nil, http.NotFoundHandler())

	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "musicbingo.live"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	if w := get("/.well-known/acme-challenge/token123"); w.Code != 200 || w.Body.String() != "token123.thumbprint" {
		t.Errorf("token: %d %q", w.Code, w.Body.String())
	}
	if w := get("/.well-known/acme-challenge/"); w.Code != 404 {
		t.Errorf("directory listing: %d", w.Code)
	}
	if w := get("/.well-known/acme-challenge/sub/"); w.Code != 404 {
		t.Errorf("subdirectory listing: %d", w.Code)
	}
	if w := get("/.well-known/acme-challenge/../secret"); strings.Contains(w.Body.String(), "nope") {
		t.Errorf("escaped the challenge directory: %d", w.Code)
	}
	if w := get("/elsewhere"); w.Code != 301 {
		t.Errorf("other paths still redirect: %d", w.Code)
	}
}

func TestTLSConfigValidation(t *testing.T) {
	base := func() Config {
		return Config{
			Server:    ServerConfig{Listen: ":80", TLS: &TLSConfig{Listen: ":443", Certificates: []CertificateConfig{{CertFile: "a", KeyFile: "b"}}}},
			Locations: []LocationConfig{{Path: "/", ProxyPass: "http://a"}},
		}
	}
	bad := map[string]func(*Config){
		"no listen":       func(c *Config) { c.Server.TLS.Listen = "" },
		"same listen":     func(c *Config) { c.Server.TLS.Listen = ":80" },
		"no certificates": func(c *Config) { c.Server.TLS.Certificates = nil },
		"no key file":     func(c *Config) { c.Server.TLS.Certificates[0].KeyFile = "" },
		"bad min version": func(c *Config) { c.Server.TLS.MinVersion = "1.0" },
	}
	for name, mutate := range bad {
		c := base()
		mutate(&c)
		c.applyDefaults()
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := base()
	c.applyDefaults()
	if err := c.validate(); err != nil {
		t.Errorf("valid config refused: %v", err)
	}
}

// A reload can't move or toggle the listeners; those settings keep their running values.
func TestReloadKeepsListenerSettings(t *testing.T) {
	admin := "localhost:6060"
	running := Config{Server: ServerConfig{Listen: ":80", AdminListen: &admin, TLS: &TLSConfig{Listen: ":443"}}}
	other := ":7000"
	next := Config{Server: ServerConfig{Listen: ":8080", AdminListen: &other, TLS: &TLSConfig{Listen: ":8443", RedirectHTTP: true}}}
	keepRestartOnlySettings(&next, running)
	if next.Server.Listen != ":80" || *next.Server.AdminListen != admin || next.Server.TLS.Listen != ":443" || !next.Server.TLS.RedirectHTTP {
		t.Fatalf("got %+v / %+v", next.Server, next.Server.TLS)
	}

	next = Config{Server: ServerConfig{Listen: ":80", AdminListen: &admin}}
	keepRestartOnlySettings(&next, running)
	if next.Server.TLS == nil {
		t.Fatal("reload turned TLS off")
	}
}
