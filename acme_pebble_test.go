package main

// End-to-end ACME against Pebble, Let's Encrypt's test CA: lugh orders a certificate, answers the
// CA's challenge itself, and serves what it got. Skipped unless LUGH_PEBBLE is set:
//
//	go install github.com/letsencrypt/pebble/v2/cmd/pebble@v2.8.0 github.com/letsencrypt/pebble/v2/cmd/pebble-challtestsrv@v2.8.0
//	cd $(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.8.0
//	pebble-challtestsrv -defaultIPv4 127.0.0.1 -defaultIPv6 "" &
//	pebble -config test/config/pebble-config.json -dnsserver 127.0.0.1:8053 &
//	LUGH_PEBBLE=$PWD go test -run TestACMEWithPebble -v   # from lugh's directory
//
// Pebble validates challenges on ports 5001 (TLS-ALPN-01) and 5002 (HTTP-01), which lugh listens on.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
)

func TestACMEWithPebble(t *testing.T) {
	dir := os.Getenv("LUGH_PEBBLE")
	if dir == "" {
		t.Skip("set LUGH_PEBBLE to Pebble's source directory, with Pebble running (see acme_pebble_test.go)")
	}
	pebbleCA, err := os.ReadFile(filepath.Join(dir, "test/certs/pebble.minica.pem"))
	if err != nil {
		t.Fatal(err)
	}
	apiRoots := x509.NewCertPool()
	apiRoots.AppendCertsFromPEM(pebbleCA)
	pebbleClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: apiRoots}}}

	resetACMEIssuer(t)
	const name = "bingo.lugh-e2e.example"
	cache := t.TempDir()
	backend := namedBackend(t, "backend", nil)
	config := Config{
		Server: ServerConfig{Listen: "127.0.0.1:5002", AdminListen: new(string), TLS: &TLSConfig{
			Listen: "127.0.0.1:5001",
			ACME:   &ACMEConfig{Email: "ops@lugh-e2e.example", CacheDir: cache, DirectoryURL: "https://127.0.0.1:14000/dir"},
		}},
		Locations: []LocationConfig{{Hosts: []string{name}, Path: "/", ProxyPass: backend.URL}},
	}
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	rt, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt.close()
	rt.certs.acme.m.Client.HTTPClient = pebbleClient // Pebble's API has its own CA

	var active atomic.Pointer[runtime]
	active.Store(rt)
	servers := newServers(config.Server, &active)
	for _, srv := range []*http.Server{servers.plain, servers.secure} {
		ln, err := net.Listen("tcp", srv.Addr)
		if err != nil {
			t.Fatal(err)
		}
		if srv.TLSConfig != nil {
			go srv.ServeTLS(ln, "", "")
		} else {
			go srv.Serve(ln)
		}
		defer srv.Close()
	}

	// What Pebble signs with is made at start-up; fetch it to verify against.
	resp, err := pebbleClient.Get("https://127.0.0.1:15000/roots/0")
	if err != nil {
		t.Fatal(err)
	}
	rootPEM, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("no Pebble root")
	}

	client := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: name},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:5001")
			},
		},
	}
	start := time.Now()
	resp, err = client.Get("https://" + name + "/hello")
	if err != nil {
		t.Fatalf("first HTTPS request (certificate ordered from Pebble): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	leaf := resp.TLS.PeerCertificates[0]
	t.Logf("certificate for %v issued by %q in %v; backend said %q", leaf.DNSNames, leaf.Issuer.CommonName, time.Since(start).Round(time.Millisecond), body)
	if resp.StatusCode != http.StatusOK || string(body) != "backend /hello" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}

	// Cached on disk, and served from there by a fresh issuer (a restart) without the CA.
	if _, err := os.Stat(filepath.Join(cache, name)); err != nil {
		t.Fatalf("certificate not cached: %v", err)
	}
	resetACMEIssuer(t)
	rt2, err := newRuntime(context.Background(), config, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rt2.close()
	rt2.certs.acme.m.Client = &acme.Client{DirectoryURL: "https://127.0.0.1:1/unreachable"}
	active.Store(rt2)
	client.CloseIdleConnections()
	resp, err = client.Get("https://" + name + "/again")
	if err != nil {
		t.Fatalf("after restart: %v", err)
	}
	resp.Body.Close()
	if got := resp.TLS.PeerCertificates[0].SerialNumber; got.Cmp(leaf.SerialNumber) != 0 {
		t.Fatalf("after restart got serial %v, want the cached %v", got, leaf.SerialNumber)
	}
}
