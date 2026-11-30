package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// acmeIssuer gets certificates from an ACME CA (Let's Encrypt by default) with autocert, which
// answers the CA's challenges, caches certificates on disk and renews them before they expire.
type acmeIssuer struct {
	m   *autocert.Manager
	key string // the settings it was built from, to tell whether a reload changed them

	mu      sync.Mutex
	expires map[string]time.Time // by name, for each certificate served; for metrics
}

// An autocert.Manager starts a renewal timer for every certificate it loads, and has no way to
// stop them. Building a new one on each reload would leave the old timers running and renew every
// certificate twice, so the issuer is kept for as long as its settings don't change.
var acmeIssuers struct {
	sync.Mutex
	current *acmeIssuer
}

func acmeIssuerFor(cfg *ACMEConfig) (*acmeIssuer, error) {
	if cfg == nil {
		return nil, nil
	}
	key := strings.Join([]string{strings.Join(cfg.Domains, ","), cfg.Email, cfg.CacheDir, cfg.DirectoryURL}, "\x00")

	acmeIssuers.Lock()
	defer acmeIssuers.Unlock()
	if cur := acmeIssuers.current; cur != nil && cur.key == key {
		return cur, nil
	}

	if err := checkCacheDir(cfg.CacheDir); err != nil {
		return nil, err
	}
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(cfg.CacheDir),
		HostPolicy: autocert.HostWhitelist(cfg.Domains...),
		Email:      cfg.Email,
	}
	if cfg.DirectoryURL != "" {
		m.Client = &acme.Client{DirectoryURL: cfg.DirectoryURL}
	}
	issuer := &acmeIssuer{m: m, key: key, expires: make(map[string]time.Time)}
	acmeIssuers.current = issuer
	return issuer, nil
}

// checkCacheDir makes sure the cache directory exists and can be written, so a permissions
// problem shows at startup (and in lugh -check) rather than at the first handshake.
func checkCacheDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("server.tls.acme.cache_dir: %w", err)
	}
	f, err := os.CreateTemp(dir, ".lugh-write-check-*")
	if err != nil {
		return fmt.Errorf("server.tls.acme.cache_dir %s is not writable: %w", dir, err)
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

// getCertificate answers a handshake from the cache, or by asking the CA (which takes a few
// seconds, once per name).
func (a *acmeIssuer) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	cert, err := a.m.GetCertificate(hello)
	if err != nil {
		return nil, err
	}
	if cert.Leaf != nil && !slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		a.mu.Lock()
		a.expires[normaliseHost(hello.ServerName)] = cert.Leaf.NotAfter
		a.mu.Unlock()
	}
	return cert, nil
}

// handles reports whether the issuer would answer this handshake: a challenge, or a name it may
// get a certificate for.
func (a *acmeIssuer) handles(hello *tls.ClientHelloInfo) bool {
	if slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		return true
	}
	return hello.ServerName != "" && a.m.HostPolicy(hello.Context(), normaliseHost(hello.ServerName)) == nil
}

// httpHandler answers HTTP-01 challenges, passing every other request to next.
func (a *acmeIssuer) httpHandler(next http.Handler) http.Handler {
	return a.m.HTTPHandler(next)
}

func (a *acmeIssuer) expiries() map[string]time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make(map[string]time.Time, len(a.expires))
	for k, v := range a.expires {
		out[k] = v
	}
	return out
}
