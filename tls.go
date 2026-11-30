package main

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// acmeChallengePrefix is where an ACME client's HTTP-01 challenge files are fetched from.
const acmeChallengePrefix = "/.well-known/acme-challenge/"

// certExpiryWarning is how close to expiry a certificate is logged as a warning when loaded.
const certExpiryWarning = 14 * 24 * time.Hour

// certStore holds the certificates for one version of the configuration. A reload builds a new
// store, so renewed certificates are picked up by SIGHUP with no listener restart.
type certStore struct {
	certs []tls.Certificate
	acme  *acmeIssuer // nil without ACME
}

// loadCertificates reads every configured certificate. Any that fails to load fails the whole
// configuration: serving with a certificate silently missing would break some hostnames.
func loadCertificates(cfg *TLSConfig) (*certStore, error) {
	if cfg == nil {
		return nil, nil
	}
	issuer, err := acmeIssuerFor(cfg.ACME)
	if err != nil {
		return nil, err
	}
	store := &certStore{acme: issuer}
	var errs []error
	for _, c := range cfg.Certificates {
		cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
		if err != nil {
			errs = append(errs, fmt.Errorf("certificate %s: %w", c.CertFile, err))
			continue
		}
		if leaf := cert.Leaf; leaf != nil {
			if left := time.Until(leaf.NotAfter); left < certExpiryWarning {
				slog.Warn("certificate expires soon", "file", c.CertFile, "names", leaf.DNSNames, "not_after", leaf.NotAfter)
			}
		}
		store.certs = append(store.certs, cert)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return store, nil
}

// get picks the certificate for a handshake: an ACME challenge goes to ACME; then the first
// configured certificate that suits the client (by server name and supported algorithms); then
// ACME, for a name it may issue for; then the first configured certificate.
func (s *certStore) get(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if s == nil {
		return nil, errors.New("no certificates loaded")
	}
	if s.acme != nil && slices.Contains(hello.SupportedProtos, acme.ALPNProto) {
		return s.acme.getCertificate(hello)
	}
	for i := range s.certs {
		if hello.SupportsCertificate(&s.certs[i]) == nil {
			return &s.certs[i], nil
		}
	}
	if s.acme != nil && s.acme.handles(hello) {
		cert, err := s.acme.getCertificate(hello)
		if err == nil || len(s.certs) == 0 {
			if err != nil {
				slog.Warn("ACME certificate", "name", hello.ServerName, "err", err)
			}
			return cert, err
		}
		slog.Warn("ACME certificate; using the first configured certificate instead", "name", hello.ServerName, "err", err)
	}
	if len(s.certs) == 0 {
		return nil, fmt.Errorf("no certificate for %q", hello.ServerName)
	}
	return &s.certs[0], nil
}

// expiries lists each certificate's first name and expiry, for metrics.
func (s *certStore) expiries() map[string]time.Time {
	out := make(map[string]time.Time)
	if s == nil {
		return out
	}
	if s.acme != nil {
		maps.Copy(out, s.acme.expiries())
	}
	for _, c := range s.certs {
		if c.Leaf == nil {
			continue
		}
		name := c.Leaf.Subject.CommonName
		if len(c.Leaf.DNSNames) > 0 {
			name = c.Leaf.DNSNames[0]
		}
		out[name] = c.Leaf.NotAfter
	}
	return out
}

func tlsMinVersion(v string) uint16 {
	if v == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// newTLSConfig is the server's TLS configuration. Cipher suites and curves are Go's defaults,
// which are safe and kept up to date with the toolchain; only the floor is configurable.
func newTLSConfig(cfg *TLSConfig, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) *tls.Config {
	protos := []string{"h2", "http/1.1"}
	if cfg.ACME != nil {
		protos = append(protos, acme.ALPNProto) // TLS-ALPN-01 challenges
	}
	return &tls.Config{
		MinVersion:     tlsMinVersion(cfg.MinVersion),
		GetCertificate: getCertificate,
		NextProtos:     protos,
	}
}

// withHSTS adds Strict-Transport-Security to responses that don't set their own.
func withHSTS(next http.Handler, maxAge time.Duration) http.Handler {
	if maxAge <= 0 {
		return next
	}
	value := fmt.Sprintf("max-age=%d", int(maxAge.Seconds()))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", value)
		next.ServeHTTP(w, r)
	})
}

// plainHandler is what the plain HTTP listener serves: ACME challenges (from the built-in client,
// or files in a directory), then either a redirect to HTTPS or the proxy itself.
func plainHandler(cfg ServerConfig, certs *certStore, proxy http.Handler) http.Handler {
	t := cfg.TLS
	if t == nil {
		return proxy
	}

	var challenges http.Handler
	if t.ACMEChallengeDir != "" {
		files := http.StripPrefix(acmeChallengePrefix, http.FileServer(http.Dir(t.ACMEChallengeDir)))
		challenges = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Tokens are single files; never list the directory.
			if strings.HasSuffix(r.URL.Path, "/") {
				http.NotFound(w, r)
				return
			}
			files.ServeHTTP(w, r)
		})
	}

	var rest http.Handler = proxy
	if t.RedirectHTTP {
		rest = httpsRedirect(t.Listen)
	}
	if certs != nil && certs.acme != nil {
		rest = certs.acme.httpHandler(rest)
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if challenges != nil && strings.HasPrefix(r.URL.Path, acmeChallengePrefix) {
			challenges.ServeHTTP(w, r)
			return
		}
		rest.ServeHTTP(w, r)
	})
}

// httpsRedirect sends a plain HTTP request to the same host and path over HTTPS: 301 for GET and
// HEAD, 308 otherwise so the method and body are kept.
func httpsRedirect(tlsListen string) http.Handler {
	_, port, _ := net.SplitHostPort(tlsListen)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r.Host)
		if h, ok := strings.CutPrefix(host, "["); ok { // [::1] with no port; only IPv6 takes brackets
			host, ok = strings.CutSuffix(h, "]")
			if ip := net.ParseIP(host); !ok || ip == nil || !strings.Contains(host, ":") {
				host = ""
			}
		}
		if net.ParseIP(host) == nil && !validHostName(host) && !validHostName(host+".x") {
			http.Error(w, "Bad Request", http.StatusBadRequest)
			return
		}
		if strings.Contains(host, ":") { // IPv6 literal
			host = "[" + host + "]"
		}
		if port != "" && port != "443" {
			host += ":" + port
		}
		target := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
		code := http.StatusPermanentRedirect
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			code = http.StatusMovedPermanently
		}
		http.Redirect(w, r, target.String(), code)
	})
}
