package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// proxy is lugh's request handler for one version of the configuration. A config reload builds a
// new one and swaps it in; requests already in flight finish on the old one.
type proxy struct {
	router          *router
	trusted         trustedNets
	waf             *wafHolder
	bodyReadTimeout time.Duration
	transport       *http.Transport
	metrics         *metricsRegistry // nil records nothing
	accessLog       bool
}

// newProxy builds the handler for cfg. cfg must already be validated. m may be nil.
func newProxy(cfg Config, waf *wafHolder, m *metricsRegistry) (*proxy, error) {
	trusted, err := parseTrustedProxies(cfg.Server.TrustedProxies)
	if err != nil {
		return nil, err
	}

	p := &proxy{
		trusted:         trusted,
		waf:             waf,
		bodyReadTimeout: cfg.Server.BodyReadTimeout,
		transport:       newTransport(),
		metrics:         m,
		accessLog:       cfg.Server.AccessLog,
	}

	comp := newCompressor(cfg.Server.Compression)
	routes := make([]*route, 0, len(cfg.Locations))
	for _, loc := range cfg.Locations {
		var urls []*url.URL
		for _, raw := range loc.backendURLs() {
			u, err := url.Parse(raw)
			if err != nil {
				return nil, err
			}
			urls = append(urls, u)
		}
		name := loc.Name
		if name == "" { // not defaulted: a config built in code
			name = loc.Path
		}
		var compress *compressor
		if loc.Compress == nil || *loc.Compress {
			compress = comp
		}
		pool := newPool(name, urls, loc.HealthCheck != nil)
		transport := &poolTransport{pool: pool, next: p.transport}
		r := &route{
			name:          name,
			path:          loc.Path,
			prefix:        normalisePrefix(loc.Path),
			hosts:         loc.Hosts,
			handler:       newReverseProxy(urls[0], loc.Path, name, trusted, transport, compress, func() { m.backendError(name) }),
			maxBody:       cfg.maxBody(loc),
			pool:          pool,
			healthCheck:   loc.HealthCheck,
			wafExclusions: loc.WAF.ExcludeRules,
			wafBody:       loc.WAF.inspectBody(),
		}
		if rl := loc.RateLimit; rl.RequestsPerSecond > 0 {
			r.global = NewRateLimiter(rl.RequestsPerSecond, rl.Burst)
		}
		if ip := loc.RateLimit.PerIP; ip != nil {
			r.perIP = newKeyedLimiter(ip.RequestsPerSecond, ip.Burst, time.Now)
		}
		routes = append(routes, r)
	}
	p.router = newRouter(routes)
	return p, nil
}

// close releases the proxy's idle backend connections once it has been swapped out.
func (p *proxy) close() { p.transport.CloseIdleConnections() }

// startHealthChecks probes the backends of every location with a health check, until ctx ends.
func (p *proxy) startHealthChecks(ctx context.Context) {
	for _, r := range p.router.all {
		if r.healthCheck != nil {
			r.pool.checkHealth(ctx, *r.healthCheck, p.transport)
		}
	}
}

// newTransport is one connection pool for every backend, keeping enough idle connections that a
// burst of requests reuses them rather than opening (and leaving in TIME_WAIT) one each.
//
// There is deliberately no response-header timeout: a backend's long poll answers only when it
// has something to say.
func newTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil, // backends are reached directly, whatever HTTP_PROXY says
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          1024,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	defer p.metrics.begin()()

	rt := p.router.match(r)
	client := p.trusted.clientIP(r)

	// Responses go through rec, for the status code and the bytes sent; body limits and deadlines
	// are set on w itself, which they need to close or time out the connection.
	rec := &statusRecorder{ResponseWriter: w}
	out := rec
	defer func() {
		code := rec.status
		if code == 0 {
			code = http.StatusOK // nothing written: net/http answers 200
			if isUpgrade(r) {
				code = http.StatusSwitchingProtocols // hijacked; the 101 went straight to the connection
			}
		}
		took := time.Since(start)
		location := "(no site)"
		if rt != nil {
			location = rt.name
		}
		p.metrics.observeRequest(location, code, took)
		if p.accessLog {
			slog.Info("request", "method", r.Method, "host", r.Host, "path", r.URL.Path, "status", code,
				"bytes", rec.bytes, "duration_ms", float64(took.Microseconds())/1000, "client", client,
				"location", location, "proto", r.Proto)
		}
	}()

	if rt == nil {
		http.Error(rec, "Misdirected Request: no site for this host", http.StatusMisdirectedRequest)
		return
	}

	// Per-client first, so a client over its own limit doesn't also spend the shared tokens.
	if rt.perIP != nil {
		if ok, wait := rt.perIP.take(client); !ok {
			slog.Debug("rate limited (per ip)", "client", client, "path", r.URL.Path)
			p.metrics.rateLimit(rt.name, "ip")
			tooManyRequests(out, wait)
			return
		}
	}
	if rt.global != nil {
		if ok, wait := rt.global.take(); !ok {
			slog.Debug("rate limited (location)", "client", client, "path", r.URL.Path)
			p.metrics.rateLimit(rt.name, "location")
			tooManyRequests(out, wait)
			return
		}
	}

	if hasBody(r) {
		if rt.maxBody >= 0 {
			if r.ContentLength > rt.maxBody {
				http.Error(out, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, rt.maxBody)
		}
		if p.bodyReadTimeout > 0 && !isUpgrade(r) {
			timedOut := new(atomic.Bool)
			r = r.WithContext(context.WithValue(r.Context(), bodyTimeoutKey{}, timedOut))
			r.Body = withReadDeadline(w, r.Body, p.bodyReadTimeout, timedOut)
		}
	}

	if waf := p.waf.Load(); waf != nil {
		blocked, finish := inspect(waf, out, r, client, rt.wafExclusions, rt.wafBody, func() { p.metrics.wafBlock(rt.name) })
		defer finish()
		if blocked {
			return
		}
	}

	rt.handler.ServeHTTP(out, r)
}

func tooManyRequests(w http.ResponseWriter, wait time.Duration) {
	secs := max(int((wait+time.Second-1)/time.Second), 1)
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
}

func hasBody(r *http.Request) bool {
	return r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0
}

func isUpgrade(r *http.Request) bool {
	return r.Header.Get("Upgrade") != ""
}

// bodyTimeoutKey holds, in a request's context, whether its body read deadline passed: the
// error handler then answers 408 rather than 502.
type bodyTimeoutKey struct{}

func bodyTimedOut(r *http.Request) bool {
	flag, _ := r.Context().Value(bodyTimeoutKey{}).(*atomic.Bool)
	return flag != nil && flag.Load()
}

// withReadDeadline gives the client d to finish sending the body, and lifts the deadline once the
// body is read or closed. Lifting it matters: the server keeps reading the connection in the
// background to notice a client going away, and a deadline left in place would look like one,
// cancelling a slow response long after the body arrived.
func withReadDeadline(w http.ResponseWriter, body io.ReadCloser, d time.Duration, timedOut *atomic.Bool) io.ReadCloser {
	rc := http.NewResponseController(w)
	if err := rc.SetReadDeadline(time.Now().Add(d)); err != nil {
		return body // not supported by this ResponseWriter (as in some tests); carry on without
	}
	return &deadlineBody{ReadCloser: body, rc: rc, timedOut: timedOut}
}

type deadlineBody struct {
	io.ReadCloser
	rc       *http.ResponseController
	timedOut *atomic.Bool
	once     sync.Once
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			b.timedOut.Store(true)
		}
		b.lift()
	}
	return n, err
}

func (b *deadlineBody) Close() error {
	b.lift()
	return b.ReadCloser.Close()
}

func (b *deadlineBody) lift() {
	b.once.Do(func() { _ = b.rc.SetReadDeadline(time.Time{}) })
}

// newReverseProxy proxies one location to target, setting the headers nginx would. With several
// backends, target supplies the scheme and path and transport picks the host.
// onBackendError is called for each request that fails reaching the backend.
// compress, if not nil, gzips responses for clients that accept it.
func newReverseProxy(target *url.URL, locationPath, locationName string, trusted trustedNets, transport http.RoundTripper, compress *compressor, onBackendError func()) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			in := pr.In
			fromTrusted := trusted.fromTrusted(in)

			pr.SetURL(target) // also sets the Host header to the backend's

			// Rewrite starts from an outbound request with no X-Forwarded-* headers. A trusted
			// proxy's chain is kept and extended; an untrusted client's is its own invention
			// and is dropped.
			if fromTrusted {
				pr.Out.Header["X-Forwarded-For"] = in.Header["X-Forwarded-For"]
			}
			pr.SetXForwarded() // X-Forwarded-For += peer, X-Forwarded-Host, X-Forwarded-Proto
			if proto := in.Header.Get("X-Forwarded-Proto"); fromTrusted && (proto == "http" || proto == "https") {
				pr.Out.Header.Set("X-Forwarded-Proto", proto) // the load balancer terminated TLS, so it knows
			}
			// The client's address alone, without a port.
			pr.Out.Header.Set("X-Real-IP", trusted.clientIP(in))

			// A request for the location itself (/app) reaches the backend as its root (/app/).
			if locationPath != "/" && pr.Out.URL.Path == locationPath && !strings.HasSuffix(locationPath, "/") {
				pr.Out.URL.Path += "/"
				if pr.Out.URL.RawPath != "" {
					pr.Out.URL.RawPath += "/"
				}
			}
			slog.Debug("proxying", "location", locationName, "url", pr.Out.URL.String())
		},
		Transport:      transport,
		ModifyResponse: compress.modifyResponse,
		ErrorLog:       slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var tooLarge *http.MaxBytesError
			switch {
			case bodyTimedOut(r):
				slog.Debug("request body not sent in time", "path", r.URL.Path)
				http.Error(w, "Request Timeout", http.StatusRequestTimeout)
				return
			case errors.As(err, &tooLarge):
				http.Error(w, "Request body too large", http.StatusRequestEntityTooLarge)
				return
			case errors.Is(err, context.Canceled):
				// Most likely the client went away, and this answer goes nowhere. Still answer,
				// in case it didn't: an unanswered request would read as an empty 200.
				slog.Debug("request cancelled", "path", r.URL.Path)
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
				return
			}
			onBackendError()
			slog.Warn("backend error", "location", locationName, "path", r.URL.Path, "err", err)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
}
