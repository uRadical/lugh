package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// backend is one server behind a location.
type backend struct {
	url     *url.URL
	healthy atomic.Bool // starts true; only health checks (active or passive) change it
}

// pool is a location's backends, chosen round-robin among the healthy ones.
type pool struct {
	location string
	backends []*backend
	next     atomic.Uint64
	checked  bool // health checks run, so passive failures may mark a backend down
}

func newPool(location string, urls []*url.URL, checked bool) *pool {
	p := &pool{location: location, checked: checked}
	for _, u := range urls {
		b := &backend{url: u}
		b.healthy.Store(true)
		p.backends = append(p.backends, b)
	}
	return p
}

// pick returns the next healthy backend other than exclude. If none is healthy it fails open,
// taking the next one regardless: health checks can be wrong, and a request that might work beats
// one certain to be refused.
func (p *pool) pick(exclude *backend) *backend {
	n := uint64(len(p.backends))
	if n == 1 {
		return p.backends[0]
	}
	start := p.next.Add(1)
	for i := range n {
		if b := p.backends[(start+i)%n]; b != exclude && b.healthy.Load() {
			return b
		}
	}
	for i := range n {
		if b := p.backends[(start+i)%n]; b != exclude {
			return b
		}
	}
	return p.backends[0]
}

// poolTransport sends each request to a backend from the pool. A request whose connection
// couldn't even be opened is tried once more on another backend: nothing reached the first, so
// retrying is safe whatever the method.
type poolTransport struct {
	pool *pool
	next http.RoundTripper
}

func (t *poolTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b := t.pool.pick(nil)
	resp, err := t.next.RoundTrip(toBackend(req, b))
	if err == nil || !isDialError(err) {
		return resp, err
	}
	if t.pool.checked && b.healthy.CompareAndSwap(true, false) {
		slog.Warn("backend down (connection failed)", "location", t.pool.location, "backend", b.url.Host, "err", err)
	}
	if len(t.pool.backends) == 1 || req.Context().Err() != nil {
		return nil, err
	}
	other := t.pool.pick(b)
	slog.Debug("retrying on another backend", "location", t.pool.location, "from", b.url.Host, "to", other.url.Host)
	return t.next.RoundTrip(toBackend(req, other))
}

// toBackend points a copy of the outbound request at b. The path was already set from the
// location's backend URL, which every backend in a pool shares.
func toBackend(req *http.Request, b *backend) *http.Request {
	out := new(http.Request)
	*out = *req
	u := *req.URL
	u.Scheme, u.Host = b.url.Scheme, b.url.Host
	out.URL = &u
	return out
}

func isDialError(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// checkHealth probes every backend in the pool until ctx ends.
func (p *pool) checkHealth(ctx context.Context, hc HealthCheckConfig, transport http.RoundTripper) {
	client := &http.Client{
		Transport: transport,
		// A redirect is an answer, and a healthy one: don't follow it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, b := range p.backends {
		go p.watch(ctx, b, hc, client)
	}
}

func (p *pool) watch(ctx context.Context, b *backend, hc HealthCheckConfig, client *http.Client) {
	target := url.URL{Scheme: b.url.Scheme, Host: b.url.Host, Path: hc.Path}

	// Start at a random point in the interval, so a pool's checks don't all land at once.
	timer := time.NewTimer(rand.N(hc.Interval))
	defer timer.Stop()

	var ok, fail int
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		err := probe(ctx, client, target.String(), hc.Timeout)
		if err == nil {
			ok, fail = ok+1, 0
			if ok >= hc.HealthyAfter && b.healthy.CompareAndSwap(false, true) {
				slog.Info("backend up", "location", p.location, "backend", b.url.Host)
			}
		} else {
			ok, fail = 0, fail+1
			if fail >= hc.UnhealthyAfter && b.healthy.CompareAndSwap(true, false) {
				slog.Warn("backend down", "location", p.location, "backend", b.url.Host, "err", err)
			}
		}
		timer.Reset(hc.Interval)
	}
}

// probe is one health check: any 2xx or 3xx answer within timeout is healthy.
func probe(ctx context.Context, client *http.Client, target string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "lugh-health-check")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10)) // so the connection is reused
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return errors.New(resp.Status)
	}
	return nil
}
