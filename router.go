package main

import (
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// route is one configured location, ready to serve.
type route struct {
	name    string   // for logs and metrics: the location's name, or its hosts and path
	path    string   // as configured
	prefix  string   // path without a trailing slash; "" for the root location
	hosts   []string // as configured, normalised; empty means any host
	handler http.Handler
	global  *RateLimiter  // nil: no shared limit
	perIP   *keyedLimiter // nil: no per-client limit
	maxBody int64         // -1: no cap
	pool    *pool
	// healthCheck is nil when the location has none.
	healthCheck *HealthCheckConfig
	// wafExclusions are rules the WAF skips for this location.
	wafExclusions []ruleRange
	// wafBody is whether the WAF reads request bodies here.
	wafBody bool
}

// router picks a location for each request: first the host's locations (an exact name, then the
// longest matching wildcard, then the locations with no hosts), then a path within them.
type router struct {
	exact     map[string]*pathRouter
	wildcards []wildcardGroup // longest suffix first
	anyHost   *pathRouter     // locations without hosts; nil if every location has some
	all       []*route        // every route, in configured order
}

type wildcardGroup struct {
	suffix string // ".example.com" for *.example.com
	paths  *pathRouter
}

// pathRouter picks a location by path, among the locations for one host.
type pathRouter struct {
	byLength []*route // non-root routes, longest prefix first
	root     *route   // the "/" location, if any
	app      *route   // the "/app" location, if any (see viteFromApp)
	first    *route   // the first configured location: the fallback of last resort
}

func normalisePrefix(path string) string {
	return strings.TrimSuffix(path, "/")
}

// normaliseHost lowercases a host name and drops any port and trailing dot.
func normaliseHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(hostOnly(host)), ".")
}

func newRouter(routes []*route) *router {
	rt := &router{exact: make(map[string]*pathRouter), all: routes}
	wild := make(map[string]*pathRouter)
	group := func(groups map[string]*pathRouter, key string) *pathRouter {
		g := groups[key]
		if g == nil {
			g = &pathRouter{}
			groups[key] = g
		}
		return g
	}
	for _, r := range routes {
		if len(r.hosts) == 0 {
			if rt.anyHost == nil {
				rt.anyHost = &pathRouter{}
			}
			rt.anyHost.add(r)
			continue
		}
		for _, h := range r.hosts {
			if suffix, ok := strings.CutPrefix(h, "*"); ok {
				group(wild, suffix).add(r)
			} else {
				group(rt.exact, h).add(r)
			}
		}
	}
	for suffix, paths := range wild {
		rt.wildcards = append(rt.wildcards, wildcardGroup{suffix, paths})
	}
	sort.Slice(rt.wildcards, func(i, j int) bool {
		a, b := rt.wildcards[i].suffix, rt.wildcards[j].suffix
		return len(a) > len(b) || len(a) == len(b) && a < b
	})
	for _, g := range rt.exact {
		g.sort()
	}
	for _, w := range rt.wildcards {
		w.paths.sort()
	}
	if rt.anyHost != nil {
		rt.anyHost.sort()
	}
	return rt
}

func (pr *pathRouter) add(r *route) {
	if pr.first == nil {
		pr.first = r
	}
	switch r.prefix {
	case "":
		pr.root = r
		return
	case "/app":
		pr.app = r
	}
	pr.byLength = append(pr.byLength, r)
}

func (pr *pathRouter) sort() {
	sort.SliceStable(pr.byLength, func(i, j int) bool {
		return len(pr.byLength[i].prefix) > len(pr.byLength[j].prefix)
	})
}

// match returns the location for a request, or nil if no location serves its host.
func (rt *router) match(r *http.Request) *route {
	paths := rt.forHost(normaliseHost(r.Host))
	if paths == nil {
		return nil
	}
	return paths.match(r)
}

func (rt *router) forHost(host string) *pathRouter {
	if g := rt.exact[host]; g != nil {
		return g
	}
	for _, w := range rt.wildcards {
		if strings.HasSuffix(host, w.suffix) && len(host) > len(w.suffix) {
			return w.paths
		}
	}
	return rt.anyHost
}

// match returns the longest path prefix that ends on a segment boundary (so /api matches /api and
// /api/x, not /apix); then /app for a Vite asset requested from an /app page; then the root
// location; then the first location configured.
func (pr *pathRouter) match(r *http.Request) *route {
	path := r.URL.Path
	for _, candidate := range pr.byLength {
		if path == candidate.prefix || strings.HasPrefix(path, candidate.prefix+"/") {
			slog.Debug("route", "path", path, "location", candidate.name)
			return candidate
		}
	}
	if pr.app != nil && viteFromApp(r) {
		slog.Debug("route: vite asset from /app", "path", path)
		return pr.app
	}
	if pr.root != nil {
		return pr.root
	}
	slog.Debug("route: no match, using first location", "path", path, "location", pr.first.name)
	return pr.first
}

// viteFromApp spots a Vite dev asset (/@vite/…, /src/…, a .js or .css file) requested by a page
// under /app. Vite asks for these at the site root, where they'd otherwise reach the root location.
func viteFromApp(r *http.Request) bool {
	p := r.URL.Path
	isViteAsset := strings.HasPrefix(p, "/@") ||
		strings.HasPrefix(p, "/src/") ||
		strings.HasPrefix(p, "/node_modules/") ||
		p == "/vite.svg" ||
		strings.Contains(p, ".js") ||
		strings.Contains(p, ".css")
	if !isViteAsset {
		return false
	}
	referer := r.Header.Get("Referer")
	if referer == "" {
		return false
	}
	ref, err := url.Parse(referer)
	return err == nil && strings.HasPrefix(ref.Path, "/app")
}
