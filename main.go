// Lugh is a reverse proxy with a WAF (Coraza and the OWASP Core Rule Set), rate limiting and TLS
// termination.
//
// Signals: SIGTERM or SIGINT shuts down gracefully; SIGHUP reloads the configuration file, and
// with it the TLS certificates, without dropping open connections.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/pprof"
	"os"
	"os/signal"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/corazawaf/coraza/v3"
)

// version is set at build time by goreleaser (-X main.version=…).
var version = "dev"

func main() {
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "/etc/lugh/config.yaml", "Path to configuration file")
	check := flag.Bool("check", false, "Check the configuration (WAF rules and certificates included) and exit")
	showVersion := flag.Bool("version", false, "Print the version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println("lugh", version)
		return 0
	}

	config, err := loadConfig(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	level := new(slog.LevelVar)
	slog.SetDefault(newLogger(config.Server, level))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	m := newMetrics()
	current, err := newRuntime(ctx, config, m)
	if err != nil {
		slog.Error("startup", "err", err)
		return 1
	}
	if *check {
		fmt.Println("configuration OK")
		return 0
	}

	var active atomic.Pointer[runtime]
	active.Store(current)
	m.addCollector(func(e *expo) { active.Load().collect(e) })

	servers := newServers(config.Server, &active)

	serveErr := make(chan error, len(servers.all()))
	slog.Info("lugh starting", "version", version)
	servers.start(serveErr)

	var admin *http.Server
	if addr := *config.Server.AdminListen; addr != "" {
		admin = newAdminServer(addr, m)
		go func() {
			slog.Info("admin listening (pprof, /metrics, /healthz)", "listen", addr)
			if err := admin.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("admin server", "err", err)
			}
		}()
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)

	for {
		select {
		case err := <-serveErr:
			if !errors.Is(err, http.ErrServerClosed) {
				slog.Error("server", "err", err)
				return 1
			}
			return 0

		case <-hup:
			next, err := reload(ctx, *configPath, config, level, m)
			m.reload(err == nil)
			if err != nil {
				slog.Error("config not reloaded; keeping the running configuration", "err", err)
				continue
			}
			old := active.Swap(next.rt)
			config = next.config
			old.close()
			slog.Info("config reloaded")

		case <-ctx.Done():
			stop() // a second signal now kills the process
			timeout := config.Server.ShutdownTimeout
			slog.Info("shutting down", "timeout", timeout)
			shutdownCtx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			if admin != nil {
				_ = admin.Shutdown(shutdownCtx)
			}
			servers.shutdown(shutdownCtx)
			active.Load().close()
			return 0
		}
	}
}

// servers are the public listeners: plain HTTP, and HTTPS when TLS is configured. Both read the
// active runtime on every request, so a reload changes what they do without restarting them.
type servers struct {
	plain  *http.Server
	secure *http.Server // nil without TLS
}

func newServers(cfg ServerConfig, active *atomic.Pointer[runtime]) *servers {
	s := &servers{
		plain: newPublicServer(cfg.Listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			active.Load().plain.ServeHTTP(w, r)
		})),
	}
	if cfg.TLS != nil {
		s.secure = newPublicServer(cfg.TLS.Listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			active.Load().secure.ServeHTTP(w, r)
		}))
		s.secure.TLSConfig = newTLSConfig(cfg.TLS, func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			return active.Load().certs.get(hello)
		})
	}
	return s
}

// newPublicServer is a listener facing clients. Headers must arrive promptly (slow-header
// attacks, and the TLS handshake shares that deadline); the body has its own deadline
// (server.body_read_timeout); there is none on the response, because event streams and long
// polls stay open for minutes.
func newPublicServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
}

func (s *servers) all() []*http.Server {
	if s.secure == nil {
		return []*http.Server{s.plain}
	}
	return []*http.Server{s.plain, s.secure}
}

func (s *servers) start(errs chan<- error) {
	go func() {
		slog.Info("listening (http)", "listen", s.plain.Addr)
		errs <- s.plain.ListenAndServe()
	}()
	if s.secure != nil {
		go func() {
			slog.Info("listening (https)", "listen", s.secure.Addr)
			errs <- s.secure.ListenAndServeTLS("", "") // certificates come from TLSConfig.GetCertificate
		}()
	}
}

// shutdown stops every listener at once, waiting until ctx ends for requests in flight, then
// closing what's left: event streams and long polls never finish on their own.
func (s *servers) shutdown(ctx context.Context) {
	var wg sync.WaitGroup
	for _, srv := range s.all() {
		wg.Go(func() {
			if err := srv.Shutdown(ctx); err != nil {
				slog.Warn("closing connections still open after the shutdown timeout", "listen", srv.Addr, "err", err)
				_ = srv.Close()
			}
		})
	}
	wg.Wait()
}

// runtime is everything built from one version of the configuration.
type runtime struct {
	proxy  *proxy
	plain  http.Handler // what the plain HTTP listener serves
	secure http.Handler // what the HTTPS listener serves
	certs  *certStore   // nil without TLS
	cancel context.CancelFunc
}

func (rt *runtime) close() {
	rt.cancel()
	rt.proxy.close()
}

// collect writes the gauges that belong to this version of the configuration.
func (rt *runtime) collect(e *expo) {
	if expiries := rt.certs.expiries(); len(expiries) > 0 {
		e.help("lugh_tls_certificate_expiry_timestamp_seconds", "gauge", "When each certificate expires, as a Unix time, by its first name.")
		for _, name := range slices.Sorted(maps.Keys(expiries)) {
			e.sample("lugh_tls_certificate_expiry_timestamp_seconds", labels("name", name), float64(expiries[name].Unix()))
		}
	}
	e.help("lugh_backend_up", "gauge", "Whether a backend is taking requests (1) or marked down by health checks (0).")
	for _, r := range rt.proxy.router.all {
		for _, b := range r.pool.backends {
			up := 0.0
			if b.healthy.Load() {
				up = 1
			}
			e.sample("lugh_backend_up", labels("location", r.name, "backend", b.url.Host), up)
		}
	}
	e.help("lugh_rate_limit_tracked_clients", "gauge", "Client addresses with a per-ip bucket, by location.")
	for _, r := range rt.proxy.router.all {
		if r.perIP != nil {
			e.sample("lugh_rate_limit_tracked_clients", labels("location", r.name), float64(r.perIP.len()))
		}
	}
}

func newRuntime(parent context.Context, config Config, m *metricsRegistry) (*runtime, error) {
	certs, err := loadCertificates(config.Server.TLS)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(parent)

	holder := newWAFHolder(nil)
	if config.WAF.Enabled {
		build := func() (coraza.WAF, error) { return initializeWAF(config.WAF, config.Server.MaxBodyBytes) }
		waf, err := build()
		if err != nil {
			cancel()
			return nil, err
		}
		holder.Store(waf)
		if config.WAF.CustomRulesPath != "" {
			go watchRules(ctx, config.WAF.CustomRulesPath, build, holder)
		}
	}

	p, err := newProxy(config, holder, m)
	if err != nil {
		cancel()
		return nil, err
	}

	p.startHealthChecks(ctx)

	rt := &runtime{proxy: p, certs: certs, cancel: cancel, plain: plainHandler(config.Server, certs, p), secure: p}
	if t := config.Server.TLS; t != nil {
		rt.secure = withHSTS(p, t.HSTSMaxAge)
	}
	return rt, nil
}

type reloaded struct {
	rt     *runtime
	config Config
}

// reload builds a runtime from the configuration file as it is now. Settings that belong to the
// listeners or the log output can't change without a restart; those are kept and a warning logged.
func reload(ctx context.Context, path string, running Config, level *slog.LevelVar, m *metricsRegistry) (reloaded, error) {
	config, err := loadConfig(path)
	if err != nil {
		return reloaded{}, err
	}
	keepRestartOnlySettings(&config, running)

	rt, err := newRuntime(ctx, config, m)
	if err != nil {
		return reloaded{}, err
	}
	setLevel(level, config.Server.Debug)
	return reloaded{rt: rt, config: config}, nil
}

// keepRestartOnlySettings puts back the running values of settings bound to the listeners or the
// log output, warning if the file changed them.
func keepRestartOnlySettings(config *Config, running Config) {
	n, r := &config.Server, running.Server
	changed := n.Listen != r.Listen || *n.AdminListen != *r.AdminListen || n.LogFormat != r.LogFormat ||
		(n.TLS == nil) != (r.TLS == nil) ||
		(n.TLS != nil && r.TLS != nil && (n.TLS.Listen != r.TLS.Listen || n.TLS.MinVersion != r.TLS.MinVersion))
	if !changed {
		return
	}
	slog.Warn("listen, admin_listen, log_format, and whether TLS is on (with its listen and min_version), " +
		"only change on restart; keeping the running values")
	n.Listen, n.AdminListen, n.LogFormat = r.Listen, r.AdminListen, r.LogFormat
	switch {
	case r.TLS == nil:
		n.TLS = nil
	case n.TLS == nil:
		n.TLS = r.TLS
	default:
		n.TLS.Listen, n.TLS.MinVersion = r.TLS.Listen, r.TLS.MinVersion
	}
}

func newLogger(cfg ServerConfig, level *slog.LevelVar) *slog.Logger {
	setLevel(level, cfg.Debug)
	opts := &slog.HandlerOptions{Level: level}
	if cfg.LogFormat == "json" {
		return slog.New(slog.NewJSONHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stderr, opts))
}

func setLevel(level *slog.LevelVar, debug bool) {
	if debug {
		level.Set(slog.LevelDebug)
	} else {
		level.Set(slog.LevelInfo)
	}
}

// newAdminServer serves pprof, metrics and a liveness check, on their own listener so none of
// them is ever reachable through the proxy.
func newAdminServer(addr string, m *metricsRegistry) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET /metrics", m)
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
}
