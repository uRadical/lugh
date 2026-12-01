package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	defaultAdminListen     = "localhost:6060"
	defaultMaxBodyBytes    = 10 << 20 // 10 MiB
	defaultBodyReadTimeout = time.Minute
	defaultShutdownTimeout = 10 * time.Second
	defaultACMECacheDir    = "/var/lib/lugh/acme"
)

// Config is lugh's configuration file.
type Config struct {
	Server    ServerConfig     `yaml:"server"`
	Locations []LocationConfig `yaml:"locations"`
	WAF       WAFSettings      `yaml:"waf"`
}

// ServerConfig covers the listener and everything that applies to all locations.
type ServerConfig struct {
	Listen string `yaml:"listen"`

	// AdminListen serves pprof and /healthz. Unset means localhost:6060; "" turns it off. Keep it
	// on a loopback or private address: pprof is not for the internet.
	AdminListen *string `yaml:"admin_listen"`

	// TrustedProxies lists the addresses (CIDRs or bare IPs) of proxies in front of lugh, such
	// as a cloud load balancer. A request from one of them has its client address taken from
	// X-Forwarded-For; from anywhere else that header is the caller's own invention.
	TrustedProxies []string `yaml:"trusted_proxies"`

	// Debug logs every request's routing decisions. Off by default: at a few hundred
	// requests a second the logging costs more than the proxying.
	Debug bool `yaml:"debug"`

	// LogFormat is "text" (the default) or "json".
	LogFormat string `yaml:"log_format"`

	// AccessLog logs one line per request: method, host, path (without the query, which may
	// carry tokens), status, bytes, duration, client and location. Off by default.
	AccessLog bool `yaml:"access_log"`

	// MaxBodyBytes caps a request body, for every location that doesn't set its own. 0 means
	// 10 MiB; a negative value means no cap.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`

	// BodyReadTimeout bounds how long a client may take to send a request body, so one sending
	// a byte a minute can't hold a connection open. It doesn't apply to the response, so event
	// streams and long polls are unaffected. 0 means one minute; negative means none.
	BodyReadTimeout time.Duration `yaml:"body_read_timeout"`

	// ShutdownTimeout is how long a SIGTERM waits for requests in flight before closing
	// whatever is left (event streams never finish on their own). 0 means 10 s.
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	// Compression gzips responses for clients that accept it. Off unless enabled.
	Compression *CompressionConfig `yaml:"compression"`

	// TLS, if set, adds an HTTPS listener. Leave it out when a load balancer in front
	// terminates TLS.
	TLS *TLSConfig `yaml:"tls"`
}

// CompressionConfig gzips text responses (HTML, CSS, JavaScript, JSON and such) on the way to the
// client. A backend's own compressed responses are passed on as they are.
//
// It is off by default because of BREACH: over HTTPS, compressing a page that holds a secret (a
// CSRF token, say) alongside text an attacker can influence lets the attacker guess the secret
// from the response sizes. Turn it off for such locations (locations[].compress: false).
type CompressionConfig struct {
	Enabled bool `yaml:"enabled"`

	// Level is gzip's, 1 (fastest) to 9 (smallest). Default 5.
	Level int `yaml:"level"`

	// MinBytes: smaller responses aren't compressed, which would gain little or make them
	// bigger. Default 1024.
	MinBytes int `yaml:"min_bytes"`

	// Types are the media types compressed. Default: common text types (see compress.go);
	// any +json or +xml type is compressed too.
	Types []string `yaml:"types"`
}

// TLSConfig terminates TLS in lugh. Certificates are PEM files, such as those certbot or lego
// write; SIGHUP reloads them, so a renewal's deploy hook only needs to signal lugh.
type TLSConfig struct {
	// Listen is the HTTPS address, such as ":443".
	Listen string `yaml:"listen"`

	// Certificates are tried in order for each handshake; the first that matches the requested
	// name is used. Names none of them cover go to ACME, if set, or else get the first.
	Certificates []CertificateConfig `yaml:"certificates"`

	// ACME, if set, gets and renews certificates from Let's Encrypt (or another ACME CA) by
	// itself. Use it, certificates, or both.
	ACME *ACMEConfig `yaml:"acme"`

	// MinVersion is "1.2" (the default) or "1.3".
	MinVersion string `yaml:"min_version"`

	// RedirectHTTP answers plain HTTP with a redirect to HTTPS instead of proxying it.
	RedirectHTTP bool `yaml:"redirect_http"`

	// ACMEChallengeDir, if set, is served on plain HTTP at /.well-known/acme-challenge/, for an
	// ACME client's webroot mode (certbot --webroot -w DIR). Redirects never apply there.
	ACMEChallengeDir string `yaml:"acme_challenge_dir"`

	// HSTSMaxAge, if set, adds Strict-Transport-Security to HTTPS responses that lack it. Turn
	// it on only once HTTPS works for every name served: browsers remember it.
	HSTSMaxAge time.Duration `yaml:"hsts_max_age"`
}

// ACMEConfig gets certificates automatically. Setting it accepts the CA's terms of service.
//
// Challenges are answered on the HTTPS listener (TLS-ALPN-01) and on plain HTTP (HTTP-01), so the
// CA must reach at least one of them on ports 443 or 80. Certificates and the account key are
// kept in CacheDir and renewed 30 days before they expire.
type ACMEConfig struct {
	// Domains are the names to get certificates for. Unset means every name in a location's
	// hosts (wildcards can't be issued this way, and are left out). A name not listed is
	// never requested, so a client can't make lugh ask the CA for arbitrary names.
	Domains []string `yaml:"domains"`

	// Email is given to the CA for expiry and account notices. Optional but recommended.
	Email string `yaml:"email"`

	// CacheDir holds certificates and the account key. Default /var/lib/lugh/acme. Keep it
	// across restarts: the CA rate-limits new certificates.
	CacheDir string `yaml:"cache_dir"`

	// DirectoryURL is the CA's ACME directory. Default Let's Encrypt production; use
	// https://acme-staging-v02.api.letsencrypt.org/directory while trying things out.
	DirectoryURL string `yaml:"directory_url"`
}

// CertificateConfig is one certificate chain and its private key.
type CertificateConfig struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// LocationConfig routes a path prefix, on some or all hosts, to a backend or to several.
type LocationConfig struct {
	// Name labels the location in logs and metrics. Default: its hosts and path.
	Name string `yaml:"name"`

	// Hosts are the host names this location serves: exact ("example.com") or a wildcard for
	// any subdomain ("*.example.com"). Unset means every host not claimed by another location.
	// A request for a host no location serves gets 421 Misdirected Request.
	Hosts []string `yaml:"hosts"`

	Path string `yaml:"path"`

	// ProxyPass is the backend's URL. Use it or Backends, not both.
	ProxyPass string `yaml:"proxy_pass"`

	// Backends are several equivalent servers, used round-robin among the healthy ones. They
	// may differ in scheme and host but must share a path. A request whose connection to one
	// fails is tried once on another.
	Backends []string `yaml:"backends"`

	// HealthCheck, if set, probes each backend and stops sending requests to one that fails.
	HealthCheck *HealthCheckConfig `yaml:"health_check"`

	RateLimit RateLimitConfig `yaml:"rate_limit"`

	// MaxBodyBytes overrides server.max_body_bytes for this location; same meaning.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`

	WAF LocationWAF `yaml:"waf"`

	// Compress, if false, turns server.compression off for this location.
	Compress *bool `yaml:"compress"`
}

// LocationWAF adjusts the WAF for one location.
type LocationWAF struct {
	// ExcludeRules are rule IDs, or inclusive ranges ("942100-942199"), skipped for this
	// location only, on top of waf.exclude_rules.
	ExcludeRules []ruleRange `yaml:"exclude_rules"`

	// InspectBody, if false, keeps request bodies away from the WAF for this location: the URL
	// and headers are still checked, the body goes to the backend unread. For a JSON API that
	// validates its own input, where the Core Rule Set costs megabytes per request (every value
	// through every rule and its transformations) and misreads data such as base64 pictures.
	InspectBody *bool `yaml:"inspect_body"`
}

// inspectBody is whether the WAF reads this location's request bodies: yes unless turned off.
func (w LocationWAF) inspectBody() bool { return w.InspectBody == nil || *w.InspectBody }

// RateLimitConfig limits requests to one location.
//
// RequestsPerSecond and Burst are one bucket shared by every client: it protects the backend as a
// whole. PerIP, if set, adds a bucket per client address on top. Many legitimate clients can share
// one address (a venue behind NAT, an office), so a per-IP limit is a backstop against a single
// abusive source and should be set well above what a crowd behind one address needs. Fairness
// between real users belongs in the backend, which knows what a user is.
type RateLimitConfig struct {
	RequestsPerSecond float64       `yaml:"requests_per_second"`
	Burst             int           `yaml:"burst"`
	PerIP             *BucketConfig `yaml:"per_ip"`
}

// BucketConfig is a token bucket: it refills at RequestsPerSecond and holds up to Burst. A burst
// of 0 means the same as RequestsPerSecond (at least 1).
type BucketConfig struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	Burst             int     `yaml:"burst"`
}

// HealthCheckConfig is an active health check: a GET of Path on each backend every Interval.
// Any 2xx or 3xx within Timeout passes. A backend is marked down after UnhealthyAfter failures in
// a row, and up again after HealthyAfter passes. A failed connection marks it down at once.
type HealthCheckConfig struct {
	Path           string        `yaml:"path"`
	Interval       time.Duration `yaml:"interval"`        // default 5s
	Timeout        time.Duration `yaml:"timeout"`         // default 2s
	HealthyAfter   int           `yaml:"healthy_after"`   // default 2
	UnhealthyAfter int           `yaml:"unhealthy_after"` // default 3
}

// WAFSettings configures the Coraza WAF with the OWASP Core Rule Set.
type WAFSettings struct {
	Enabled         bool   `yaml:"enabled"`
	CustomRulesPath string `yaml:"custom_rules_path"`

	// Mode is "block" (the default: a request the rules reject gets a 403) or "detect" (rules
	// run and matches are logged, nothing is blocked), for trying the rules against a new
	// application before blocking. Custom rules can still set SecRuleEngine themselves.
	Mode string `yaml:"mode"`

	// ExcludeRules are rule IDs, or inclusive ranges ("942100-942199"), turned off everywhere:
	// the way to silence a rule that misfires on your application.
	ExcludeRules []ruleRange `yaml:"exclude_rules"`

	// ParanoiaLevel is the Core Rule Set's paranoia level, 1 (the default, fewest false
	// positives) to 4 (strictest).
	ParanoiaLevel int `yaml:"paranoia_level"`

	// AnomalyThreshold is the inbound anomaly score at which a request is blocked. Default 5:
	// one critical match. Raise it to tolerate more matches per request.
	AnomalyThreshold int `yaml:"anomaly_threshold"`

	// AllowedMethods are the HTTP methods the rule set lets through (rule 911100 scores anything
	// else as an attack). Default: GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS — what APIs
	// use. The rule set's own default leaves out PUT, PATCH and DELETE, which blocks most APIs'
	// writes. Each backend still answers methods it doesn't serve with its own 405.
	AllowedMethods []string `yaml:"allowed_methods"`
}

// defaultAllowedMethods are the methods the WAF lets through unless configured otherwise.
var defaultAllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

// ruleRange is a rule ID or an inclusive range of them. In YAML: 942100 or "942100-942199".
type ruleRange struct{ start, end int }

func (r *ruleRange) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: a rule ID or range (942100 or \"942100-942199\") is needed", node.Line)
	}
	parsed, err := parseRuleRange(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	*r = parsed
	return nil
}

func parseRuleRange(s string) (ruleRange, error) {
	lo, hi, isRange := strings.Cut(strings.TrimSpace(s), "-")
	start, err1 := strconv.Atoi(strings.TrimSpace(lo))
	end := start
	var err2 error
	if isRange {
		end, err2 = strconv.Atoi(strings.TrimSpace(hi))
	}
	if err1 != nil || err2 != nil || start <= 0 || end < start {
		return ruleRange{}, fmt.Errorf("%q is not a rule ID or range (942100 or 942100-942199)", s)
	}
	return ruleRange{start, end}, nil
}

func (r ruleRange) String() string {
	if r.start == r.end {
		return strconv.Itoa(r.start)
	}
	return fmt.Sprintf("%d-%d", r.start, r.end)
}

// loadConfig reads, defaults and validates the configuration file. Unknown keys are an error, so a
// misspelt setting fails loudly instead of being silently ignored.
func loadConfig(path string) (Config, error) {
	var config Config

	data, err := os.ReadFile(path)
	if err != nil {
		return config, fmt.Errorf("error reading config file: %w", err)
	}
	return parseConfig(data, path)
}

// parseConfig is loadConfig for a file's contents; path is only for messages.
func parseConfig(data []byte, path string) (Config, error) {
	var config Config
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&config); err != nil {
		if errors.Is(err, io.EOF) {
			return config, fmt.Errorf("config file %s is empty", path)
		}
		return config, fmt.Errorf("error parsing config file: %w", err)
	}

	config.applyDefaults()
	if err := config.validate(); err != nil {
		return config, fmt.Errorf("invalid config %s: %w", path, err)
	}
	return config, nil
}

func (c *Config) applyDefaults() {
	if c.Server.AdminListen == nil {
		addr := defaultAdminListen
		c.Server.AdminListen = &addr
	}
	if c.Server.MaxBodyBytes == 0 {
		c.Server.MaxBodyBytes = defaultMaxBodyBytes
	}
	if c.Server.BodyReadTimeout == 0 {
		c.Server.BodyReadTimeout = defaultBodyReadTimeout
	}
	if c.Server.ShutdownTimeout == 0 {
		c.Server.ShutdownTimeout = defaultShutdownTimeout
	}
	if c.Server.LogFormat == "" {
		c.Server.LogFormat = "text"
	}
	if c.WAF.Mode == "" {
		c.WAF.Mode = "block"
	}
	if cc := c.Server.Compression; cc != nil {
		if cc.Level == 0 {
			cc.Level = 5
		}
		if cc.MinBytes == 0 {
			cc.MinBytes = 1024
		}
	}
	if c.WAF.ParanoiaLevel == 0 {
		c.WAF.ParanoiaLevel = 1
	}
	if c.WAF.AnomalyThreshold == 0 {
		c.WAF.AnomalyThreshold = 5
	}
	if len(c.WAF.AllowedMethods) == 0 {
		c.WAF.AllowedMethods = slices.Clone(defaultAllowedMethods)
	}
	if t := c.Server.TLS; t != nil && t.ACME != nil {
		if t.ACME.CacheDir == "" {
			t.ACME.CacheDir = defaultACMECacheDir
		}
		if len(t.ACME.Domains) == 0 {
			t.ACME.Domains = c.acmeDomainsFromHosts()
		}
	}
	for i := range c.Locations {
		loc := &c.Locations[i]
		for j, h := range loc.Hosts {
			loc.Hosts[j] = normaliseHost(h)
		}
		if loc.Name == "" {
			loc.Name = loc.Path
			if len(loc.Hosts) > 0 {
				loc.Name = strings.Join(loc.Hosts, ",") + loc.Path
			}
		}
	}
	for i := range c.Locations {
		if hc := c.Locations[i].HealthCheck; hc != nil {
			if hc.Interval == 0 {
				hc.Interval = 5 * time.Second
			}
			if hc.Timeout == 0 {
				hc.Timeout = 2 * time.Second
			}
			if hc.HealthyAfter == 0 {
				hc.HealthyAfter = 2
			}
			if hc.UnhealthyAfter == 0 {
				hc.UnhealthyAfter = 3
			}
		}
	}
}

// validate reports every problem at once, so fixing a config takes one round, not one per error.
func (c *Config) validate() error {
	var errs []error
	add := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	if _, err := parseTrustedProxies(c.Server.TrustedProxies); err != nil {
		errs = append(errs, err)
	}
	switch c.Server.LogFormat {
	case "text", "json":
	default:
		add("server.log_format: %q is not text or json", c.Server.LogFormat)
	}
	switch c.WAF.Mode {
	case "detect", "block":
	default:
		add("waf.mode: %q is not detect or block", c.WAF.Mode)
	}
	if cc := c.Server.Compression; cc != nil {
		if cc.Level < 1 || cc.Level > 9 {
			add("server.compression.level: %d is not 1 to 9", cc.Level)
		}
		if cc.MinBytes < 0 {
			add("server.compression.min_bytes: must not be negative")
		}
		for _, t := range cc.Types {
			if !validCompressType(t) {
				add("server.compression.types: %q is not a media type such as application/json", t)
			}
		}
	}
	if c.WAF.ParanoiaLevel < 1 || c.WAF.ParanoiaLevel > 4 {
		add("waf.paranoia_level: %d is not 1 to 4", c.WAF.ParanoiaLevel)
	}
	if c.WAF.AnomalyThreshold < 1 {
		add("waf.anomaly_threshold: must be positive")
	}
	for _, m := range c.WAF.AllowedMethods {
		if !validMethod(m) {
			add("waf.allowed_methods: %q is not an HTTP method (capital letters, such as PUT)", m)
		}
	}
	if c.Server.ShutdownTimeout < 0 {
		add("server.shutdown_timeout: must not be negative")
	}
	if t := c.Server.TLS; t != nil {
		if t.Listen == "" {
			add("server.tls.listen: needed (such as \":443\")")
		} else if t.Listen == c.Server.Listen && !strings.HasSuffix(t.Listen, ":0") { // :0 is a fresh port each time
			add("server.tls.listen: must differ from server.listen")
		}
		if len(t.Certificates) == 0 && t.ACME == nil {
			add("server.tls: certificates or acme (or both) needed")
		}
		if a := t.ACME; a != nil {
			if len(a.Domains) == 0 {
				add("server.tls.acme.domains: needed, or give locations hosts to take them from")
			}
			for _, d := range a.Domains {
				if strings.Contains(d, "*") || !validHostName(d) {
					add("server.tls.acme.domains: %q is not a host name ACME can issue for (no wildcards or IPs)", d)
				}
			}
			if a.DirectoryURL != "" {
				if u, err := url.Parse(a.DirectoryURL); err != nil || u.Scheme != "https" || u.Host == "" {
					add("server.tls.acme.directory_url: %q is not an https:// URL", a.DirectoryURL)
				}
			}
		}
		for i, cert := range t.Certificates {
			if cert.CertFile == "" || cert.KeyFile == "" {
				add("server.tls.certificates[%d]: cert_file and key_file are both needed", i)
			}
		}
		switch t.MinVersion {
		case "", "1.2", "1.3":
		default:
			add("server.tls.min_version: %q is not 1.2 or 1.3", t.MinVersion)
		}
		if t.HSTSMaxAge < 0 {
			add("server.tls.hsts_max_age: must not be negative")
		}
	}

	if len(c.Locations) == 0 {
		add("locations: at least one is needed")
	}
	seen := make(map[string]bool)
	names := make(map[string]bool)
	for i, loc := range c.Locations {
		name := fmt.Sprintf("locations[%d] (%s)", i, loc.Name)
		if !strings.HasPrefix(loc.Path, "/") {
			add("%s: path must start with /", name)
		}
		if names[loc.Name] {
			add("%s: another location has this name; names label metrics, so must differ", name)
		}
		names[loc.Name] = true
		hosts := loc.Hosts
		if len(hosts) == 0 {
			hosts = []string{""}
		}
		for _, h := range hosts {
			if h != "" && !validHostPattern(h) {
				add("%s: host %q is not a host name or *.wildcard", name, h)
			}
			key := h + " " + normalisePrefix(loc.Path)
			if seen[key] {
				add("%s: another location already has this path for host %q", name, h)
			}
			seen[key] = true
		}

		switch {
		case loc.ProxyPass != "" && len(loc.Backends) > 0:
			add("%s: proxy_pass and backends both set; use one", name)
		case loc.ProxyPass == "" && len(loc.Backends) == 0:
			add("%s: proxy_pass (or backends) needed", name)
		}
		var firstPath string
		backends := make(map[string]bool)
		for j, raw := range loc.backendURLs() {
			u, err := url.Parse(raw)
			switch {
			case err != nil:
				add("%s: backend %q: %v", name, raw, err)
				continue
			case u.Scheme != "http" && u.Scheme != "https":
				add("%s: backend %q must be an http:// or https:// URL", name, raw)
			case u.Host == "":
				add("%s: backend %q has no host", name, raw)
			}
			if j == 0 {
				firstPath = u.Path
			} else if u.Path != firstPath {
				add("%s: backends must share a path (%q has %q, the first has %q)", name, raw, u.Path, firstPath)
			}
			if backends[u.Scheme+"://"+u.Host] {
				add("%s: backend %q listed twice", name, raw)
			}
			backends[u.Scheme+"://"+u.Host] = true
		}
		if hc := loc.HealthCheck; hc != nil {
			if !strings.HasPrefix(hc.Path, "/") {
				add("%s: health_check.path must start with /", name)
			}
			if hc.Interval < 0 || hc.Timeout < 0 || hc.HealthyAfter < 0 || hc.UnhealthyAfter < 0 {
				add("%s: health_check settings must not be negative", name)
			}
		}

		rl := loc.RateLimit
		if rl.RequestsPerSecond < 0 || rl.Burst < 0 {
			add("%s: rate_limit must not be negative", name)
		}
		if rl.PerIP != nil && (rl.PerIP.RequestsPerSecond <= 0 || rl.PerIP.Burst < 0) {
			add("%s: rate_limit.per_ip needs a positive requests_per_second", name)
		}
	}
	return errors.Join(errs...)
}

// validMethod is an HTTP method as the rule set compares them: capital letters only. That also
// keeps it safe to place in the rule set's own configuration.
func validMethod(m string) bool {
	if m == "" || len(m) > 20 {
		return false
	}
	for _, c := range m {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	return true
}

// acmeDomainsFromHosts lists every exact host name the locations serve, in order, once each.
func (c *Config) acmeDomainsFromHosts() []string {
	var out []string
	seen := make(map[string]bool)
	for _, loc := range c.Locations {
		for _, h := range loc.Hosts {
			h = normaliseHost(h)
			if !strings.Contains(h, "*") && !seen[h] && validHostName(h) {
				seen[h] = true
				out = append(out, h)
			}
		}
	}
	return out
}

// validHostName accepts a DNS name of letters, digits and hyphens, with at least two labels, and
// not an IP address.
func validHostName(h string) bool {
	if len(h) == 0 || len(h) > 253 || net.ParseIP(h) != nil {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, ch := range l {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}

// validHostPattern is a host name, "*.name", a single-label name such as localhost, or an IP.
func validHostPattern(h string) bool {
	if rest, ok := strings.CutPrefix(h, "*."); ok {
		return validHostName(rest) || validHostName("x."+rest)
	}
	if net.ParseIP(strings.Trim(h, "[]")) != nil || validHostName(h) {
		return true
	}
	return validHostName(h + ".x") // one label, such as localhost
}

// maxBody is the body cap for a location, or -1 for none.
func (c *Config) maxBody(loc LocationConfig) int64 {
	n := loc.MaxBodyBytes
	if n == 0 {
		n = c.Server.MaxBodyBytes
	}
	if n < 0 {
		return -1
	}
	return n
}

// backendURLs are the location's backends, from proxy_pass or backends.
func (loc LocationConfig) backendURLs() []string {
	if loc.ProxyPass != "" {
		return []string{loc.ProxyPass}
	}
	return loc.Backends
}
