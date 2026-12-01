![project logo](./logo.png)
# Lugh - reverse proxy and WAF in one binary

Lugh is a reverse proxy with a built-in web application firewall, rate limiting and automatic HTTPS. One static
binary and one YAML file put a site on the internet: TLS certificates from Let's Encrypt, the OWASP Core Rule Set in
front of your application, and routing to it by host and path. It is written in Go with few dependencies (Coraza and
its rule set, `golang.org/x/crypto` for ACME, fsnotify, yaml) and secure defaults.

The name comes from Irish mythology. Known as Samildánach ("skilled in many arts"), Lugh was a master of all crafts
and a fierce protector of the Tuatha Dé Danann. It is the protector aspect that led to the name being adopted for
this project.

## Features

- **Automatic HTTPS**: certificates from Let's Encrypt (or any ACME CA), obtained and renewed by lugh, or your own
  certificate files; HTTP/2, TLS 1.2 minimum, HTTP→HTTPS redirect, HSTS
- **WAF**: [Coraza](https://github.com/corazawaf/coraza) with the [OWASP Core Rule Set](https://coreruleset.org),
  blocking by default; every match logged with its rule; rules excluded globally or per location; paranoia level
  and anomaly threshold settings; custom rules reloaded when they change
- **Routing** by host (exact or `*.wildcard`) and path prefix, to one backend or several, with health checks
- **Rate limiting**: per location, plus an optional per-client-address backstop that tolerates crowds behind NAT
- **Real client addresses** behind a trusted load balancer (`X-Forwarded-For` → `X-Real-IP`)
- **Operations**: live reload on `SIGHUP`, graceful shutdown, Prometheus metrics, optional access log, `-check`
- **Compression**: gzip for text responses (JSON, HTML, CSS, JavaScript), streaming-safe; opt-in
- **Limits**: request body size and read timeout; slow-header protection

## Install

```shell
brew tap uradical/tap && brew install lugh      # macOS
```

Or download a release from [GitHub](https://github.com/uRadical/lugh/releases) (Linux, macOS, Windows; amd64 and
arm64). On Linux, [deploy/lugh.service](deploy/lugh.service) is a sandboxed systemd unit that runs lugh as its own
user, binds ports 80 and 443 without root (`CAP_NET_BIND_SERVICE`), and checks the configuration before starting or
reloading:

```shell
sudo install lugh /usr/local/bin/
sudo useradd --system --no-create-home lugh
sudo install -D -m 0640 -g lugh config.yaml /etc/lugh/config.yaml
sudo cp deploy/lugh.service /etc/systemd/system/ && sudo systemctl enable --now lugh
```

## Quick start

A site with automatic HTTPS, the WAF blocking, and a rate limit:

```yaml
server:
  listen: ":80"
  tls:
    listen: ":443"
    redirect_http: true
    acme: {email: ops@example.com}       # certificates for every host below

locations:
  - hosts: [example.com, www.example.com]
    path: /
    proxy_pass: "http://127.0.0.1:3000"
    rate_limit: {requests_per_second: 500, burst: 1000}

waf:
  enabled: true
```

Ports 80 and 443 must be reachable from the internet for Let's Encrypt to check the names. While trying things out,
set `acme.directory_url` to Let's Encrypt's staging directory to stay clear of its rate limits.

[examples/config.yaml](examples/config.yaml) shows every setting with its default.

## Configuration

The file is YAML, by default `/etc/lugh/config.yaml` (`-config` to change it). Unknown keys are an error, and every
problem in the file is reported at once. Run `lugh -check` to validate a file, its certificates and WAF rules without
starting.

### server

- `listen`: plain HTTP address, such as `:80`.
- `admin_listen`: address for `/metrics`, `/healthz` and pprof (`/debug/pprof/`). Default `localhost:6060`; `""`
  turns it off. Keep it on a loopback or private address.
- `trusted_proxies`: CIDRs or IPs of proxies in front of lugh (such as a load balancer). A request from one of these
  has its client address taken from the rightmost `X-Forwarded-For` entry that isn't itself a trusted proxy, and its
  `X-Forwarded-Proto` is kept. From any other peer the client is the peer, and any `X-Forwarded-For` it sent is
  dropped. Either way the backend gets the client's address, without a port, in `X-Real-IP`.
- `max_body_bytes`: largest request body accepted (413 beyond it). Default 10 MiB; negative for no limit.
- `body_read_timeout`: how long a client has to send its request body (408 beyond it). It doesn't apply to the
  response, so event streams and long polls are unaffected. Default 1 minute; negative for none.
- `shutdown_timeout`: on SIGTERM, how long to wait for requests in flight before closing what's left (event streams
  never finish on their own). Default 10 s.
- `log_format`: `text` (default) or `json`.
- `access_log`: log a line per request (method, host, path without the query, status, bytes, duration, client,
  location). Off by default.
- `debug`: log every request's routing decisions.
- `compression`: gzip responses for clients that accept it (see below). Off by default.

### server.compression

- `enabled`: turn it on.
- `level`: gzip level, 1 (fastest) to 9 (smallest). Default 5.
- `min_bytes`: responses with a smaller `Content-Length` are sent as they are. Default 1024.
- `types`: media types to compress. Default: HTML, CSS, JavaScript, JSON, XML, SVG, plain text, CSV, Markdown, web
  app manifests, WebAssembly and TTF/OTF fonts; any `+json` or `+xml` type too.

A backend's own compressed responses pass through untouched, as do HEAD and range requests, `206`, `204` and `304`
responses, `Cache-Control: no-transform`, event streams and WebSockets. Compressed responses get
`Vary: Accept-Encoding` and a weak `ETag`. A body that arrives in pieces is compressed piece by piece, so long polls
and streamed responses still reach the client as each piece is sent.

It is off by default because of [BREACH](https://www.breachattack.com/): over HTTPS, compressing a response that holds
a secret (a CSRF token, say) alongside text an attacker can influence can let the attacker work out the secret from
response sizes. Turn it off for such locations with `compress: false`.

### server.tls

Optional: terminate TLS in lugh. Leave it out when a load balancer in front does.

- `listen`: HTTPS address, such as `:443`. HTTP/2 is offered.
- `acme`: get certificates automatically (see below).
- `certificates`: PEM certificate chain and key files (`cert_file`, `key_file`). Each handshake gets the first that
  suits the requested name; names none of them cover go to ACME, if set, or else get the first. A certificate that
  fails to load fails the configuration.
- `min_version`: `1.2` (default) or `1.3`. Cipher suites are Go's defaults.
- `redirect_http`: answer plain HTTP with a redirect to HTTPS (301 for GET/HEAD, 308 otherwise) instead of proxying.
  ACME challenges are never redirected.
- `acme_challenge_dir`: a directory served on plain HTTP at `/.well-known/acme-challenge/`, for an external ACME
  client's webroot mode (certbot, lego). Not needed with `acme`.
- `hsts_max_age`: add `Strict-Transport-Security` to HTTPS responses. Browsers remember it, so turn it on only once
  HTTPS works for every name served.

**server.tls.acme**: setting it accepts the CA's terms of service.

- `domains`: names to get certificates for. Default: every exact name in the locations' `hosts` (wildcards can't be
  issued this way and are left out). Lugh never asks the CA for a name not listed, whatever a client sends.
- `email`: given to the CA for expiry and account notices. Optional but recommended.
- `cache_dir`: where certificates and the account key are kept. Default `/var/lib/lugh/acme`, which the systemd unit
  provides. Keep it across restarts: the CA rate-limits new certificates. It must be writable (`-check` tests it).
- `directory_url`: the CA's ACME directory. Default Let's Encrypt production; staging is
  `https://acme-staging-v02.api.letsencrypt.org/directory`.

The first request for a name gets its certificate from the CA, which takes a few seconds; after that it comes from
the cache, and is renewed 30 days before it expires. The CA's challenge is answered on port 443 (TLS-ALPN-01) or
port 80 (HTTP-01), whichever it uses.

Certificate files are reloaded on `SIGHUP`, so an external client needs nothing more than a deploy hook, such as
`certbot ... --deploy-hook "systemctl reload lugh"`.

### locations

Each routes requests to a backend. A request first picks the locations for its host: those listing the host
exactly, then those with the longest matching `*.wildcard`, then those with no `hosts`. A host none of them serves
gets `421 Misdirected Request`. Among those locations the longest matching path prefix wins, and prefixes match on
path segments: `/api` matches `/api` and `/api/x` but not `/apix`. A request for the location itself (`/app`) reaches
the backend with a trailing slash (`/app/`).

- `name`: labels the location in logs and metrics. Default: its hosts and path, such as `example.com/api`.
- `hosts`: host names served: `example.com`, or `*.example.com` for any subdomain (not the bare name). Case and port
  don't matter. Leave it out to serve every host no other location claims.
- `path`: URL path prefix to match.
- `proxy_pass`: backend URL (`http://` or `https://`).
- `backends`: instead of `proxy_pass`, several equivalent backends, used round-robin among the healthy ones. They
  may differ in scheme and host but must share a path. A request whose connection can't be opened is tried once on
  another backend (safe for any method: nothing reached the first). If every backend is marked down, requests are
  sent anyway rather than refused.
- `health_check`: `{path, interval (5s), timeout (2s), healthy_after (2), unhealthy_after (3)}`. Each backend gets a
  `GET path` every interval; any 2xx or 3xx passes. A backend is taken out after `unhealthy_after` failures in a row
  (or at once when a connection to it fails) and put back after `healthy_after` passes.
- `max_body_bytes`: overrides `server.max_body_bytes` for this location.
- `rate_limit.requests_per_second`, `rate_limit.burst`: one token bucket shared by every client of the location. It
  protects the backend as a whole; it is not a per-client limit. Omit for no limit. `burst` defaults to the rate.
- `rate_limit.per_ip`: an optional bucket per client address, checked first. Many legitimate clients can share one
  address (a venue or an office behind NAT), so set it well above what a crowd behind one address needs: it is a
  backstop against one abusive source, not a fairness rule. Fairness between users belongs in the backend.
- `waf.exclude_rules`: WAF rules skipped for this location only (see below).
- `waf.inspect_body`: `false` keeps request bodies away from the WAF here; the URL and headers are still checked.
  For a JSON API that validates its own input: the rule set runs every value through every rule and its
  transformations, which costs megabytes per request, and misreads data such as base64 pictures as attacks.
- `compress`: `false` turns `server.compression` off for this location.

Requests over a limit get `429 Too Many Requests` with `Retry-After`.

### waf

- `enabled`: run requests past Coraza with the OWASP Core Rule Set. Request headers and bodies (chunked ones
  included) are inspected; responses are not.
- `mode`: `block` (default: a request the rules reject gets a 403) or `detect` (rules run and matches are logged,
  nothing is blocked).
- `paranoia_level`: the rule set's paranoia level, 1 (default, fewest false positives) to 4 (strictest).
- `anomaly_threshold`: the inbound anomaly score at which a request is blocked. Default 5, which one critical match
  reaches. Raising it tolerates more matches per request.
- `exclude_rules`: rule IDs, or inclusive ranges such as `"942100-942199"`, turned off everywhere.
- `allowed_methods`: HTTP methods let through. Default `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`,
  `OPTIONS`. The rule set's own default leaves out `PUT`, `PATCH` and `DELETE` and so blocks most APIs' writes
  (rule 911100). Each backend still answers methods it doesn't serve with its own 405.
- `custom_rules_path`: a directory of Coraza (ModSecurity-syntax) `.conf` files loaded after the rule set. It is
  watched: changes are picked up, and a file that fails to compile is logged while the previous rules stay in force.
  See [examples/rules/custom.conf](examples/rules/custom.conf).

## Tuning the WAF

The Core Rule Set can misfire on some applications: a field that legitimately holds SQL-like text, say. Lugh logs
each request the rules match, naming the rules:

```
level=WARN msg="WAF blocked request" client=198.51.100.4 method=POST host=example.com path=/api/notes
  rules=942100,949110 matched="942100 SQL Injection Attack Detected via libinjection [Matched Data: ...]; 949110
  Inbound Anomaly Score Exceeded (Total Score: 5)" status=403 by_rule=949110
```

In `detect` mode the same line reads `WAF would block request (detect mode)`, and matches that stay under the
threshold are logged at info level. To bring the WAF to a new application:

1. Run with `mode: detect` while real traffic flows.
2. Look for `WAF would block request` lines on requests that are legitimate, and note the rules (not 949110, which
   is the score check, but the ones before it).
3. Exclude those rules: under the location that needs it (`locations[].waf.exclude_rules`) if you can, globally
   (`waf.exclude_rules`) if not.
4. Switch to `mode: block` (the default).

`lugh_waf_blocked_total` counts blocks by location.

## Usage

```bash
lugh                                     # /etc/lugh/config.yaml
lugh -config /path/to/config.yaml
lugh -config /path/to/config.yaml -check # validate, then exit
lugh -version
```

Signals:

- `SIGHUP` reloads the configuration file, TLS certificates and WAF rules. Open connections, event streams included,
  carry on; new requests use the new configuration. A file that doesn't load is logged and ignored. `listen`,
  `admin_listen`, `log_format`, and turning TLS on or off (or changing its `listen` or `min_version`) only take effect
  on restart. Rate-limit counters and backend health start afresh.
- `SIGTERM` / `SIGINT` stops accepting connections, waits up to `shutdown_timeout` for requests in flight, then closes
  the rest. A second signal exits at once.

## Metrics

`GET /metrics` on `server.admin_listen` serves Prometheus text format:

| Metric | Type | Labels |
|---|---|---|
| `lugh_requests_total` | counter | `location`, `code` |
| `lugh_request_duration_seconds` | histogram | `location` (event streams count their whole life) |
| `lugh_requests_in_flight` | gauge | |
| `lugh_rate_limited_total` | counter | `location`, `scope` (`location` or `ip`) |
| `lugh_waf_blocked_total` | counter | `location` |
| `lugh_backend_errors_total` | counter | `location` |
| `lugh_backend_up` | gauge | `location`, `backend` |
| `lugh_rate_limit_tracked_clients` | gauge | `location` |
| `lugh_tls_certificate_expiry_timestamp_seconds` | gauge | `name` |
| `lugh_config_reloads_total` | counter | `result` |
| `lugh_build_info` | gauge | `version`, `go` |
| `go_goroutines`, `go_heap_objects_bytes`, `go_memory_total_bytes` | gauge | |

`location` is the location's `name`. Requests for a host no location serves count as `(no site)`. ACME certificates
appear in the expiry gauge once first served. Alert on
`lugh_tls_certificate_expiry_timestamp_seconds - time() < 14*86400` to catch a renewal that stopped working.

pprof is on the same listener: `go tool pprof http://localhost:6060/debug/pprof/profile?seconds=30`.

## Performance

[loadtest/run.sh](loadtest/run.sh) drives lugh with 300 keep-alive connections (a venue full of phones) using
[vegeta](https://github.com/tsenart/vegeta), against a backend that answers instantly, so what's measured is lugh.
The traffic is three GETs to each JSON POST. Results on an Apple M2 (8 cores, load generator on the same machine),
Go 1.27, no rate limits, 20 s per run:

| WAF | Rate | p50 | p90 | p99 | Success | lugh CPU | Memory |
|---|---|---|---|---|---|---|---|
| on | 500 rps | 1.1 ms | 1.7 ms | 7.9 ms | 100% | 0.6 core | 92 MB |
| on | 1,000 rps | 0.9 ms | 1.2 ms | 24 ms | 100% | 0.9 core | 111 MB |
| on | 2,000 rps | 0.8 ms | 1.3 ms | 6.5 ms | 100% | 1.7 cores | 110 MB |
| on | 4,000 rps | 1.1 ms | 20 ms | 122 ms | 100% | 4.1 cores | 195 MB |
| off | 2,000 rps | 0.2 ms | 0.3 ms | 1.7 ms | 100% | 0.3 core | 35 MB |
| off | 4,000 rps | 0.1 ms | 0.2 ms | 6.7 ms | 100% | 0.5 core | 35 MB |

The Core Rule Set costs roughly 1 ms of CPU per request, so with the WAF on, plan on about a core per 1,000 requests
a second. At 4,000 rps this machine is saturated (the load generator shares it), and the tail shows it. Run
`loadtest/run.sh RATE true|false` to measure your own hardware.

## Testing

```bash
go test -race ./...                       # everything, including the full rule set in both modes
go test -short ./...                      # skips the tests that compile the rule set
```

**Rule set regression tests.** `TestCoreRuleSet` replays the OWASP Core Rule Set's own ~3,900 regression tests
through a running lugh, as raw requests over TCP, and checks each matched the rules it should. 3,931 of 3,946 pass;
the rest are listed with their reasons in [testdata/crs-known-failures.txt](testdata/crs-known-failures.txt) (mostly
requests Go's HTTP server refuses before they reach lugh, such as HTTP/0.9). Any other failure fails the run:

```bash
curl -sL https://github.com/coreruleset/coreruleset/archive/refs/tags/v4.16.0.tar.gz | tar xz
LUGH_CRS_TESTS=$PWD/coreruleset-4.16.0/tests/regression go test -run TestCoreRuleSet -v
```

**Fuzzing.** [fuzz_test.go](fuzz_test.go) fuzzes the configuration parser, client address resolution, rule ranges,
routing, and the HTTPS redirect (which must never send a client to another host). The seeds run with the ordinary
tests; to fuzz one: `go test -run '^$' -fuzz FuzzClientIP -fuzztime 1m`.

CI ([.github/workflows/ci.yml](.github/workflows/ci.yml)) runs gofmt, vet, the race-enabled tests, cross-compiles,
`govulncheck`, the rule set regression tests and 30 s of fuzzing per target on every push, with 10 minutes per target
weekly. Tagging `v*` releases with goreleaser.

## Coming from nginx

| nginx | lugh |
|---|---|
| `server_name` | `locations[].hosts` |
| `location /api { proxy_pass ...; }` | `locations: [{path: /api, proxy_pass: ...}]` |
| `upstream` with `server` lines | `backends` (+ `health_check`) |
| `limit_req` | `rate_limit` (shared) and `rate_limit.per_ip` |
| `proxy_set_header X-Real-IP / X-Forwarded-*` | set by default |
| `set_real_ip_from` | `server.trusted_proxies` |
| `client_max_body_size` | `max_body_bytes` |
| `gzip on; gzip_types ...` | `server.compression` |
| `ssl_certificate` + certbot | `server.tls.acme`, or `server.tls.certificates` |
| ModSecurity + CRS | `waf` |

## License

MIT License

## Acknowledgments

- [Coraza WAF](https://github.com/corazawaf/coraza) - Web Application Firewall engine
- [OWASP Core Rule Set](https://github.com/corazawaf/coraza-coreruleset) - Security rules for detecting common attacks
