package main

import (
	"bufio"
	"fmt"
	"maps"
	"math"
	"net/http"
	goruntime "runtime"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics in the Prometheus text exposition format, written with the standard library only. The
// set is small and fixed, which is all a client library would buy here.
//
// A nil *metricsRegistry records nothing, so tests and tools can build a proxy without one.
type metricsRegistry struct {
	requests      *counterVec // location, code
	rateLimited   *counterVec // location, scope
	wafBlocked    *counterVec // location
	backendErrors *counterVec // location
	reloads       *counterVec // result
	duration      *histogramVec
	inFlight      atomic.Int64

	mu         sync.Mutex
	collectors []func(*expo) // gauges read at scrape time
}

func newMetrics() *metricsRegistry {
	return &metricsRegistry{
		requests:      newCounterVec("location", "code"),
		rateLimited:   newCounterVec("location", "scope"),
		wafBlocked:    newCounterVec("location"),
		backendErrors: newCounterVec("location"),
		reloads:       newCounterVec("result"),
		duration:      newHistogramVec([]float64{.005, .01, .025, .05, .1, .25, .5, 1, 2.5, 5, 10, 30, 60}),
	}
}

// addCollector registers fn to write gauges whose values are read when scraped.
func (m *metricsRegistry) addCollector(fn func(*expo)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.collectors = append(m.collectors, fn)
}

func (m *metricsRegistry) observeRequest(location string, code int, took time.Duration) {
	if m == nil {
		return
	}
	m.requests.inc(location, strconv.Itoa(code))
	m.duration.observe(location, took.Seconds())
}

func (m *metricsRegistry) rateLimit(location, scope string) {
	if m != nil {
		m.rateLimited.inc(location, scope)
	}
}

func (m *metricsRegistry) wafBlock(location string) {
	if m != nil {
		m.wafBlocked.inc(location)
	}
}

func (m *metricsRegistry) backendError(location string) {
	if m != nil {
		m.backendErrors.inc(location)
	}
}

func (m *metricsRegistry) reload(ok bool) {
	if m == nil {
		return
	}
	if ok {
		m.reloads.inc("success")
	} else {
		m.reloads.inc("failure")
	}
}

func (m *metricsRegistry) begin() func() {
	if m == nil {
		return func() {}
	}
	m.inFlight.Add(1)
	return func() { m.inFlight.Add(-1) }
}

func (m *metricsRegistry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	bw := bufio.NewWriter(w)
	e := &expo{w: bw}

	e.help("lugh_build_info", "gauge", "Build information; always 1.")
	e.sample("lugh_build_info", labels("version", version, "go", goruntime.Version()), 1)

	e.help("lugh_requests_total", "counter", "Requests answered, by location and status code.")
	m.requests.write(e, "lugh_requests_total")
	e.help("lugh_request_duration_seconds", "histogram", "Time to answer a request, by location. Event streams count their whole life.")
	m.duration.write(e, "lugh_request_duration_seconds")
	e.help("lugh_requests_in_flight", "gauge", "Requests being served now, open event streams included.")
	e.sample("lugh_requests_in_flight", "", float64(m.inFlight.Load()))
	e.help("lugh_rate_limited_total", "counter", "Requests refused by a rate limit, by location and scope (location or ip).")
	m.rateLimited.write(e, "lugh_rate_limited_total")
	e.help("lugh_waf_blocked_total", "counter", "Requests blocked by the WAF, by location.")
	m.wafBlocked.write(e, "lugh_waf_blocked_total")
	e.help("lugh_backend_errors_total", "counter", "Requests that failed reaching the backend (answered 502), by location.")
	m.backendErrors.write(e, "lugh_backend_errors_total")
	e.help("lugh_config_reloads_total", "counter", "Configuration reloads, by result.")
	m.reloads.write(e, "lugh_config_reloads_total")

	m.mu.Lock()
	collectors := slices.Clone(m.collectors)
	m.mu.Unlock()
	for _, c := range collectors {
		c(e)
	}

	writeGoMetrics(e)
	_ = bw.Flush()
}

var goSamples = []metrics.Sample{
	{Name: "/sched/goroutines:goroutines"},
	{Name: "/memory/classes/heap/objects:bytes"},
	{Name: "/memory/classes/total:bytes"},
}

var goSamplesMu sync.Mutex

func writeGoMetrics(e *expo) {
	goSamplesMu.Lock()
	defer goSamplesMu.Unlock()
	metrics.Read(goSamples)
	value := func(i int) float64 {
		if goSamples[i].Value.Kind() != metrics.KindUint64 {
			return math.NaN()
		}
		return float64(goSamples[i].Value.Uint64())
	}
	e.help("go_goroutines", "gauge", "Goroutines that currently exist.")
	e.sample("go_goroutines", "", value(0))
	e.help("go_heap_objects_bytes", "gauge", "Memory occupied by live and unswept heap objects.")
	e.sample("go_heap_objects_bytes", "", value(1))
	e.help("go_memory_total_bytes", "gauge", "Memory mapped by the Go runtime.")
	e.sample("go_memory_total_bytes", "", value(2))
}

// expo writes the exposition format.
type expo struct {
	w *bufio.Writer
}

func (e *expo) help(name, typ, help string) {
	fmt.Fprintf(e.w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
}

// sample writes one line; lbls is the output of labels, or "".
func (e *expo) sample(name, lbls string, v float64) {
	e.w.WriteString(name)
	if lbls != "" {
		e.w.WriteString("{" + lbls + "}")
	}
	e.w.WriteByte(' ')
	e.w.WriteString(formatFloat(v))
	e.w.WriteByte('\n')
}

func formatFloat(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

var labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// labels renders name, value pairs as `a="1",b="2"`.
func labels(kv ...string) string {
	var b strings.Builder
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(kv[i])
		b.WriteString(`="`)
		b.WriteString(labelEscaper.Replace(kv[i+1]))
		b.WriteByte('"')
	}
	return b.String()
}

// counterVec is a counter per combination of label values.
type counterVec struct {
	names []string
	mu    sync.Mutex
	vals  map[string]*atomic.Uint64 // key: label values joined by \x00
}

func newCounterVec(names ...string) *counterVec {
	return &counterVec{names: names, vals: make(map[string]*atomic.Uint64)}
}

func (c *counterVec) inc(values ...string) {
	key := strings.Join(values, "\x00")
	c.mu.Lock()
	v := c.vals[key]
	if v == nil {
		v = new(atomic.Uint64)
		c.vals[key] = v
	}
	c.mu.Unlock()
	v.Add(1)
}

func (c *counterVec) labelsFor(key string) string {
	values := strings.Split(key, "\x00")
	kv := make([]string, 0, 2*len(c.names))
	for i, n := range c.names {
		kv = append(kv, n, values[i])
	}
	return labels(kv...)
}

func (c *counterVec) write(e *expo, name string) {
	c.mu.Lock()
	snapshot := make(map[string]uint64, len(c.vals))
	for k, v := range c.vals {
		snapshot[k] = v.Load()
	}
	c.mu.Unlock()
	for _, k := range slices.Sorted(maps.Keys(snapshot)) {
		e.sample(name, c.labelsFor(k), float64(snapshot[k]))
	}
}

// histogramVec is a latency histogram per location.
type histogramVec struct {
	bounds []float64
	mu     sync.Mutex
	hists  map[string]*histogram
}

type histogram struct {
	mu     sync.Mutex
	counts []uint64 // per bucket, not cumulative; last is +Inf
	sum    float64
	count  uint64
}

func newHistogramVec(bounds []float64) *histogramVec {
	return &histogramVec{bounds: bounds, hists: make(map[string]*histogram)}
}

func (h *histogramVec) observe(location string, v float64) {
	h.mu.Lock()
	hist := h.hists[location]
	if hist == nil {
		hist = &histogram{counts: make([]uint64, len(h.bounds)+1)}
		h.hists[location] = hist
	}
	h.mu.Unlock()

	i, _ := slices.BinarySearch(h.bounds, v) // first bound >= v
	hist.mu.Lock()
	hist.counts[i]++
	hist.sum += v
	hist.count++
	hist.mu.Unlock()
}

func (h *histogramVec) write(e *expo, name string) {
	h.mu.Lock()
	locations := make([]string, 0, len(h.hists))
	for l := range h.hists {
		locations = append(locations, l)
	}
	h.mu.Unlock()
	slices.Sort(locations)

	for _, loc := range locations {
		h.mu.Lock()
		hist := h.hists[loc]
		h.mu.Unlock()

		hist.mu.Lock()
		counts := slices.Clone(hist.counts)
		sum, count := hist.sum, hist.count
		hist.mu.Unlock()

		var cumulative uint64
		for i, bound := range h.bounds {
			cumulative += counts[i]
			e.sample(name+"_bucket", labels("location", loc, "le", formatFloat(bound)), float64(cumulative))
		}
		e.sample(name+"_bucket", labels("location", loc, "le", "+Inf"), float64(count))
		e.sample(name+"_sum", labels("location", loc), sum)
		e.sample(name+"_count", labels("location", loc), float64(count))
	}
}

// statusRecorder notes the status a handler answers with. Unwrap lets http.ResponseController
// reach the real writer, so flushing (event streams) and hijacking (WebSockets) still work.
type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64 // body bytes written
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 && code >= 200 { // 1xx (such as 103 Early Hints) aren't the answer
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += int64(n)
	return n, err
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }
