package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

var bigJSON = `{"called":[` + strings.Repeat(`12,45,7,33,61,`, 200) + `0]}`

// compressBackend answers by path: /json (big, with an ETag), /small, /png, /gzipped (already
// compressed), /notransform, /empty (204), /stream (two flushed chunks), /events (event stream).
func compressBackend(t *testing.T, release <-chan struct{}) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"v1"`)
			io.WriteString(w, bigJSON)
		case "/small":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"ok":true}`)
		case "/png":
			w.Header().Set("Content-Type", "image/png")
			w.Write(bytes.Repeat([]byte{0x89}, 4096))
		case "/gzipped":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			zw := gzip.NewWriter(w)
			io.WriteString(zw, strings.Repeat("backend did this ", 200))
			zw.Close()
		case "/notransform":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Cache-Control", "no-transform")
			io.WriteString(w, strings.Repeat("<p>hi</p>", 500))
		case "/empty":
			w.WriteHeader(http.StatusNoContent)
		case "/stream": // a big first piece, flushed, then more later
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, bigJSON)
			w.(http.Flusher).Flush()
			<-release
			io.WriteString(w, `{"second":true}`)
		case "/trickle": // small pieces, each flushed: a long poll's answer
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"first":true}`)
			w.(http.Flusher).Flush()
			io.WriteString(w, `{"second":true}`)
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			<-release
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func compressingLugh(t *testing.T, backendURL string, locs ...LocationConfig) *httptest.Server {
	t.Helper()
	if len(locs) == 0 {
		locs = []LocationConfig{{Path: "/"}}
	}
	for i := range locs {
		locs[i].ProxyPass = backendURL
	}
	config := Config{Server: ServerConfig{Compression: &CompressionConfig{Enabled: true}}, Locations: locs}
	config.applyDefaults()
	if err := config.validate(); err != nil {
		t.Fatal(err)
	}
	p, err := newProxy(config, newWAFHolder(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(p)
	t.Cleanup(func() { s.Close(); p.close() })
	return s
}

// rawGet fetches without Go's transparent decompression, so the response is as lugh sent it.
func rawGet(t *testing.T, url string, header ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

func gunzip(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not gzip: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestCompression(t *testing.T) {
	backend := compressBackend(t, nil)
	lugh := compressingLugh(t, backend.URL)

	resp, body := rawGet(t, lugh.URL+"/json", "Accept-Encoding", "gzip")
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("not compressed: %v", resp.Header)
	}
	if got := gunzip(t, body); got != bigJSON {
		t.Fatalf("body changed: %d bytes, want %d", len(got), len(bigJSON))
	}
	if len(body) >= len(bigJSON)/4 {
		t.Errorf("compressed to %d of %d bytes", len(body), len(bigJSON))
	}
	if resp.Header.Get("Vary") != "Accept-Encoding" || resp.Header.Get("ETag") != `W/"v1"` || resp.ContentLength != -1 {
		t.Errorf("headers: Vary %q, ETag %q, Content-Length %d", resp.Header.Get("Vary"), resp.Header.Get("ETag"), resp.ContentLength)
	}

	// Same response, client without gzip: as the backend sent it, still with Vary.
	resp, body = rawGet(t, lugh.URL+"/json")
	if resp.Header.Get("Content-Encoding") != "" || string(body) != bigJSON || resp.Header.Get("Vary") != "Accept-Encoding" || resp.Header.Get("ETag") != `"v1"` {
		t.Errorf("without Accept-Encoding: %v", resp.Header)
	}
}

func TestCompressionAcceptEncoding(t *testing.T) {
	for header, want := range map[string]bool{
		"gzip":                 true,
		"br, gzip;q=0.5":       true,
		"GZIP":                 true,
		"*":                    true,
		"deflate, br":          false,
		"gzip;q=0":             false,
		"*;q=0":                false,
		"gzip;q=0, *":          false,
		"identity":             false,
		"x-gzip":               true,
		" gzip ; q=1.0 , br ":  true,
		"gzip;q=0.000, *;q=1":  false,
		"br;q=1, *;q=0.1":      true,
		"identity, *;q=0":      false,
		"gzip;level=1":         true,
		"gzip;q=nonsense":      true,
		"compress, gzip;q=0.1": true,
	} {
		if got := acceptsGzip([]string{header}); got != want {
			t.Errorf("Accept-Encoding %q: %v, want %v", header, got, want)
		}
	}
}

func TestCompressionSkips(t *testing.T) {
	backend := compressBackend(t, nil)
	lugh := compressingLugh(t, backend.URL)

	for _, tc := range []struct {
		name, path string
		header     []string
	}{
		{"small", "/small", nil},
		{"image", "/png", nil},
		{"no-transform", "/notransform", nil},
		{"range", "/json", []string{"Range", "bytes=0-10"}},
	} {
		resp, body := rawGet(t, lugh.URL+tc.path, append([]string{"Accept-Encoding", "gzip"}, tc.header...)...)
		if ce := resp.Header.Get("Content-Encoding"); ce != "" {
			t.Errorf("%s: compressed (%s)", tc.name, ce)
		}
		if tc.name == "small" && (resp.ContentLength != int64(len(body)) || string(body) != `{"ok":true}`) {
			t.Errorf("small: Content-Length %d, body %q", resp.ContentLength, body)
		}
		if tc.name == "image" && resp.Header.Get("Vary") != "" {
			t.Errorf("image: Vary %q on a response that is never compressed", resp.Header.Get("Vary"))
		}
	}

	// The backend's own compression is passed on untouched.
	resp, body := rawGet(t, lugh.URL+"/gzipped", "Accept-Encoding", "gzip")
	if got := gunzip(t, body); resp.Header.Get("Content-Encoding") != "gzip" || got != strings.Repeat("backend did this ", 200) {
		t.Errorf("backend's gzip altered: %v %q", resp.Header, got)
	}

	resp, _ = rawGet(t, lugh.URL+"/empty", "Accept-Encoding", "gzip")
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("204: %d %v", resp.StatusCode, resp.Header)
	}

	req, _ := http.NewRequest(http.MethodHead, lugh.URL+"/json", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	head, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	head.Body.Close()
	if head.Header.Get("Content-Encoding") != "" {
		t.Errorf("HEAD compressed")
	}
}

func TestCompressionOffForLocation(t *testing.T) {
	backend := compressBackend(t, nil)
	off := false
	lugh := compressingLugh(t, backend.URL, LocationConfig{Path: "/json", Compress: &off}, LocationConfig{Path: "/"})
	if resp, _ := rawGet(t, lugh.URL+"/json", "Accept-Encoding", "gzip"); resp.Header.Get("Content-Encoding") != "" {
		t.Fatal("compressed where compress: false")
	}
}

// A streamed response is compressed and still streams: the first chunk arrives before the second
// is written. An event stream isn't compressed and streams too.
func TestCompressionStreams(t *testing.T) {
	release := make(chan struct{})
	backend := compressBackend(t, release)
	lugh := compressingLugh(t, backend.URL)
	defer close(release)

	req, _ := http.NewRequest(http.MethodGet, lugh.URL+"/stream", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("stream not compressed: %v", resp.Header)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	first := make([]byte, len(bigJSON))
	done := make(chan error, 1)
	go func() { _, err := io.ReadFull(zr, first); done <- err }()
	select {
	case err := <-done:
		if err != nil || string(first) != bigJSON {
			t.Fatalf("first chunk: %d bytes, %v", len(first), err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first chunk held back until the response ended")
	}

	// Small pieces without a Content-Length are compressed too (min_bytes can only be checked
	// when the length is known), and arrive intact.
	if resp, body := rawGet(t, lugh.URL+"/trickle", "Accept-Encoding", "gzip"); resp.Header.Get("Content-Encoding") != "gzip" || gunzip(t, body) != `{"first":true}{"second":true}` {
		t.Errorf("trickle: %v %q", resp.Header.Get("Content-Encoding"), body)
	}

	req, _ = http.NewRequest(http.MethodGet, lugh.URL+"/events", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	ev, err := (&http.Transport{DisableCompression: true}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer ev.Body.Close()
	if ev.Header.Get("Content-Encoding") != "" {
		t.Fatal("event stream compressed")
	}
	line, err := bufio.NewReader(ev.Body).ReadString('\n')
	if err != nil || line != "data: one\n" {
		t.Fatalf("event %q, %v", line, err)
	}
}

// WebSockets (and any upgrade) pass through with compression on.
func TestCompressionLeavesUpgradesAlone(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
		brw.Flush()
		io.Copy(conn, brw)
	}))
	defer backend.Close()
	lugh := compressingLugh(t, backend.URL)

	conn, err := net.Dial("tcp", strings.TrimPrefix(lugh.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: lugh\r\nAccept-Encoding: gzip\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	io.WriteString(conn, "ping\n")
	if line, err := br.ReadString('\n'); err != nil || line != "ping\n" {
		t.Fatalf("echo %q, %v", line, err)
	}
}

// Writers come from a pool; many at once mustn't mix up their output.
func TestCompressionConcurrent(t *testing.T) {
	backend := compressBackend(t, nil)
	lugh := compressingLugh(t, backend.URL)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			req, _ := http.NewRequest(http.MethodGet, lugh.URL+"/json", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			resp, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			zr, err := gzip.NewReader(resp.Body)
			if err != nil {
				t.Error(err)
				return
			}
			if b, _ := io.ReadAll(zr); string(b) != bigJSON {
				t.Errorf("got %d bytes, want %d", len(b), len(bigJSON))
			}
		})
	}
	wg.Wait()
}

func TestCompressionConfig(t *testing.T) {
	for name, cc := range map[string]CompressionConfig{
		"level":     {Enabled: true, Level: 10},
		"min bytes": {Enabled: true, MinBytes: -1},
		"type":      {Enabled: true, Types: []string{"json"}},
		"params":    {Enabled: true, Types: []string{"text/html; charset=utf-8"}},
	} {
		c := Config{Server: ServerConfig{Compression: &cc}, Locations: []LocationConfig{{Path: "/", ProxyPass: "http://x"}}}
		c.applyDefaults()
		if err := c.validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	c := Config{Server: ServerConfig{Compression: &CompressionConfig{Enabled: true}}, Locations: []LocationConfig{{Path: "/", ProxyPass: "http://x"}}}
	c.applyDefaults()
	if cc := c.Server.Compression; cc.Level != 5 || cc.MinBytes != 1024 {
		t.Errorf("defaults %+v", cc)
	}
	comp := newCompressor(c.Server.Compression)
	for ct, want := range map[string]bool{
		"application/json; charset=utf-8": true,
		"application/problem+json":        true,
		"TEXT/HTML":                       true,
		"image/png":                       false,
		"text/event-stream":               false,
		"":                                false,
	} {
		if got := comp.compressible(ct); got != want {
			t.Errorf("%q: %v, want %v", ct, got, want)
		}
	}
}
