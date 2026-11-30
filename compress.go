package main

import (
	"bytes"
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// defaultCompressTypes are compressed when compression is on and no types are configured: text
// formats that shrink well. Images, video and archives are already compressed; event streams are
// left alone so each event reaches the client as soon as it is sent.
var defaultCompressTypes = []string{
	"text/html", "text/css", "text/plain", "text/javascript", "text/xml", "text/csv", "text/markdown",
	"application/javascript", "application/json", "application/xml", "application/manifest+json",
	"application/wasm", "image/svg+xml", "font/ttf", "font/otf",
}

// compressor gzips backend responses for clients that accept it. One is built per configuration
// and shared by the locations that use it.
//
// It works on the backend's response before any of it is sent, so the decision is made with every
// header in hand, and a body arriving in pieces is compressed piece by piece: a streamed response
// still streams.
type compressor struct {
	minBytes int
	types    map[string]bool
	pool     sync.Pool // *gzip.Writer at the configured level
}

func newCompressor(cfg *CompressionConfig) *compressor {
	if cfg == nil || !cfg.Enabled {
		return nil
	}
	types := cfg.Types
	if len(types) == 0 {
		types = defaultCompressTypes
	}
	c := &compressor{minBytes: cfg.MinBytes, types: make(map[string]bool)}
	for _, t := range types {
		c.types[strings.ToLower(t)] = true
	}
	level := cfg.Level
	c.pool.New = func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, level) // level is validated
		return w
	}
	return c
}

// compressible says whether a response of this Content-Type is compressed: a listed type, or any
// +json or +xml type.
func (c *compressor) compressible(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return false
	}
	return c.types[mt] || strings.HasSuffix(mt, "+json") || strings.HasSuffix(mt, "+xml")
}

// modifyResponse compresses resp in place if it should be. It is the reverse proxy's
// ModifyResponse; resp.Request is the request sent to the backend, which carries the client's
// method, Range and Accept-Encoding.
func (c *compressor) modifyResponse(resp *http.Response) error {
	if c == nil {
		return nil
	}
	req, h := resp.Request, resp.Header
	switch {
	case req.Method == http.MethodHead || req.Header.Get("Range") != "":
		return nil
	case resp.StatusCode < 200 || resp.StatusCode == http.StatusNoContent ||
		resp.StatusCode == http.StatusPartialContent || resp.StatusCode == http.StatusNotModified:
		return nil
	case h.Get("Content-Encoding") != "" || strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform"):
		return nil
	case !c.compressible(h.Get("Content-Type")):
		return nil
	}
	// From here the answer depends on the client's Accept-Encoding; caches must know.
	addVary(h, "Accept-Encoding")
	if !acceptsGzip(req.Header.Values("Accept-Encoding")) || (resp.ContentLength >= 0 && resp.ContentLength < int64(c.minBytes)) {
		return nil
	}

	h.Del("Content-Length")
	h.Set("Content-Encoding", "gzip")
	// The bytes differ from the backend's, so a strong validator no longer holds.
	if etag := h.Get("ETag"); etag != "" && !strings.HasPrefix(etag, "W/") {
		h.Set("ETag", "W/"+etag)
	}
	resp.ContentLength = -1
	resp.Uncompressed = false
	gz := c.pool.Get().(*gzip.Writer)
	body := &gzipBody{src: resp.Body, c: c, gz: gz, chunk: make([]byte, 32<<10)}
	gz.Reset(&body.out)
	resp.Body = body
	return nil
}

// gzipBody reads the backend's body and yields it gzipped. Whatever one read from the backend
// returns is compressed and flushed at once, so data the backend has sent is never held back
// waiting for more.
type gzipBody struct {
	src   io.ReadCloser
	c     *compressor
	gz    *gzip.Writer // nil once finished and returned to the pool
	out   bytes.Buffer // compressed, not yet read
	chunk []byte
	err   error // from src, once it ends
}

func (b *gzipBody) Read(p []byte) (int, error) {
	for b.out.Len() == 0 {
		if b.err != nil {
			return 0, b.err
		}
		n, err := b.src.Read(b.chunk)
		if n > 0 {
			_, _ = b.gz.Write(b.chunk[:n]) // into b.out, which can't fail
		}
		switch {
		case err == io.EOF:
			_ = b.gz.Close()
			b.release()
			b.err = io.EOF
		case err != nil:
			b.release()
			b.err = err
		case n > 0:
			_ = b.gz.Flush()
		}
	}
	return b.out.Read(p)
}

func (b *gzipBody) Close() error {
	b.release()
	return b.src.Close()
}

func (b *gzipBody) release() {
	if b.gz != nil {
		b.gz.Reset(io.Discard)
		b.c.pool.Put(b.gz)
		b.gz = nil
	}
}

// acceptsGzip reads Accept-Encoding: gzip (or *) with a non-zero quality.
func acceptsGzip(values []string) bool {
	gzipQ, starQ := -1.0, -1.0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
			q := 1.0
			if k, val, ok := strings.Cut(strings.TrimSpace(params), "="); ok && strings.TrimSpace(k) == "q" {
				if f, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
					q = f
				}
			}
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip", "x-gzip":
				gzipQ = q
			case "*":
				starQ = q
			}
		}
	}
	if gzipQ >= 0 {
		return gzipQ > 0
	}
	return starQ > 0
}

func addVary(h http.Header, value string) {
	for _, v := range h.Values("Vary") {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p == "*" || strings.EqualFold(p, value) {
				return
			}
		}
	}
	h.Add("Vary", value)
}

// validCompressType is a media type with no parameters, such as application/json.
func validCompressType(t string) bool {
	mt, params, err := mime.ParseMediaType(t)
	return err == nil && len(params) == 0 && strings.Contains(mt, "/") && mt == strings.ToLower(strings.TrimSpace(t))
}
