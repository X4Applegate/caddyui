// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Per-account in-flight limit (T-1143, from T-1131 / T-1124).
//
// Each request a non-admin route proxies is bounded in memory (header,
// buffers, HTTP/2 window), but nothing in Caddy 2.11.9 bounds how many one
// account runs at once. CaddyUI sets owner_key (one value per account) and
// max_inflight on every guarded transport it emits. All transports with the
// same owner_key share one counter, process-wide, so the limit covers every
// route and every site of that account, and it survives config reloads
// (a reload provisions new transports; requests the old ones still run keep
// counting against the same counter).
//
// A request counts from the start of RoundTrip until its response body is
// closed (or RoundTrip fails), so a slow streaming response or a websocket
// keeps its slot. Over the limit, RoundTrip answers 503 at once with
// Retry-After: 1, without contacting the upstream: nothing queues, so no
// memory is held while waiting. Each transport compares the shared counter
// with its own max_inflight; after a reload that changes the limit, the new
// value applies to new requests at once.
//
// Scope: only routes on this transport (reverse_proxy), not static files or
// other handlers.
//
// Active health checks are exempt (T-1156). Otherwise an account at its limit
// would get the synthetic 503 on its own health checks, and with 503 in
// unhealthy_status its upstreams would be marked down until load dropped: a
// self-inflicted, flapping outage. The marker is caddyhttp.VarsCtxKey: only
// Caddy's Server.ServeHTTP (prepareRequest) puts it in a request context, so
// every proxied request carries it, while reverse_proxy builds health-check
// requests from the module's own provisioning context, which never has it.
// (ServerCtxKey is no marker: caddyhttp's App also puts it in the
// provisioning context, so health checks carry it too.) A context value
// cannot be set by a client, so traffic cannot use this to skip the limit.
// Health checks are few (one per upstream per interval) and bounded by their
// own timeout, so leaving them out of the count costs no real memory.

// ownerCounters maps owner_key to its in-flight counter. Entries are never
// removed: there is one per account that ever had a guarded route, a few
// bytes each.
var ownerCounters sync.Map // string -> *atomic.Int64

func ownerCounter(key string) *atomic.Int64 {
	if c, ok := ownerCounters.Load(key); ok {
		return c.(*atomic.Int64)
	}
	c, _ := ownerCounters.LoadOrStore(key, new(atomic.Int64))
	return c.(*atomic.Int64)
}

// acquire takes one slot of c if fewer than max are taken.
func acquire(c *atomic.Int64, max int64) bool {
	if c.Add(1) > max {
		c.Add(-1)
		return false
	}
	return true
}

// RoundTrip runs the stock transport's RoundTrip inside the owner's
// in-flight limit (when owner_key and max_inflight are set).
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := t.inflight
	if c == nil || isActiveHealthCheck(req) {
		return t.HTTPTransport.RoundTrip(req)
	}
	if !acquire(c, int64(t.MaxInflight)) {
		if t.logger != nil && t.overLogged.CompareAndSwap(false, true) {
			t.logger.Warn("per-account in-flight limit reached; answering 503 (logged once per config load)")
		}
		return limitResponse(req), nil
	}
	var once sync.Once
	release := func() { once.Do(func() { c.Add(-1) }) }
	res, err := t.HTTPTransport.RoundTrip(req)
	if err != nil || res == nil || res.Body == nil {
		release()
		return res, err
	}
	res.Body = wrapBody(res.Body, release)
	return res, nil
}

// isActiveHealthCheck reports whether req did not come through a Caddy HTTP
// server, i.e. it is reverse_proxy's own active health check.
func isActiveHealthCheck(req *http.Request) bool {
	return req.Context().Value(caddyhttp.VarsCtxKey) == nil
}

func limitResponse(req *http.Request) *http.Response {
	h := http.Header{}
	h.Set("Retry-After", "1")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Content-Length", "0")
	return &http.Response{
		Status:        strconv.Itoa(http.StatusServiceUnavailable) + " " + http.StatusText(http.StatusServiceUnavailable),
		StatusCode:    http.StatusServiceUnavailable,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          http.NoBody,
		ContentLength: 0,
		Request:       req,
	}
}

type releaseBody struct {
	io.ReadCloser
	release func()
}

func (b *releaseBody) Close() error {
	err := b.ReadCloser.Close()
	b.release()
	return err
}

// releaseRWBody keeps io.Writer for 101 Switching Protocols bodies, which
// reverse_proxy type-asserts to io.ReadWriteCloser.
type releaseRWBody struct {
	io.ReadWriteCloser
	release func()
}

func (b *releaseRWBody) Close() error {
	err := b.ReadWriteCloser.Close()
	b.release()
	return err
}

// CloseWrite passes the half-close through: net/http's 101 body has it, and
// reverse_proxy's tunnel copier type-asserts it to forward a clean EOF in
// one direction while the other keeps draining. Hiding it would end the
// whole tunnel on the first EOF.
func (b *releaseRWBody) CloseWrite() error {
	if cw, ok := b.ReadWriteCloser.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return http.ErrNotSupported
}

func wrapBody(body io.ReadCloser, release func()) io.ReadCloser {
	if rw, ok := body.(io.ReadWriteCloser); ok {
		return &releaseRWBody{ReadWriteCloser: rw, release: release}
	}
	return &releaseBody{ReadCloser: body, release: release}
}
