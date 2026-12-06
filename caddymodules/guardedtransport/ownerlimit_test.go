// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// limitedTransport provisions a guarded transport with owner_key/max_inflight
// and, for the test only, dials loopback directly (the guard would refuse
// the httptest upstream).
func limitedTransport(t *testing.T, owner string, max int) *Transport {
	t.Helper()
	tr := &Transport{OwnerKey: owner, MaxInflight: max}
	if err := tr.Provision(provisionCtx(t)); err != nil {
		t.Fatal(err)
	}
	tr.HTTPTransport.Transport.DialContext = (&net.Dialer{}).DialContext
	return tr
}

// get sends a request the way reverse_proxy sends proxied traffic: its
// context carries caddyhttp.VarsCtxKey, as Server.ServeHTTP sets it.
func get(t *testing.T, tr http.RoundTripper, url string) *http.Response {
	t.Helper()
	ctx := context.WithValue(context.Background(), caddyhttp.VarsCtxKey, map[string]any{})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestOwnerInflightLimit(t *testing.T) {
	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "ok")
	}))
	defer up.Close()

	// Two routes (transports) of the same account share the limit.
	a := limitedTransport(t, "test-owner-limit-1", 2)
	b := limitedTransport(t, "test-owner-limit-1", 2)
	other := limitedTransport(t, "test-owner-limit-2", 2)

	r1 := get(t, a, up.URL)
	r2 := get(t, b, up.URL)
	if r1.StatusCode != 200 || r2.StatusCode != 200 {
		t.Fatalf("first two: %d %d", r1.StatusCode, r2.StatusCode)
	}
	before := hits.Load()
	r3 := get(t, a, up.URL)
	if r3.StatusCode != http.StatusServiceUnavailable || r3.Header.Get("Retry-After") != "1" {
		t.Fatalf("third: status %d retry-after %q, want 503 / 1", r3.StatusCode, r3.Header.Get("Retry-After"))
	}
	if hits.Load() != before {
		t.Fatal("over-limit request reached the upstream")
	}
	_ = r3.Body.Close()

	// Another account is not affected.
	ro := get(t, other, up.URL)
	if ro.StatusCode != 200 {
		t.Fatalf("other owner: %d", ro.StatusCode)
	}
	_ = ro.Body.Close()

	// Closing a body frees its slot; closing twice frees only one.
	_ = r1.Body.Close()
	_ = r1.Body.Close()
	r4 := get(t, b, up.URL)
	if r4.StatusCode != 200 {
		t.Fatalf("after release: %d", r4.StatusCode)
	}
	r5 := get(t, a, up.URL)
	if r5.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("double close freed two slots: %d", r5.StatusCode)
	}
	_ = r2.Body.Close()
	_ = r4.Body.Close()
	if n := ownerCounter("test-owner-limit-1").Load(); n != 0 {
		t.Fatalf("counter leaked: %d", n)
	}
}

func TestOwnerInflightReleasedOnError(t *testing.T) {
	tr := limitedTransport(t, "test-owner-limit-err", 1)
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr, nil)
	if _, err := tr.RoundTrip(req); err == nil {
		t.Fatal("want dial error")
	}
	if n := ownerCounter("test-owner-limit-err").Load(); n != 0 {
		t.Fatalf("counter after error: %d", n)
	}
}

func TestOwnerInflightUnsetIsUnlimited(t *testing.T) {
	for _, tr := range []*Transport{
		{OwnerKey: "x"}, {MaxInflight: 3},
	} {
		if err := tr.Provision(provisionCtx(t)); err != nil {
			t.Fatal(err)
		}
		if tr.inflight != nil {
			t.Fatalf("%+v: limit armed without both fields", tr.OwnerKey)
		}
	}
	bad := &Transport{OwnerKey: "x", MaxInflight: -1}
	if err := bad.Provision(provisionCtx(t)); err == nil {
		t.Fatal("negative max_inflight accepted")
	}
}

func TestWrapBodyKeepsWriter(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c2.Close()
	var n int
	b := wrapBody(c1, func() { n++ })
	if _, ok := b.(io.ReadWriteCloser); !ok {
		t.Fatal("101 body lost io.Writer")
	}
	_ = b.Close()
	if n != 1 {
		t.Fatalf("release calls: %d", n)
	}
}

// The tunnel copier needs CloseWrite to half-close one direction (T-1153).
func TestWrapBodyKeepsCloseWrite(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			_, _ = io.Copy(io.Discard, c)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := wrapBody(c, func() {})
	defer b.Close()
	cw, ok := b.(interface{ CloseWrite() error })
	if !ok {
		t.Fatal("101 body lost CloseWrite")
	}
	if err := cw.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
}

// TestOwnerInflightHealthCheckExempt: an account at its limit still gets real
// answers to its active health checks (no VarsCtxKey), so its upstreams are
// not marked down by its own 503s (T-1156).
func TestOwnerInflightHealthCheckExempt(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer up.Close()

	tr := limitedTransport(t, "test-owner-hc-1", 1)
	r1 := get(t, tr, up.URL) // holds the only slot
	if r1.StatusCode != 200 {
		t.Fatalf("first: %d", r1.StatusCode)
	}
	if r := get(t, tr, up.URL); r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("proxied over limit: %d, want 503", r.StatusCode)
	}
	hc, _ := http.NewRequest(http.MethodGet, up.URL, nil)
	res, err := tr.RoundTrip(hc)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != 200 {
		t.Fatalf("health check at limit: %d, want 200", res.StatusCode)
	}
	res.Body.Close()
	if n := tr.inflight.Load(); n != 1 {
		t.Fatalf("in-flight after health check: %d, want 1 (not counted)", n)
	}
	r1.Body.Close()
}
