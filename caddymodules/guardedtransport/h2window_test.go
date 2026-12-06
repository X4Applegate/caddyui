// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	"golang.org/x/net/http2"
)

// TestH2StreamWindow checks, on the wire, the per-stream receive window
// the provisioned transport advertises to an HTTP/2 upstream
// (SETTINGS_INITIAL_WINDOW_SIZE in the client's first SETTINGS frame), for
// h2c and for HTTPS with Caddy's default versions (T-1124). Go's default is
// 4 MiB. The guard's DialContext refuses loopback, so the test dials
// through a plain dialer: the window is set on the transport, not the dial.
func TestH2StreamWindow(t *testing.T) {
	for _, c := range []struct {
		name     string
		tls      bool
		versions []string
	}{
		{"h2c", false, []string{"h2c", "2"}},
		{"https default versions", true, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			ht := reverseproxy.HTTPTransport{Versions: c.versions}
			if c.tls {
				ht.TLS = &reverseproxy.TLSConfig{InsecureSkipVerify: true}
			}
			tr := &Transport{HTTPTransport: ht}
			if err := tr.Provision(provisionCtx(t)); err != nil {
				t.Fatal(err)
			}
			if got := initialWindow(t, tr.Transport, c.tls); got != H2StreamWindow {
				t.Errorf("guarded transport advertises a stream window of %d, want %d", got, H2StreamWindow)
			}
			// Control: the stock transport, same settings, keeps Go's 4 MiB,
			// so the test sees the window it is meant to.
			stock := &reverseproxy.HTTPTransport{Versions: c.versions, TLS: ht.TLS}
			if err := stock.Provision(provisionCtx(t)); err != nil {
				t.Fatal(err)
			}
			if got := initialWindow(t, stock.Transport, c.tls); got != 4<<20 {
				t.Errorf("stock transport advertises %d, want Go's 4 MiB", got)
			}
		})
	}
}

// initialWindow sends one request through rt to a listener that reads the
// client preface and first SETTINGS frame, and returns its
// SETTINGS_INITIAL_WINDOW_SIZE (65535, HTTP/2's default, if absent).
func initialWindow(t *testing.T, rt *http.Transport, useTLS bool) uint32 {
	t.Helper()
	var d net.Dialer
	rt.DialContext = d.DialContext // bypass the guard (loopback), see above
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if useTLS {
		cert := httptest.NewUnstartedServer(nil)
		cert.EnableHTTP2 = true
		cert.StartTLS()
		cfg := cert.TLS.Clone()
		cert.Close()
		cfg.NextProtos = []string{"h2"}
		ln = tls.NewListener(ln, cfg)
	}
	got := make(chan uint32, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		pre := make([]byte, len(http2.ClientPreface))
		if _, err := io.ReadFull(conn, pre); err != nil || string(pre) != http2.ClientPreface {
			got <- 0
			return
		}
		f, err := http2.NewFramer(nil, conn).ReadFrame()
		sf, ok := f.(*http2.SettingsFrame)
		if err != nil || !ok {
			got <- 0
			return
		}
		w, ok := sf.Value(http2.SettingInitialWindowSize)
		if !ok {
			w = 65535
		}
		got <- w
	}()
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+ln.Addr().String()+"/", nil)
	go func() {
		if resp, err := rt.RoundTrip(req); err == nil {
			resp.Body.Close()
		}
	}()
	select {
	case w := <-got:
		if w == 0 {
			t.Fatal("the upstream did not get an HTTP/2 preface and SETTINGS frame")
		}
		return w
	case <-time.After(5 * time.Second):
		t.Fatal("no connection to the upstream")
	}
	return 0
}
