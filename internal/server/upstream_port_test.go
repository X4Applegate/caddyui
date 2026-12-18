// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/models"
)

func TestUpstreamHealthPortFallback(t *testing.T) {
	// No entry for this host in Caddy's upstream map, so the Port dot
	// must use the direct probe.
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[]"))
	}))
	defer admin.Close()
	s := newPublicHealthTestServer(t)
	if err := models.UpdateCaddyServer(s.DB, &models.CaddyServer{ID: 1, Name: "Primary", AdminURL: admin.URL}); err != nil {
		t.Fatal(err)
	}

	// A virtual host can accept TCP and close requests for the bare IP
	// without sending an HTTP response.
	var requests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		panic(http.ErrAbortHandler)
	}))
	defer upstream.Close()
	addr := upstream.Listener.Addr().(*net.TCPAddr)
	id, err := models.CreateProxyHost(s.DB, 1, 0, &models.ProxyHost{
		Domains: "app.example.test", ForwardScheme: "http", Enabled: true,
		ForwardHost: addr.IP.String(), ForwardPort: addr.Port,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.appHealth = map[int64]appHealthEntry{id: {Status: "down", Code: 503}}
	check := func() upstreamHealthResult {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/upstream-health", nil)
		user := &models.User{ID: 1, Role: models.RoleAdmin}
		req = req.WithContext(context.WithValue(req.Context(), auth.ContextUserKey, user))
		rec := httptest.NewRecorder()
		s.apiUpstreamHealth(rec, req)
		var results []upstreamHealthResult
		if err := json.Unmarshal(rec.Body.Bytes(), &results); err != nil || len(results) != 1 {
			t.Fatalf("unexpected health response (%v): %s", err, rec.Body.String())
		}
		return results[0]
	}

	got := check()
	if got.Status != "ok" || got.Error != "" {
		t.Errorf("listening port reported as %q: %s", got.Status, got.Error)
	}
	if got.AppStatus != "down" || got.AppCode != 503 {
		t.Errorf("port check changed app health: %+v", got)
	}
	upstream.Close()
	if requests.Load() != 0 {
		t.Errorf("port check sent %d HTTP requests", requests.Load())
	}
	if got := check(); got.Status != "error" || got.Error == "" {
		t.Errorf("closed port should report a connection error: %+v", got)
	}
}
