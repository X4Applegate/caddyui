// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// e2eCaddyBinary is a real caddy: $CADDY_BIN, else `caddy` on PATH. CI sets
// CADDY_BIN, so the test fails there instead of skipping.
func e2eCaddyBinary(t *testing.T) string {
	t.Helper()
	if b := os.Getenv("CADDY_BIN"); b != "" {
		return b
	}
	if b, err := exec.LookPath("caddy"); err == nil {
		return b
	}
	if os.Getenv("CI") == "true" {
		t.Fatal("CI=true but no caddy binary: set CADDY_BIN")
	}
	t.Skip("SKIPPED: no caddy binary (set CADDY_BIN or put caddy on PATH)")
	return ""
}

func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// Issue #293, in a real Caddy: the sync recognises the preview's config in
// what Caddy returns for it (GET /config/ after POST /load compares equal),
// so the save's snapshot is the config from before the preview, with the
// route added through the Caddy API. Every listener is on 127.0.0.1 high
// ports and automatic HTTPS is off.
func TestIssue293PreviewBeforeMatchesRealCaddy(t *testing.T) {
	bin := e2eCaddyBinary(t)
	adminAddr, httpAddr := freeLocalAddr(t), freeLocalAddr(t)
	initial := map[string]any{
		"admin": map[string]any{"listen": adminAddr},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
			"listen":          []any{httpAddr},
			"automatic_https": map[string]any{"disable": true},
			"routes":          []any{},
		}}}},
	}
	b, _ := json.Marshal(initial)
	dir := t.TempDir()
	fn := filepath.Join(dir, "c.json")
	if err := os.WriteFile(fn, b, 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "--config", fn)
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	logf, _ := os.Create(filepath.Join(dir, "caddy.log"))
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait(); logf.Close() }) // by its own PID
	cl := caddy.New("http://"+adminAddr, "", "")
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, _, err := cl.FetchConfig(); err == nil {
			break
		}
		if time.Now().After(deadline) {
			out, _ := os.ReadFile(logf.Name())
			t.Fatalf("caddy did not start:\n%s", out)
		}
		time.Sleep(50 * time.Millisecond)
	}

	// The route "added through the Caddy API" (step 2 of the report).
	ext := map[string]any{"@id": "ext-293", "match": []any{map[string]any{"host": []any{externalRouteHost}}},
		"handle": []any{map[string]any{"handler": "static_response", "body": "external", "status_code": 200}}, "terminal": true}
	// PutPath is a POST, which appends one route to the array.
	if err := cl.PutPath("/config/apps/http/servers/srv0/routes", ext); err != nil {
		t.Fatal(err)
	}

	// The preview: CaddyUI's routes replace srv0's, as applyRoutes does.
	// The route is a full proxy host, so numbers, durations, nested lists
	// and headers all round-trip through Caddy.
	s := &Server{}
	current, currentJSON, err := cl.FetchConfig()
	if err != nil {
		t.Fatal(err)
	}
	proposed, _ := deepCopyMap(current)
	route := caddy.BuildProxyRoute(models.ProxyHost{ID: 1, Domains: "app-293.example.test", ForwardScheme: "http",
		ForwardHost: "127.0.0.1", ForwardPort: 9, Enabled: true, HealthCheckURI: "/health", HealthCheckIntervalSec: 30,
		UpstreamTimeoutSec: 30, MaxRequestBodyMB: 5, KeepaliveConns: 8, WebsocketSupport: true, SecurityHeadersEnabled: true,
		CustomReqHeaders: `{"X-Test":"1"}`}, nil)
	applyRoutes(proposed, []any{route})
	if err := cl.LoadConfig(proposed); err != nil {
		t.Fatalf("caddy refused the preview config: %v", err)
	}
	s.recordPreviewBefore(7, current, currentJSON, proposed, false)

	// The sync: what Caddy returns now must be recognised as the preview's.
	_, liveJSON, err := cl.FetchConfig()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(liveJSON, externalRouteHost) {
		t.Fatal("test setup: the preview kept the external route")
	}
	_, beforeJSON := s.syncBefore(7, nil, liveJSON)
	if !strings.Contains(beforeJSON, externalRouteHost) {
		lk, _ := canonicalConfigJSON(liveJSON)
		pk, _ := canonicalConfigJSON(proposed)
		t.Fatalf("the sync did not recognise the preview's config in Caddy's answer, so the snapshot lost the external route\nlive:   %s\nloaded: %s", lk, pk)
	}
}
