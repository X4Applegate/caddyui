// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

func startETagCaddy(t *testing.T) (*caddy.Client, map[string]any, map[string]any, string) {
	t.Helper()
	bin := e2eCaddyBinary(t)
	dir := t.TempDir()
	addr := freeLocalAddr(t)
	original := map[string]any{"admin": map[string]any{"listen": addr}}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	configFile := filepath.Join(dir, "caddy.json")
	if err := os.WriteFile(configFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "run", "--config", configFile)
	cmd.Env = append(os.Environ(), "HOME="+dir, "XDG_DATA_HOME="+dir, "XDG_CONFIG_HOME="+dir)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	client := caddy.New("http://"+addr, "", "")
	deadline := time.Now().Add(5 * time.Second)
	var stale map[string]any
	var initialTag string
	for {
		stale, _, initialTag, err = client.FetchConfigVersion()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Caddy did not start: %v", err)
		}
		time.Sleep(30 * time.Millisecond)
	}
	if initialTag == "" {
		t.Fatal("Caddy did not return an ETag")
	}

	return client, original, stale, initialTag
}
func TestConditionalConfigWriteWithRealCaddy(t *testing.T) {
	client, original, stale, initialTag := startETagCaddy(t)
	// Simulate a separate writer changing the live config after our read.
	if err := client.LoadConfig(map[string]any{
		"admin": original["admin"],
		"apps":  map[string]any{"http": map[string]any{}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := client.ReplaceConfigIfMatch(stale, initialTag); !errors.Is(err, caddy.ErrConfigChanged) {
		t.Fatalf("stale write error = %v, want ErrConfigChanged", err)
	}
	live, _, currentTag, err := client.FetchConfigVersion()
	if err != nil {
		t.Fatal(err)
	}
	if currentTag == "" || currentTag == initialTag || live["apps"] == nil {
		t.Fatalf("concurrent change not retained: tag %q, config %v", currentTag, live)
	}

	// A new, explicit operation can use the current ETag.
	if err := client.ReplaceConfigIfMatch(original, currentTag); err != nil {
		t.Fatalf("current write: %v", err)
	}
	applied, _, _, err := client.FetchConfigVersion()
	if err != nil {
		t.Fatal(err)
	}
	if applied["apps"] != nil {
		t.Fatalf("explicit write was not applied: %v", applied)
	}
}

func localSyncCaddy(t *testing.T) (*caddy.Client, string) {
	t.Helper()
	client, _, live, _ := startETagCaddy(t)
	// Full sync normally binds :80 and :443. Keep real Caddy on unprivileged
	// loopback listeners and leave the routes and conditional headers intact.
	target, err := url.Parse(client.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	// Map listeners in both directions so the next live read still matches
	// the config the sync wrote. Do not change ETag or If-Match.
	httpAddr, httpsAddr := freeLocalAddr(t), freeLocalAddr(t)
	rewrite := func(body io.ReadCloser, fromHTTP, fromHTTPS, toHTTP, toHTTPS string) (io.ReadCloser, int64, error) {
		defer body.Close()
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, 0, err
		}
		for from, to := range map[string]string{fromHTTP: toHTTP, fromHTTPS: toHTTPS} {
			b = bytes.ReplaceAll(b, []byte(`"listen":["`+from+`"]`), []byte(`"listen":["`+to+`"]`))
		}
		return io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		if resp.Request.Method != "GET" || resp.Request.URL.Path != "/config/" {
			return nil
		}
		var err error
		resp.Body, resp.ContentLength, err = rewrite(resp.Body, httpAddr, httpsAddr, ":80", ":443")
		resp.Header.Del("Content-Length")
		return err
	}
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Host = target.Host
		if r.Method == "POST" && r.URL.Path == "/config/" {
			var err error
			r.Body, r.ContentLength, err = rewrite(r.Body, ":80", ":443", httpAddr, httpsAddr)
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(api.Close)
	// Automatic HTTPS opens its own redirect listener, independent of
	// the explicit listen addresses rewritten by the proxy above.
	redirect, err := netip.ParseAddrPort(freeLocalAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	live["apps"] = map[string]any{"http": map[string]any{"http_port": redirect.Port()}}
	if err := client.LoadConfig(live); err != nil {
		t.Fatal(err)
	}
	return client, api.URL
}

func TestETagRealCaddyRefusedTenant(t *testing.T) {
	client, endpoint := localSyncCaddy(t)
	f := newGuardedFixture(t, true)
	srv, err := models.GetCaddyServer(f.conn, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	srv.AdminURL = endpoint
	if err := models.UpdateCaddyServer(f.conn, srv); err != nil {
		t.Fatal(err)
	}
	addHost(t, f, f.adminID, "admin.example.test")
	bad := models.RawRoute{Label: "invalid regexp", Enabled: true, JSONData: `{"match":[{"host":["tenant.example.test"],"path_regexp":{"pattern":"["}}],"handle":[{"handler":"static_response","body":"bad"}]}`}
	if _, err := models.CreateRawRoute(f.conn, f.sid, f.tenantID, &bad); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	warning := f.s.syncWarningFor(f.sid)
	if warning == nil || len(warning.Skipped) != 1 || warning.Skipped[0].Why != caddy.GuardSkipCaddyRefused || warning.Skipped[0].OwnerID != f.tenantID {
		t.Fatalf("expected one refused tenant route: %+v", warning)
	}
	_, raw, _, err := client.FetchConfigVersion()
	if err != nil || !strings.Contains(raw, "admin.example.test") || strings.Contains(raw, "tenant.example.test") {
		t.Fatalf("expected only the valid host: %v %s", err, raw)
	}
}

// Caddy 2.11 panics on a null upstream: it drops the connection, keeps the
// old config running and shows the new one on /config/. That must stay an
// error, or a save would be reported as applied when it is not.
func TestConfigThatPanicsCaddyIsNeverReportedAsApplied(t *testing.T) {
	for _, tagged := range []bool{false, true} {
		client, original, _, tag := startETagCaddy(t)
		bad := map[string]any{"admin": original["admin"], "apps": map[string]any{"http": map[string]any{"servers": map[string]any{"srv0": map[string]any{
			"listen": []any{"127.0.0.1:0"},
			"routes": []any{map[string]any{"handle": []any{map[string]any{"handler": "reverse_proxy", "upstreams": []any{nil}}}}},
		}}}}}
		var err error
		if tagged {
			err = client.ReplaceConfigIfMatch(bad, tag)
		} else {
			err = client.LoadConfig(bad)
		}
		if err == nil || errors.Is(err, caddy.ErrConfigChanged) {
			t.Errorf("tagged=%t: error = %v, want Caddy's failure", tagged, err)
		}
		t.Logf("tagged=%t: %v", tagged, err)
		// A good config still loads afterwards.
		if err := client.LoadConfig(original); err != nil {
			t.Errorf("tagged=%t: Caddy did not recover: %v", tagged, err)
		}
	}
}
