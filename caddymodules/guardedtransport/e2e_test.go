// SPDX-License-Identifier: Apache-2.0

package guardedtransport

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestE2EHostnameResolvingToLoopback runs a real Caddy in-process: a route on
// the guarded transport whose upstream is a HOSTNAME resolving to 127.0.0.1
// (what a rebound name looks like at dial time) answers 502 and the refusal is
// logged; the same route on the stock `http` transport reaches the upstream.
// The image-level variant (xcaddy build) is scripts/guarded-transport-e2e.sh.
func TestE2EHostnameResolvingToLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a Caddy instance")
	}
	addrs, err := net.LookupHost("localhost")
	if err != nil || len(addrs) == 0 {
		t.Skipf("localhost does not resolve here: %v", err)
	}
	backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "internal-secret")
	})}
	bln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go backend.Serve(bln)
	defer backend.Close()
	bport := bln.Addr().(*net.TCPAddr).Port

	guardedPort, plainPort, adminPort := freePort(t), freePort(t), freePort(t)
	logFile := filepath.Join(t.TempDir(), "caddy.log")
	route := func(protocol string) []any {
		return []any{map[string]any{"handle": []any{map[string]any{
			"handler":   "reverse_proxy",
			"transport": map[string]any{"protocol": protocol},
			"upstreams": []any{map[string]any{"dial": fmt.Sprintf("localhost:%d", bport)}},
		}}}}
	}
	cfg := map[string]any{
		"admin": map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", adminPort)},
		"logging": map[string]any{"logs": map[string]any{"default": map[string]any{
			"writer":  map[string]any{"output": "file", "filename": logFile},
			"encoder": map[string]any{"format": "json"},
			"level":   "INFO",
		}}},
		"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
			"guarded": map[string]any{"listen": []any{fmt.Sprintf("127.0.0.1:%d", guardedPort)}, "routes": route("caddyui_guarded"), "automatic_https": map[string]any{"disable": true}},
			"plain":   map[string]any{"listen": []any{fmt.Sprintf("127.0.0.1:%d", plainPort)}, "routes": route("http"), "automatic_https": map[string]any{"disable": true}},
		}}},
	}
	raw, _ := json.Marshal(cfg)
	if err := caddy.Load(raw, true); err != nil {
		t.Fatalf("caddy load: %v", err)
	}
	defer caddy.Stop() //nolint:errcheck

	cl := &http.Client{Timeout: 5 * time.Second}
	get := func(port int) (int, string) {
		resp, err := cl.Get(fmt.Sprintf("http://127.0.0.1:%d/", port))
		if err != nil {
			t.Fatalf("GET :%d: %v", port, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get(plainPort); code != 200 || body != "internal-secret" {
		t.Fatalf("control (stock http transport): %d %q, want 200 internal-secret", code, body)
	}
	if code, body := get(guardedPort); code != http.StatusBadGateway || strings.Contains(body, "internal-secret") {
		t.Fatalf("guarded transport: %d %q, want 502 without the upstream's body", code, body)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		f, _ := os.Open(logFile)
		found := false
		if f != nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				l := sc.Text()
				if strings.Contains(l, "upstream dial refused") && strings.Contains(l, fmt.Sprintf("localhost:%d", bport)) && strings.Contains(l, "127.0.0.1") {
					found = true
				}
			}
			f.Close()
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the refused dial was not logged")
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestE2EProvisionRefusalFailsLoad: a config putting HTTP/3 on the guarded
// transport is rejected as a whole, not loaded unguarded.
func TestE2EProvisionRefusalFailsLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a Caddy instance")
	}
	cfg := fmt.Sprintf(`{"admin":{"disabled":true},"apps":{"http":{"servers":{"s":{"listen":["127.0.0.1:%d"],"automatic_https":{"disable":true},
	  "routes":[{"handle":[{"handler":"reverse_proxy","transport":{"protocol":"caddyui_guarded","versions":["3"],"tls":{}},"upstreams":[{"dial":"example.com:443"}]}]}]}}}}}`, freePort(t))
	err := caddy.Load([]byte(cfg), true)
	if err == nil {
		_ = caddy.Stop()
		t.Fatal("load with HTTP/3 on the guarded transport succeeded")
	}
	if !strings.Contains(err.Error(), "HTTP/3") {
		t.Fatalf("unexpected error: %v", err)
	}
}
