// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1010: every ProxyHost string field set to garbage must still yield a
// route Caddy accepts (the builder leaves invalid stored values out), so one
// host cannot block the sync of its whole server. Save-time refusal is
// covered in internal/server; this is the sync-side safety net.
var garbageSamples = []string{"bad(", "x y", "{", "}", `"`, "\\", "a\nb", "-1", "::::"}

// garbageSkip: fields whose garbage is handled by a different layer.
var garbageSkip = map[string]string{
	"AdvancedConfig": "merged by the sync, guarded separately",
}

func TestEveryStringFieldGarbageStillValidates(t *testing.T) {
	bin := imageCaddy(t)
	dir := t.TempDir()
	writeTestCert(t, dir)
	typ := reflect.TypeOf(models.ProxyHost{})
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		if !f.IsExported() || f.Type.Kind() != reflect.String || routeFieldSkip[f.Name] != "" || garbageSkip[f.Name] != "" {
			continue
		}
		if _, noRoute := routeFieldNoRoute[f.Name]; noRoute && f.Name != "UpstreamTLSClientKeyFile" {
			continue
		}
		t.Run(f.Name, func(t *testing.T) {
			t.Parallel()
			var cfgRoutes []any
			for _, g := range garbageSamples {
				for _, scheme := range []string{"http", "https"} {
					p := routeFieldHost(scheme, f.Name)
					reflect.ValueOf(&p).Elem().FieldByName(f.Name).SetString(g)
					if f.Name == "UpstreamTLSClientCertFile" {
						p.UpstreamTLSClientKeyFile = routeFieldString["UpstreamTLSClientKeyFile"]
					}
					if f.Name == "UpstreamTLSClientKeyFile" {
						p.UpstreamTLSClientCertFile = routeFieldString["UpstreamTLSClientCertFile"]
					}
					cfgRoutes = append(cfgRoutes, BuildProxyRoute(p, nil))
				}
			}
			// One server per route so a failure names the culprit sample.
			for n, r := range cfgRoutes {
				cfg := map[string]any{"apps": map[string]any{"http": map[string]any{"servers": map[string]any{
					"s": map[string]any{"listen": []any{":18099"}, "routes": []any{r}}}}}}
				b, _ := json.Marshal(cfg)
				fn := filepath.Join(dir, fmt.Sprintf("g-%s-%d.json", f.Name, n))
				if err := os.WriteFile(fn, b, 0o644); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(bin, "validate", "--config", fn).CombinedOutput(); err != nil {
					lines := strings.Split(strings.TrimSpace(string(out)), "\n")
					msg := lines[len(lines)-1]
					if len(msg) > 200 {
						msg = "…" + msg[len(msg)-200:]
					}
					t.Errorf("%s=%q: caddy validate failed: %s", f.Name, garbageSamples[n/2], msg)
				}
			}
		})
	}
}
