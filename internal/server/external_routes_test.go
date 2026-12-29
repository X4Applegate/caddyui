// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestExternalRouteInventory(t *testing.T) {
	route := func(host, secret string) map[string]any {
		return map[string]any{"match": []map[string]any{{"host": []string{host}}}, "handle": []any{map[string]any{"handler": "headers", "request": map[string]any{"set": map[string][]string{"Authorization": {secret}}}}}}
	}
	a, b := route("a.example.test", "secret-a"), route("b.example.test", "secret-b")
	anonymous := map[string]any{"handle": []any{map[string]any{"handler": "static_response", "body": "secret-body"}}}
	inventory := func(routes ...any) routeInventory {
		t.Helper()
		cfg := map[string]any{}
		applyRoutes(cfg, routes)
		servers := configGet(cfg, []string{"apps", "http", "servers"}).(map[string]any)
		servers["unmanaged"] = servers["srv0"]
		inv, err := inventoryRoutes(cfg)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(inv)
		if strings.Contains(string(raw), "secret-") || strings.Contains(string(raw), "unmanaged") {
			t.Fatal("unexpected data in route inventory")
		}
		// A live read decodes the typed values produced by the builder.
		encoded, _ := json.Marshal(cfg)
		var decoded map[string]any
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}
		got, err := inventoryRoutes(decoded)
		if err != nil || len(routeDifferences(inv, got)) != 0 {
			t.Fatal("round trip changed the route inventory")
		}
		return inv
	}
	base := inventory(a, b)
	for _, tc := range []struct {
		name string
		live routeInventory
		want []routeChange
	}{
		{"unchanged", inventory(a, b), nil},
		{"same host", inventory(route("a.example.test", "secret-c"), b), []routeChange{{"srv0", "a.example.test", "changed"}}},
		{"removed", inventory(a), []routeChange{{"srv0", "b.example.test", "removed"}}},
		{"no matcher", inventory(anonymous, a, b), []routeChange{{"srv0", "", "added"}}},
		{"duplicate", inventory(a, a, b), []routeChange{{"srv0", "a.example.test", "changed"}}},
		{"order", inventory(b, a), []routeChange{{"srv0", "", "reordered"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := routeDifferences(base, tc.live); !slices.Equal(got, tc.want) {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
	cfg := map[string]any{}
	applyPlainHTTPServer(cfg, []any{a})
	servers := configGet(cfg, []string{"apps", "http", "servers"}).(map[string]any)
	servers[rawListenServerPrefix+"8080"] = map[string]any{"routes": []any{b}}
	other, err := inventoryRoutes(cfg)
	if err != nil || len(other["caddyui_http"]) != 1 || len(other[rawListenServerPrefix+"8080"]) != 1 {
		t.Fatalf("missing managed listener: %v %v", other, err)
	}
}

// Insert a route through a different writer, before CaddyUI even reads the ETag.
func addExternalRoute(t *testing.T, a *tagAdmin, host string) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	cfg := a.store.live.(map[string]any)
	srv := configGet(cfg, []string{"apps", "http", "servers", "srv0"}).(map[string]any)
	routes, _ := srv["routes"].([]any)
	route := map[string]any{
		"match":  []any{map[string]any{"host": []any{host}}},
		"handle": []any{map[string]any{"handler": "static_response", "body": "external"}},
	}
	srv["routes"] = append(routes, route)
	a.version++
}

func TestExternalRouteBeforePreview(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.sync(t)
	addExternalRoute(t, a, "outside.example.test")
	before := len(a.writes)
	w := saveTaggedHost(t, f)
	if w.Code != http.StatusSeeOther || f.s.syncErrorFor(f.sid) != nil {
		t.Fatalf("save failed: status %d, sync error %v", w.Code, f.s.syncErrorFor(f.sid))
	}
	if len(a.writes)-before != 2 {
		t.Fatalf("expected the preview and final write only, got %v", a.writes[before:])
	}
	if strings.Contains(f.liveJSON(), "outside.example.test") {
		t.Fatal("reporting an external change must not change the routes CaddyUI deploys")
	}
	snaps := f.autoSnapshots(t)
	if len(snaps) == 0 || !strings.Contains(snaps[0].ConfigJSON, "outside.example.test") {
		t.Fatal("the snapshot must still contain the external route from before the preview")
	}
	ref := readRouteRef(t, f)
	if !slices.Equal(ref.Last, []routeChange{{"srv0", "outside.example.test", "added"}}) || ref.SeenAt.IsZero() {
		t.Fatalf("report must use the pre-preview routes, got %+v", ref.Last)
	}
}

func readRouteRef(t *testing.T, f *snap293Fixture) routeReference {
	t.Helper()
	srv, err := models.GetCaddyServer(f.s.DB, f.sid)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := f.s.routeReference(f.sid, srv.AdminURL)
	if err != nil {
		t.Fatal(err)
	}
	return ref
}

func TestExternalRouteReference(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(map[bool]string{true: "legacy", false: "etag"}[legacy], func(t *testing.T) {
			f := newSnap293Fixture(t)
			a := withTags(t, f)
			a.omitTag = legacy
			f.sync(t)
			if ref := readRouteRef(t, f); len(ref.Written["srv0"]) == 0 || len(ref.Last) != 0 {
				t.Fatal("the first sync must only establish a reference")
			}
			if _, err := models.CreateProxyHost(f.s.DB, f.sid, 0, &models.ProxyHost{Domains: "edited.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.6", ForwardPort: 8090, Enabled: true, SSLEnabled: true}); err != nil {
				t.Fatal(err)
			}
			f.sync(t)
			if ref := readRouteRef(t, f); len(ref.Last) != 0 {
				t.Fatalf("DB edit reported as external: %+v", ref.Last)
			}
			addExternalRoute(t, a, "outside.example.test")
			f.sync(t)
			ref := readRouteRef(t, f)
			if len(ref.Last) != 1 || ref.Last[0].Hosts != "outside.example.test" {
				t.Fatalf("missing external change: %+v", ref.Last)
			}
			f.sync(t)
			if next := readRouteRef(t, f); !ref.SeenAt.Equal(next.SeenAt) || next.Notified != "" {
				t.Fatal("repeated sync should keep the dated report without another alert")
			}
		})
	}
}

func TestExternalRouteReferenceIsolation(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	f.sync(t)
	srv, _ := models.GetCaddyServer(f.s.DB, f.sid)
	for _, tc := range []struct {
		id       int64
		endpoint string
	}{{f.sid + 1, srv.AdminURL}, {f.sid, "http://other.example.test:2019"}} {
		if ref, err := f.s.routeReference(tc.id, tc.endpoint); err != nil || ref.Written != nil {
			t.Fatal("shared reference across servers or endpoints")
		}
	}
	original, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid))
	a.before = func(a *tagAdmin, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/config/" {
			a.changeOutside()
		}
	}
	if err := f.s.syncCaddy(f.sid, false); err == nil {
		t.Fatal("expected a conditional write conflict")
	}
	if got, _ := models.GetSetting(f.s.DB, routeReferenceKey(f.sid)); got != original {
		t.Fatal("changed the reference on a failed write")
	}
}

func TestExternalRouteNotice(t *testing.T) {
	f := newSnap293Fixture(t)
	messages := make(chan string, 8)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		messages <- string(b)
	}))
	defer receiver.Close()
	if err := models.SetSetting(f.s.DB, settingNotifyNtfyURL, receiver.URL); err != nil {
		t.Fatal(err)
	}
	sync := func(body string) {
		t.Helper()
		cfg := map[string]any{}
		applyRoutes(cfg, []any{map[string]any{"handle": []any{map[string]any{"body": body}}}})
		f.s.recordRouteSync(f.sid, "http://example.test", cfg, map[string]any{})
	}
	received := func() {
		t.Helper()
		select {
		case msg := <-messages:
			if !strings.Contains(msg, "/import") || strings.Contains(msg, "secret") {
				t.Fatalf("unexpected notice: %s", msg)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing route notice")
		}
	}
	sync("initial")
	sync("secret-a")
	received()
	sync("secret-a")
	sync("secret-b")
	received()
	receiver.Close()
	if len(messages) != 0 {
		t.Fatal("duplicate notification")
	}
}
