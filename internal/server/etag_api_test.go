// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestETagAPILateConflict(t *testing.T) {
	f := newSnap293Fixture(t)
	a := withTags(t, f)
	a.before = func(a *tagAdmin, r *http.Request) {
		if a.version == 0 && r.Method == http.MethodPost && r.URL.Path == "/config/" {
			a.changeOutside()
			a.before = nil
		}
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/proxy-hosts", strings.NewReader(`{"domains":"api.example.test","forward_scheme":"http","forward_host":"203.0.113.10","forward_port":8080,"enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.s.apiV1CreateProxyHost(w, asUser(req, f.sid, f.admin, nil))
	var body struct {
		Error string
		ID    int64
		Saved bool
	}
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &body) != nil || !strings.Contains(body.Error, "saved in CaddyUI") || !strings.Contains(body.Error, "changed outside CaddyUI") {
		t.Fatalf("want explicit JSON conflict, got %d: %s", w.Code, w.Body.String())
	}
	hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("saved hosts: %d, err=%v", len(hosts), err)
	}
	if h, err := models.GetProxyHost(f.s.DB, body.ID); !body.Saved || err != nil || h.Domains != "api.example.test" {
		t.Errorf("the conflict does not name the saved row: %+v", body)
	}
	// Admin API writes have no preview. The only write must be refused.
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 1 || a.store.liveJSON() != `{"external":true}` {
		t.Fatalf("external change lost or request retried: %v", a.writes)
	}
}

func TestETagAPIDeletePropagatesOnConflict(t *testing.T) {
	for _, kind := range []string{"proxy", "redirect", "raw"} {
		t.Run(kind, func(t *testing.T) {
			f := newL4Fleet(t)
			setDefaultTargets(t, f.conn, f.source, f.edge1)
			enablePropagation(t, f, f.source, true)
			var remove http.HandlerFunc
			var ids func(int64) []int64
			switch kind {
			case "proxy":
				f.createProxy(t, "app.example.com", nil)
				remove = f.s.apiV1DeleteProxyHost
				ids = func(sid int64) (out []int64) {
					for _, row := range f.proxyHosts(t, sid) {
						out = append(out, row.ID)
					}
					return
				}
			case "redirect":
				form := url.Values{"domains": {"old.example.com"}, "forward_scheme": {"https"}, "forward_domain": {"new.example.com"}, "forward_http_code": {"301"}, "enabled": {"on"}}
				f.s.createRedirectionHost(httptest.NewRecorder(), cookieReq(t, "/redirection-hosts", form, f.source))
				remove = f.s.apiV1DeleteRedirectionHost
				ids = func(sid int64) (out []int64) {
					for _, row := range f.redirects(t, sid) {
						out = append(out, row.ID)
					}
					return
				}
			case "raw":
				form := url.Values{"label": {"raw"}, "json_data": {`{"match":[{"host":["raw.example.com"]}],"handle":[{"handler":"static_response","body":"ok"}]}`}, "enabled": {"on"}}
				f.s.createRawRoute(httptest.NewRecorder(), cookieReq(t, "/raw-routes", form, f.source))
				remove = f.s.apiV1DeleteRawRoute
				ids = func(sid int64) (out []int64) {
					rows, err := models.ListRawRoutes(f.conn, sid, 0, true, nil)
					if err != nil {
						t.Fatal(err)
					}
					for _, row := range rows {
						out = append(out, row.ID)
					}
					return
				}
			}
			source := ids(f.source)
			if len(source) != 1 || len(ids(f.edge1)) != 1 {
				t.Fatal("expected a paired copy")
			}
			store := &configStoreCaddy{}
			store.setLive(t, snap293Live)
			a := withTags(t, &snap293Fixture{s: f.s, sid: f.source, caddy: store})
			a.before = func(a *tagAdmin, r *http.Request) {
				if r.Method == "POST" && r.URL.Path == "/config/" {
					a.changeOutside()
					a.before = nil
				}
			}
			req := cookieReq(t, "/", url.Values{}, f.source)
			req.Method = http.MethodDelete
			rec := httptest.NewRecorder()
			remove(rec, withChiURLParam(req, "id", strconv.FormatInt(source[0], 10)))
			if rec.Code != http.StatusConflict || len(ids(f.source)) != 0 {
				t.Fatalf("expected a committed deletion and a conflict: %d %s", rec.Code, rec.Body.String())
			}
			if len(ids(f.edge1)) != 0 {
				t.Error("paired copy still present after source deletion")
			}
		})
	}
}
