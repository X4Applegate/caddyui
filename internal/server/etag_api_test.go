// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
	var body struct{ Error string }
	if w.Code != http.StatusConflict || json.Unmarshal(w.Body.Bytes(), &body) != nil || !strings.Contains(body.Error, "saved in CaddyUI") || !strings.Contains(body.Error, "changed outside CaddyUI") {
		t.Fatalf("want explicit JSON conflict, got %d: %s", w.Code, w.Body.String())
	}
	hosts, err := models.ListProxyHosts(f.s.DB, f.sid, 0, true, nil)
	if err != nil || len(hosts) != 2 {
		t.Fatalf("saved hosts: %d, err=%v", len(hosts), err)
	}
	// Admin API writes have no preview. The only write must be refused.
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.writes) != 1 || a.store.liveJSON() != `{"external":true}` {
		t.Fatalf("external change lost or request retried: %v", a.writes)
	}
}
