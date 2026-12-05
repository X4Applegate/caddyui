// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/models"
	"github.com/X4Applegate/caddyui/internal/netclass"
)

// Issue #213: the LAN / WAN / All filter narrows the explorer and Analytics
// without widening a tenant's view.
func TestAnalyticsNetFilterKeepsTenantScope(t *testing.T) {
	f := newScopeFixture(t)
	add := func(host, ip string, n int) {
		for i := 0; i < n; i++ {
			e := models.AccessEvent{TS: f.now.Add(-time.Duration(i) * time.Second), ServerID: 1, Host: host, Path: "/p", Method: "GET", Status: 500, ClientIP: ip}
			if err := models.InsertAccessEvent(f.db, e); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("mine.example.com", "192.168.1.5", 3)
	add(otherTenantHost, "::ffff:10.0.0.8", 5)
	// Fixture: mine has 2 WAN (203.0.113.9), other has 37 WAN.

	cases := []struct {
		user *models.User
		net  string
		want string
	}{
		{f.withHost, "", "5"}, {f.withHost, "&net=all", "5"},
		{f.withHost, "&net=lan", "3"}, {f.withHost, "&net=wan", "2"},
		{f.noHost, "&net=lan", "0"}, {f.noHost, "&net=wan", "0"},
		{f.admin, "&net=lan", "8"}, {f.admin, "&net=wan", "39"}, {f.admin, "&net=bogus", "47"},
	}
	for _, c := range cases {
		path := "/analytics/requests?status=5xx&window=24h&server=all" + c.net
		total, body := f.explorerTotal(t, c.user, path)
		if total != c.want {
			t.Errorf("%s as %s: total %s, want %s", path, c.user.Email, total, c.want)
		}
		if c.user != f.admin && strings.Contains(body, otherTenantHost) {
			t.Errorf("%s as %s shows another tenant's host", path, c.user.Email)
		}
		if !strings.Contains(body, `id="net-filter"`) {
			t.Errorf("%s: LAN / WAN toggle missing", path)
		}
	}
	for _, net := range []string{"lan", "wan"} {
		body := f.get(t, f.withHost, "/analytics?server=all&net="+net)
		if strings.Contains(body, otherTenantHost) {
			t.Errorf("/analytics net=%s shows another tenant's host", net)
		}
		if !strings.Contains(body, `data-current="`+net+`"`) {
			t.Errorf("/analytics net=%s: toggle does not show the active choice", net)
		}
		if !strings.Contains(body, "export.csv?days=7&amp;server=all&amp;net="+net) {
			t.Errorf("/analytics net=%s: Export CSV link drops the filter", net)
		}
	}
}

// T-1024: with LAN or WAN picked, totals come from raw events, so a window
// longer than raw-event retention gets a hint next to the toggle. Only the
// all-servers view reads the rollup for All; a server-scoped view reads raw
// events for All too, so it gets no hint.
func TestAnalyticsNetFilterRetentionHint(t *testing.T) {
	f := newScopeFixture(t)
	s := &Server{DB: f.db}
	cases := []struct {
		retention string
		serverID  int64
		net       string
		window    time.Duration
		want      int
	}{
		{"", 0, "lan", 30 * 24 * time.Hour, 0},  // default 30 d: 30 d window fits
		{"7", 0, "", 30 * 24 * time.Hour, 0},    // All uses the rollup
		{"7", 0, "lan", 7 * 24 * time.Hour, 0},  // equal fits
		{"7", 0, "wan", 30 * 24 * time.Hour, 7}, // longer: hint
		{"3", 0, "lan", 7 * 24 * time.Hour, 3},  // overview (7 d)
		{"0", 0, "lan", 30 * 24 * time.Hour, 0}, // keep forever
		{"7", 1, "wan", 30 * 24 * time.Hour, 0}, // one server: All is raw too
		{"3", 2, "lan", 7 * 24 * time.Hour, 0},  // one server: All is raw too
	}
	for _, c := range cases {
		if err := models.SetSetting(f.db, settingAnalyticsRetentionDays, c.retention); err != nil {
			t.Fatal(err)
		}
		got := netRetentionHintDays(s, c.serverID, netclass.ParseFilter(c.net), c.window)
		if got != c.want {
			t.Errorf("retention %q server %d net %q window %s: got %d, want %d", c.retention, c.serverID, c.net, c.window, got, c.want)
		}
	}

	if err := models.SetSetting(f.db, settingAnalyticsRetentionDays, "3"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path string
		want bool
	}{
		{"/analytics?server=all&net=lan", true},
		{"/analytics?server=all&net=all", false},
		{"/analytics?net=lan", false},          // bare page defaults to server 1
		{"/analytics?server=1&net=lan", false}, // one server: All is raw too
		{"/analytics/requests?window=24h&server=all&net=lan", false},
	} {
		body := f.get(t, f.admin, c.path)
		if got := strings.Contains(body, `id="net-retention-hint"`); got != c.want {
			t.Errorf("%s: hint shown=%v, want %v", c.path, got, c.want)
		}
		if c.want && !strings.Contains(body, "the Last 7 days and Status mix (7d) cards") {
			t.Errorf("%s: hint does not name the overview cards that read the rollup", c.path)
		}
		if c.want && !strings.Contains(body, "Window longer than raw-event retention (3 d)") {
			t.Errorf("%s: hint does not carry the retention days", c.path)
		}
		// Not tooltip-only: focusable, with the explanation as visually hidden text.
		if c.want && !strings.Contains(body, `id="net-retention-hint" tabindex="0"`) {
			t.Errorf("%s: hint is not keyboard-focusable", c.path)
		}
		if c.want && !strings.Contains(body, `<span class="sr-only"> LAN and WAN figures are counted`) {
			t.Errorf("%s: hint explanation is tooltip-only", c.path)
		}
	}
	hostPage := func(query string) string {
		req := httptest.NewRequest("GET", "/analytics/mine.example.com?"+query, nil)
		rc := chi.NewRouteContext()
		rc.URLParams.Add("host", "mine.example.com")
		ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rc)
		req = req.WithContext(context.WithValue(ctx, auth.ContextUserKey, f.admin))
		w := httptest.NewRecorder()
		f.s.getAnalyticsHost(w, req)
		if w.Code != 200 {
			t.Fatalf("host page %s: status %d", query, w.Code)
		}
		return w.Body.String()
	}
	if err := models.SetSetting(f.db, settingAnalyticsRetentionDays, "7"); err != nil {
		t.Fatal(err)
	}
	if body := hostPage("window=30d&server=all&net=wan"); !strings.Contains(body, `id="net-retention-hint"`) {
		t.Errorf("host page 30d WAN with 7 d retention: hint missing")
	} else if !strings.Contains(body, "Window longer than raw-event retention (7 d)") {
		t.Errorf("host page hint does not carry the retention days")
	} else if !strings.Contains(body, "the Success rate and HTTP status breakdown cards") {
		// Views / Visitors there use AccessTotalsBetween (always raw); only
		// the status cards read the rollup for All.
		t.Errorf("host page hint does not name the status cards")
	}
	if body := hostPage("window=1d&server=all&net=wan"); strings.Contains(body, `id="net-retention-hint"`) {
		t.Errorf("host page 1d WAN: hint shown")
	}
	for _, q := range []string{"window=30d&net=wan", "window=30d&server=1&net=wan"} {
		if body := hostPage(q); strings.Contains(body, `id="net-retention-hint"`) {
			t.Errorf("host page %s (one server): hint shown", q)
		}
	}
}
