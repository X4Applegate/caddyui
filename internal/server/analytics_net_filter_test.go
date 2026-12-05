// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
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
