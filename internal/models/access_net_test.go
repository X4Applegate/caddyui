// SPDX-License-Identifier: Apache-2.0

package models_test

import (
	"path/filepath"
	"testing"
	"time"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
	"github.com/X4Applegate/caddyui/internal/netclass"
)

// Issue #213: every aggregate must agree with the LAN / WAN / All filter.
func TestAccessQueriesHonourNetFilter(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	now := time.Now().UTC()
	lan := []string{"10.0.0.5", "172.20.1.1", "192.168.1.9", "100.100.1.1", "127.0.0.1", "169.254.3.4", "fe80::1", "fd00::7", "::1", "::ffff:192.168.7.7"}
	wan := []string{"8.8.8.8", "2606:4700::1111", "::ffff:1.1.1.1"}
	i := 0
	add := func(ip string, status int, serverID int64) {
		i++
		e := models.AccessEvent{TS: now.Add(time.Duration(-i) * time.Second), ServerID: serverID, Host: "a.test", Path: "/p", Method: "GET", Status: status, ClientIP: ip, UserAgent: "UA", BytesOut: 100}
		if err := models.InsertAccessEvent(conn, e); err != nil {
			t.Fatal(err)
		}
	}
	for _, ip := range lan {
		add(ip, 200, 1)
	}
	for _, ip := range wan {
		add(ip, 404, 1)
		add(ip, 404, 2)
	}
	since := now.Add(-time.Hour)
	lanScope := models.AccessScope(0, netclass.LAN)
	wanScope := models.AccessScope(0, netclass.WAN)

	check := func(name string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	all, _ := models.AccessTotalsSince(conn, since, "")
	l, _ := models.AccessTotalsSince(conn, since, "", lanScope...)
	w, _ := models.AccessTotalsSince(conn, since, "", wanScope...)
	check("all views", all.Views, len(lan)+2*len(wan))
	check("lan views", l.Views, len(lan))
	check("lan visitors", l.Visitors, len(lan))
	check("wan views", w.Views, 2*len(wan))
	check("wan visitors", w.Visitors, len(wan))

	// Rollup path: a window older than today must not fall back to the
	// fleet-wide rollup, which has no LAN / WAN split.
	old := now.Add(-3 * 24 * time.Hour)
	l2, _ := models.AccessTotalsSince(conn, old, "", lanScope...)
	check("lan views (long window)", l2.Views, len(lan))
	sb, _ := models.StatusBucketsSince(conn, old, "", wanScope...)
	check("wan 4xx (long window)", sb.S4xx, 2*len(wan))
	check("wan 2xx (long window)", sb.S2xx, 0)

	// Server + net together.
	s2w, _ := models.AccessTotalsSince(conn, since, "", models.AccessScope(2, netclass.WAN)...)
	check("server 2 wan", s2w.Views, len(wan))
	s2l, _ := models.AccessTotalsSince(conn, since, "", models.AccessScope(2, netclass.LAN)...)
	check("server 2 lan", s2l.Views, 0)

	ips, _ := models.TopClientIPs(conn, since, "a.test", 50, wanScope...)
	check("wan top clients", len(ips), len(wan))
	for _, c := range ips {
		if netclass.IsLAN(c.ClientIP) {
			t.Errorf("WAN top clients include LAN %s", c.ClientIP)
		}
	}
	hosts, _ := models.TopHostsSince(conn, since, 10, lanScope...)
	if len(hosts) != 1 || hosts[0].Views != len(lan) {
		t.Errorf("TopHostsSince(LAN) = %+v", hosts)
	}
	hs, _ := models.HostStatsForHosts(conn, since, []string{"a.test"}, models.AccessScope(1, netclass.WAN)...)
	if len(hs) != 1 || hs[0].Views != len(wan) {
		t.Errorf("HostStatsForHosts(server 1, WAN) = %+v", hs)
	}
	hs0, _ := models.HostStatsForHosts(conn, since, []string{"a.test"}, lanScope...)
	if len(hs0) != 1 || hs0[0].Views != len(lan) {
		t.Errorf("HostStatsForHosts(all servers, LAN) = %+v", hs0)
	}
	buckets, _ := models.AccessBuckets(conn, since, now.Add(time.Minute), 3600, "", lanScope...)
	sum := 0
	for _, b := range buckets {
		sum += b.Views
	}
	check("lan buckets", sum, len(lan))
	bw, _ := models.BandwidthSince(conn, since, "", wanScope...)
	check("wan bandwidth", int(bw), 100*2*len(wan))

	// Explorer.
	n, _ := models.SearchRequestCount(conn, models.InsightFilter{From: since, Net: netclass.LAN})
	check("explorer lan count", int(n), len(lan))
	rows, _ := models.SearchRequests(conn, models.InsightFilter{From: since, Net: netclass.WAN}, 100)
	check("explorer wan rows", len(rows), 2*len(wan))
	mix, _ := models.SearchStatusMix(conn, models.InsightFilter{From: since, Net: netclass.WAN})
	check("explorer wan 2xx", mix.S2xx, 0)

	// Live traffic: the class travels with each event.
	recent, _ := models.RecentAccessEvents(conn, 0, 100)
	for _, e := range recent {
		if e.ClientLAN != netclass.IsLAN(e.ClientIP) {
			t.Errorf("event %s ClientLAN = %v", e.ClientIP, e.ClientLAN)
		}
	}
	// An out-of-range filter value means All, never "hide everything".
	bogus, _ := models.AccessTotalsSince(conn, since, "", 0, 99)
	check("bogus filter", bogus.Views, all.Views)
}
