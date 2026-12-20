// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #183: crowdsec_skip and appsec_enabled on the three route tables.
// A database from before the columns existed gets them on start-up, every
// existing row reading 0 (the server's CrowdSec policy, no AppSec); the
// normal save writes appsec_enabled and never crowdsec_skip.
func checkRouteCrowdSecColumns(t *testing.T, conn *sql.DB, reopen func() *sql.DB) {
	t.Helper()
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Primary", AdminURL: "http://127.0.0.1:1", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	p := models.ProxyHost{Domains: "p.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.1", ForwardPort: 80, Enabled: true, CrowdSecSkip: true, AppSecEnabled: true}
	pid, err := models.CreateProxyHost(conn, sid, 0, &p)
	if err != nil {
		t.Fatal(err)
	}
	rh := models.RedirectionHost{Domains: "r.example.test", ForwardDomain: "t.example.test", Enabled: true, CrowdSecSkip: true, AppSecEnabled: true}
	rid, err := models.CreateRedirectionHost(conn, sid, 0, &rh)
	if err != nil {
		t.Fatal(err)
	}
	rr := models.RawRoute{Label: "a", JSONData: `{"handle":[]}`, Enabled: true, CrowdSecSkip: true, AppSecEnabled: true}
	aid, err := models.CreateRawRoute(conn, sid, 0, &rr)
	if err != nil {
		t.Fatal(err)
	}
	read := func(c *sql.DB) (skips, appsecs [3]bool) {
		t.Helper()
		gp, err := models.GetProxyHost(c, pid)
		if err != nil {
			t.Fatal(err)
		}
		gr, err := models.GetRedirectionHost(c, rid)
		if err != nil {
			t.Fatal(err)
		}
		ga, err := models.GetRawRoute(c, aid)
		if err != nil {
			t.Fatal(err)
		}
		lp, _ := models.ListProxyHosts(c, sid, 0, true, nil)
		lr, _ := models.ListRedirectionHosts(c, sid, 0, true, nil)
		la, _ := models.ListRawRoutes(c, sid, 0, true, nil)
		if len(lp) != 1 || len(lr) != 1 || len(la) != 1 || lp[0].CrowdSecSkip != gp.CrowdSecSkip || lr[0].AppSecEnabled != gr.AppSecEnabled || la[0].CrowdSecSkip != ga.CrowdSecSkip || la[0].AppSecEnabled != ga.AppSecEnabled {
			t.Fatalf("list and get disagree")
		}
		return [3]bool{gp.CrowdSecSkip, gr.CrowdSecSkip, ga.CrowdSecSkip}, [3]bool{gp.AppSecEnabled, gr.AppSecEnabled, ga.AppSecEnabled}
	}
	skips, appsecs := read(conn)
	if skips != [3]bool{} || appsecs != [3]bool{true, true, true} {
		t.Fatalf("after create: skip %v appsec %v; Create must not write crowdsec_skip", skips, appsecs)
	}
	if err := models.SetProxyHostCrowdSecSkip(conn, pid, true); err != nil {
		t.Fatal(err)
	}
	if err := models.SetRedirectionHostCrowdSecSkip(conn, rid, true); err != nil {
		t.Fatal(err)
	}
	if err := models.SetRawRouteCrowdSecSkip(conn, aid, true); err != nil {
		t.Fatal(err)
	}
	// The normal save leaves crowdsec_skip alone and writes appsec_enabled.
	gp, _ := models.GetProxyHost(conn, pid)
	gp.CrowdSecSkip, gp.AppSecEnabled = false, false
	if err := models.UpdateProxyHost(conn, gp); err != nil {
		t.Fatal(err)
	}
	gr, _ := models.GetRedirectionHost(conn, rid)
	gr.CrowdSecSkip, gr.AppSecEnabled = false, false
	if err := models.UpdateRedirectionHost(conn, gr); err != nil {
		t.Fatal(err)
	}
	ga, _ := models.GetRawRoute(conn, aid)
	ga.CrowdSecSkip, ga.AppSecEnabled = false, false
	if err := models.UpdateRawRoute(conn, ga); err != nil {
		t.Fatal(err)
	}
	skips, appsecs = read(conn)
	if skips != [3]bool{true, true, true} || appsecs != [3]bool{} {
		t.Fatalf("after Set + Update: skip %v appsec %v", skips, appsecs)
	}

	// An install from before #183: the columns do not exist yet.
	// Columns a later migration adds to the same tables go too (T-1167's
	// managed-record columns on redirections and Advanced routes), so the
	// re-run adds every column back in a fresh install's order: the MariaDB
	// schema test compares column order with SQLite on the shared database.
	for _, table := range []string{"proxy_hosts", "redirection_hosts", "raw_routes"} {
		cols := []string{"crowdsec_skip", "appsec_enabled"}
		if table != "proxy_hosts" {
			cols = append(cols, routeDNSRecordColumns...)
		}
		for _, col := range cols {
			if _, err := conn.Exec(`ALTER TABLE ` + table + ` DROP COLUMN ` + col); err != nil {
				t.Fatalf("drop %s.%s: %v", table, col, err)
			}
		}
	}
	// T-1168's later column goes too, so the upgrade re-adds the columns in
	// a fresh install's order.
	for _, col := range []string{"row_version", "client_auth_ca_files_approved"} { // T-1168, T-1437
		if _, err := conn.Exec(`ALTER TABLE proxy_hosts DROP COLUMN ` + col); err != nil {
			t.Fatalf("drop proxy_hosts.%s: %v", col, err)
		}
	}
	conn = reopen()
	skips, appsecs = read(conn)
	if skips != [3]bool{} || appsecs != [3]bool{} {
		t.Fatalf("after the upgrade: skip %v appsec %v, want every row at the server's policy", skips, appsecs)
	}
	// And a second start is a no-op.
	conn = reopen()
	if skips, _ = read(conn); skips != [3]bool{} {
		t.Fatal("second start changed the rows")
	}
}

func TestRouteCrowdSecColumnsSQLite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddyui.db")
	var conns []*sql.DB
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	open := func() *sql.DB {
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		c, err := appdb.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		return c
	}
	checkRouteCrowdSecColumns(t, open(), open)
}

func TestRouteCrowdSecColumnsMariaDB(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	var conns []*sql.DB
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	open := func() *sql.DB {
		c, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		return c
	}
	conn := open()
	cleanMariaDBTestTables(t, conn)
	t.Cleanup(func() { cleanMariaDBTestTables(t, conn) })
	checkRouteCrowdSecColumns(t, conn, open)
}
