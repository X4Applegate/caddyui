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

// Issue #179 follow-up (T-1167): redirections and Advanced routes get the
// proxy-host managed-record columns. Upgrading a populated database adds
// them empty (an A record, as before), keeps every existing value, is
// idempotent, and the new values round-trip through the generic writers
// while the normal create/update never touch them.

// routeDNSRecordColumns are the T-1167 columns, in migration order. Every
// upgrade test that drops an earlier column of redirection_hosts or
// raw_routes drops these too.
var routeDNSRecordColumns = []string{"dns_record_type", "dns_cname_target", "dns_managed_type", "dns_managed_target", "dns_record_problem"}

func seedPreRouteDNS(t *testing.T, conn *sql.DB) (redirectID, rawID int64) {
	t.Helper()
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Edge", AdminURL: "http://edge:2019", PublicIP: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	redirectID, err = models.CreateRedirectionHost(conn, sid, 0, &models.RedirectionHost{Domains: "old.example.com", ForwardDomain: "new.example.com", Enabled: true,
		DNSProvider: "cloudflare", DNSZoneID: "zone-1", DNSZoneName: "example.com", DNSRecordID: "rec-r-1"})
	if err != nil {
		t.Fatal(err)
	}
	rawID, err = models.CreateRawRoute(conn, sid, 0, &models.RawRoute{Label: "adv", JSONData: `{"match":[{"host":["adv.example.com"]}]}`, Enabled: true,
		DNSProvider: "cloudflare", DNSZoneID: "zone-1", DNSZoneName: "example.com", DNSRecordID: "rec-raw-1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"redirection_hosts", "raw_routes"} {
		for _, col := range routeDNSRecordColumns {
			if _, err := conn.Exec(`ALTER TABLE ` + table + ` DROP COLUMN ` + col); err != nil {
				t.Fatalf("roll %s.%s back: %v", table, col, err)
			}
		}
	}
	return redirectID, rawID
}

func checkRouteDNSUpgrade(t *testing.T, conn *sql.DB, redirectID, rawID int64) {
	t.Helper()
	rh, err := models.GetRedirectionHost(conn, redirectID)
	if err != nil {
		t.Fatal(err)
	}
	if rh.DNSRecordType != "" || rh.DNSCNAMETarget != "" || rh.DNSManagedType != "" || rh.DNSManagedTarget != "" || rh.DNSRecordProblem != "" || rh.DNSRecordID != "rec-r-1" {
		t.Fatalf("upgraded redirection = %+v; want empty new fields and the A record kept", rh)
	}
	rr, err := models.GetRawRoute(conn, rawID)
	if err != nil {
		t.Fatal(err)
	}
	if rr.DNSRecordType != "" || rr.DNSCNAMETarget != "" || rr.DNSManagedType != "" || rr.DNSManagedTarget != "" || rr.DNSRecordProblem != "" || rr.DNSRecordID != "rec-raw-1" {
		t.Fatalf("upgraded Advanced route = %+v; want empty new fields and the A record kept", rr)
	}

	for _, c := range []struct {
		table string
		id    int64
	}{{models.DNSTableRedirect, redirectID}, {models.DNSTableRaw, rawID}} {
		if err := models.SetDNSRecordPrefs(conn, c.table, c.id, "CNAME", "ddns.example.net"); err != nil {
			t.Fatal(err)
		}
		if err := models.UpdateDNSManagedRecord(conn, c.table, c.id, "cloudflare", "zone-1", "example.com", "rec-c", "CNAME", "ddns.example.net", "p"); err != nil {
			t.Fatal(err)
		}
		expect := models.DNSRowState{Provider: "cloudflare", ZoneID: "zone-1", RecordID: "rec-c", ManagedType: "CNAME", ManagedTarget: "ddns.example.net", Problem: "p"}
		if ok, err := models.UpdateDNSManagedRecordIf(conn, c.table, c.id, expect, "cloudflare", "zone-1", "example.com", "rec-c2", "CNAME", "ddns.example.net", ""); err != nil || !ok {
			t.Fatalf("%s conditional update = %v, %v", c.table, ok, err)
		}
		if ok, _ := models.UpdateDNSManagedRecordIf(conn, c.table, c.id, expect, "cloudflare", "zone-1", "example.com", "rec-lost", "A", "", ""); ok {
			t.Fatalf("%s conditional update wrote over a changed row", c.table)
		}
	}
	// The generic UPDATE (form, fleet sync) leaves the new fields alone.
	rh, _ = models.GetRedirectionHost(conn, redirectID)
	rh.DNSRecordType, rh.DNSCNAMETarget, rh.DNSManagedType = "", "", ""
	if err := models.UpdateRedirectionHost(conn, rh); err != nil {
		t.Fatal(err)
	}
	rr, _ = models.GetRawRoute(conn, rawID)
	rr.DNSRecordType, rr.DNSCNAMETarget, rr.DNSManagedType = "", "", ""
	if err := models.UpdateRawRoute(conn, rr); err != nil {
		t.Fatal(err)
	}
	rh, _ = models.GetRedirectionHost(conn, redirectID)
	rr, _ = models.GetRawRoute(conn, rawID)
	for _, got := range []models.DNSRowState{rh.DNSState(), rr.DNSState()} {
		if got.RecordID != "rec-c2" || got.ManagedType != "CNAME" || got.ManagedTarget != "ddns.example.net" || got.Problem != "" {
			t.Fatalf("managed state after the generic update = %+v", got)
		}
	}
	if rh.DNSRecordType != "CNAME" || rh.DNSCNAMETarget != "ddns.example.net" || rr.DNSRecordType != "CNAME" || rr.DNSCNAMETarget != "ddns.example.net" {
		t.Fatalf("generic update cleared the overrides: %q %q / %q %q", rh.DNSRecordType, rh.DNSCNAMETarget, rr.DNSRecordType, rr.DNSCNAMETarget)
	}
	// Listed for the background jobs, and their targets are DDNS names.
	if l, sids, err := models.ListRedirectionHostsDNSState(conn, 0, true); err != nil || len(l) != 1 || l[0].DNSManagedType != "CNAME" || len(sids) != 1 || sids[0] == 0 {
		t.Fatalf("list redirections = %+v %v %v", l, sids, err)
	}
	if l, sids, err := models.ListRawRoutesDNSState(conn, 0, false); err != nil || len(l) != 1 || l[0].DNSCNAMETarget != "ddns.example.net" || len(sids) != 1 {
		t.Fatalf("list Advanced routes = %+v %v %v", l, sids, err)
	}
	if targets, err := models.ListProxyHostCNAMETargets(conn); err != nil || len(targets) != 1 || targets[0] != "ddns.example.net" {
		t.Fatalf("CNAME targets = %q, %v", targets, err)
	}
	if err := models.UpdateDNSManagedRecord(conn, "users", 1, "", "", "", "", "", "", ""); err == nil {
		t.Fatal("the generic writer accepted a table that holds no managed records")
	}
}

func TestOpenUpgradesRouteDNSRecordColumns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	conn, err := appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	rid, rawID := seedPreRouteDNS(t, conn)
	conn.Close()
	for pass := 1; pass <= 2; pass++ {
		conn, err = appdb.Open(path)
		if err != nil {
			t.Fatalf("open pass %d: %v", pass, err)
		}
		if pass == 1 {
			checkRouteDNSUpgrade(t, conn, rid, rawID)
		}
		conn.Close()
	}
}

func TestMariaDBUpgradesRouteDNSRecordColumns(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	open := func() *sql.DB {
		conn, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	conn := open()
	cleanMariaDBTestTables(t, conn)
	rid, rawID := seedPreRouteDNS(t, conn)
	conn.Close()
	conn = open()
	checkRouteDNSUpgrade(t, conn, rid, rawID)
	conn.Close()
	conn = open() // idempotent
	defer conn.Close()
	defer cleanMariaDBTestTables(t, conn)
}
