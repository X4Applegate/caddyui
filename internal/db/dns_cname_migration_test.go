// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #179: managed CNAME records add three columns to caddy_servers and
// four to proxy_hosts. Upgrading a populated database adds them with the
// "A record, as before" defaults, keeps every existing value, is idempotent,
// and the new values round-trip.

var cnameColumns = []struct{ table, column string }{
	{"caddy_servers", "dns_record_type"},
	{"caddy_servers", "dns_cname_target"},
	{"caddy_servers", "dns_tenant_record_type"},
	{"proxy_hosts", "dns_record_type"},
	{"proxy_hosts", "dns_cname_target"},
	{"proxy_hosts", "dns_managed_type"},
	{"proxy_hosts", "dns_managed_target"},
	{"proxy_hosts", "dns_record_problem"}, // review round 2
}

// seedPreCNAME stores a server and a host with an A record, then removes the
// issue #179 columns so the database looks like one from before them.
func seedPreCNAME(t *testing.T, conn *sql.DB) (serverID, hostID int64) {
	t.Helper()
	serverID, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Edge", AdminURL: "http://edge:2019", PublicIP: "203.0.113.10"})
	if err != nil {
		t.Fatal(err)
	}
	hostID, err = models.CreateProxyHost(conn, serverID, 0, &models.ProxyHost{Domains: "app.example.com", ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 8080, Enabled: true,
		DNSProvider: "cloudflare", DNSZoneID: "zone-1", DNSZoneName: "example.com", DNSRecordID: "rec-a-1"})
	if err != nil {
		t.Fatal(err)
	}
	// Columns a later migration adds to the same tables go too, so that the
	// re-run adds every column back in a fresh install's order: the MariaDB
	// schema test compares column order with SQLite on the shared database.
	later := []struct{ table, column string }{
		{"proxy_hosts", "crowdsec_skip"}, {"proxy_hosts", "appsec_enabled"}, // issue #183
		{"proxy_hosts", "row_version"},                   // T-1168
		{"proxy_hosts", "client_auth_ca_files_approved"}, // v2.78.2 (T-1437)
	}
	for _, c := range append(append([]struct{ table, column string }{}, cnameColumns...), later...) {
		if _, err := conn.Exec(`ALTER TABLE ` + c.table + ` DROP COLUMN ` + c.column); err != nil {
			t.Fatalf("roll %s.%s back: %v", c.table, c.column, err)
		}
	}
	return serverID, hostID
}

// checkCNAMEUpgrade verifies an upgraded database, then that values round-trip.
func checkCNAMEUpgrade(t *testing.T, conn *sql.DB, serverID, hostID int64) {
	t.Helper()
	srv, err := models.GetCaddyServer(conn, serverID)
	if err != nil {
		t.Fatalf("read upgraded server: %v", err)
	}
	if srv.DNSRecordType != "" || srv.DNSCNAMETarget != "" || srv.DNSTenantRecordType || srv.PublicIP != "203.0.113.10" {
		t.Fatalf("upgraded server = type %q target %q tenant %v ip %q; want the A-record defaults and the IP kept",
			srv.DNSRecordType, srv.DNSCNAMETarget, srv.DNSTenantRecordType, srv.PublicIP)
	}
	h, err := models.GetProxyHost(conn, hostID)
	if err != nil {
		t.Fatalf("read upgraded host: %v", err)
	}
	if h.DNSRecordType != "" || h.DNSCNAMETarget != "" || h.DNSManagedType != "" || h.DNSManagedTarget != "" || h.DNSRecordProblem != "" || h.DNSRecordID != "rec-a-1" || h.DNSProvider != "cloudflare" {
		t.Fatalf("upgraded host = %q %q %q %q records %q provider %q; want empty new fields and the A record kept",
			h.DNSRecordType, h.DNSCNAMETarget, h.DNSManagedType, h.DNSManagedTarget, h.DNSRecordID, h.DNSProvider)
	}

	if _, _, err := models.SetCaddyServerDNSDefaults(conn, serverID, "CNAME", "home.example.com", true); err != nil {
		t.Fatal(err)
	}
	if srv, _ = models.GetCaddyServer(conn, serverID); srv.DNSRecordType != "CNAME" || srv.DNSCNAMETarget != "home.example.com" || !srv.DNSTenantRecordType {
		t.Fatalf("server defaults did not round-trip: %+v", srv)
	}
	// The server edit form's full UPDATE leaves the defaults alone.
	srv.Name = "Edge renamed"
	if err := models.UpdateCaddyServer(conn, srv); err != nil {
		t.Fatal(err)
	}
	if srv, _ = models.GetCaddyServer(conn, serverID); srv.DNSRecordType != "CNAME" || srv.DNSCNAMETarget != "home.example.com" {
		t.Fatalf("UpdateCaddyServer cleared the DNS defaults: %+v", srv)
	}
	if err := models.SetProxyHostDNSRecordPrefs(conn, hostID, "CNAME", "ddns.example.net"); err != nil {
		t.Fatal(err)
	}
	if err := models.UpdateProxyHostDNSManagedRecord(conn, hostID, "cloudflare", "zone-1", "example.com", "rec-c-1", "CNAME", "ddns.example.net", "No CNAME record for www.example.com: test."); err != nil {
		t.Fatal(err)
	}
	// The generic UPDATE (API, fleet sync) leaves the per-host fields alone.
	h, _ = models.GetProxyHost(conn, hostID)
	h.DNSRecordType, h.DNSCNAMETarget, h.DNSManagedType = "", "", ""
	if err := models.UpdateProxyHost(conn, h); err != nil {
		t.Fatal(err)
	}
	listed, err := models.ListProxyHostsWithDNSRecords(conn, serverID)
	if err != nil || len(listed) != 1 {
		t.Fatalf("list managed hosts = %v, %v", listed, err)
	}
	if l := listed[0]; l.DNSRecordType != "CNAME" || l.DNSCNAMETarget != "ddns.example.net" || l.DNSManagedType != "CNAME" || l.DNSManagedTarget != "ddns.example.net" || l.DNSRecordID != "rec-c-1" || l.DNSRecordProblem != "No CNAME record for www.example.com: test." {
		t.Fatalf("managed host row = %+v", l)
	}
}

func TestOpenUpgradesForManagedCNAMERecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	conn, err := appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	serverID, hostID := seedPreCNAME(t, conn)
	conn.Close()

	for pass := 1; pass <= 2; pass++ { // the second open must be a no-op
		conn, err = appdb.Open(path)
		if err != nil {
			t.Fatalf("open pass %d: %v", pass, err)
		}
		if pass == 1 {
			checkCNAMEUpgrade(t, conn, serverID, hostID)
		}
		conn.Close()
	}
}

func TestMariaDBUpgradesForManagedCNAMERecords(t *testing.T) {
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
	serverID, hostID := seedPreCNAME(t, conn)
	conn.Close()

	conn = open() // upgrade
	checkCNAMEUpgrade(t, conn, serverID, hostID)
	conn.Close()
	conn = open() // idempotent
	defer conn.Close()
	defer cleanMariaDBTestTables(t, conn)

	// SQLite → MariaDB copy carries the new columns.
	cleanMariaDBTestTables(t, conn)
	sourcePath := filepath.Join(t.TempDir(), "source.db")
	source, err := appdb.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := models.CreateCaddyServer(source, &models.CaddyServer{Name: "Home", AdminURL: "http://home:2019"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := models.SetCaddyServerDNSDefaults(source, sid, "CNAME", "home.example.com", true); err != nil {
		t.Fatal(err)
	}
	hid, err := models.CreateProxyHost(source, sid, 0, &models.ProxyHost{Domains: "jelly.example.com", ForwardScheme: "http", ForwardHost: "10.0.0.7", ForwardPort: 8096, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := models.SetProxyHostDNSRecordPrefs(source, hid, "CNAME", "ddns.example.net"); err != nil {
		t.Fatal(err)
	}
	if err := models.UpdateProxyHostDNSManagedRecord(source, hid, "cloudflare", "zone-1", "example.com", "rec-1", "CNAME", "ddns.example.net", ""); err != nil {
		t.Fatal(err)
	}
	source.Close()
	if err := appdb.MigrateSQLiteToMariaDB(context.Background(), sourcePath, dsn, appdb.DataMigrationOptions{}); err != nil {
		t.Fatal(err)
	}
	srv, err := models.GetCaddyServer(conn, sid)
	if err != nil || srv.DNSRecordType != "CNAME" || srv.DNSCNAMETarget != "home.example.com" || !srv.DNSTenantRecordType {
		t.Fatalf("copied server = %+v, %v", srv, err)
	}
	h, err := models.GetProxyHost(conn, hid)
	if err != nil || h.DNSRecordType != "CNAME" || h.DNSCNAMETarget != "ddns.example.net" || h.DNSManagedType != "CNAME" || h.DNSManagedTarget != "ddns.example.net" {
		t.Fatalf("copied host = %+v, %v", h, err)
	}
}

// Review round 2: copies made by Clone before the fix share their source's
// DNS record IDs. A one-time migration keeps each shared ID on the lowest
// row (the original) and clears it on the copies, per table, only within the
// same provider and zone, deleting nothing at the provider.
func TestSharedDNSRecordIDsAreForgottenByCopiesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "clones.db")
	conn, err := appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Edge", AdminURL: "http://edge:2019"})
	if err != nil {
		t.Fatal(err)
	}
	mk := func(domains, provider, zone, records string) int64 {
		id, err := models.CreateProxyHost(conn, sid, 0, &models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true,
			DNSProvider: provider, DNSZoneID: zone, DNSZoneName: "example.com", DNSRecordID: records})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	orig := mk("app.example.com", "cloudflare", "z1", "r1,r2")
	clone := mk("app.example.com (copy)", "cloudflare", "z1", "r1,r2")
	partial := mk("other.example.com", "cloudflare", "z1", "r2,r3")
	otherZone := mk("x.example.org", "cloudflare", "z2", "r1")
	if err := models.UpdateProxyHostDNSManagedRecord(conn, clone, "cloudflare", "z1", "example.com", "r1,r2", "CNAME", "home.example.com", ""); err != nil {
		t.Fatal(err)
	}
	rh, err := models.CreateRedirectionHost(conn, sid, 0, &models.RedirectionHost{Domains: "old.example.com", ForwardScheme: "https", ForwardDomain: "new.example.com", ForwardHTTPCode: 301, Enabled: true,
		DNSProvider: "cloudflare", DNSZoneID: "z1", DNSZoneName: "example.com", DNSRecordID: "q1"})
	if err != nil {
		t.Fatal(err)
	}
	rhCopy, err := models.CreateRedirectionHost(conn, sid, 0, &models.RedirectionHost{Domains: "old.example.com (copy)", ForwardScheme: "https", ForwardDomain: "new.example.com", ForwardHTTPCode: 301,
		DNSProvider: "cloudflare", DNSZoneID: "z1", DNSZoneName: "example.com", DNSRecordID: "q1"})
	if err != nil {
		t.Fatal(err)
	}
	// Make the database look like one from before the fix: not migrated yet.
	if _, err := conn.Exec("DELETE FROM settings WHERE `key` = 'migration_dns_shared_record_ids_v1'"); err != nil {
		t.Fatal(err)
	}
	conn.Close()

	conn, err = appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(table string, id int64) string {
		var v string
		if err := conn.QueryRow(`SELECT dns_record_id FROM `+table+` WHERE id = ?`, id).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	for _, c := range []struct {
		name, table string
		id          int64
		want        string
	}{
		{"original", "proxy_hosts", orig, "r1,r2"},
		{"clone", "proxy_hosts", clone, ""},
		{"partly shared", "proxy_hosts", partial, "r3"},
		{"same ID, other zone", "proxy_hosts", otherZone, "r1"},
		{"redirect original", "redirection_hosts", rh, "q1"},
		{"redirect clone", "redirection_hosts", rhCopy, ""},
	} {
		if got := ids(c.table, c.id); got != c.want {
			t.Errorf("%s: dns_record_id = %q, want %q", c.name, got, c.want)
		}
	}
	if h, _ := models.GetProxyHost(conn, clone); h.DNSManagedType != "" || h.DNSManagedTarget != "" {
		t.Errorf("the clone still describes records it no longer has: %q %q", h.DNSManagedType, h.DNSManagedTarget)
	}
	// Once only: a later legitimate share is left alone on the next start.
	if _, err := conn.Exec(`UPDATE proxy_hosts SET dns_record_id = 'r1,r2' WHERE id = ?`, clone); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	conn, err = appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if got := ids("proxy_hosts", clone); got != "r1,r2" {
		t.Errorf("the migration ran again: %q", got)
	}
}

// A brand-new database gets no migration marker, so it stays empty (the
// SQLite → MariaDB copy requires an empty destination).
func TestSharedDNSRecordIDsMigrationLeavesANewDatabaseEmpty(t *testing.T) {
	conn, err := appdb.Open(filepath.Join(t.TempDir(), "new.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var n int
	if err := conn.QueryRow(`SELECT COUNT(*) FROM settings`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("a new database has %d settings row(s) (%v)", n, err)
	}
}

// sharedIDRows seeds rows that share DNS record IDs (review round 3):
//   - per-record IDs (Cloudflare): a Clone copy, which must forget them;
//   - GoDaddy/Gandi set IDs at the same name on two servers (a fleet copy),
//     which must keep them;
//   - a GoDaddy set ID on a Clone copy (" (copy)" name), which must forget it;
//   - an Advanced route sharing a GoDaddy set ID, which is left alone.
//
// It returns the row IDs by label.
func sharedIDRows(t *testing.T, conn *sql.DB) map[string]int64 {
	t.Helper()
	s1, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "One", AdminURL: "http://one:2019"})
	if err != nil {
		t.Fatal(err)
	}
	s2, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Two", AdminURL: "http://two:2019"})
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	host := func(label string, server int64, domains, provider, records string) {
		id, err := models.CreateProxyHost(conn, server, 0, &models.ProxyHost{Domains: domains, ForwardScheme: "http", ForwardHost: "10.0.0.5", ForwardPort: 80, Enabled: true,
			DNSProvider: provider, DNSZoneID: "example.com", DNSZoneName: "example.com", DNSRecordID: records})
		if err != nil {
			t.Fatal(err)
		}
		ids[label] = id
	}
	host("cf original", s1, "cf.example.com", "cloudflare", "c1")
	host("cf clone", s1, "cf.example.com (copy)", "cloudflare", "c1")
	host("gd original", s1, "app.example.com", "godaddy", "A|app")
	host("gd fleet copy", s2, "app.example.com", "godaddy", "A|app")
	host("gd clone", s1, "app.example.com (copy)", "godaddy", "A|app")
	host("gandi original", s1, "www.example.com", "gandi", "www/A")
	host("gandi fleet copy", s2, "www.example.com", "gandi", "www/A")
	for _, label := range []string{"raw gd a", "raw gd b"} {
		id, err := models.CreateRawRoute(conn, s1, 0, &models.RawRoute{Label: label, JSONData: `{"match":[{"host":["api.example.com"]}]}`, Enabled: true,
			DNSProvider: "godaddy", DNSZoneID: "example.com", DNSZoneName: "example.com", DNSRecordID: "A|api"})
		if err != nil {
			t.Fatal(err)
		}
		ids[label] = id
	}
	if _, err := conn.Exec("DELETE FROM settings WHERE `key` = 'migration_dns_shared_record_ids_v1'"); err != nil {
		t.Fatal(err)
	}
	return ids
}

func checkSharedIDRows(t *testing.T, conn *sql.DB, ids map[string]int64) {
	t.Helper()
	want := map[string]string{
		"cf original": "c1", "cf clone": "",
		"gd original": "A|app", "gd fleet copy": "A|app", "gd clone": "",
		"gandi original": "www/A", "gandi fleet copy": "www/A",
		"raw gd a": "A|api", "raw gd b": "A|api",
	}
	for label, w := range want {
		table := "proxy_hosts"
		if strings.HasPrefix(label, "raw") {
			table = "raw_routes"
		}
		var got string
		if err := conn.QueryRow(`SELECT dns_record_id FROM `+table+` WHERE id = ?`, ids[label]).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != w {
			t.Errorf("%s: dns_record_id = %q, want %q", label, got, w)
		}
	}
}

// GoDaddy/Gandi set IDs at a row's own name are shared legitimately (fleet
// copies) and are kept; a Clone copy still loses them.
func TestSharedDNSRecordIDsKeepNameScopedSetsAtOwnNames(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sets.db")
	conn, err := appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ids := sharedIDRows(t, conn)
	conn.Close()
	conn, err = appdb.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	checkSharedIDRows(t, conn, ids)
}

// Review round 3 (L4): the same migration on a MariaDB database that really
// holds shared IDs.
func TestMariaDBSharedDNSRecordIDsMigration(t *testing.T) {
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
	ids := sharedIDRows(t, conn)
	conn.Close()
	conn = open() // the migration runs here
	defer conn.Close()
	defer cleanMariaDBTestTables(t, conn)
	checkSharedIDRows(t, conn, ids)
	var done string
	if err := conn.QueryRow("SELECT value FROM settings WHERE `key` = 'migration_dns_shared_record_ids_v1'").Scan(&done); err != nil || done != "1" {
		t.Fatalf("migration not marked done: %q %v", done, err)
	}
}
