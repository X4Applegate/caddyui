// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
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
	for _, c := range cnameColumns {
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
	if h.DNSRecordType != "" || h.DNSCNAMETarget != "" || h.DNSManagedType != "" || h.DNSManagedTarget != "" || h.DNSRecordID != "rec-a-1" || h.DNSProvider != "cloudflare" {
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
	if err := models.UpdateProxyHostDNSManagedRecord(conn, hostID, "cloudflare", "zone-1", "example.com", "rec-c-1", "CNAME", "ddns.example.net"); err != nil {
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
	if l := listed[0]; l.DNSRecordType != "CNAME" || l.DNSCNAMETarget != "ddns.example.net" || l.DNSManagedType != "CNAME" || l.DNSManagedTarget != "ddns.example.net" || l.DNSRecordID != "rec-c-1" {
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
	if err := models.UpdateProxyHostDNSManagedRecord(source, hid, "cloudflare", "zone-1", "example.com", "rec-1", "CNAME", "ddns.example.net"); err != nil {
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
