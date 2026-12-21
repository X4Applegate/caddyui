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

// v2.78.2 (T-1437): proxy_hosts.client_auth_ca_files_approved. A database
// from before the column gets it on start-up: approved as it stands on rows
// owned by an administrator or by no one, nothing approved on other rows.
// CreateProxyHost and UpdateProxyHost never write it, only
// SetProxyHostClientAuthCAApproved does.
func checkClientAuthCAApprovedColumn(t *testing.T, conn *sql.DB, reopen func() *sql.DB) {
	t.Helper()
	sid, err := models.CreateCaddyServer(conn, &models.CaddyServer{Name: "Primary", AdminURL: "http://127.0.0.1:1", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	p := models.ProxyHost{Domains: "p.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.1", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: "/ca/a.pem", ClientAuthCAFilesApproved: "/ca/a.pem"}
	pid, err := models.CreateProxyHost(conn, sid, 0, &p)
	if err != nil {
		t.Fatal(err)
	}
	uid, err := models.CreateUser(conn, "user@example.test", "x", "user", models.RoleUser)
	if err != nil {
		t.Fatal(err)
	}
	aid, err := models.CreateUser(conn, "admin@example.test", "x", "admin", models.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	tp := models.ProxyHost{Domains: "t.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.1", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: "/ca/t.pem"}
	tid, err := models.CreateProxyHost(conn, sid, uid, &tp)
	if err != nil {
		t.Fatal(err)
	}
	ap := models.ProxyHost{Domains: "a.example.test", ForwardScheme: "http", ForwardHost: "10.0.0.1", ForwardPort: 80, Enabled: true,
		ClientAuthMode: "require_and_verify", ClientAuthCAFiles: "/ca/x.pem,/ca/y.pem"}
	apid, err := models.CreateProxyHost(conn, sid, aid, &ap)
	if err != nil {
		t.Fatal(err)
	}
	approvedOf := func(c *sql.DB, id int64) string {
		t.Helper()
		gp, err := models.GetProxyHost(c, id)
		if err != nil {
			t.Fatal(err)
		}
		return gp.ClientAuthCAFilesApproved
	}
	approved := func(c *sql.DB) string {
		t.Helper()
		gp, err := models.GetProxyHost(c, pid)
		if err != nil {
			t.Fatal(err)
		}
		lp, _ := models.ListProxyHosts(c, sid, 0, true, nil)
		for _, l := range lp {
			if l.ID == pid && (l.ClientAuthCAFilesApproved != gp.ClientAuthCAFilesApproved || l.ClientAuthCAFiles != gp.ClientAuthCAFiles) {
				t.Fatal("list and get disagree")
			}
		}
		return gp.ClientAuthCAFilesApproved
	}
	if got := approved(conn); got != "" {
		t.Fatalf("CreateProxyHost wrote the approval %q", got)
	}
	if err := models.SetProxyHostClientAuthCAApproved(conn, pid, " /ca/a.pem ,/ca/b.pem "); err != nil {
		t.Fatal(err)
	}
	if got := approved(conn); got != "/ca/a.pem\n/ca/b.pem" {
		t.Fatalf("after Set: %q, want the canonical list", got)
	}
	gp, _ := models.GetProxyHost(conn, pid)
	gp.ClientAuthCAFilesApproved = "/somewhere/else.pem"
	if err := models.UpdateProxyHost(conn, gp); err != nil {
		t.Fatal(err)
	}
	if got := approved(conn); got != "/ca/a.pem\n/ca/b.pem" {
		t.Fatalf("UpdateProxyHost wrote the approval: %q", got)
	}
	// An install from before v2.78.2: the column does not exist yet.
	if _, err := conn.Exec(`ALTER TABLE proxy_hosts DROP COLUMN client_auth_ca_files_approved`); err != nil {
		t.Fatalf("drop: %v", err)
	}
	conn = reopen()
	check := func(when string) {
		t.Helper()
		if got := approved(conn); got != "/ca/a.pem" {
			t.Errorf("%s: ownerless host approved %q, want its list", when, got)
		}
		if got := approvedOf(conn, apid); got != "/ca/x.pem,/ca/y.pem" {
			t.Errorf("%s: admin-owned host approved %q, want its list", when, got)
		}
		if got := approvedOf(conn, tid); got != "" {
			t.Errorf("%s: non-admin host approved %q, want nothing", when, got)
		}
	}
	check("after the upgrade")
	// A second start changes nothing.
	conn = reopen()
	check("second start")
}

func TestClientAuthCAApprovedColumnSQLite(t *testing.T) {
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
	checkClientAuthCAApprovedColumn(t, open(), open)
}

func TestClientAuthCAApprovedColumnMariaDB(t *testing.T) {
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
	checkClientAuthCAApprovedColumn(t, conn, open)
}
