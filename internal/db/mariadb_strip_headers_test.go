// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	appdb "github.com/X4Applegate/caddyui/internal/db"
)

// T-0554: the retired strip_request_headers / strip_response_headers columns
// on MariaDB. Both the in-place upgrade (shared migrate()) and the one-time
// SQLite -> MariaDB copy must carry a value left only in a retired column over
// to its canonical column, and MariaDB must end up without the retired columns.

var mariaDBRetiredStripColumns = []string{"strip_request_headers", "strip_response_headers"}

type mariaDBStripCase struct {
	domain                string
	reqCanon, reqLegacy   string
	respCanon, respLegacy string
	wantReq, wantResp     string
}

var mariaDBStripCases = []mariaDBStripCase{
	{"legacy-only.example.com", "", "X-Legacy-Req", "", "X-Legacy-Resp", "X-Legacy-Req", "X-Legacy-Resp"},
	{"both.example.com", "X-One", "X-Two", "Server", "x-powered-by", "X-One, X-Two", "Server, x-powered-by"},
	{"dup.example.com", "Authorization", "authorization", "Server", "server", "Authorization", "Server"},
	{"canonical.example.com", "X-Keep", "", "X-Keep-Resp", "", "X-Keep", "X-Keep-Resp"},
}

func mariaDBColumnExists(t *testing.T, conn *sql.DB, column string) bool {
	t.Helper()
	var n int
	if err := conn.QueryRow(`
		SELECT COUNT(*) FROM information_schema.columns
		 WHERE table_schema = DATABASE() AND table_name = 'proxy_hosts' AND column_name = ?`,
		column).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// seedRetiredStripRows rolls proxy_hosts back to the pre-T-0554 shape and
// inserts the cases. Works on both backends.
func seedRetiredStripRows(t *testing.T, conn *sql.DB) {
	t.Helper()
	for _, c := range mariaDBRetiredStripColumns {
		if _, err := conn.Exec(`ALTER TABLE proxy_hosts ADD COLUMN ` + c + ` TEXT NOT NULL DEFAULT ''`); err != nil {
			t.Fatalf("add %s: %v", c, err)
		}
	}
	for _, tc := range mariaDBStripCases {
		if _, err := conn.Exec(`
			INSERT INTO proxy_hosts
				(domains, forward_scheme, forward_host, forward_port,
				 strip_req_headers, strip_request_headers, strip_resp_headers, strip_response_headers)
			VALUES (?, 'http', 'backend', 8080, ?, ?, ?, ?)`,
			tc.domain, tc.reqCanon, tc.reqLegacy, tc.respCanon, tc.respLegacy); err != nil {
			t.Fatalf("insert %s: %v", tc.domain, err)
		}
	}
}

func checkRetiredStripRows(t *testing.T, conn *sql.DB) {
	t.Helper()
	for _, c := range mariaDBRetiredStripColumns {
		if mariaDBColumnExists(t, conn, c) {
			t.Errorf("retired column %s still present", c)
		}
	}
	for _, tc := range mariaDBStripCases {
		var req, resp string
		if err := conn.QueryRow(
			`SELECT COALESCE(strip_req_headers,''), COALESCE(strip_resp_headers,'') FROM proxy_hosts WHERE domains = ?`,
			tc.domain).Scan(&req, &resp); err != nil {
			t.Fatalf("%s: read back: %v", tc.domain, err)
		}
		if req != tc.wantReq || resp != tc.wantResp {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", tc.domain, req, resp, tc.wantReq, tc.wantResp)
		}
	}
}

func TestMariaDBRetiredStripColumnsFoldedThenDropped(t *testing.T) {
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
	seedRetiredStripRows(t, conn)
	conn.Close()

	conn = open() // the upgrade
	checkRetiredStripRows(t, conn)
	conn.Close()

	conn = open() // idempotent
	defer conn.Close()
	defer cleanMariaDBTestTables(t, conn)
	checkRetiredStripRows(t, conn)
}

func TestMariaDBCopyFoldsRetiredStripColumns(t *testing.T) {
	dsn := os.Getenv("CADDYUI_TEST_MARIADB_DSN")
	if dsn == "" {
		t.Skip("CADDYUI_TEST_MARIADB_DSN is not set")
	}
	target, err := appdb.OpenConfig(appdb.Config{Backend: appdb.BackendMariaDB, MariaDBDSN: dsn})
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	cleanMariaDBTestTables(t, target)
	defer cleanMariaDBTestTables(t, target)

	// A SQLite source last opened by v2.68.6 or earlier: the copy opens it
	// read-only and never migrates it, so the values are still only in the
	// retired columns.
	sourcePath := filepath.Join(t.TempDir(), "old.db")
	source, err := appdb.Open(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	seedRetiredStripRows(t, source)
	source.Close()

	if err := appdb.MigrateSQLiteToMariaDB(context.Background(), sourcePath, dsn, appdb.DataMigrationOptions{}); err != nil {
		t.Fatal(err)
	}
	checkRetiredStripRows(t, target)
}
