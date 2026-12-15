// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// A fresh install never creates the retired columns, and migrate() finishes
// without a failure.
func TestRetiredStripColumnsAbsentOnFreshInstall(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "fresh.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer database.Close()
	for _, c := range retiredStripColumns {
		if columnExists2(database, "proxy_hosts", c.legacy) {
			t.Errorf("fresh install has retired column %s", c.legacy)
		}
		if !columnExists2(database, "proxy_hosts", c.canonical) {
			t.Errorf("fresh install is missing canonical column %s", c.canonical)
		}
	}
	if migrationFailures != 0 {
		t.Fatalf("fresh install reported %d migration failure(s)", migrationFailures)
	}
}

type stripCase struct {
	name                  string
	reqCanon, reqLegacy   string
	respCanon, respLegacy string
	wantReq, wantResp     string
}

var stripCases = []stripCase{
	// The headline data-loss case: a value only in the legacy column moves over.
	{"legacy_only", "", "X-Legacy-Req", "", "X-Legacy-Resp", "X-Legacy-Req", "X-Legacy-Resp"},
	// Both set with different names: merge, do not discard either.
	{"both_merge", "X-One", "X-Two", "Server", "X-Powered-By", "X-One, X-Two", "Server, X-Powered-By"},
	// Same name in different case: one copy.
	{"dup_collapses", "Authorization", "authorization", "Server", "server", "Authorization", "Server"},
	// Overlap keeps canonical order and appends what is new.
	{"overlap", "B, A", "A, C", "B, A", "A, C", "B, A, C", "B, A, C"},
	// Canonical only: untouched.
	{"canonical_only", "X-Keep", "", "X-Keep-Resp", "", "X-Keep", "X-Keep-Resp"},
	// Neither set: stays empty.
	{"empty", "", "", "", "", "", ""},
}

// addRetiredStripColumns rolls proxy_hosts back to the pre-T-0554 shape.
func addRetiredStripColumns(t *testing.T, database *sql.DB) {
	t.Helper()
	for _, c := range retiredStripColumns {
		if _, err := database.Exec(`ALTER TABLE proxy_hosts ADD COLUMN ` + c.legacy + ` TEXT NOT NULL DEFAULT ''`); err != nil {
			t.Fatalf("add %s: %v", c.legacy, err)
		}
	}
}

func insertStripCases(t *testing.T, database *sql.DB) map[string]int64 {
	t.Helper()
	ids := map[string]int64{}
	for _, tc := range stripCases {
		res, err := database.Exec(`
			INSERT INTO proxy_hosts
				(domains, forward_scheme, forward_host, forward_port,
				 strip_req_headers, strip_request_headers, strip_resp_headers, strip_response_headers)
			VALUES (?, 'http', 'backend', 8080, ?, ?, ?, ?)`,
			tc.name+".example.com", tc.reqCanon, tc.reqLegacy, tc.respCanon, tc.respLegacy)
		if err != nil {
			t.Fatalf("insert %s: %v", tc.name, err)
		}
		ids[tc.name], _ = res.LastInsertId()
	}
	return ids
}

func checkStripCases(t *testing.T, database *sql.DB, ids map[string]int64) {
	t.Helper()
	for _, tc := range stripCases {
		var req, resp string
		if err := database.QueryRow(
			`SELECT COALESCE(strip_req_headers,''), COALESCE(strip_resp_headers,'') FROM proxy_hosts WHERE id=?`,
			ids[tc.name]).Scan(&req, &resp); err != nil {
			t.Fatalf("%s: read back: %v", tc.name, err)
		}
		if req != tc.wantReq {
			t.Errorf("%s: strip_req_headers = %q, want %q", tc.name, req, tc.wantReq)
		}
		if resp != tc.wantResp {
			t.Errorf("%s: strip_resp_headers = %q, want %q", tc.name, resp, tc.wantResp)
		}
	}
}

// An upgrade from a database that still holds values in the retired columns
// (last opened by v2.68.6 or earlier) merges every value into the canonical
// column, then drops the retired column. The model layer works on the result,
// and reopening is a quiet no-op.
func TestRetiredStripColumnsFoldedThenDropped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "upgrade.db")
	database, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	addRetiredStripColumns(t, database)
	ids := insertStripCases(t, database)
	database.Close()

	// Reopen = the upgrade.
	database, err = Open(path)
	if err != nil {
		t.Fatalf("upgrade open: %v", err)
	}
	if migrationFailures != 0 {
		t.Fatalf("upgrade reported %d migration failure(s)", migrationFailures)
	}
	for _, c := range retiredStripColumns {
		if columnExists2(database, "proxy_hosts", c.legacy) {
			t.Errorf("retired column %s still present after upgrade", c.legacy)
		}
	}
	checkStripCases(t, database, ids)

	// The model reads and writes the table with the columns gone.
	ph, err := models.GetProxyHost(database, ids["legacy_only"])
	if err != nil {
		t.Fatalf("GetProxyHost after drop: %v", err)
	}
	if ph.StripReqHeaders != "X-Legacy-Req" || ph.StripRespHeaders != "X-Legacy-Resp" {
		t.Fatalf("GetProxyHost = (%q, %q)", ph.StripReqHeaders, ph.StripRespHeaders)
	}
	ph.StripReqHeaders = "X-Updated"
	if err := models.UpdateProxyHost(database, ph); err != nil {
		t.Fatalf("UpdateProxyHost after drop: %v", err)
	}
	if _, err := models.CreateProxyHost(database, ph.ServerID, 0, &models.ProxyHost{
		Domains: "new.example.com", ForwardScheme: "http", ForwardHost: "backend", ForwardPort: 80,
		StripReqHeaders: "X-New",
	}); err != nil {
		t.Fatalf("CreateProxyHost after drop: %v", err)
	}
	database.Close()

	database, err = Open(path)
	if err != nil {
		t.Fatalf("second reopen: %v", err)
	}
	defer database.Close()
	if migrationFailures != 0 {
		t.Fatalf("second reopen reported %d migration failure(s)", migrationFailures)
	}
	var got string
	if err := database.QueryRow(`SELECT strip_req_headers FROM proxy_hosts WHERE id=?`, ids["legacy_only"]).Scan(&got); err != nil || got != "X-Updated" {
		t.Fatalf("after reopen strip_req_headers = %q (err %v), want X-Updated", got, err)
	}
}

// If the merge cannot run, the retired column — and the data in it — must be
// kept for the next start, and the failure must be reported.
func TestRetiredStripColumnKeptWhenMergeCannotRun(t *testing.T) {
	database, err := Open(filepath.Join(t.TempDir(), "keep.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer database.Close()
	// Simulate a failed earlier step: the canonical column is missing.
	if _, err := database.Exec(`ALTER TABLE proxy_hosts DROP COLUMN strip_req_headers`); err != nil {
		t.Fatalf("drop canonical: %v", err)
	}
	if _, err := database.Exec(`ALTER TABLE proxy_hosts ADD COLUMN strip_request_headers TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatalf("add legacy: %v", err)
	}
	if _, err := database.Exec(`INSERT INTO proxy_hosts (domains, forward_scheme, forward_host, forward_port, strip_request_headers)
		VALUES ('keep.example.com', 'http', 'b', 80, 'X-Keep-Me')`); err != nil {
		t.Fatalf("insert: %v", err)
	}

	migrationFailures = 0
	foldAndDropRetiredStripColumn(database, retiredStripColumns[0])
	if migrationFailures == 0 {
		t.Fatal("missing canonical column was not reported as a migration failure")
	}
	if !columnExists2(database, "proxy_hosts", "strip_request_headers") {
		t.Fatal("retired column was dropped even though its values could not be merged")
	}
	var v string
	if err := database.QueryRow(`SELECT strip_request_headers FROM proxy_hosts`).Scan(&v); err != nil || v != "X-Keep-Me" {
		t.Fatalf("legacy value = %q (err %v), want X-Keep-Me kept", v, err)
	}
}

// The SQLite -> MariaDB copy reads an unmigrated source, so it must fold the
// retired columns itself; the destination no longer has them.
func TestPlanRetiredStripFolds(t *testing.T) {
	set := func(cols ...string) map[string]struct{} {
		m := map[string]struct{}{}
		for _, c := range cols {
			m[c] = struct{}{}
		}
		return m
	}
	source := set("id", "domains", "strip_req_headers", "strip_request_headers", "strip_resp_headers", "strip_response_headers")
	target := set("id", "domains", "strip_req_headers", "strip_resp_headers")
	shared := []string{"id", "domains", "strip_req_headers", "strip_resp_headers"}

	cols, exprs, folds := planRetiredStripFolds("proxy_hosts", source, target, shared)
	if len(cols) != 4 || len(exprs) != 6 || len(folds) != 2 {
		t.Fatalf("plan = cols %v exprs %v folds %v", cols, exprs, folds)
	}
	values := []any{int64(1), "a.example.com", []byte("X-One"), "Server", []byte("x-one, X-Two"), "X-Powered-By"}
	applyRetiredStripFolds(values, folds)
	if values[2] != "X-One, X-Two" || values[3] != "Server, X-Powered-By" {
		t.Fatalf("folded values = %v", values[:4])
	}

	// Other tables, and destinations that still have the column, are untouched.
	if _, _, f := planRetiredStripFolds("raw_routes", source, target, shared); len(f) != 0 {
		t.Fatalf("raw_routes got folds %v", f)
	}
	if _, _, f := planRetiredStripFolds("proxy_hosts", source, source, shared); len(f) != 0 {
		t.Fatalf("destination with legacy columns got folds %v", f)
	}

	// A source predating a canonical column still gets its legacy value.
	cols, exprs, folds = planRetiredStripFolds("proxy_hosts",
		set("id", "strip_response_headers"), target, []string{"id"})
	if len(cols) != 2 || cols[1] != "strip_resp_headers" || exprs[1] != "''" || len(folds) != 1 {
		t.Fatalf("seeded plan = cols %v exprs %v folds %v", cols, exprs, folds)
	}
	values = []any{int64(1), "", "X-Only-Legacy"}
	applyRetiredStripFolds(values, folds)
	if values[1] != "X-Only-Legacy" {
		t.Fatalf("seeded fold = %v", values)
	}
}
