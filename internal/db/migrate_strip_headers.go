// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"log"

	"github.com/X4Applegate/caddyui/internal/models"
)

// retiredStripColumn pairs a retired proxy_hosts header-strip column with the
// canonical column that replaced it.
type retiredStripColumn struct {
	legacy    string
	canonical string
	label     string // for log lines
}

// retiredStripColumns are the two duplicate header-strip columns.
//
// v2.9.35 added strip_req_headers / strip_resp_headers. v2.9.250 and v2.9.168
// then independently added strip_request_headers / strip_response_headers with
// identical semantics, and the host form grew an input for each. Only the
// v2.9.35 columns were read by the Caddyfile exporter, so values in the later
// columns worked live but vanished from an export, and a host with both set got
// two strip directives (issue #167 and its response-side twin, #173).
//
// v2.68.7 made the v2.9.35 columns canonical and merged every legacy value into
// them. v2.77 (T-0554) finishes the job: the legacy columns, the ProxyHost
// fields and the legacy form names are gone.
//
// Keep these entries — and the SQLite-to-MariaDB fold in data_migration.go —
// even though no current code reads the legacy columns. CaddyUI has no minimum
// upgrade source, so a database last opened by v2.68.6 or earlier can still
// arrive here with values only in a legacy column. The fold below is what moves
// them across before the column is dropped.
var retiredStripColumns = []retiredStripColumn{
	{legacy: "strip_request_headers", canonical: "strip_req_headers", label: "issue #167 request-side"},
	{legacy: "strip_response_headers", canonical: "strip_resp_headers", label: "response-side"},
}

// migrateRetiredStripColumns folds and drops both retired columns.
func migrateRetiredStripColumns(db *sql.DB) {
	for _, c := range retiredStripColumns {
		foldAndDropRetiredStripColumn(db, c)
	}
}

// foldAndDropRetiredStripColumn merges any value still stored in a retired
// header-strip column into its canonical column, then drops the retired column.
//
// Merge rules (models.MergeHeaderNameLists):
//
//   - canonical empty, legacy set  -> legacy value moves over verbatim
//   - both set and equal           -> collapses to one copy
//   - both set and different       -> header names merged, deduplicated
//     case-insensitively, canonical order first
//
// Nothing is discarded. Each row's legacy value is blanked in the same UPDATE
// that writes the merged canonical value, so an interrupted run cannot lose
// data and a re-run is a no-op. The column is dropped only when every merge
// succeeded AND a re-count finds no non-empty legacy value left; otherwise it
// is kept, the failure is reported in the migration summary, and the next start
// tries again.
//
// Databases that never had the legacy column (fresh installs since this change,
// or upgrades from before v2.9.168 / v2.9.250) skip straight past. ALTER TABLE
// ... DROP COLUMN works on both backends: modernc.org/sqlite bundles SQLite
// 3.35+ (native DROP COLUMN, no table rebuild needed) and MariaDB has always
// supported it. Neither column is indexed or referenced by a view or trigger,
// which is what would make SQLite refuse the drop.
func foldAndDropRetiredStripColumn(db *sql.DB, c retiredStripColumn) {
	if !columnExists2(db, "proxy_hosts", c.legacy) {
		return
	}
	if !columnExists2(db, "proxy_hosts", c.canonical) {
		// The canonical column is added by an earlier step; if it's missing that
		// step failed. Keep the legacy column (and its data) for the next start.
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: %s strip merge: canonical column %s is missing; keeping %s",
			c.label, c.canonical, c.legacy)
		return
	}

	failuresBefore := migrationFailures
	merged := foldRetiredStripColumn(db, c)
	if migrationFailures != failuresBefore {
		log.Printf("db: keeping legacy %s column because its merge did not complete", c.legacy)
		return
	}

	var left int
	if err := db.QueryRow(
		`SELECT COUNT(*) FROM proxy_hosts WHERE COALESCE(` + c.legacy + `,'') <> ''`,
	).Scan(&left); err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: re-check %s before dropping it: %v", c.legacy, err)
		return
	}
	if left != 0 {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: %d host(s) still have a value in %s after the merge; keeping the column", left, c.legacy)
		return
	}

	migrationStep(db, `ALTER TABLE proxy_hosts DROP COLUMN `+c.legacy)
	if migrationFailures == failuresBefore {
		log.Printf("db: dropped retired proxy_hosts.%s (merged %d host(s) into %s first)", c.legacy, merged, c.canonical)
	}
}

// foldRetiredStripColumn merges every non-empty legacy value into the canonical
// column and blanks the legacy one. It returns how many rows it merged; any
// failure is counted in migrationFailures.
func foldRetiredStripColumn(db *sql.DB, c retiredStripColumn) int {
	rows, err := db.Query(`
		SELECT id, COALESCE(` + c.canonical + `,''), COALESCE(` + c.legacy + `,'')
		FROM proxy_hosts
		WHERE COALESCE(` + c.legacy + `,'') <> ''`)
	if err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: read %s for %s merge: %v", c.legacy, c.label, err)
		return 0
	}

	type merge struct {
		id     int64
		merged string
	}
	var pending []merge
	for rows.Next() {
		var id int64
		var canonical, legacy string
		if err := rows.Scan(&id, &canonical, &legacy); err != nil {
			rows.Close()
			migrationFailures++
			log.Printf("db: MIGRATION FAILED: scan proxy_hosts row for %s merge: %v", c.label, err)
			return 0
		}
		pending = append(pending, merge{id: id, merged: models.MergeHeaderNameLists(canonical, legacy)})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: iterate proxy_hosts for %s merge: %v", c.label, err)
		return 0
	}
	rows.Close()

	done := 0
	for _, m := range pending {
		if _, err := db.Exec(
			`UPDATE proxy_hosts SET `+c.canonical+`=?, `+c.legacy+`='' WHERE id=?`,
			m.merged, m.id,
		); err != nil {
			migrationFailures++
			log.Printf("db: MIGRATION FAILED: merge %s into %s for host %d: %v", c.legacy, c.canonical, m.id, err)
			continue
		}
		done++
	}
	if done > 0 {
		log.Printf("db: %s: merged legacy %s into %s for %d host(s)", c.label, c.legacy, c.canonical, done)
	}
	return done
}
