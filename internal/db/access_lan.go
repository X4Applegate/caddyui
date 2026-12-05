// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/netclass"
)

// accessLANBackfillKey marks the one-time client_lan backfill as finished.
// The marker, not the column, gates the backfill: a process that stops
// between ADD COLUMN and the end of the backfill resumes it on next start.
const accessLANBackfillKey = "access_events_client_lan_backfill_v1"

// accessLANBackfillChunk bounds the IN (...) list per UPDATE. Well under
// SQLite's 32766 bound-parameter cap and MariaDB's packet limits.
const accessLANBackfillChunk = 200

// accessLANSlowThreshold is the event-id span above which the startup
// migration logs a "this may take a while" notice before it starts, so an
// admin of a multi-million-row install does not mistake a slow first start
// for a hang (T-1025). 653k events took 0.57 s on SQLite, so 1M stays quiet
// for normal installs. The span (MAX(id) - watermark) is used instead of
// COUNT(*) because it costs one index lookup, not a table scan.
const accessLANSlowThreshold = 1_000_000

// warnSlowAccessLAN logs the pre-migration notice when span is large.
func warnSlowAccessLAN(step string, span int64) {
	if span > accessLANSlowThreshold {
		log.Printf("db: %s over ~%d access events; this may take a while on large installs, CaddyUI starts serving when it finishes", step, span)
	}
}

// migrateAccessClientLAN adds access_events.client_lan (issue #213) and
// classifies the rows that existed before it.
//
// Why a stored column and not a SQL expression: the LAN rule needs IPv6
// prefix matching (fc00::/7, fe80::/10) and IPv4-mapped unwrapping. Neither
// SQLite nor MariaDB can express that portably or index it, so the class is
// computed once in Go (netclass.IsLAN) — at ingest for new rows, here for
// old ones — and every aggregate filters on a plain integer column.
//
// The backfill works per distinct client_ip rather than per row: a few
// thousand distinct addresses cover hundreds of thousands of events, and
// each UPDATE uses the (client_ip, ts) index.
func migrateAccessClientLAN(db *sql.DB) error {
	if !columnExists2(db, "access_events", "client_lan") {
		// Older MariaDB may rebuild the table for ADD COLUMN; warn first.
		var size int64
		if err := db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM access_events`).Scan(&size); err == nil {
			warnSlowAccessLAN("adding client_lan column", size)
		}
		// Fatal, unlike most steps: InsertAccessEvent writes client_lan, so
		// without the column every analytics insert would fail.
		if _, err := db.Exec(`ALTER TABLE access_events ADD COLUMN client_lan INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("add client_lan to access_events: %w", err)
		}
	}
	// The marker holds the highest event id already classified. Rows above
	// it are classified on each start, which also repairs events a
	// downgraded binary wrote with the column's default (WAN).
	var marker string
	var watermark int64
	err := db.QueryRow(`SELECT value FROM settings WHERE `+"`key`"+` = ?`, accessLANBackfillKey).Scan(&marker)
	hasMarker := err == nil
	if err != nil && err != sql.ErrNoRows {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: read %s marker: %v", accessLANBackfillKey, err)
		return nil
	}
	if hasMarker {
		watermark, _ = strconv.ParseInt(strings.TrimSpace(marker), 10, 64)
	}
	var top int64
	if err := db.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM access_events`).Scan(&top); err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: client_lan backfill: %v", err)
		return nil
	}
	if hasMarker && top <= watermark {
		return nil
	}
	// No events yet: nothing to classify, and writing the marker would make
	// a fresh database non-empty, which the SQLite -> MariaDB copy refuses.
	if top == 0 {
		return nil
	}
	warnSlowAccessLAN("classifying LAN clients (one-time)", top-watermark)
	start := time.Now()
	n, err := backfillAccessClientLANFrom(db, watermark, top)
	if err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: client_lan backfill: %v", err)
		return nil
	}
	q := `UPDATE settings SET value = ? WHERE ` + "`key`" + ` = ?`
	if !hasMarker {
		q = `INSERT INTO settings (value, ` + "`key`" + `) VALUES (?, ?)`
	}
	if _, err := db.Exec(q, strconv.FormatInt(top, 10), accessLANBackfillKey); err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: write %s marker: %v", accessLANBackfillKey, err)
		return nil
	}
	if n > 0 {
		log.Printf("db: classified %d LAN client address(es) in access_events in %s", n, time.Since(start).Round(time.Millisecond))
	}
	return nil
}

// BackfillAccessClientLAN sets client_lan=1 on every existing event whose
// client_ip is a LAN address. It only ever raises 0 to 1, so it is safe to
// re-run. Returns the number of distinct LAN addresses found.
func BackfillAccessClientLAN(db *sql.DB) (int, error) {
	return backfillAccessClientLANFrom(db, 0, 0)
}

// backfillAccessClientLANFrom classifies rows with afterID < id <= upTo
// (upTo 0 = no upper bound).
func backfillAccessClientLANFrom(db *sql.DB, afterID, upTo int64) (int, error) {
	rangeSQL := ` AND id > ?`
	rangeArgs := []any{afterID}
	if upTo > 0 {
		rangeSQL += ` AND id <= ?`
		rangeArgs = append(rangeArgs, upTo)
	}
	rows, err := db.Query(`SELECT DISTINCT client_ip FROM access_events WHERE client_lan = 0`+rangeSQL, rangeArgs...)
	if err != nil {
		return 0, fmt.Errorf("list client addresses: %w", err)
	}
	var lan []string
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err != nil {
			rows.Close()
			return 0, fmt.Errorf("scan client address: %w", err)
		}
		if netclass.IsLAN(ip) {
			lan = append(lan, ip)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for i := 0; i < len(lan); i += accessLANBackfillChunk {
		end := i + accessLANBackfillChunk
		if end > len(lan) {
			end = len(lan)
		}
		chunk := lan[i:end]
		args := make([]any, 0, len(chunk)+2)
		for _, ip := range chunk {
			args = append(args, ip)
		}
		args = append(args, rangeArgs...)
		q := `UPDATE access_events SET client_lan = 1 WHERE client_lan = 0 AND client_ip IN (?` + strings.Repeat(",?", len(chunk)-1) + `)` + rangeSQL
		if _, err := db.Exec(q, args...); err != nil {
			return 0, fmt.Errorf("mark LAN events: %w", err)
		}
	}
	return len(lan), nil
}
