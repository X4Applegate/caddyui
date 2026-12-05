// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"fmt"
	"log"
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
func migrateAccessClientLAN(db *sql.DB) {
	if !columnExists2(db, "access_events", "client_lan") {
		migrationStep(db, `ALTER TABLE access_events ADD COLUMN client_lan INTEGER NOT NULL DEFAULT 0`)
		if !columnExists2(db, "access_events", "client_lan") {
			return
		}
	}
	var marker string
	err := db.QueryRow(`SELECT value FROM settings WHERE `+"`key`"+` = ?`, accessLANBackfillKey).Scan(&marker)
	if err == nil {
		return
	}
	if err != sql.ErrNoRows {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: read %s marker: %v", accessLANBackfillKey, err)
		return
	}
	start := time.Now()
	n, err := BackfillAccessClientLAN(db)
	if err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: client_lan backfill: %v", err)
		return
	}
	if _, err := db.Exec(`INSERT INTO settings (`+"`key`"+`, value) VALUES (?, ?)`, accessLANBackfillKey, time.Now().UTC().Format(time.RFC3339)); err != nil {
		migrationFailures++
		log.Printf("db: MIGRATION FAILED: write %s marker: %v", accessLANBackfillKey, err)
		return
	}
	if n > 0 {
		log.Printf("db: classified %d LAN client address(es) in access_events in %s", n, time.Since(start).Round(time.Millisecond))
	}
}

// BackfillAccessClientLAN sets client_lan=1 on every existing event whose
// client_ip is a LAN address. It only ever raises 0 to 1, so it is safe to
// re-run. Returns the number of distinct LAN addresses found.
func BackfillAccessClientLAN(db *sql.DB) (int, error) {
	rows, err := db.Query(`SELECT DISTINCT client_ip FROM access_events WHERE client_lan = 0`)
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
		args := make([]any, len(chunk))
		for j, ip := range chunk {
			args[j] = ip
		}
		q := `UPDATE access_events SET client_lan = 1 WHERE client_lan = 0 AND client_ip IN (?` + strings.Repeat(",?", len(chunk)-1) + `)`
		if _, err := db.Exec(q, args...); err != nil {
			return 0, fmt.Errorf("mark LAN events: %w", err)
		}
	}
	return len(lan), nil
}
