// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"log"
)

// offsetZoneTimeGlob matches a stored time whose zone name is itself a
// four-digit offset, such as "2026-12-23 17:00:00 +0530 +0530". The SQLite
// driver stores a time.Time with its String() form, and Go names zones that
// have no abbreviation by their offset (Asia/Colombo, Asia/Kathmandu,
// Asia/Tehran, Asia/Kabul, Pacific/Chatham). The driver cannot parse that
// form back and returns text, so scanning it into a time.Time fails.
const offsetZoneTimeGlob = `* [+-][0-9][0-9][0-9][0-9] [+-][0-9][0-9][0-9][0-9]*`

// repairOffsetZoneTimes clears the times older versions stored in that form.
// New rows are written in UTC. One unreadable last_contact_at made every read
// of the server list fail, and the health check that would overwrite it reads
// that list first, so it has to be cleared here. The sessions could never be
// used, because the lookup failed.
//
// SQLite only: MariaDB stores a DATETIME without a zone name, and has no GLOB.
func repairOffsetZoneTimes(db *sql.DB) {
	if BackendOf(db) == BackendMariaDB {
		return
	}
	for _, step := range []struct{ what, query string }{
		{"server last-contact time(s)", `UPDATE caddy_servers SET last_contact_at = NULL WHERE CAST(last_contact_at AS TEXT) GLOB ?`},
		{"session(s)", `DELETE FROM sessions WHERE CAST(expires_at AS TEXT) GLOB ?`},
	} {
		res, err := db.Exec(step.query, offsetZoneTimeGlob)
		if err != nil {
			migrationFailures++
			log.Printf("db: MIGRATION FAILED: %v — clear unreadable %s", err, step.what)
			continue
		}
		if n, _ := res.RowsAffected(); n > 0 {
			log.Printf("db: cleared %d unreadable %s stored with a numeric time zone name", n, step.what)
		}
	}
}
