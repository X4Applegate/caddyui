// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"fmt"
	"log"
	"strings"

	"github.com/X4Applegate/caddyui/internal/dns"
)

// sharedDNSRecordIDsMigrationKey marks migrateSharedDNSRecordIDs as done.
const sharedDNSRecordIDsMigrationKey = "migration_dns_shared_record_ids_v1"

// migrateSharedDNSRecordIDs runs once. It undoes what Clone left behind
// before issue #179's review. Clone copied a row's DNS record IDs into the
// copy, so two rows "owned" the same provider record, and deleting or
// renaming either one deleted the record the other still served. This
// affected proxy hosts v2.10.0–v2.69.12 and redirections v2.12.2–v2.69.12.
//
// Within each table, a record ID shared by rows in the same provider and
// zone stays with the lowest row id (the original, which created it). The
// other rows forget it. Nothing is deleted at the provider: CaddyUI just
// stops treating the copy as the record's owner, and the copy gets its own
// records the next time it is saved with managed DNS. The function is
// idempotent, and a settings flag keeps later startups from scanning again.
//
// GoDaddy and Gandi record IDs (review round 3) name a whole type+name set
// ("A|app"), so two real rows can legitimately share one, for example a
// fleet copy on a second server whose IP joined the same set. For those
// providers an ID is taken from a row only when the name it names is not
// one of the row's own domains. A Clone copy's names carry " (copy)", so
// copies are still caught. Advanced routes have no domain column and no
// Clone, so their name-scoped IDs are left alone.
func migrateSharedDNSRecordIDs(db *sql.DB) {
	var done string
	_ = db.QueryRow("SELECT value FROM settings WHERE `key` = ?", sharedDNSRecordIDsMigrationKey).Scan(&done)
	if done == "1" {
		return
	}
	// A database with no host rows yet has nothing to fix, and every row
	// it gets from here on is written by a fixed release. Don't mark it:
	// a brand-new database stays empty, which the SQLite → MariaDB copy
	// requires of its destination.
	rowsAny := false
	for _, table := range []string{"proxy_hosts", "redirection_hosts", "raw_routes"} {
		var n int
		if err := db.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM %s`, table)).Scan(&n); err == nil && n > 0 {
			rowsAny = true
			break
		}
	}
	if !rowsAny {
		return
	}
	for _, table := range []string{"proxy_hosts", "redirection_hosts", "raw_routes"} {
		if !columnExists2(db, table, "dns_record_id") || !columnExists2(db, table, "dns_zone_id") {
			continue
		}
		n, err := forgetSharedDNSRecordIDs(db, table)
		if err != nil {
			migrationFailures++
			log.Printf("db: MIGRATION FAILED: forget shared DNS record IDs in %s: %v", table, err)
			return // not marked done: retried on the next start
		}
		if n > 0 {
			log.Printf("db: %s: %d row(s) shared another row's DNS record ID (a Clone copy); the copies no longer claim those records, nothing was deleted at the provider", table, n)
		}
	}
	migrationStep(db, "REPLACE INTO settings (`key`, value) VALUES ('"+sharedDNSRecordIDsMigrationKey+"', '1')")
}

// forgetSharedDNSRecordIDs applies the rule above to one table and returns
// how many rows it changed.
func forgetSharedDNSRecordIDs(db *sql.DB, table string) (int, error) {
	type row struct {
		id                     int64
		provider, zone, record string
		zoneName, domains      string
	}
	extra := `'', ''` // raw_routes: no domains column
	if table != "raw_routes" {
		extra = `COALESCE(dns_zone_name,''), COALESCE(domains,'')`
	}
	rows, err := db.Query(fmt.Sprintf(`SELECT id, COALESCE(dns_provider,''), COALESCE(dns_zone_id,''), COALESCE(dns_record_id,''), %s
		FROM %s WHERE COALESCE(dns_record_id,'') != '' ORDER BY id ASC`, extra, table))
	if err != nil {
		return 0, err
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.provider, &r.zone, &r.record, &r.zoneName, &r.domains); err != nil {
			rows.Close()
			return 0, err
		}
		all = append(all, r)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	owner := map[string]int64{} // provider|zone|record ID -> lowest row id
	for _, r := range all {
		for _, id := range splitIDs(r.record) {
			key := r.provider + "|" + r.zone + "|" + id
			if _, seen := owner[key]; !seen {
				owner[key] = r.id
			}
		}
	}
	changed := 0
	for _, r := range all {
		ids := splitIDs(r.record)
		var keep []string
		for _, id := range ids {
			if owner[r.provider+"|"+r.zone+"|"+id] == r.id || sharedSetOfOwnName(table, r.provider, id, r.zoneName, r.domains) {
				keep = append(keep, id)
			}
		}
		if len(keep) == len(ids) {
			continue
		}
		q := fmt.Sprintf(`UPDATE %s SET dns_record_id = ? WHERE id = ?`, table)
		args := []any{strings.Join(keep, ","), r.id}
		if table == "proxy_hosts" && len(keep) == 0 && columnExists2(db, table, "dns_managed_type") {
			q = `UPDATE proxy_hosts SET dns_record_id = ?, dns_managed_type = '', dns_managed_target = '' WHERE id = ?`
		}
		if _, err := db.Exec(q, args...); err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

// sharedSetOfOwnName reports whether id is a name-scoped (GoDaddy/Gandi)
// record set at one of the row's own domains: a set rows legitimately share.
func sharedSetOfOwnName(table, provider, id, zoneName, domains string) bool {
	if !dns.IsNameScoped(provider) {
		return false
	}
	if table == "raw_routes" {
		return true // no domains to compare and no Clone: leave them alone
	}
	fqdn, _, ok := dns.RecordSetOf(provider, id, zoneName)
	if !ok {
		return false
	}
	for _, d := range strings.Split(domains, ",") {
		if dns.NormalizeHostname(d) == fqdn {
			return true
		}
	}
	return false
}

func splitIDs(csv string) []string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
