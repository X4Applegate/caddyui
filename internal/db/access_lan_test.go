// SPDX-License-Identifier: Apache-2.0

package db

import (
	"bytes"
	"log"
	"path/filepath"
	"strings"
	"testing"
)

// Issue #213: rows that predate client_lan are classified on upgrade, and the
// backfill resumes if it did not finish.
func TestAccessClientLANBackfill(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddyui.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ips := map[string]int{"10.1.1.1": 1, "::ffff:192.168.0.2": 1, "100.64.0.9": 1, "fe80::2": 1, "8.8.8.8": 0, "": 0, "2001:4860::8888": 0}
	for ip := range ips {
		for k := 0; k < 3; k++ {
			if _, err := conn.Exec(`INSERT INTO access_events (ts, client_ip, client_lan) VALUES (1, ?, 0)`, ip); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Simulate an install upgraded before the backfill finished.
	if _, err := conn.Exec("DELETE FROM settings WHERE `key` = ?", accessLANBackfillKey); err != nil {
		t.Fatal(err)
	}
	conn.Close()

	conn, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for ip, want := range ips {
		var n, lan int
		if err := conn.QueryRow(`SELECT COUNT(*), COALESCE(SUM(client_lan),0) FROM access_events WHERE client_ip = ?`, ip).Scan(&n, &lan); err != nil {
			t.Fatal(err)
		}
		if lan != want*n {
			t.Errorf("%q: %d of %d rows LAN, want all=%v", ip, lan, n, want == 1)
		}
	}
	var marker string
	if err := conn.QueryRow("SELECT value FROM settings WHERE `key` = ?", accessLANBackfillKey).Scan(&marker); err != nil {
		t.Fatalf("backfill marker missing: %v", err)
	}
}

// The marker records the classified id range: old rows are not rescanned,
// but rows written after it (for example by a downgraded binary that left
// client_lan at its default) are classified on the next start.
func TestAccessClientLANBackfillWatermark(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddyui.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	// Covered by the marker: a deliberately wrong 0 must stay untouched.
	if _, err := conn.Exec(`INSERT INTO access_events (ts, client_ip, client_lan) VALUES (1, '10.0.0.1', 0)`); err != nil {
		t.Fatal(err)
	}
	// A fresh database has no marker yet (no events), so insert it.
	if _, err := conn.Exec("INSERT INTO settings (`key`, value) SELECT ?, MAX(id) FROM access_events", accessLANBackfillKey); err != nil {
		t.Fatal(err)
	}
	// Written "by an older binary" after the marker.
	if _, err := conn.Exec(`INSERT INTO access_events (ts, client_ip, client_lan) VALUES (2, '192.168.5.5', 0), (3, '8.8.8.8', 0)`); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	conn, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	got := map[string]int{}
	rows, err := conn.Query(`SELECT client_ip, client_lan FROM access_events`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var ip string
		var lan int
		_ = rows.Scan(&ip, &lan)
		got[ip] = lan
	}
	rows.Close()
	if got["10.0.0.1"] != 0 || got["192.168.5.5"] != 1 || got["8.8.8.8"] != 0 {
		t.Fatalf("after restart: %v, want 10.0.0.1 untouched (0), 192.168.5.5 classified (1), 8.8.8.8 WAN (0)", got)
	}
	var marker string
	_ = conn.QueryRow("SELECT value FROM settings WHERE `key` = ?", accessLANBackfillKey).Scan(&marker)
	if marker != "3" {
		t.Fatalf("marker = %q, want 3", marker)
	}
}

// A fresh database must stay empty of settings rows: the SQLite -> MariaDB
// copy refuses a non-empty destination (CI MariaDB integration, v2.69.0).
func TestAccessClientLANBackfillLeavesFreshDatabaseEmpty(t *testing.T) {
	conn, err := Open(filepath.Join(t.TempDir(), "caddyui.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var n int
	if err := conn.QueryRow("SELECT COUNT(*) FROM settings WHERE `key` = ?", accessLANBackfillKey).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("fresh database has the %s marker; want none", accessLANBackfillKey)
	}
}

func TestWarnSlowAccessLAN(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)
	warnSlowAccessLAN("x", accessLANSlowThreshold)
	if buf.Len() != 0 {
		t.Fatalf("warned at threshold: %q", buf.String())
	}
	warnSlowAccessLAN("x", accessLANSlowThreshold+1)
	if !strings.Contains(buf.String(), "may take a while") {
		t.Fatalf("no warning above threshold: %q", buf.String())
	}
}
