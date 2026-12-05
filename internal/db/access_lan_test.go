// SPDX-License-Identifier: Apache-2.0

package db

import (
	"path/filepath"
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

// The marker stops the backfill re-running on every start.
func TestAccessClientLANBackfillRunsOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "caddyui.db")
	conn, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(`INSERT INTO access_events (ts, client_ip, client_lan) VALUES (1, '10.0.0.1', 0)`); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	conn, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var lan int
	_ = conn.QueryRow(`SELECT client_lan FROM access_events`).Scan(&lan)
	if lan != 0 {
		t.Fatalf("backfill re-ran despite marker")
	}
}
