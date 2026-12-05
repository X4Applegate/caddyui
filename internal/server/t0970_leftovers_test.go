// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-0970 item 1: an IDN host and its punycode form are one claim, as they
// are one site to Caddy (its host matcher runs idna.ToASCII).
func TestClaimHostNormalisesIDN(t *testing.T) {
	for in, want := range map[string]string{
		"Bücher.Example.":       "xn--bcher-kva.example",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		"*.bücher.example":      "*.xn--bcher-kva.example",
		"bücher.example:443":    "xn--bcher-kva.example",
		"plain.example":         "plain.example",
	} {
		if got := claimHost(in); got != want {
			t.Errorf("claimHost(%q) = %q, want %q", in, got, want)
		}
	}
	ph := models.ProxyHost{ID: 1, Domains: "bücher.example", Enabled: true}
	ix := newClaimIndex(serverHostClaims([]models.ProxyHost{ph}, nil, nil))
	pol := claimPolicy{foreign: func(sql.NullInt64) bool { return true }, keeps: func(hostClaim) bool { return true }}
	if msg := ix.hostConflict(hostClaim{kind: claimRaw, id: 2}, []string{claimHost("xn--bcher-kva.example")}, pol); msg == "" {
		t.Error("punycode name did not conflict with the same IDN name")
	}
}

// T-0970 item 8: the write line itself. TestSnippetWaitSurvivesARestart
// checks the round trip; this pins what saveRawRouteMigrationLocked
// stores, so dropping or changing the snippet_waits/snippet_since write
// fails here even if the restore side were changed to match.
func TestSnippetWaitIsPersistedExactly(t *testing.T) {
	e := newSecEnv(t)
	since := time.Unix(1_800_000_000, 0)
	e.s.rawMigMu.Lock()
	e.s.rawMig = tenantRawMigration{loaded: true, pending: map[int64]bool{5: true, 6: true},
		snippetWaits: map[int64]int{5: 3, 9: 2, 6: 0},
		snippetSince: map[int64]time.Time{5: since, 9: since}}
	err := e.s.saveRawRouteMigrationLocked()
	e.s.rawMigMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := models.GetSetting(e.s.DB, settingTenantRawRouteMigration)
	if err != nil {
		t.Fatal(err)
	}
	var st rawMigSavedState
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("stored state %q: %v", raw, err)
	}
	if len(st.Pending) != 2 || st.Pending[0] != 5 || st.Pending[1] != 6 {
		t.Errorf("pending = %v, want [5 6]", st.Pending)
	}
	// Only pending rows with a positive count; row 9 is not pending, row 6 has 0.
	if len(st.SnippetWaits) != 1 || st.SnippetWaits["5"] != 3 {
		t.Errorf("snippet_waits = %v, want {5:3}", st.SnippetWaits)
	}
	if len(st.SnippetSince) != 1 || st.SnippetSince["5"] != since.Unix() {
		t.Errorf("snippet_since = %v, want {5:%d}", st.SnippetSince, since.Unix())
	}
}
