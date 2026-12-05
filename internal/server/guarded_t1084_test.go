// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1084 item 1: StopGuardedRetries waits for a retry sync that is already
// running (Caddy could otherwise be left on an isolation trial's config),
// and gives up after guardedRetryStopWait.
func TestStopGuardedRetriesWaitsForRunningRetry(t *testing.T) {
	withRetryDelays(t, 10*time.Millisecond)
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	// The retry's /load blocks until released.
	f.refuseHook = func(string) bool {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return false
	}
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry sync did not start")
	}
	go func() {
		time.Sleep(300 * time.Millisecond)
		close(release)
	}()
	begin := time.Now()
	f.s.StopGuardedRetries()
	took := time.Since(begin)
	if !f.s.syncMu.TryLock() {
		t.Fatalf("StopGuardedRetries returned after %v with the retry sync still running", took)
	}
	f.s.syncMu.Unlock()
	if took < 250*time.Millisecond {
		t.Errorf("StopGuardedRetries returned after %v, before the retry sync was released", took)
	}
}

func TestStopGuardedRetriesGivesUp(t *testing.T) {
	withRetryDelays(t, 10*time.Millisecond)
	orig := guardedRetryStopWait
	guardedRetryStopWait = 200 * time.Millisecond
	t.Cleanup(func() { guardedRetryStopWait = orig })
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) }) // before the fixture's Caddy closes
	f.refuseHook = func(string) bool {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return false
	}
	l := captureLog(t)
	f.s.noteGuardedSyncResult(f.sid, nil, heldBack)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the retry sync did not start")
	}
	begin := time.Now()
	f.s.StopGuardedRetries()
	if took := time.Since(begin); took > 2*time.Second {
		t.Errorf("StopGuardedRetries waited %v for a retry that does not end, want about %v", took, guardedRetryStopWait)
	}
	if l.count("still running after") != 1 {
		t.Error("giving up is not logged")
	}
}

// T-1084 item 2: an isolation pass reuses the first run's guard. The names
// a row deployed unverified (its DNS lookup failed, with no earlier answer)
// count toward the follow-up sync only when the final run deploys that row:
// not for a row Caddy refused and the pass left out, and not from the
// first run, whose config Caddy did not load.
func TestIsolationFollowUpOnlyForDeployedRows(t *testing.T) {
	minW, maxW := tenantFollowUpMinWait, tenantFollowUpMaxWait
	tenantFollowUpMinWait, tenantFollowUpMaxWait = time.Hour, time.Hour // armed, never fired here
	t.Cleanup(func() { tenantFollowUpMinWait, tenantFollowUpMaxWait = minW, maxW })
	installDNS(t, &dnsFake{table: map[string][]string{"app.example.com": {"203.0.113.10"}},
		fail: map[string]bool{"down-refused.example.test": true, "down-kept.example.test": true}})
	f := newGuardedFixture(t, true)
	addHost(t, f, f.adminID, "admin.example.test")
	for _, d := range []string{"t0.example.test", "t1.example.test"} {
		addHost(t, f, f.tenantID, d)
	}
	for _, c := range []struct{ domain, upstream string }{
		{"refused.example.test", "down-refused.example.test"},
		{"kept.example.test", "down-kept.example.test"},
	} {
		p := f.host(f.tenantID, c.domain, func(p *models.ProxyHost) { p.ForwardHost = c.upstream })
		if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
			t.Fatal(err)
		}
	}
	f.refuseLoadContaining = []string{"refused.example.test"}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if f.loads < 3 || strings.Contains(f.lastLoad, "refused.example.test") || !strings.Contains(f.lastLoad, "kept.example.test") {
		t.Fatalf("precondition: no isolation pass leaving out the refused row (%d loads)", f.loads)
	}
	f.s.followMu.Lock()
	defer f.s.followMu.Unlock()
	st := f.s.followUps[f.sid]
	if st == nil || !st.armed {
		t.Fatal("no follow-up sync for the row the final run deployed unverified")
	}
	var names []string
	for k := range st.entries {
		names = append(names, k.name)
	}
	if len(names) != 1 || names[0] != "down-kept.example.test" {
		t.Errorf("the follow-up waits for %v, want only the deployed row's name down-kept.example.test", names)
	}
}
