// SPDX-License-Identifier: Apache-2.0

package server

// T-1033: follow-ups from the T-1021 review.

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

func withRetryDelays(t *testing.T, d ...time.Duration) {
	orig := guardedRetryDelays
	guardedRetryDelays = d
	t.Cleanup(func() { guardedRetryDelays = orig })
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Item 1: a sync that held tenant routes back on an unanswered probe queues
// a retry; once the probe answers, the retry deploys them and clears the banner.
func TestGuardedProbeUnknownRetriesOnItsOwn(t *testing.T) {
	withRetryDelays(t, 20*time.Millisecond, 20*time.Millisecond, 20*time.Millisecond)
	f := newGuardedFixture(t, true)
	orig := guardedTransportProbe
	var down atomic.Bool
	down.Store(true)
	guardedTransportProbe = func(cl *caddy.Client) (bool, bool, bool) {
		if down.Load() {
			return false, false, false
		}
		return orig(cl)
	}
	t.Cleanup(func() { guardedTransportProbe = orig })
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if f.s.syncWarningFor(f.sid) == nil {
		t.Fatal("precondition: route not held back")
	}
	down.Store(false)
	waitFor(t, "the automatic retry to deploy the held-back route", func() bool {
		return f.s.syncWarningFor(f.sid) == nil && pushedMention(f, "tenant.example.test") > 0
	})
	if pushedMention(f, `"caddyui_guarded"`) == 0 {
		t.Error("retry deployed the tenant route without the guarded transport")
	}
	f.s.guardedRetry.mu.Lock()
	left := len(f.s.guardedRetry.by)
	f.s.guardedRetry.mu.Unlock()
	if left != 0 {
		t.Errorf("retry state left after the routes deployed: %d", left)
	}
}

// Item 1: the retries stop after len(guardedRetryDelays) attempts, and a
// Caddy that never answers keeps the routes held back (still fail closed).
func TestGuardedProbeRetriesAreBounded(t *testing.T) {
	withRetryDelays(t, 10*time.Millisecond, 10*time.Millisecond)
	f := newGuardedFixture(t, true)
	orig := guardedTransportProbe
	var calls atomic.Int32
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) {
		calls.Add(1)
		return false, false, false
	}
	t.Cleanup(func() { guardedTransportProbe = orig })
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "two retries", func() bool { return calls.Load() >= 3 })
	time.Sleep(100 * time.Millisecond)
	if n := calls.Load(); n != 3 {
		t.Errorf("probe ran %d times, want 3 (one sync + two retries)", n)
	}
	if n := pushedMention(f, "tenant.example.test"); n != 0 {
		t.Errorf("unreachable probe: tenant route pushed %d time(s)", n)
	}
	if f.s.syncWarningFor(f.sid) == nil {
		t.Error("banner cleared although the route is still held back")
	}
}

// Item 2: a reachable Caddy that keeps answering the probe with an error
// CaddyUI does not recognise is taken as stock after guardedProbeOddLimit
// syncs: the tenant route deploys on the plain transport (save-time check
// only, as on any stock Caddy) instead of being held back for ever.
func TestGuardedProbeUnexpectedAnswerFallsBackToStock(t *testing.T) {
	f := newGuardedFixture(t, true)
	withRetryDelays(t) // no automatic retries: count syncs by hand
	orig := guardedTransportProbe
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, false, true }
	t.Cleanup(func() { guardedTransportProbe = orig })
	p := f.host(f.tenantID, "tenant.example.test", nil)
	if _, err := models.CreateProxyHost(f.conn, f.sid, f.tenantID, &p); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < guardedProbeOddLimit; i++ {
		if err := f.s.syncCaddy(f.sid, false); err != nil {
			t.Fatal(err)
		}
		if n := pushedMention(f, "tenant.example.test"); n != 0 {
			t.Fatalf("sync %d: tenant route pushed before the limit (%d)", i, n)
		}
	}
	if err := f.s.syncCaddy(f.sid, false); err != nil {
		t.Fatal(err)
	}
	if pushedMention(f, "tenant.example.test") == 0 {
		t.Fatal("tenant route still held back after the limit")
	}
	if pushedMention(f, `"caddyui_guarded"`) != 0 {
		t.Error("stock fallback still emitted the guarded transport")
	}
	if present, known := guardedTransportCached(f.s.caddyClient().AdminURL); !known || present {
		t.Errorf("cache present=%v known=%v, want absent (stock Caddy note)", present, known)
	}
	if f.s.syncWarningFor(f.sid) != nil {
		t.Error("banner not cleared after the route deployed")
	}
}

// Item 2: an unreachable Caddy never counts toward the limit, and a
// recognised answer resets the count.
func TestGuardedProbeOddCountOnlyFromAnswers(t *testing.T) {
	f := newGuardedFixture(t, true)
	cl := f.s.caddyClient()
	orig := guardedTransportProbe
	t.Cleanup(func() { guardedTransportProbe = orig })
	ans := func(known, answered bool) {
		guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return false, known, answered }
	}
	ans(false, false)
	for i := 0; i < 10; i++ {
		if _, known := guardedTransportAvailable(cl); known {
			t.Fatal("unreachable Caddy became known")
		}
	}
	ans(false, true)
	guardedTransportAvailable(cl)
	guardedTransportAvailable(cl)
	// a recognised answer resets the count (and is cached; drop it)
	guardedTransportProbe = func(*caddy.Client) (bool, bool, bool) { return true, true, true }
	guardedTransportAvailable(cl)
	guardedProbeMu.Lock()
	delete(guardedProbeCache, cl.AdminURL)
	guardedProbeMu.Unlock()
	ans(false, true)
	for i := 1; i < guardedProbeOddLimit; i++ {
		if _, known := guardedTransportAvailable(cl); known {
			t.Fatalf("odd answer %d after a reset already decided", i)
		}
	}
	if present, known := guardedTransportAvailable(cl); !known || present {
		t.Errorf("after %d odd answers: present=%v known=%v", guardedProbeOddLimit, present, known)
	}
}
