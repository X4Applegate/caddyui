// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1004 review round 6.

// The reviewer's cases: the first sync after the upgrade (no earlier
// answers) keeps every row, whatever DNS does.
func TestFirstSyncAfterTheUpgradeKeepsEveryRow(t *testing.T) {
	cases := []struct {
		name  string
		n     int
		delay time.Duration
		hang  bool
		fail  bool
	}{
		{"150 names, DNS answers in 300 ms", 150, 300 * time.Millisecond, false, false},
		{"40 names, DNS answers in 1.2 s", 40, 1200 * time.Millisecond, false, false},
		{"30 names, DNS does not answer", 30, 0, true, false},
		{"30 names, DNS answers SERVFAIL", 30, 0, false, true},
	}
	for _, c := range cases {
		f := &dnsFake{table: map[string][]string{}, hang: map[string]bool{}, fail: map[string]bool{}, delay: map[string]time.Duration{}}
		installDNS(t, f)
		e := newSecEnv(t)
		var raws []models.RawRoute
		for i := 0; i < c.n; i++ {
			name := fmt.Sprintf("n%d.example.test", i)
			switch {
			case c.hang:
				f.hang[name] = true
			case c.fail:
				f.fail[name] = true
			default:
				f.table[name] = []string{"203.0.113.80"}
				f.delay[name] = c.delay
			}
			raws = append(raws, tenantRaw(e, int64(i+1), fmt.Sprintf("site%d.example.test", i), name+":80"))
		}
		start := time.Now()
		out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(true), nil, nil, raws))
		got := 0
		for i := 0; i < c.n; i++ {
			if strings.Contains(out, fmt.Sprintf(`"site%d.example.test"`, i)) {
				got++
			}
		}
		t.Logf("%s: %d/%d deployed in %v", c.name, got, c.n, time.Since(start).Round(10*time.Millisecond))
		if got != c.n {
			t.Errorf("%s: %d/%d deployed", c.name, got, c.n)
		}
	}
}

func lastLoad(e *secEnv) (string, int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	last, n := "", 0
	for _, r := range e.reqs {
		if strings.HasPrefix(r, "POST /load") {
			last, n = r, n+1
		}
	}
	return last, n
}

// The window the unverified rows open: a row stored before the upgrade
// whose name resolves to an admin address, its lookup queued behind the
// owner's slow names, is deployed by the first sync — and left out by the
// follow-up sync once its lookup has answered. The follow-up fires once.
func TestFollowUpSyncClosesTheUnverifiedWindow(t *testing.T) {
	minW, maxW := tenantFollowUpMinWait, tenantFollowUpMaxWait
	tenantFollowUpMinWait, tenantFollowUpMaxWait = 200*time.Millisecond, 40*time.Second
	t.Cleanup(func() { tenantFollowUpMinWait, tenantFollowUpMaxWait = minW, maxW })
	f := &dnsFake{table: map[string][]string{"caddy": {"10.77.0.2"}, "alias.example.test": {"10.77.0.2"}}, hang: map[string]bool{}}
	// Two rows of 32 slow names each (the most a row may have, with its
	// forward host): the window row's lookup waits behind 64 of them.
	slow := [2][]string{}
	for r := 0; r < 2; r++ {
		for i := 0; i < 31; i++ {
			n := fmt.Sprintf("slow%d-%d.example.test", r, i)
			f.hang[n] = true
			slow[r] = append(slow[r], fmt.Sprintf(`"%s:80"`, n))
		}
		f.hang[fmt.Sprintf("slow-%d.example.test", r)] = true
	}
	installDNS(t, f)
	e := newSecEnv(t)
	addNode(t, e, "http://caddy:2019")
	// Created first, so it is listed (and looked up) after the slow host.
	window := models.ProxyHost{Domains: "window.example.test", ForwardScheme: "http", ForwardHost: "alias.example.test", ForwardPort: 2019, Enabled: true}
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &window); err != nil {
		t.Fatal(err)
	}
	for r := 0; r < 2; r++ {
		slowHost := models.ProxyHost{Domains: fmt.Sprintf("slow%d.example.test", r), ForwardScheme: "http", ForwardHost: fmt.Sprintf("slow-%d.example.test", r), ForwardPort: 80, Enabled: true,
			ExtraUpstreams: "[" + strings.Join(slow[r], ",") + "]"}
		if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &slowHost); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.s.syncCaddy(1, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	first, loads := lastLoad(e)
	t.Logf("first sync deployed the window row: %v, the slow rows: %v", strings.Contains(first, "window.example.test"), strings.Contains(first, "slow1.example.test"))
	// The follow-up sync, once the queued lookup has answered.
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		if _, n := lastLoad(e); n > loads {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	second, n2 := lastLoad(e)
	if n2 != loads+1 {
		t.Fatalf("no follow-up sync (loads %d -> %d)", loads, n2)
	}
	if strings.Contains(second, "window.example.test") {
		t.Errorf("the follow-up sync still deployed a row whose name resolves to the admin address")
	}
	if !strings.Contains(second, "slow0.example.test") || !strings.Contains(second, "slow1.example.test") {
		t.Errorf("the follow-up sync dropped the unverified row whose DNS still fails")
	}
	// Once, not a loop: the follow-up met no names it had not seen.
	time.Sleep(4 * time.Second)
	if _, n3 := lastLoad(e); n3 != n2 {
		t.Errorf("the follow-up sync re-armed: %d more syncs", n3-n2)
	}
}

// Answers of names in use are refreshed, so they do not age out.
func TestActiveNamesKeepTheirHistoryFresh(t *testing.T) {
	installDNS(t, &dnsFake{table: map[string][]string{"app.example.test": {"203.0.113.60"}}})
	e := newSecEnv(t)
	key := nameKey{e.ids["alice"], "app.example.test"}
	e.s.nameHistMu.Lock()
	e.s.loadNameHistoryLocked()
	e.s.nameHist[key] = nameHistoryEntry{[]string{"203.0.113.60"}, time.Now().Add(-29 * 24 * time.Hour)}
	e.s.nameHistMu.Unlock()
	out := deployedJSON(e.s.buildMergedRoutesG(e.s.newTenantGuard(false), nil, nil, []models.RawRoute{tenantRaw(e, 1, "a.example.test", "app.example.test:80")}))
	if !strings.Contains(out, "a.example.test") {
		t.Fatalf("not deployed: %s", out)
	}
	time.Sleep(200 * time.Millisecond)
	e.s.nameHistMu.Lock()
	at := e.s.nameHist[key].at
	e.s.nameHistMu.Unlock()
	if time.Since(at) > time.Minute {
		t.Errorf("a name answered at sync kept its 29-day-old answer time: %v", at)
	}
}

// DNS that stays down: one follow-up sync, then none.
func TestFollowUpSyncFiresOnce(t *testing.T) {
	minW, maxW := tenantFollowUpMinWait, tenantFollowUpMaxWait
	tenantFollowUpMinWait, tenantFollowUpMaxWait = 200*time.Millisecond, 5*time.Second
	t.Cleanup(func() { tenantFollowUpMinWait, tenantFollowUpMaxWait = minW, maxW })
	installDNS(t, &dnsFake{table: map[string][]string{}, fail: map[string]bool{"down.example.test": true}})
	e := newSecEnv(t)
	p := models.ProxyHost{Domains: "down-site.example.test", ForwardScheme: "http", ForwardHost: "down.example.test", ForwardPort: 80, Enabled: true}
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &p); err != nil {
		t.Fatal(err)
	}
	if err := e.s.syncCaddy(1, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	first, loads := lastLoad(e)
	if !strings.Contains(first, "down-site.example.test") {
		t.Fatalf("the unverified row was not deployed")
	}
	time.Sleep(3 * time.Second)
	last, n := lastLoad(e)
	if n != loads+1 {
		t.Errorf("syncs after the first: %d, want exactly 1 follow-up", n-loads)
	}
	if !strings.Contains(last, "down-site.example.test") {
		t.Errorf("the follow-up sync dropped the unverified row")
	}
}

// followUpQueue stores the window row (its name resolves to the admin
// address) and, after it, rows of slow names that fail after 500 ms — so
// the window row's lookup waits behind 32*slowRows of them, 8 at a time.
func followUpQueue(t *testing.T, slowRows int) (*secEnv, *dnsFake) {
	t.Helper()
	f := &dnsFake{table: map[string][]string{"caddy": {"10.77.0.2"}, "alias.example.test": {"10.77.0.2"}},
		fail: map[string]bool{}, delay: map[string]time.Duration{}}
	installDNS(t, f)
	e := newSecEnv(t)
	addNode(t, e, "http://caddy:2019")
	window := models.ProxyHost{Domains: "window.example.test", ForwardScheme: "http", ForwardHost: "alias.example.test", ForwardPort: 2019, Enabled: true}
	if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &window); err != nil {
		t.Fatal(err)
	}
	for r := 0; r < slowRows; r++ {
		var extra []string
		for i := 0; i < 32; i++ {
			n := fmt.Sprintf("q%d-%d.example.test", r, i)
			f.fail[n], f.delay[n] = true, 500*time.Millisecond
			if i > 0 {
				extra = append(extra, fmt.Sprintf(`"%s:80"`, n))
			}
		}
		p := models.ProxyHost{Domains: fmt.Sprintf("q%d.example.test", r), ForwardScheme: "http", ForwardHost: fmt.Sprintf("q%d-0.example.test", r), ForwardPort: 80, Enabled: true,
			ExtraUpstreams: "[" + strings.Join(extra, ",") + "]"}
		if _, err := models.CreateProxyHost(e.db, 1, e.ids["alice"], &p); err != nil {
			t.Fatal(err)
		}
	}
	return e, f
}

// waitForLoad waits for a /load after the n-th and returns it with when it
// was seen.
func waitForLoad(t *testing.T, e *secEnv, n int, within time.Duration) (string, time.Time) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if body, m := lastLoad(e); m > n {
			return body, time.Now()
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no sync after load %d within %v", n, within)
	return "", time.Time{}
}

// Round 6 review: the follow-up waits until every lookup it captured has
// finished — here the window row's, queued behind 160 slow names.
func TestFollowUpWaitsForEveryLookup(t *testing.T) {
	minW, maxW := tenantFollowUpMinWait, tenantFollowUpMaxWait
	tenantFollowUpMinWait = 200 * time.Millisecond
	t.Cleanup(func() { tenantFollowUpMinWait, tenantFollowUpMaxWait = minW, maxW })
	e, f := followUpQueue(t, 5) // the window row's lookup starts after ~10 s
	if err := e.s.syncCaddy(1, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	first, n := lastLoad(e)
	if !strings.Contains(first, "window.example.test") {
		t.Fatalf("setup: the window row's lookup was not queued (it was judged in the first sync)")
	}
	second, at := waitForLoad(t, e, n, 30*time.Second)
	f.mu.Lock()
	answered := f.answered["alias.example.test"]
	f.mu.Unlock()
	if answered.IsZero() || at.Before(answered) {
		t.Errorf("the follow-up sync ran before the window row's lookup had finished (sync %v, answer %v)", at.Format("15:04:05.000"), answered.Format("15:04:05.000"))
	}
	if strings.Contains(second, "window.example.test") {
		t.Errorf("the follow-up sync deployed the row whose name resolves to the admin address")
	}
}

// The reviewer's case: a queue longer than the follow-up's wait. The
// follow-up is strict: the window row, still queued with no answer, is
// skipped — not deployed unverified again.
func TestFollowUpIsStrictWithNamesStillQueued(t *testing.T) {
	minW, maxW := tenantFollowUpMinWait, tenantFollowUpMaxWait
	tenantFollowUpMinWait, tenantFollowUpMaxWait = 100*time.Millisecond, 1*time.Second
	t.Cleanup(func() { tenantFollowUpMinWait, tenantFollowUpMaxWait = minW, maxW })
	e, f := followUpQueue(t, 5) // the window row's lookup starts after ~10 s
	if err := e.s.syncCaddy(1, false); err != nil {
		t.Fatalf("sync: %v", err)
	}
	first, n := lastLoad(e)
	if !strings.Contains(first, "window.example.test") {
		t.Fatalf("setup: the window row's lookup was not queued")
	}
	second, at := waitForLoad(t, e, n, 30*time.Second)
	f.mu.Lock()
	answered := f.answered["alias.example.test"]
	f.mu.Unlock()
	if !answered.IsZero() && answered.Before(at) {
		t.Logf("note: the window row's lookup had answered before the follow-up (%v)", answered.Format("15:04:05.000"))
	}
	if strings.Contains(second, "window.example.test") {
		t.Errorf("the follow-up sync deployed the window row unverified again")
	}
	var skipped int
	_ = e.db.QueryRow(`SELECT COUNT(*) FROM activity_log WHERE action = 'tenant_route_skipped' AND detail LIKE '%window.example.test%'`).Scan(&skipped)
	if skipped != 1 {
		t.Errorf("Activity Log notes for the skipped window row: %d, want 1", skipped)
	}
}
