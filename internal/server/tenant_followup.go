// SPDX-License-Identifier: Apache-2.0

package server

import (
	"log"
	"time"
)

// Follow-up sync for rows deployed unverified (T-1004 review round 6).
//
// A sync deploys a non-admin row whose name has no earlier answer and whose
// lookup failed or was still queued behind the owner's own lookups
// (addressProblem). That keeps sites up on the first sync after the
// upgrade, but the row's addresses were not checked — and an account can
// make its lookups wait (slow names first) without controlling any DNS.
// So such a sync schedules ONE follow-up sync, for when EVERY one of those
// lookups has finished (each records its answer: tenant_name_history.go;
// each is bounded once it starts, and the owner's queue drains), and at
// least tenantFollowUpMinWait after the sync. tenantFollowUpMaxWait is only
// a sanity cap, logged when hit. The follow-up judges the rows by their
// answers and leaves out any that now resolves to an admin address; in it,
// a name still queued with no earlier answer skips its row instead of
// being deployed unverified again (round 6 review: a queue longer than the
// wait). A follow-up re-arms only when it meets unverified names it had not
// seen before, at most tenantFollowUpMaxDepth times in a row: DNS that
// stays down does not cause a sync loop.
//
// So rows stored before this version whose names had no recorded answer
// may be deployed unchecked until a sync after their lookups complete —
// normally within a minute.

var (
	tenantFollowUpMinWait = 30 * time.Second
	tenantFollowUpMaxWait = 10 * time.Minute // sanity cap only
)

const tenantFollowUpMaxDepth = 3

type tenantFollowUp struct {
	armed      bool // a follow-up sync is scheduled
	inFollowUp bool // the follow-up sync is running
	depth      int
	seen       map[nameKey]bool
	// entries are the lookups the follow-up waits for; the follow-up sync
	// judges those names by them instead of looking them up again.
	entries map[nameKey]*nameEntry
}

// markUnverified records that the row naming name was deployed unverified.
func (g *tenantGuard) markUnverified(name string) {
	if !g.notes {
		return // only a real sync schedules a follow-up
	}
	e, _ := g.entry(name)
	g.mu.Lock()
	if g.unverified == nil {
		g.unverified = map[nameKey]*nameEntry{}
	}
	g.unverified[nameKey{g.owner, name}] = e
	g.mu.Unlock()
}

// scheduleTenantFollowUp arms the follow-up sync of serverID when the sync
// guarded by g deployed rows unverified.
func (s *Server) scheduleTenantFollowUp(serverID int64, g *tenantGuard) {
	if s == nil || g == nil || !g.notes {
		return
	}
	g.mu.Lock()
	unverified := make(map[nameKey]*nameEntry, len(g.unverified))
	for k, e := range g.unverified {
		unverified[k] = e
	}
	g.mu.Unlock()

	s.followMu.Lock()
	if s.followUps == nil {
		s.followUps = map[int64]*tenantFollowUp{}
	}
	st := s.followUps[serverID]
	if st == nil {
		st = &tenantFollowUp{}
		s.followUps[serverID] = st
	}
	if len(unverified) == 0 {
		if !st.inFollowUp {
			st.depth, st.seen = 0, nil
		}
		s.followMu.Unlock()
		return
	}
	if st.armed {
		s.followMu.Unlock()
		return
	}
	if st.inFollowUp {
		fresh := false
		for k := range unverified {
			if !st.seen[k] {
				fresh = true
			}
		}
		if !fresh || st.depth >= tenantFollowUpMaxDepth {
			s.followMu.Unlock()
			return
		}
		st.depth++
	} else {
		st.depth, st.seen = 1, nil
	}
	if st.seen == nil {
		st.seen = map[nameKey]bool{}
	}
	for k := range unverified {
		st.seen[k] = true
	}
	st.armed = true
	st.entries = unverified
	s.followMu.Unlock()

	go func() {
		start := time.Now()
		deadline := time.NewTimer(tenantFollowUpMaxWait)
		defer deadline.Stop()
	wait:
		for _, e := range unverified {
			select {
			case <-e.done:
			case <-deadline.C:
				log.Printf("caddy sync: server %d: the follow-up sync's lookups did not all finish within %v; syncing now (names still queued skip their rows)", serverID, tenantFollowUpMaxWait)
				break wait
			}
		}
		if d := tenantFollowUpMinWait - time.Since(start); d > 0 {
			time.Sleep(d)
		}
		s.followMu.Lock()
		st.armed, st.inFollowUp = false, true
		s.followMu.Unlock()
		log.Printf("caddy sync: server %d: follow-up sync for %d non-admin host name(s) deployed unverified", serverID, len(unverified))
		if err := s.syncCaddy(serverID, false); err != nil {
			log.Printf("caddy sync: server %d: follow-up sync: %v", serverID, err)
		}
		s.followMu.Lock()
		st.inFollowUp = false
		s.followMu.Unlock()
	}()
}

// startFollowUpGuard marks g as the guard of a follow-up sync when the sync
// of serverID now running is one, and gives it the lookups the follow-up
// waited for, so it judges those names by their answers rather than
// queueing them again.
func (s *Server) startFollowUpGuard(serverID int64, g *tenantGuard) {
	s.followMu.Lock()
	st := s.followUps[serverID]
	if st == nil || !st.inFollowUp {
		s.followMu.Unlock()
		return
	}
	entries := st.entries
	s.followMu.Unlock()
	g.followUp = true
	now := time.Now()
	g.mu.Lock()
	for k, e := range entries {
		g.memo[k] = guardLookup{e, now}
	}
	g.mu.Unlock()
}
