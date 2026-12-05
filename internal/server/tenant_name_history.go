// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sort"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Last good answers for non-admins' host names (T-1004 review round 5).
//
// A sync, preview or export must not take a stored site offline because DNS
// failed for a moment: when a lookup of one of its names times out or gets
// SERVFAIL, the guard uses the last addresses that name resolved to for the
// same owner, checked against today's admin deny set. A name with no such
// history is deployed unverified, as it was before the check existed, and
// noted in the Activity Log (noteNameUnverified) — also when the lookup is
// still queued behind the owner's own lookups (round 6: on the first sync
// after the upgrade nothing has history). Such a sync schedules one follow-up
// sync for when every one of those lookups has finished (tenant_followup.go),
// which judges the rows by their answers; there, a name still queued with no
// answer skips its row. So rows stored before this version whose names had
// no recorded answer may be deployed unchecked until a sync after their
// lookups complete, normally within a minute. A save never uses any of
// this: it is refused and the user tries again.
//
// The answers are recorded whenever a lookup succeeds — at save, sync or
// preview — kept in the settings table (written at most every
// nameHistoryFlushDelay), at most nameHistoryMax of them, and forgotten
// after nameHistoryMaxAge without a fresh answer.

const (
	settingTenantNameHistory = "tenant_guard_name_history"
	nameHistoryMax           = 10000
	nameHistoryMaxAge        = 30 * 24 * time.Hour
	nameHistoryFlushDelay    = 2 * time.Second
	// nameHistoryTouch is how old an unchanged answer may get before a
	// fresh one is written again (its age decides pruning).
	nameHistoryTouch = 24 * time.Hour
)

type nameHistoryEntry struct {
	ips []string
	at  time.Time
}

// storedNameHistory is one entry as it is kept in the settings table.
type storedNameHistory struct {
	Owner int64    `json:"o"`
	Name  string   `json:"n"`
	IPs   []string `json:"ips"`
	At    int64    `json:"at"`
}

func (s *Server) loadNameHistoryLocked() {
	if s.nameHistLoaded {
		return
	}
	s.nameHistLoaded = true
	if s.nameHist == nil {
		s.nameHist = map[nameKey]nameHistoryEntry{}
	}
	if s.DB == nil {
		return
	}
	raw, _ := models.GetSetting(s.DB, settingTenantNameHistory)
	var stored []storedNameHistory
	if raw == "" || json.Unmarshal([]byte(raw), &stored) != nil {
		return
	}
	for _, h := range stored {
		at := time.Unix(h.At, 0)
		if time.Since(at) > nameHistoryMaxAge || len(h.IPs) == 0 {
			continue
		}
		k := nameKey{h.Owner, h.Name}
		if cur, ok := s.nameHist[k]; !ok || cur.at.Before(at) {
			s.nameHist[k] = nameHistoryEntry{h.IPs, at}
		}
	}
}

// recordNameHistory keeps a successful answer for key.
func (s *Server) recordNameHistory(key nameKey, ips []net.IP) {
	if s == nil || len(ips) == 0 {
		return
	}
	strs := make([]string, 0, len(ips))
	for _, ip := range ips {
		strs = append(strs, ip.String())
	}
	sort.Strings(strs)
	s.nameHistMu.Lock()
	defer s.nameHistMu.Unlock()
	s.loadNameHistoryLocked()
	cur, ok := s.nameHist[key]
	if ok && fmt.Sprint(cur.ips) == fmt.Sprint(strs) && time.Since(cur.at) < nameHistoryTouch {
		return
	}
	s.nameHist[key] = nameHistoryEntry{strs, time.Now()}
	if !s.nameHistFlushPending {
		s.nameHistFlushPending = true
		time.AfterFunc(nameHistoryFlushDelay, s.flushNameHistory)
	}
}

// nameHistory returns the last good answer for key, if there is one.
func (s *Server) nameHistory(key nameKey) ([]net.IP, bool) {
	s.nameHistMu.Lock()
	defer s.nameHistMu.Unlock()
	s.loadNameHistoryLocked()
	h, ok := s.nameHist[key]
	if !ok || time.Since(h.at) > nameHistoryMaxAge {
		return nil, false
	}
	var out []net.IP
	for _, str := range h.ips {
		if ip := net.ParseIP(str); ip != nil {
			out = append(out, ip)
		}
	}
	return out, len(out) > 0
}

// flushNameHistory writes the answers: the newest nameHistoryMax, none
// older than nameHistoryMaxAge.
func (s *Server) flushNameHistory() {
	if s == nil || s.DB == nil {
		return
	}
	s.nameHistMu.Lock()
	s.nameHistFlushPending = false
	var stored []storedNameHistory
	for k, h := range s.nameHist {
		if time.Since(h.at) > nameHistoryMaxAge {
			delete(s.nameHist, k)
			continue
		}
		stored = append(stored, storedNameHistory{k.owner, k.name, h.ips, h.at.Unix()})
	}
	sort.Slice(stored, func(i, j int) bool { return stored[i].At > stored[j].At })
	if len(stored) > nameHistoryMax {
		for _, h := range stored[nameHistoryMax:] {
			delete(s.nameHist, nameKey{h.Owner, h.Name})
		}
		stored = stored[:nameHistoryMax]
	}
	s.nameHistMu.Unlock()
	b, err := json.Marshal(stored)
	if err != nil {
		return
	}
	s.nameHistWriteMu.Lock()
	defer s.nameHistWriteMu.Unlock()
	_ = models.SetSetting(s.DB, settingTenantNameHistory, string(b))
}

// noteNameUnverified writes an Activity Log entry (actor "system": only
// administrators see it) when a non-admin's name starts or stops being
// deployed unverified.
func (s *Server) noteNameUnverified(key nameKey, unverified bool) {
	if s == nil || s.DB == nil {
		return
	}
	s.nameHistMu.Lock()
	if s.unverifiedNames == nil {
		s.unverifiedNames = map[nameKey]bool{}
	}
	was := s.unverifiedNames[key]
	if unverified {
		s.unverifiedNames[key] = true
	} else {
		delete(s.unverifiedNames, key)
	}
	s.nameHistMu.Unlock()
	switch {
	case unverified && !was:
		// The name itself goes only to the admin-only Activity Log below, not
		// to the process log: it is taken from a built route, which CodeQL
		// (go/clear-text-logging) cannot tell apart from the route's secrets.
		log.Printf("tenant guard: a host name of account %d could not be resolved and has no earlier answer; its routes are deployed unverified (name in the Activity Log)", key.owner)
		_ = models.LogActivity(s.DB, 0, "system", "tenant_guard_name_unverified", fmt.Sprintf("user:%d", key.owner),
			fmt.Sprintf("host name %s of account %d could not be resolved (no answer or a DNS error) and has no earlier answer, so the routes naming it are deployed without the address check until it resolves", key.name, key.owner), false)
	case !unverified && was:
		_ = models.LogActivity(s.DB, 0, "system", "tenant_guard_name_verified", fmt.Sprintf("user:%d", key.owner),
			fmt.Sprintf("host name %s of account %d resolves again and is checked as usual", key.name, key.owner), true)
	}
}
