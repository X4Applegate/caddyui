// SPDX-License-Identifier: Apache-2.0

package server

import (
	"errors"
	"log"
	"slices"
	"sync"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Re-sync after routes were held back on an unanswered module probe (T-1033).
//
// T-1021 holds non-admin routes back when the caddyui_guarded module probe
// gets no answer and nothing is cached (fail closed). A short Caddy outage
// while CaddyUI starts would then leave tenant sites undeployed until someone
// synced by hand. A sync that succeeded but held routes back for that reason
// queues one delayed retry sync; the retries back off and stop after
// len(guardedRetryDelays) attempts, or as soon as a sync deploys them.
// The retries also feed guardedProbeOddLimit: a Caddy that answers the probe
// guardedProbeOddLimit times with an unrecognised error, without a
// recognised answer in between, is taken as stock after a few syncs.

// guardedRetryDelays is the wait before each retry; a variable for tests.
var guardedRetryDelays = []time.Duration{30 * time.Second, 2 * time.Minute, 5 * time.Minute, 15 * time.Minute}

// guardedRetryStopWait is how long StopGuardedRetries waits for a retry sync
// that is already running (T-1084); a variable for tests. main gives the
// HTTP server 5 s after it, so a container stop (10 s by default) still
// ends cleanly.
var guardedRetryStopWait = 4 * time.Second

type guardedRetryState struct {
	timer    *time.Timer
	attempts int // retries already queued
	// exhaustedLogged: "still held back" was logged for this round (T-1042):
	// once per round, not on every later sync that holds routes back.
	exhaustedLogged bool
}

type guardedRetries struct {
	mu      sync.Mutex
	stopped bool
	by      map[int64]*guardedRetryState
	// running counts retry syncs under way; Add only under mu while not
	// stopped, so stopGuardedRetries can Wait once it has set stopped.
	running sync.WaitGroup
}

// heldBackOnProbe reports whether skipped holds a route held back because the
// module probe went unanswered.
func heldBackOnProbe(skipped []guardSkip) bool {
	return slices.ContainsFunc(skipped, func(k guardSkip) bool { return k.Why == caddy.GuardSkipProbeUnknown })
}

// noteGuardedSyncResult is called after every sync of serverID. A sync that
// succeeded without a probe hold-back ends the retries; one that held routes
// back, or a retry sync that failed outright, queues the next retry while
// any are left.
func (s *Server) noteGuardedSyncResult(serverID int64, err error, skipped []guardSkip) {
	r := &s.guardedRetry
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.by[serverID]
	// Even a previously queued retry must not overwrite an external edit.
	if configVersionError(err) || (err == nil && !heldBackOnProbe(skipped)) {
		if st != nil {
			if st.timer != nil {
				st.timer.Stop()
			}
			delete(r.by, serverID)
		}
		return
	}
	if err != nil && st == nil {
		return // an ordinary failed sync: its own banner, no retry loop
	}
	if r.stopped || serverID <= 0 {
		return
	}
	if st == nil {
		st = &guardedRetryState{}
		if r.by == nil {
			r.by = map[int64]*guardedRetryState{}
		}
		r.by[serverID] = st
	}
	if st.timer != nil {
		return // one retry queued already
	}
	// T-1042: read under r.mu once, when arming; the timer never reads
	// guardedRetryDelays.
	total := len(guardedRetryDelays)
	if st.attempts >= total {
		if !st.exhaustedLogged {
			st.exhaustedLogged = true
			log.Printf("caddy sync: server %d: non-admin routes still held back after %d automatic retries; sync the server again to deploy them", serverID, st.attempts)
		}
		return
	}
	d := guardedRetryDelays[st.attempts]
	st.attempts++
	n := st.attempts
	var t *time.Timer
	t = time.AfterFunc(d, func() {
		r.mu.Lock()
		cur := r.by[serverID]
		live := !r.stopped && cur == st && st.timer == t
		if live {
			st.timer = nil
			r.running.Add(1)
		}
		r.mu.Unlock()
		if !live {
			return
		}
		defer r.running.Done()
		if srv, err := models.GetCaddyServer(s.DB, serverID); err != nil || srv == nil {
			if err == nil {
				err = errors.New("server not found")
			}
			log.Printf("caddy sync: server %d: automatic retry %d not run: reading the server failed: %v", serverID, n, err)
			r.mu.Lock()
			if r.by[serverID] == st {
				delete(r.by, serverID)
			}
			r.mu.Unlock()
			return
		}
		log.Printf("caddy sync: server %d: automatic retry %d of %d for non-admin routes held back on an unanswered module probe", serverID, n, total)
		if err := s.syncCaddy(serverID, false); err != nil {
			log.Printf("caddy sync: server %d: automatic retry %d failed: %v", serverID, n, err)
		}
	})
	st.timer = t
}

// StopGuardedRetries cancels every queued automatic retry sync, queues no
// more, and waits up to guardedRetryStopWait for one already running. main
// calls it on shutdown, before the HTTP server stops (T-1042).
//
// T-1084: a retry sync stopped halfway, during the isolation checks of a
// refused config, can leave Caddy on a trial config (the administrators'
// routes and only some non-admin ones) until the next sync. Waiting lets
// it load its final config. A retry still running after the wait is left
// to the process exit, as before.
func (s *Server) StopGuardedRetries() { s.stopGuardedRetries() }

// stopGuardedRetries cancels every queued retry, queues no more and waits
// for a running one (shutdown, tests).
func (s *Server) stopGuardedRetries() {
	r := &s.guardedRetry
	r.mu.Lock()
	r.stopped = true
	for id, st := range r.by {
		if st.timer != nil {
			st.timer.Stop()
		}
		delete(r.by, id)
	}
	r.mu.Unlock()
	done := make(chan struct{})
	go func() {
		r.running.Wait()
		close(done)
	}()
	t := time.NewTimer(guardedRetryStopWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
		log.Printf("caddy sync: an automatic retry sync was still running after %v; shutting down without it", guardedRetryStopWait)
	}
}
