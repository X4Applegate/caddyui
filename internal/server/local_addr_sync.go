package server

import (
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1018: Caddy resolves a host name in a transport's local_address when it
// loads the config, and a name that does not resolve makes it refuse the
// whole server config. The save check only proves the name resolved once,
// so at sync each such name is looked up again and a host whose name does
// not resolve is deployed without the setting: its upstream connections use
// the default source address until the name resolves. One Activity Log
// entry is written when that state changes.
//
// The lookups of one sync run in parallel under one deadline
// (localAddrBudget), so unresolvable names cannot stall the sync (which
// holds syncMu) by more than that. Administrators' names are looked up
// first; a non-admin owner gets at most localAddrOwnerNames distinct names
// per sync, the rest count as not resolving (T-1031 review).

// localAddrLookup is replaceable in tests.
var localAddrLookup = caddy.ResolveLocalAddrHost

var (
	localAddrBudget     = 4 * time.Second
	localAddrWorkers    = 16
	localAddrOwnerNames = 8
)

var (
	errLocalAddrTimeout  = errors.New("lookup not finished within the sync's lookup budget")
	errLocalAddrOwnerCap = errors.New("owner's per-sync lookup limit reached")
)

// localAddrState is a proxy host's Upstream Local Address outcome at sync.
type localAddrState int

const (
	localAddrNone     localAddrState = iota // empty, an IP literal, or host disabled
	localAddrResolved                       // a host name that resolved
	localAddrDropped                        // a host name that did not: left out
)

// localAddrSync is one sync's (or preview's) lookups. It lives on the guard
// so both builds of a sync (the HTTPS listener and :80) share its answers
// and each proxy host is noted at most once per sync.
type localAddrSync struct {
	s     *Server
	notes bool
	mu    sync.Mutex
	memo  map[string]error // name -> lookup result (nil = resolves)
	noted map[int64]bool
}

func (s *Server) newLocalAddrSync(notes bool) *localAddrSync {
	return &localAddrSync{s: s, notes: notes, memo: map[string]error{}, noted: map[int64]bool{}}
}

// localAddrs is the guard's localAddrSync, made on first use.
func (g *tenantGuard) localAddrs() *localAddrSync {
	g.laOnce.Do(func() { g.la = g.s.newLocalAddrSync(g.notes) })
	return g.la
}

// prefetch looks up, in parallel and under one deadline, every name in the
// enabled proxies that this sync has not looked up yet.
func (l *localAddrSync) prefetch(proxies []models.ProxyHost) {
	var admin, tenant []string
	queued := map[string]bool{}
	perOwner := map[int64]int{}
	tenantOwner := map[int64]bool{}
	for _, p := range proxies {
		if p.OwnerID.Valid {
			if _, ok := tenantOwner[p.OwnerID.Int64]; !ok {
				tenantOwner[p.OwnerID.Int64] = l.s.isTenantOwner(p.OwnerID)
			}
		}
	}
	l.mu.Lock()
	for _, isTenant := range []bool{false, true} {
		for _, p := range proxies {
			if !p.Enabled || len(p.DomainList()) == 0 {
				continue
			}
			host := caddy.LocalAddrHostName(p.UpstreamLocalAddr)
			if host == "" || queued[host] {
				continue
			}
			if _, done := l.memo[host]; done {
				continue
			}
			if (p.OwnerID.Valid && tenantOwner[p.OwnerID.Int64]) != isTenant {
				continue
			}
			if isTenant {
				if perOwner[p.OwnerID.Int64] >= localAddrOwnerNames {
					l.memo[host] = errLocalAddrOwnerCap
					continue
				}
				perOwner[p.OwnerID.Int64]++
				tenant = append(tenant, host)
			} else {
				admin = append(admin, host)
			}
			queued[host] = true
		}
	}
	l.mu.Unlock()
	names := append(admin, tenant...)
	if len(names) == 0 {
		return
	}

	results := map[string]error{}
	var rmu sync.Mutex
	work := make(chan string, len(names))
	for _, n := range names {
		work <- n
	}
	close(work)
	stop := make(chan struct{})
	lookup := localAddrLookup // a worker past the deadline keeps this one
	var wg sync.WaitGroup
	workers := min(localAddrWorkers, len(names))
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range work {
				select {
				case <-stop: // past the deadline: leave the rest
					return
				default:
				}
				err := lookup(n)
				rmu.Lock()
				results[n] = err
				rmu.Unlock()
			}
		}()
	}
	finished := make(chan struct{})
	go func() { wg.Wait(); close(finished) }()
	timer := time.NewTimer(localAddrBudget)
	select {
	case <-finished:
		timer.Stop()
	case <-timer.C:
	}
	close(stop)

	rmu.Lock()
	l.mu.Lock()
	for _, n := range names {
		if err, ok := results[n]; ok {
			l.memo[n] = err
		} else {
			l.memo[n] = errLocalAddrTimeout
		}
	}
	l.mu.Unlock()
	rmu.Unlock()
}

// apply clears p.UpstreamLocalAddr when its host name did not resolve.
func (l *localAddrSync) apply(p *models.ProxyHost) {
	state := localAddrNone
	if host := caddy.LocalAddrHostName(p.UpstreamLocalAddr); host != "" {
		l.mu.Lock()
		err, seen := l.memo[host]
		l.mu.Unlock()
		if !seen { // not prefetched (a caller outside buildMergedRoutesG)
			err = localAddrLookup(host)
			l.mu.Lock()
			l.memo[host] = err
			l.mu.Unlock()
		}
		state = localAddrResolved
		if err != nil {
			log.Printf("caddy sync: proxy id=%d (%q): Upstream Local Address host name %q did not resolve (%v), so the setting was left out", p.ID, localAddrLabel(p), host, err)
			p.UpstreamLocalAddr = ""
			state = localAddrDropped
		}
	}
	l.note(p, state)
}

// forget records a disabled proxy host: it has no local-address state.
func (l *localAddrSync) forget(p *models.ProxyHost) { l.note(p, localAddrNone) }

func (l *localAddrSync) note(p *models.ProxyHost, state localAddrState) {
	if !l.notes || p.ID == 0 {
		return
	}
	l.mu.Lock()
	first := !l.noted[p.ID]
	l.noted[p.ID] = true
	l.mu.Unlock()
	if first {
		l.s.noteLocalAddrState(p, state)
	}
}

// localAddrLabel is a proxy host's names for a log line, bounded.
func localAddrLabel(p *models.ProxyHost) string {
	s := strings.Join(p.DomainList(), ", ")
	if len(s) > 200 {
		n := 200
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n] + "…"
	}
	return s
}

// noteLocalAddrState writes an Activity Log entry when a proxy host's
// local-address state changes: skipped when it is dropped, restored only
// when it was dropped and its name now resolves (an edit to an IP or an
// empty value, or disabling the host, just clears the state). State is kept
// in memory, so after a restart a host that is still affected is noted
// once more.
func (s *Server) noteLocalAddrState(p *models.ProxyHost, state localAddrState) {
	if s == nil || s.DB == nil || p.ID == 0 {
		return
	}
	s.localAddrMu.Lock()
	defer s.localAddrMu.Unlock()
	if s.localAddrDropped == nil {
		s.localAddrDropped = map[int64]bool{}
	}
	prev := s.localAddrDropped[p.ID]
	if state == localAddrDropped {
		s.localAddrDropped[p.ID] = true
	} else {
		delete(s.localAddrDropped, p.ID)
	}
	target := "proxy:" + strconv.FormatInt(p.ID, 10)
	switch {
	case state == localAddrDropped && !prev:
		sid := models.FleetResourceServerID(s.DB, models.FleetResourceProxy, p.ID)
		_ = models.LogActivity(s.DB, sid, "system", "local_address_skipped", target,
			fmt.Sprintf("proxy host %s: deployed without its Upstream Local Address, the host name does not resolve", localAddrLabel(p)), false)
	case state == localAddrResolved && prev:
		sid := models.FleetResourceServerID(s.DB, models.FleetResourceProxy, p.ID)
		_ = models.LogActivity(s.DB, sid, "system", "local_address_restored", target,
			fmt.Sprintf("proxy host %s: Upstream Local Address resolves again and is deployed", localAddrLabel(p)), true)
	}
}

// forgetLocalAddr drops a deleted proxy host's local-address state.
func (s *Server) forgetLocalAddr(id int64) {
	s.localAddrMu.Lock()
	delete(s.localAddrDropped, id)
	s.localAddrMu.Unlock()
}
