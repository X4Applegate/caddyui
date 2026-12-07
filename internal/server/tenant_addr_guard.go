// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Addresses of non-admin accounts (T-1004).
//
// Every network address a non-admin's route makes Caddy connect to — an
// upstream dial, an active health check upstream, a forward proxy, a TLS CA
// pool endpoint — and every Host header value it sets is checked here,
// against loopback, link-local, metadata and unspecified addresses and
// against the Caddy admin endpoints CaddyUI knows (the primary client and
// every registered fleet node).
//
// An admin endpoint is denied by its host name (lower case, without
// trailing dots), on every port, and by its addresses — the IP literal of
// its URL or the addresses its name resolves to:
//
//   - a private address (private, loopback, link-local, CGNAT, ULA): every
//     port — a Caddy in a container answers on its bridge address and under
//     every name Docker gives it;
//   - a public address: the admin URL's port only, compared as a number as
//     Caddy reads it ("02019" is 2019), so sites on a shared CDN or VPS
//     address stay usable. When that port is 80 or 443 the address is not
//     denied at all, only the name: those are the ports every site on the
//     address serves, and an admin API answering there is on the operator's
//     front door, not something a route can sneak past a firewall.
//
// Admin names are resolved in parallel, at most every adminIPRefresh, one
// lookup per name at a time (adminEndpointIPs), and the addresses they last
// resolved to are kept, in memory and in the settings table, so a DNS
// failure — or a restart during one — keeps them. A name that cannot be
// resolved is noted in the Activity Log. It never takes stored routes
// offline: a sync checks against the name and its last known addresses.
// Only a save is stricter: while an admin name has never resolved (a lookup
// failed or timed out and no address is stored), a non-admin cannot save a
// new upstream on a private address. A name that does not exist (NXDOMAIN)
// has no address and never triggers that.
//
// A non-admin's host names are resolved once per save, sync or preview (the
// guard keeps every result for its whole lifetime). The names of a sync are
// looked up up front, in parallel, per owner: at most
// maxOwnerNameLookups at a time for one owner, so one owner's names cannot
// hold the lookups of another. A lookup gets tenantNameLookupTimeout from
// the moment it starts; queue time does not count, except that a lookup
// still queued behind its owner's own lookups ownerQueueBudget after the
// guard asked for it is not waited for. A name that has not resolved in
// time is refused at save; at sync, preview or export its last good answer
// is used, or, with none, its row is deployed unverified and checked again
// by a follow-up sync once its lookup has finished (tenant_name_history.go,
// tenant_followup.go). A name
// that does not exist (NXDOMAIN) is allowed, as Caddy cannot dial it
// either. A row may name at most maxTenantRowNames different host names.
//
// This is a config-time check: names are resolved by CaddyUI, now. A name
// only Caddy's network resolves, or one that resolves differently by the
// time Caddy dials it (DNS rebinding), is out of its reach — the dial-time
// guard of T-0976 covers that. So is an admin endpoint's address on another
// network than the one CaddyUI reaches it on; see SECURITY.md for binding
// the admin endpoint so that does not matter.

const (
	// tenantNameLookupTimeout bounds one lookup of a non-admin's name,
	// from the moment it starts.
	tenantNameLookupTimeout = 2 * time.Second
	// ownerQueueBudget is how long an owner's lookups may wait for one of
	// that owner's lookup slots.
	ownerQueueBudget = 4 * time.Second
	// adminNameLookupTimeout bounds one lookup of an admin endpoint name.
	adminNameLookupTimeout = 1 * time.Second
	// tenantNameCacheTTL is how long a lookup result is shared with later
	// guards (a guard keeps its own results for its whole lifetime).
	tenantNameCacheTTL = 10 * time.Second
	// maxTenantRowNames caps the different host names one row may name.
	maxTenantRowNames = 32
	// maxOwnerNameLookups bounds one owner's lookups in flight at once.
	maxOwnerNameLookups = 8
	// maxParallelNameLookups bounds all lookups in flight at once.
	maxParallelNameLookups = 256
)

// adminIPRefresh is how long a resolved admin endpoint name is kept.
const adminIPRefresh = 30 * time.Second

// settingAdminEndpointIPs holds the last known addresses of every admin
// endpoint name DNS has answered for: {"name": ["ip", ...]}, [] for a name
// that does not exist.
const settingAdminEndpointIPs = "tenant_guard_admin_endpoint_ips"

// lookupIPAddrs resolves a host name for the guard (tests replace it; a
// lookup captures it when it starts).
var lookupIPAddrs = func(ctx context.Context, host string) ([]net.IPAddr, error) {
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

// adminIPEntry is what an admin endpoint name last resolved to.
type adminIPEntry struct {
	ips      []string
	resolved bool // it has resolved at least once (or addresses were stored)
	answered bool // DNS has answered for it at least once: addresses, or NXDOMAIN
	noName   bool // the last lookup said the name does not exist
	failing  bool // the last lookup failed (not NXDOMAIN)
	checked  time.Time
	inflight chan struct{}
}

// adminDeny is the deny set built from the admin endpoints.
type adminDeny struct {
	names   map[string]bool            // admin host names: every port
	ips     map[string]bool            // private addresses: every port
	ipPorts map[string]map[uint16]bool // public addresses: the admin ports only
	// pending lists admin names that have never resolved (a lookup failed,
	// nothing stored): a save refuses new private upstreams meanwhile, and
	// any address on such an endpoint's admin port (pendingPorts).
	pending      []string
	pendingPorts map[uint16]bool
}

type guardMode int

const (
	guardStored guardMode = iota // a sync, preview or export: stored rows
	guardSave                    // a save: a new or changed row
)

// guardShared is what every owner's view of one guard shares.
type guardShared struct {
	s        *Server
	mode     guardMode
	notes    bool
	denyOnce sync.Once
	deny     *adminDeny
	mu       sync.Mutex
	memo     map[nameKey]guardLookup
	// unverified are the lookups whose rows a sync deployed unverified.
	unverified map[nameKey]*nameEntry
	// followUp marks a follow-up sync: a name still queued with no earlier
	// answer skips its row (tenant_followup.go).
	followUp bool
	// la is the sync's Upstream Local Address lookups (T-1018).
	laOnce sync.Once
	la     *localAddrSync
	// rb is the rows held for the account rate-limit budget, kind:id
	// (planTenantRateBudget, T-1088).
	rbOnce sync.Once
	rb     map[string]bool
	// adv is each proxy host's Advanced config as adapted in this sync or
	// preview, so the budget and the route builders read one answer.
	advMu sync.Mutex
	adv   map[int64]advMemo
	// outputs is, per non-admin row ("proxy:ID", "redirect:ID", "raw:ID"),
	// what this run of the sync built for it (T-1079 review M1;
	// sync_isolate.go). Reset at the start of each run.
	outMu   sync.Mutex
	outputs map[string]*rowOutput
	// cs is the per-row CrowdSec choices of the routes this run built,
	// keyed on the route map (issue #183; crowdsec_routes.go). Reset with
	// outputs.
	csMu sync.Mutex
	cs   map[uintptr]crowdSecRouteEntry
}

// guardLookup is a guard's lookup of one name: the shared lookup and when
// this guard first asked for it.
type guardLookup struct {
	e     *nameEntry
	asked time.Time
}

// tenantGuard is one save's, sync's or preview's view for checking a
// non-admin's addresses, for one owner (forOwner). notes is set for a real
// sync: only then is a row's outcome noted in the Activity Log
// (noteTenantRouteState).
type tenantGuard struct {
	*guardShared
	owner int64
}

// newTenantGuard is the guard of a sync (notes=true), preview or export:
// stored rows.
func (s *Server) newTenantGuard(notes bool) *tenantGuard {
	return &tenantGuard{guardShared: &guardShared{s: s, mode: guardStored, notes: notes, memo: map[nameKey]guardLookup{}}}
}

// newSaveGuard is the guard of a save by owner.
func (s *Server) newSaveGuard(owner int64) *tenantGuard {
	return &tenantGuard{guardShared: &guardShared{s: s, mode: guardSave, memo: map[nameKey]guardLookup{}}, owner: owner}
}

// forOwner is the guard's view for one owner's rows.
func (g *tenantGuard) forOwner(owner int64) *tenantGuard {
	return &tenantGuard{guardShared: g.guardShared, owner: owner}
}

// adminDeny returns the guard's deny set, built on first use.
func (g *tenantGuard) adminDeny() *adminDeny {
	g.denyOnce.Do(func() { g.deny = g.s.adminDenySet() })
	return g.deny
}

// adminHostSet is the deny set for one check (kept for callers outside a
// save or sync).
func (s *Server) adminHostSet() *adminDeny { return s.adminDenySet() }

// portNum reads a port as Caddy does (strconv.ParseUint, base 10, 16 bits).
func portNum(p string) (uint16, bool) {
	n, err := strconv.ParseUint(p, 10, 16)
	return uint16(n), err == nil
}

// adminDenySet builds the deny set from every admin endpoint CaddyUI knows.
func (s *Server) adminDenySet() *adminDeny {
	d := &adminDeny{names: map[string]bool{}, ips: map[string]bool{}, ipPorts: map[string]map[uint16]bool{}, pendingPorts: map[uint16]bool{}}
	if s == nil {
		return d
	}
	// creds: the server record has admin credentials, so an admin API on a
	// public address's web port is behind authentication (round 5).
	addIP := func(ip net.IP, port string, creds bool) {
		key := ip.String()
		if !isPublicIP(ip) {
			d.ips[key] = true
			return
		}
		pn, ok := portNum(port)
		switch {
		case !ok:
			// No port to go by: every port.
			d.ips[key] = true
		case (pn == 80 || pn == 443) && creds:
			// By name only (see the top of this file).
		default:
			if d.ipPorts[key] == nil {
				d.ipPorts[key] = map[uint16]bool{}
			}
			d.ipPorts[key][pn] = true
		}
	}
	type named struct {
		name, port string
		creds      bool
	}
	var toResolve []named
	current := map[string]bool{}
	add := func(adminURL string, creds bool) {
		h := normalizeGuardHost(adminHostFromURL(adminURL))
		if h == "" {
			return
		}
		if ip := parseGuardIP(h); ip != nil {
			// An IP literal is an address like any other (addIP): a
			// public one is denied on its admin port only.
			addIP(ip, adminURLPort(adminURL), creds)
			return
		}
		d.names[h] = true
		current[h] = true
		toResolve = append(toResolve, named{h, adminURLPort(adminURL), creds})
	}
	if cl := s.caddyClient(); cl != nil {
		add(cl.AdminURL, cl.Username != "" || cl.Password != "")
	}
	if s.DB != nil {
		if servers, err := models.ListCaddyServers(s.DB); err == nil {
			for _, srv := range servers {
				add(srv.AdminURL, srv.AdminUsername != "" || srv.AdminPassword != "")
			}
			// A name that is no longer any server's admin endpoint loses
			// its addresses (only then: see adminEndpointIPs).
			s.pruneAdminIPs(current)
		}
	}
	answers := make([]adminIPEntry, len(toResolve))
	var wg sync.WaitGroup
	for i, n := range toResolve {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = s.adminEndpointIPs(n.name)
		}()
	}
	wg.Wait()
	pending, unresolvable := map[string]bool{}, map[string]bool{}
	for i, n := range toResolve {
		a := answers[i]
		if a.failing || a.noName {
			unresolvable[n.name] = true
		}
		if !a.answered && a.failing {
			pending[n.name] = true
			if pn, ok := portNum(n.port); ok {
				d.pendingPorts[pn] = true
			}
		}
		for _, ipStr := range a.ips {
			if ip := net.ParseIP(ipStr); ip != nil {
				addIP(ip, n.port, n.creds)
			}
		}
	}
	for n := range pending {
		d.pending = append(d.pending, n)
	}
	sort.Strings(d.pending)
	var names []string
	for n := range unresolvable {
		names = append(names, n)
	}
	sort.Strings(names)
	s.noteAdminUnresolved(names, d.pending)
	return d
}

// adminURLPort is the port of an admin URL, or its scheme's default.
func adminURLPort(adminURL string) string {
	u, err := url.Parse(strings.TrimSpace(adminURL))
	if err != nil {
		return ""
	}
	if p := u.Port(); p != "" {
		return p
	}
	return defaultSchemePort(u.Scheme)
}

func defaultSchemePort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http", "ws":
		return "80"
	case "https", "wss":
		return "443"
	case "socks5", "socks5h":
		return "1080"
	}
	return ""
}

// loadAdminIPsLocked fills the cache from the settings table once.
func (s *Server) loadAdminIPsLocked() {
	if s.adminIPsLoaded {
		return
	}
	s.adminIPsLoaded = true
	if s.adminIPs == nil {
		s.adminIPs = map[string]adminIPEntry{}
	}
	if s.DB == nil {
		return
	}
	raw, _ := models.GetSetting(s.DB, settingAdminEndpointIPs)
	stored := map[string][]string{}
	if raw == "" || json.Unmarshal([]byte(raw), &stored) != nil {
		return
	}
	for name, ips := range stored {
		e := s.adminIPs[name]
		e.answered = true
		if len(e.ips) == 0 && len(ips) > 0 {
			e.ips, e.resolved = ips, true
		}
		s.adminIPs[name] = e
	}
}

// saveAdminIPs stores the known addresses of every admin name. The write
// happens outside adminIPMu (round 5); adminIPSaveMu orders the writes, and
// each writes the state at the time it runs.
func (s *Server) saveAdminIPs() {
	if s.DB == nil {
		return
	}
	s.adminIPSaveMu.Lock()
	defer s.adminIPSaveMu.Unlock()
	stored := map[string][]string{}
	s.adminIPMu.Lock()
	for name, e := range s.adminIPs {
		if e.answered {
			stored[name] = append([]string{}, e.ips...)
		}
	}
	s.adminIPMu.Unlock()
	if b, err := json.Marshal(stored); err == nil {
		_ = models.SetSetting(s.DB, settingAdminEndpointIPs, string(b))
	}
}

// pruneAdminIPs forgets every admin name that is not in current.
func (s *Server) pruneAdminIPs(current map[string]bool) {
	s.adminIPMu.Lock()
	s.loadAdminIPsLocked()
	pruned := false
	for name, e := range s.adminIPs {
		if !current[name] && e.inflight == nil {
			delete(s.adminIPs, name)
			pruned = true
		}
	}
	s.adminIPMu.Unlock()
	if pruned {
		s.saveAdminIPs()
	}
}

// adminEndpointIPs returns what an admin endpoint name resolves to, or last
// resolved to. One lookup per name runs at a time; other callers wait for
// it.
func (s *Server) adminEndpointIPs(name string) adminIPEntry {
	s.adminIPMu.Lock()
	s.loadAdminIPsLocked()
	e := s.adminIPs[name]
	if e.inflight != nil {
		ch := e.inflight
		s.adminIPMu.Unlock()
		select {
		case <-ch:
		case <-time.After(adminNameLookupTimeout + time.Second):
		}
		s.adminIPMu.Lock()
		e = s.adminIPs[name]
		e.ips = append([]string{}, e.ips...)
		s.adminIPMu.Unlock()
		return e
	}
	if !e.checked.IsZero() && time.Since(e.checked) < adminIPRefresh {
		e.ips = append([]string{}, e.ips...)
		s.adminIPMu.Unlock()
		return e
	}
	ch := make(chan struct{})
	e.inflight = ch
	s.adminIPs[name] = e
	lookup := lookupIPAddrs
	s.adminIPMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), adminNameLookupTimeout)
	addrs, err := lookup(ctx, name)
	cancel()
	var ips []string
	for _, a := range addrs {
		ips = append(ips, a.IP.String())
	}
	var dnsErr *net.DNSError
	notFound := err != nil && errors.As(err, &dnsErr) && dnsErr.IsNotFound

	s.adminIPMu.Lock()
	e = s.adminIPs[name]
	e.noName, e.failing = false, false
	changed := false
	switch {
	case err == nil && len(ips) > 0:
		// Round 5: the union of every address the name has had — a new
		// answer adds to it and never replaces it.
		changed = !e.answered
		for _, ip := range ips {
			if !slices.Contains(e.ips, ip) {
				e.ips = append(e.ips, ip)
				changed = true
			}
		}
		sort.Strings(e.ips)
		e.resolved, e.answered = true, true
	case notFound || err == nil:
		// No address (the known ones, if any, are kept).
		e.noName = true
		changed = !e.answered
		e.answered = true
	default:
		e.failing = true
	}
	e.checked = time.Now()
	e.inflight = nil
	s.adminIPs[name] = e
	out := e
	out.ips = append([]string{}, e.ips...)
	s.adminIPMu.Unlock()
	close(ch)
	if changed {
		s.saveAdminIPs()
	}
	return out
}

// noteAdminUnresolved writes an Activity Log entry (actor "system", so only
// administrators see it) when the set of admin endpoint names that do not
// resolve changes.
func (s *Server) noteAdminUnresolved(names, pending []string) {
	if s == nil || s.DB == nil {
		return
	}
	state := strings.Join(names, ", ")
	s.adminIPMu.Lock()
	prev := s.adminUnresolvedNote
	s.adminUnresolvedNote = state
	s.adminIPMu.Unlock()
	if state == prev {
		return
	}
	if state == "" {
		_ = models.LogActivity(s.DB, 0, "system", "tenant_guard_admin_resolved", "admin-endpoints",
			"every Caddy admin endpoint name resolves again", true)
		return
	}
	detail := "Caddy admin endpoint name(s) " + state + " do not resolve: non-admin routes are checked against those names and their last known addresses. Check those servers' admin URLs."
	if len(pending) > 0 {
		detail += " " + strings.Join(pending, ", ") + " never resolved: until it does, non-admin accounts cannot save new upstreams on private addresses (stored routes stay deployed)."
	}
	log.Printf("tenant guard: %s", detail)
	_ = models.LogActivity(s.DB, 0, "system", "tenant_guard_admin_unresolved", "admin-endpoints", detail, false)
}

// isPublicIP reports whether ip is a public unicast address: not private
// (RFC 1918, ULA), loopback, link-local, CGNAT (100.64.0.0/10),
// unspecified or multicast.
func isPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	}
	return true
}

// --- name lookups -------------------------------------------------------

// nameKey is one owner's lookup of one name: owners never share a lookup,
// so one owner's queue never holds another's.
type nameKey struct {
	owner int64
	name  string
}

type nameEntry struct {
	started   chan struct{} // closed when the lookup has its slots
	startedAt time.Time     // set before started is closed
	done      chan struct{}
	ips       []net.IP
	notFound  bool
	failed    bool
	// answered: the lookup failed with an answer from the resolver
	// (SERVFAIL, REFUSED), not by timing out. systemd-resolved, for one,
	// answers single-label names that way.
	answered bool
	at       time.Time
}

type nameStatus int

const (
	nameResolved nameStatus = iota
	nameNotFound
	nameFailed // the lookup ran and failed: SERVFAIL, a timeout
	nameQueued // still queued behind its owner's own lookups
)

// ownerSem is an owner's lookup slots.
func (s *Server) ownerSemLocked(owner int64) chan struct{} {
	if s.ownerSems == nil {
		s.ownerSems = map[int64]chan struct{}{}
	}
	sem := s.ownerSems[owner]
	if sem == nil {
		sem = make(chan struct{}, maxOwnerNameLookups)
		s.ownerSems[owner] = sem
	}
	return sem
}

// startNameLookup returns the lookup of key, starting one unless one is in
// flight or a result is fresh.
func (s *Server) startNameLookup(key nameKey) *nameEntry {
	s.nameMu.Lock()
	defer s.nameMu.Unlock()
	if s.nameCache == nil {
		s.nameCache = map[nameKey]*nameEntry{}
		s.nameSem = make(chan struct{}, maxParallelNameLookups)
	}
	if e := s.nameCache[key]; e != nil {
		select {
		case <-e.done:
			if time.Since(e.at) < tenantNameCacheTTL {
				return e
			}
		default:
			return e
		}
	}
	if len(s.nameCache) > 4096 {
		for k, e := range s.nameCache {
			select {
			case <-e.done:
				if time.Since(e.at) >= tenantNameCacheTTL {
					delete(s.nameCache, k)
				}
			default:
			}
		}
	}
	e := &nameEntry{started: make(chan struct{}), done: make(chan struct{})}
	s.nameCache[key] = e
	sem, ownerSem, lookup := s.nameSem, s.ownerSemLocked(key.owner), lookupIPAddrs
	go func() {
		ownerSem <- struct{}{}
		sem <- struct{}{}
		defer func() { <-sem; <-ownerSem }()
		e.startedAt = time.Now()
		close(e.started)
		ctx, cancel := context.WithTimeout(context.Background(), tenantNameLookupTimeout)
		addrs, err := lookup(ctx, key.name)
		ctxErr := ctx.Err()
		cancel()
		var dnsErr *net.DNSError
		switch {
		case err == nil:
			for _, a := range addrs {
				e.ips = append(e.ips, a.IP)
			}
			s.recordNameHistory(key, e.ips)
		case errors.As(err, &dnsErr) && dnsErr.IsNotFound:
			e.notFound = true
		default:
			e.failed = true
			e.answered = ctxErr == nil && errors.As(err, &dnsErr) && !dnsErr.IsTimeout
		}
		e.at = time.Now()
		close(e.done)
	}()
	return e
}

// entry returns the guard's lookup of name for its owner, starting it on
// first use and keeping it for the guard's whole lifetime, with when the
// guard first asked for it (the start of its queue budget).
func (g *tenantGuard) entry(name string) (*nameEntry, time.Time) {
	key := nameKey{g.owner, name}
	g.mu.Lock()
	l, ok := g.memo[key]
	g.mu.Unlock()
	if ok {
		return l.e, l.asked
	}
	asked := time.Now()
	e := g.s.startNameLookup(key)
	g.mu.Lock()
	defer g.mu.Unlock()
	if prev, ok := g.memo[key]; ok {
		return prev.e, prev.asked
	}
	g.memo[key] = guardLookup{e, asked}
	return e, asked
}

// answeredError reports whether the guard's finished lookup of name failed
// with an answer from the resolver rather than by timing out.
func (g *tenantGuard) answeredError(name string) bool {
	e, _ := g.entry(name)
	select {
	case <-e.done:
		return e.answered
	default:
		return false
	}
}

// prefetch starts the lookups of names, in parallel.
func (g *tenantGuard) prefetch(names []string) {
	for _, n := range names {
		g.entry(n)
	}
}

// lookup waits for the lookup of name: until it has its slots (at most
// ownerQueueBudget after the guard first asked for it — only this owner's
// own lookups can be ahead of it), then at most its own timeout from when
// it started.
func (g *tenantGuard) lookup(name string) ([]net.IP, nameStatus) {
	e, asked := g.entry(name)
	select {
	case <-e.started:
	case <-e.done:
	default:
		t := time.NewTimer(time.Until(asked.Add(ownerQueueBudget)))
		select {
		case <-e.started:
		case <-e.done:
		case <-t.C:
		}
		t.Stop()
		select {
		case <-e.started:
		case <-e.done:
		default:
			return nil, nameQueued
		}
	}
	select {
	case <-e.done:
	default:
		// A lookup that only got its slots after the queue budget waited
		// behind its owner's own lookups: that is the backlog's doing,
		// not DNS's (round 5), and it is not waited for.
		if e.startedAt.After(asked.Add(ownerQueueBudget)) {
			return nil, nameQueued
		}
		t := time.NewTimer(time.Until(e.startedAt.Add(tenantNameLookupTimeout + time.Second)))
		defer t.Stop()
		select {
		case <-e.done:
		case <-t.C:
			return nil, nameFailed
		}
	}
	switch {
	case e.failed:
		return nil, nameFailed
	case e.notFound:
		return nil, nameNotFound
	}
	return e.ips, nameResolved
}

// --- checks -----------------------------------------------------------------

const (
	msgInternalAddress = "loopback, link-local, and internal management addresses (such as the Caddy admin API) are not allowed"
	msgAdminPending    = "addresses on private networks are not allowed until CaddyUI has resolved the address of every Caddy admin endpoint (try again later, or ask an administrator)"
	msgNameTimeout     = "its host name could not be resolved in time (try again)"
)

// addressProblem checks one host (a name or an IP literal) and the port it
// is used with ("" when none is given). hostHeader marks a Host header
// value: without a port it cannot match an admin endpoint's origin, which
// always has one.
func (g *tenantGuard) addressProblem(host, port string, hostHeader bool) string {
	h := normalizeGuardHost(host)
	if h == "" {
		return ""
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return msgInternalAddress
	}
	d := g.adminDeny()
	if d.names[h] {
		return msgInternalAddress
	}
	pn, portOK := portNum(port)
	// Round 5: while an admin name has never been answered, a save refuses
	// any address on its admin port — its address is unknown.
	if g.mode == guardSave && portOK && d.pendingPorts[pn] {
		return msgAdminPending
	}
	var ipProblem func(ip net.IP) string
	ipProblem = func(ip net.IP) string {
		// T-0976: an IPv6 address carrying an IPv4 one (NAT64, SIIT, 6to4,
		// IPv4-compatible) is judged as that IPv4 address too, so an admin
		// endpoint written in one of those forms is matched.
		for _, v4 := range embeddedIPv4s(ip) {
			if why := ipProblem(v4); why != "" {
				return why
			}
		}
		key := ip.String()
		if ipBlockedForNonAdmin(ip) || extraBlockedIP(ip) || d.ips[key] {
			return msgInternalAddress
		}
		if ports := d.ipPorts[key]; ports != nil {
			switch {
			case portOK && ports[pn]:
				return msgInternalAddress
			case !portOK && !hostHeader:
				// No port Caddy can read, or none: as every port.
				return msgInternalAddress
			}
		}
		if g.mode == guardSave && len(d.pending) > 0 && !isPublicIP(ip) {
			return msgAdminPending
		}
		return ""
	}
	if ip := parseGuardIP(h); ip != nil {
		return ipProblem(ip)
	}
	ips, st := g.lookup(h)
	switch st {
	case nameNotFound:
		return ""
	case nameFailed, nameQueued:
		if g.mode == guardSave {
			// A resolver that answered with an error is judged like an
			// answer: by the name's last good answer, or, with none, like
			// a name that does not exist (allowed — a name whose DNS the
			// tenant controls could answer NXDOMAIN just as well). A save
			// stays strict for a lookup that timed out or is still queued:
			// the user retries.
			if st == nameFailed && g.answeredError(h) {
				if hist, ok := g.s.nameHistory(nameKey{g.owner, h}); ok {
					ips = hist
					break
				}
				return ""
			}
			return msgNameTimeout
		}
		// A sync, preview or export (round 5): the last good answer for
		// this owner's name, checked against today's deny set.
		if hist, ok := g.s.nameHistory(nameKey{g.owner, h}); ok {
			ips = hist
			break
		}
		// No earlier answer — the lookup failed, or it is still queued
		// behind the owner's own lookups (round 6: on the first sync after
		// the upgrade nothing has an earlier answer, and dropping those
		// rows would take sites down that the previous version served).
		// The row is deployed unverified, as before this check existed,
		// noted, and the sync schedules one follow-up sync for when the
		// lookup has finished (scheduleTenantFollowUp), which judges the
		// row by its fresh answer.
		if st == nameQueued && g.followUp {
			// The follow-up sync does not deploy it unverified a second
			// time: the row is skipped (and noted) until it resolves.
			return msgNameTimeout
		}
		g.s.noteNameUnverified(nameKey{g.owner, h}, true)
		g.markUnverified(h)
		return ""
	default:
		g.s.noteNameUnverified(nameKey{g.owner, h}, false)
	}
	for _, ip := range ips {
		if why := ipProblem(ip); why != "" {
			return why
		}
	}
	return ""
}

// splitGuardAddress reads a dial, a URL ("scheme://host[:port]") or a
// "network/host:port" address into host and port (the scheme's default
// port for a URL without one). network is "" when none is given.
func splitGuardAddress(v string) (network, host, port string, err error) {
	d := strings.TrimSpace(v)
	if i := strings.Index(d, "://"); i >= 0 {
		u, perr := url.Parse(d)
		if perr != nil || u.Hostname() == "" {
			return "", "", "", fmt.Errorf("unreadable address")
		}
		port = u.Port()
		if port == "" {
			port = defaultSchemePort(u.Scheme)
		}
		return "", u.Hostname(), port, nil
	}
	if i := strings.Index(d, "/"); i >= 0 {
		network = strings.ToLower(d[:i])
		d = d[i+1:]
	}
	if h, p, serr := net.SplitHostPort(d); serr == nil {
		return network, h, p, nil
	}
	return network, hostFromUpstream(d), "", nil
}

// dialProblem checks an address Caddy connects to (hostHeader=false) or a
// Host header value (hostHeader=true).
func (g *tenantGuard) dialProblem(v string, hostHeader bool) string {
	d := strings.TrimSpace(v)
	if d == "" {
		return ""
	}
	if strings.ContainsAny(d, "{}") {
		return "placeholders cannot be used in an upstream address"
	}
	network, host, port, err := splitGuardAddress(d)
	if err != nil {
		return "unreadable upstream address"
	}
	if network != "" && network != "tcp" && network != "tcp4" && network != "tcp6" {
		return fmt.Sprintf("network %q is not allowed for an upstream", network)
	}
	host = normalizeGuardHost(host)
	if host == "" {
		return ""
	}
	if obscureIPHostRe.MatchString(host) {
		return "numeric-only host names are not allowed"
	}
	if ip := parseGuardIP(host); ip != nil && extraBlockedIP(ip) {
		return "cloud metadata and management addresses are not allowed"
	}
	return g.addressProblem(host, port, hostHeader)
}

// tenantRouteNames lists the host names (not IP literals) a route makes
// Caddy connect to or sets as Host, normalised and without duplicates: what
// a save or sync resolves up front.
func tenantRouteNames(route any) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v any) {
		sv, ok := v.(string)
		if !ok || strings.ContainsAny(sv, "{}") {
			return
		}
		_, host, _, err := splitGuardAddress(sv)
		if err != nil {
			return
		}
		h := normalizeGuardHost(host)
		if h == "" || parseGuardIP(h) != nil || h == "localhost" || strings.HasSuffix(h, ".localhost") || obscureIPHostRe.MatchString(h) || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	// parent is the key the value sits under: a Host key counts only in a
	// header map (request set/add, health check headers), not as the host
	// matcher.
	var walk func(v any, parent string)
	walk = func(v any, parent string) {
		switch t := v.(type) {
		case map[string]any:
			for k, child := range t {
				switch k {
				case "dial", "upstream", "url", "forward_proxy_url":
					add(child)
				case "endpoints", "addresses":
					for _, x := range asAnySlice(child) {
						add(x)
					}
				default:
					if (parent == "set" || parent == "add" || parent == "headers") && strings.EqualFold(strings.TrimSpace(k), "Host") {
						for _, x := range asAnySlice(child) {
							add(x)
						}
					}
				}
				walk(child, k)
			}
		case []any:
			for _, child := range t {
				walk(child, parent)
			}
		}
	}
	walk(route, "")
	sort.Strings(out)
	return out
}

// tenantNamesProblem refuses a row that names too many host names.
func tenantNamesProblem(n int) string {
	if n > maxTenantRowNames {
		return fmt.Sprintf("it names %d different host names to connect to; a non-admin's row may name at most %d", n, maxTenantRowNames)
	}
	return ""
}
