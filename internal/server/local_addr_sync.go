package server

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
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
// T-1046: the same holds for every local_address in a proxy host's built
// route, not only the field's: one that its Advanced config merges into the
// host's reverse_proxy, or sets on a reverse_proxy nested in a
// handle_response or an intercept. Every route is built first; then every
// local_address in them is collected and their names looked up together
// (checkRoutes). A value Caddy would refuse whatever DNS says (not a shape
// it accepts, or under a transport other than http) is left out too.
//
// T-1081: and for every local_address in an Advanced route (raw route),
// administrator's and non-admin's alike. Their names join the proxy hosts'
// in the same batch; each value Caddy would refuse is left out of a copy of
// the route's entries (checkRawEntries) and noted for the route.
//
// The lookups of one build run in parallel under one deadline
// (localAddrBudget), so unresolvable names cannot stall the sync (which
// holds syncMu) by more than that; the sync's first build also looks up the
// names of every Advanced route of the sync (batchRaws), so its :80 build
// and its own-listener servers reuse these answers. Administrators' names
// are looked up first; a non-admin owner gets at most localAddrOwnerNames
// distinct names per sync, the rest count as not resolving (T-1031 review).
// Non-admin owners' names are queued round-robin, one owner's at a time,
// and no owner holds more than its share of the workers at once (T-1087),
// so a few owners whose names never answer cannot use up the budget of the
// rest.

// localAddrLookup is replaceable in tests.
var localAddrLookup = caddy.ResolveLocalAddrName

var (
	localAddrBudget     = 4 * time.Second // per build: one prefetchNames call
	localAddrWorkers    = 16
	localAddrOwnerNames = 8
)

var (
	errLocalAddrTimeout  = errors.New("lookup not finished within the lookup budget")
	errLocalAddrOwnerCap = errors.New("owner's per-sync lookup limit reached")
)

// localAddrSource is where a local_address in a proxy host's route came
// from, as a bit set.
type localAddrSource int

const (
	localAddrFromField    localAddrSource = 1 << iota // the Upstream Local Address field
	localAddrFromAdvanced                             // the host's Advanced config
)

// localAddrDrop is one local_address left out of a proxy host's route.
type localAddrDrop struct {
	src    localAddrSource
	value  string
	reason string // why, for the Activity Log: "the host name does not resolve", ...
}

// localAddrOutcome is a proxy host's local-address outcome in one build.
// A host with no host-name local_address (empty, IP literals, disabled) has
// the zero outcome.
type localAddrOutcome struct {
	dropped  []localAddrDrop // in route order
	resolved localAddrSource // sources with a host name that resolved and is deployed
	advName  string          // the first such Advanced config name, for the note
	// deployed is an Advanced route's host-name values that resolved and
	// are deployed (T-1081).
	deployed []string
}

func (o localAddrOutcome) droppedFrom() localAddrSource {
	var src localAddrSource
	for _, d := range o.dropped {
		src |= d.src
	}
	return src
}

// localAddrSync is one sync's (or preview's) lookups. It lives on the guard
// so both builds of a sync (the HTTPS listener and :80) share its answers
// and each proxy host is noted at most once per sync.
type localAddrSync struct {
	s     *Server
	notes bool
	mu    sync.Mutex
	// memo is each name's lookup result (nil = resolves), keyed by name
	// and address family: tcp4/x and tcp6/x are different lookups.
	memo  map[caddy.LocalAddrName]error
	noted map[int64]bool
	// notedRaw is noted for Advanced routes (T-1081).
	notedRaw map[int64]bool
	// perOwner counts a non-admin owner's names across this sync's builds
	// (the HTTPS listener, then :80), field and Advanced config alike.
	perOwner map[int64]int
	// capped is each owner's names past its limit, not looked up for it
	// (round 2, T-1114 item 2): keyed by owner and name, never in memo, so
	// another account that names the same name within its own limit still
	// has it looked up.
	capped map[localAddrOwnerName]bool
	// g is the guard this sync belongs to (nil outside one): rawNames asks
	// it whether a non-admin's Advanced route is held (T-1114 item 4).
	g *tenantGuard
	// raws is every Advanced route of the sync (batchRaws), whose names
	// the next batch looks up too.
	raws []models.RawRoute
}

// localAddrOwnerName is a name as one non-admin owner's.
type localAddrOwnerName struct {
	owner int64
	name  caddy.LocalAddrName
}

// localAddrName is one name to look up and the proxy host owner it is for.
type localAddrName struct {
	name  caddy.LocalAddrName
	owner sql.NullInt64
}

func (s *Server) newLocalAddrSync(notes bool) *localAddrSync {
	return &localAddrSync{s: s, notes: notes, memo: map[caddy.LocalAddrName]error{}, noted: map[int64]bool{}, notedRaw: map[int64]bool{}, perOwner: map[int64]int{}, capped: map[localAddrOwnerName]bool{}}
}

// localAddrs is the guard's localAddrSync, made on first use.
func (g *tenantGuard) localAddrs() *localAddrSync {
	g.laOnce.Do(func() {
		g.la = g.s.newLocalAddrSync(g.notes)
		g.la.g = g
	})
	return g.la
}

// localAddrsFor is g's localAddrSync, or without a guard one of its own
// that notes nothing.
func (s *Server) localAddrsFor(g *tenantGuard) *localAddrSync {
	if g == nil {
		return s.newLocalAddrSync(false)
	}
	return g.localAddrs()
}

// prefetchNames looks up, in parallel and under one deadline, the given
// names that this sync has not looked up yet, administrators' first, with
// at most localAddrOwnerNames distinct names per non-admin owner per sync
// (a name already looked up does not count again). Non-admin owners' names
// follow round-robin: each owner's first name, in the order the owners
// first appear, then each one's second, and so on (T-1087).
func (l *localAddrSync) prefetchNames(cands []localAddrName) {
	var admin []caddy.LocalAddrName
	queued := map[caddy.LocalAddrName]bool{}
	tenantOwner := map[int64]bool{}
	for _, c := range cands {
		if c.owner.Valid {
			if _, ok := tenantOwner[c.owner.Int64]; !ok {
				tenantOwner[c.owner.Int64] = l.s.isTenantOwner(c.owner)
			}
		}
	}
	var owners []int64                            // non-admin owners, in order of first appearance
	perOwner := map[int64][]caddy.LocalAddrName{} // their names, in order
	l.mu.Lock()
	// Administrators' names in a first pass, so a name an administrator's
	// row shares with a non-admin's is queued as the administrator's: first,
	// and never counted toward (or refused by) the owner's limit.
	for _, isTenant := range []bool{false, true} {
		for _, c := range cands {
			host := c.name
			if host.Host == "" || queued[host] {
				continue
			}
			if _, done := l.memo[host]; done {
				continue
			}
			if (c.owner.Valid && tenantOwner[c.owner.Int64]) != isTenant {
				continue
			}
			if !isTenant {
				admin = append(admin, host)
				queued[host] = true
				continue
			}
			o := c.owner.Int64
			if l.perOwner[o] >= localAddrOwnerNames {
				l.capped[localAddrOwnerName{o, host}] = true
				continue
			}
			l.perOwner[o]++
			if _, seen := perOwner[o]; !seen {
				owners = append(owners, o)
			}
			perOwner[o] = append(perOwner[o], host)
			queued[host] = true
		}
	}
	l.mu.Unlock()
	names := admin
	owner := make([]int64, len(admin)) // 0: an administrator's, no share
	for round := 0; ; round++ {
		more := false
		for _, o := range owners {
			if round < len(perOwner[o]) {
				names = append(names, perOwner[o][round])
				owner = append(owner, o)
				more = true
			}
		}
		if !more {
			break
		}
	}
	if len(names) == 0 {
		return
	}

	results := lookupLocalAddrQueue(names, owner)
	l.mu.Lock()
	for n, err := range results {
		l.memo[n] = err
	}
	l.mu.Unlock()
}

// lookupLocalAddrNames looks names up in parallel (localAddrWorkers at a
// time) under ONE deadline, localAddrBudget, and returns each one's result:
// errLocalAddrTimeout for a name not looked up by then. Names are taken in
// the order given. The sync (prefetchNames) and the save check
// (advancedLocalAddrProblem) both use it.
func lookupLocalAddrNames(names []caddy.LocalAddrName) map[caddy.LocalAddrName]error {
	return lookupLocalAddrQueue(names, nil)
}

// lookupLocalAddrQueue is lookupLocalAddrNames where owner[i], when not 0,
// is the non-admin owner names[i] is looked up for (T-1087). An owner's
// share of the workers is localAddrWorkers over the number of owners in
// the queue (at least one). A worker takes the first name, in queue order,
// whose owner has fewer than its share looking up its names; only when
// every name left is an owner's at its share does it take the first of
// those (round 2): a worker is never left idle while names wait, so an
// owner with many slow names still gets every worker the others do not
// need, and owners under their share are always served first. One owner's
// names that never answer thus hold its share, plus workers no other owner
// is waiting for. A name with owner 0 (an administrator's) has no share.
func lookupLocalAddrQueue(names []caddy.LocalAddrName, owner []int64) map[caddy.LocalAddrName]error {
	out := make(map[caddy.LocalAddrName]error, len(names))
	if len(names) == 0 {
		return out
	}
	ownerOf := func(i int) int64 {
		if i < len(owner) {
			return owner[i]
		}
		return 0
	}
	workers := min(localAddrWorkers, len(names))
	owners := map[int64]bool{}
	for i := range names {
		if o := ownerOf(i); o != 0 {
			owners[o] = true
		}
	}
	share := workers
	if len(owners) > 0 {
		share = max(1, workers/len(owners))
	}
	var mu sync.Mutex // guards everything below
	results := map[caddy.LocalAddrName]error{}
	taken := make([]bool, len(names))
	first := 0 // names before it are all taken
	busy := map[int64]int{}
	stopped := false
	// next takes the next name a worker may look up, or -1 when none is
	// left (or the deadline has passed).
	next := func() int {
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return -1
		}
		for first < len(names) && taken[first] {
			first++
		}
		pick := -1
		for i := first; i < len(names); i++ {
			if taken[i] {
				continue
			}
			if o := ownerOf(i); o == 0 || busy[o] < share {
				pick = i
				break
			}
		}
		if pick < 0 && first < len(names) {
			// Every name left is an owner's at its share: rather than
			// stop, take the first of them (round 2).
			pick = first
		}
		if pick < 0 {
			return -1
		}
		taken[pick] = true
		if o := ownerOf(pick); o != 0 {
			busy[o]++
		}
		return pick
	}
	lookup := localAddrLookup // a worker past the deadline keeps this one
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := next()
				if i < 0 {
					return
				}
				err := lookup(names[i])
				mu.Lock()
				results[names[i]] = err
				if o := ownerOf(i); o != 0 {
					busy[o]--
				}
				mu.Unlock()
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

	mu.Lock()
	defer mu.Unlock()
	stopped = true // past the deadline: leave the rest
	for _, n := range names {
		if err, ok := results[n]; ok {
			out[n] = err
		} else {
			out[n] = errLocalAddrTimeout
		}
	}
	return out
}

// lookupErr is host's lookup result in this sync for a row of owner,
// looked up now if it was not prefetched. A name past a non-admin owner's
// limit is errLocalAddrOwnerCap for that owner, unless it was looked up in
// this sync anyway (for an administrator, or another account within its
// limit): the limit bounds the lookups an account causes, and a name
// already looked up costs nothing more, as prefetchNames counts it.
func (l *localAddrSync) lookupErr(host caddy.LocalAddrName, owner sql.NullInt64) error {
	l.mu.Lock()
	err, seen := l.memo[host]
	capped := owner.Valid && l.capped[localAddrOwnerName{owner.Int64, host}]
	l.mu.Unlock()
	if !seen && capped {
		return errLocalAddrOwnerCap
	}
	if !seen { // not prefetched (a caller outside buildMergedRoutesG)
		err = localAddrLookup(host)
		l.mu.Lock()
		l.memo[host] = err
		l.mu.Unlock()
	}
	return err
}

// localAddrRoute is a proxy host's built route, for checkRoutes.
type localAddrRoute struct {
	i int // index into the build's routes
	p models.ProxyHost
	// advMain is set when Advanced config set the local_address of the
	// host's own reverse_proxy, replacing the field's value.
	advMain bool
}

// checkRoutes checks every local_address in the given proxy host routes of
// one build (T-1046 review): it collects them all, field and Advanced
// config alike, looks their names up in ONE prefetchNames call, so under
// one deadline, then leaves out each value Caddy would refuse, each on its
// own, and notes each host's outcome. A route that loses a value is
// replaced by a copy; the route built from the stored rows (and any cached
// Advanced config output it holds) is never changed, so the value is
// deployed again once its name resolves.
//
// T-1081: the names of the Advanced routes raws (the build's) and of the
// sync's (batchRaws) are looked up in the same call; their values are
// judged as each route's entries are deployed (checkRawEntries).
func (l *localAddrSync) checkRoutes(built []tenantBuiltRoute, rs []localAddrRoute, raws []models.RawRoute) {
	refs := make([][]caddy.LocalAddrRef, len(rs))
	var cands []localAddrName
	for k, r := range rs {
		route, _ := built[r.i].route.(map[string]any)
		refs[k] = caddy.LocalAddrRefs(route)
		for _, ref := range refs[k] {
			if !ref.HTTP || ref.NotString {
				continue // left out without a lookup
			}
			if name, ok := caddy.LocalAddrLookupName(ref.Value); ok {
				cands = append(cands, localAddrName{name, r.p.OwnerID})
			}
		}
	}
	l.mu.Lock()
	syncRaws := l.raws
	l.raws = nil
	l.mu.Unlock()
	cands = append(cands, l.rawNames(raws)...)
	cands = append(cands, l.rawNames(syncRaws)...)
	l.prefetchNames(cands)
	for k := range rs {
		r := &rs[k]
		drop, o := l.judge(&r.p, refs[k], r.advMain)
		for _, d := range drop {
			if d {
				route, _ := built[r.i].route.(map[string]any)
				built[r.i].route = caddy.WithoutLocalAddrs(route, drop)
				break
			}
		}
		l.note(&r.p, o)
	}
}

// refProblem is why Caddy would refuse ref, in a row of owner ("" when it
// would not), and the host name it names (named), with that name's lookup
// result.
func (l *localAddrSync) refProblem(ref caddy.LocalAddrRef, owner sql.NullInt64) (reason string, host caddy.LocalAddrName, named bool, lookupErr error) {
	switch {
	case !ref.HTTP:
		reason = "its reverse_proxy transport is not http, and only the http transport has a local_address"
	case ref.NotString || (ref.Value != "" && !caddy.LocalAddrOK(ref.Value)):
		reason = "it is not an address Caddy accepts"
	default:
		if host, named = caddy.LocalAddrLookupName(ref.Value); named {
			if lookupErr = l.lookupErr(host, owner); lookupErr != nil {
				reason = localAddrUnresolvedReason(host)
			}
		}
	}
	return reason, host, named, lookupErr
}

// judge decides, for each local_address in p's route, whether Caddy would
// refuse it (drop[i]), and returns p's outcome.
func (l *localAddrSync) judge(p *models.ProxyHost, refs []caddy.LocalAddrRef, advMain bool) (drop []bool, o localAddrOutcome) {
	drop = make([]bool, len(refs))
	for i, ref := range refs {
		src := localAddrFromAdvanced
		if ref.Main && !advMain {
			src = localAddrFromField
		}
		reason, host, named, lookupErr := l.refProblem(ref, p.OwnerID)
		if reason == "" {
			if named {
				o.resolved |= src
				if src == localAddrFromAdvanced && o.advName == "" {
					o.advName = ref.Value
				}
			}
			continue
		}
		drop[i] = true
		o.dropped = append(o.dropped, localAddrDrop{src, ref.Value, reason})
		switch {
		case src == localAddrFromField && lookupErr != nil:
			log.Printf("caddy sync: proxy id=%d (%q): Upstream Local Address host name %q did not resolve (%v), so the setting was left out", p.ID, localAddrLabel(p), host.String(), lookupErr)
		case src == localAddrFromField:
			log.Printf("caddy sync: proxy id=%d (%q): Upstream Local Address %q was left out: %s", p.ID, localAddrLabel(p), localAddrShown(ref.Value), reason)
		case lookupErr != nil:
			log.Printf("caddy sync: proxy id=%d (%q): local_address host name %q from its Advanced config did not resolve (%v), so the setting was left out", p.ID, localAddrLabel(p), host.String(), lookupErr)
		default:
			log.Printf("caddy sync: proxy id=%d (%q): local_address %q from its Advanced config was left out: %s", p.ID, localAddrLabel(p), localAddrShown(ref.Value), reason)
		}
	}
	return drop, o
}

// batchRaws hands the sync's every Advanced route to its next batch
// (checkRoutes), before the sync's first build: the routes the :80 build
// and the own-listener servers deploy then find their answers memoised.
func (l *localAddrSync) batchRaws(raws []models.RawRoute) {
	l.mu.Lock()
	l.raws = raws
	l.mu.Unlock()
}

// rawNames is the host names in the local_address values of the enabled
// Advanced routes among raws (T-1081), with each route's owner. A
// non-admin's route too large to deploy is left out, as its routes are.
func (l *localAddrSync) rawNames(raws []models.RawRoute) []localAddrName {
	var out []localAddrName
	for i := range raws {
		rr := &raws[i]
		if !rr.Enabled {
			continue
		}
		// T-1114 item 4: a non-admin's route held as a whole (rate budget,
		// Caddyfile rules, migration, size, names) deploys no entry, so its
		// names are neither looked up nor counted, as for a proxy host
		// answering 503.
		if l.s.isTenantOwner(rr.OwnerID) {
			ref := tenantRowRef{models.FleetResourceRawRoute, rr.ID, "advanced route " + rr.Label, rr.OwnerID}
			if _, hold := l.s.tenantRawHold(l.g, *rr, ref); hold != tenantRawNotHeld {
				continue
			}
		}
		var decoded any
		if json.Unmarshal([]byte(rr.JSONData), &decoded) != nil {
			continue
		}
		for _, route := range flattenToRouteMaps(decoded) {
			for _, ref := range caddy.LocalAddrRefs(route) {
				// A value under a non-http transport, or not a string, is
				// left out whatever DNS says (refProblem), so not looked up.
				if !ref.HTTP || ref.NotString {
					continue
				}
				if name, ok := caddy.LocalAddrLookupName(ref.Value); ok {
					out = append(out, localAddrName{name, rr.OwnerID})
				}
			}
		}
	}
	return out
}

// prefetchRaws looks up the names of raws in one batch (names this sync
// has looked up already are not asked again).
func (l *localAddrSync) prefetchRaws(raws []models.RawRoute) {
	l.prefetchNames(l.rawNames(raws))
}

// checkRawEntries leaves out of an Advanced route's entries (the route
// objects rawRouteEntries returns) each local_address Caddy would refuse
// (T-1081), each on its own, and returns each entry's outcome (outs[i]).
// An entry that loses a value is replaced by a copy
// (caddy.WithoutLocalAddrs); entries is not changed. Nothing is noted
// here: the caller notes the entries it deploys (noteRawEntries).
func (l *localAddrSync) checkRawEntries(rr *models.RawRoute, entries []any) (out []any, outs []localAddrOutcome) {
	out, copied := entries, false
	outs = make([]localAddrOutcome, len(entries))
	for i, e := range entries {
		route, ok := e.(map[string]any)
		if !ok {
			continue
		}
		o := &outs[i]
		refs := caddy.LocalAddrRefs(route)
		drop := make([]bool, len(refs))
		dropAny := false
		for j, ref := range refs {
			reason, _, named, _ := l.refProblem(ref, rr.OwnerID)
			if reason == "" {
				if named {
					o.deployed = append(o.deployed, ref.Value)
				}
				continue
			}
			drop[j], dropAny = true, true
			o.dropped = append(o.dropped, localAddrDrop{localAddrFromAdvanced, ref.Value, reason})
			// The value goes only to the admin-only Activity Log (noteRaw),
			// not to the process log: it is taken from stored route JSON,
			// which CodeQL (go/clear-text-logging) cannot tell apart from
			// a route's secrets (as tenant_name_history.go).
			log.Printf("caddy sync: advanced route id=%d: a transport.local_address was left out, %s (the value is in the Activity Log)", rr.ID, reason)
		}
		if dropAny {
			if !copied {
				out, copied = append([]any(nil), entries...), true
			}
			out[i] = caddy.WithoutLocalAddrs(route, drop)
		}
	}
	return out, outs
}

// noteRawEntries notes an Advanced route's local-address outcome from the
// entries that are deployed (deployed[i]; round 2): a value in an entry
// the tenant rules then refuse is not deployed either way, so it is not
// noted. With no entry deployed, nothing is noted and the route keeps its
// state, as a host answering 503 does (T-1085).
func (l *localAddrSync) noteRawEntries(rr *models.RawRoute, outs []localAddrOutcome, deployed []bool) {
	var o localAddrOutcome
	some := false
	for i := range outs {
		if i < len(deployed) && deployed[i] {
			some = true
			o.dropped = append(o.dropped, outs[i].dropped...)
			o.deployed = append(o.deployed, outs[i].deployed...)
		}
	}
	if some {
		l.noteRaw(rr, o)
	}
}

// checkAdminRawEntries is checkRawEntries for an administrator's route,
// whose entries are all deployed, noted.
func (l *localAddrSync) checkAdminRawEntries(rr *models.RawRoute, entries []any) []any {
	out, outs := l.checkRawEntries(rr, entries)
	if len(entries) == 0 {
		// #235 round-2 review: invalid JSON, [] or a scalar deploys
		// nothing, so the route has no local-address state now; clear any
		// earlier one rather than leave a stray "restored" note later.
		l.noteRaw(rr, localAddrOutcome{})
		return out
	}
	all := make([]bool, len(outs))
	for i := range all {
		all[i] = true
	}
	l.noteRawEntries(rr, outs, all)
	return out
}

// noteRaw is note for an Advanced route.
func (l *localAddrSync) noteRaw(rr *models.RawRoute, o localAddrOutcome) {
	if !l.notes || rr.ID == 0 {
		return
	}
	l.mu.Lock()
	first := !l.notedRaw[rr.ID]
	l.notedRaw[rr.ID] = true
	l.mu.Unlock()
	if first {
		l.s.noteRawLocalAddrState(rr, o)
	}
}

// forgetRaw records a disabled Advanced route: it has no local-address
// state.
func (l *localAddrSync) forgetRaw(rr *models.RawRoute) { l.noteRaw(rr, localAddrOutcome{}) }

// forget records a disabled proxy host: it has no local-address state.
func (l *localAddrSync) forget(p *models.ProxyHost) { l.note(p, localAddrOutcome{}) }

func (l *localAddrSync) note(p *models.ProxyHost, o localAddrOutcome) {
	if !l.notes || p.ID == 0 {
		return
	}
	l.mu.Lock()
	first := !l.noted[p.ID]
	l.noted[p.ID] = true
	l.mu.Unlock()
	if first {
		l.s.noteLocalAddrState(p, o)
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

// localAddrUnresolvedReason is why a name that did not resolve was left
// out: under tcp4/ or tcp6/ Caddy needs an address of that family.
func localAddrUnresolvedReason(n caddy.LocalAddrName) string {
	switch n.IPNet {
	case "ip4":
		return "the host name does not resolve to an IPv4 address"
	case "ip6":
		return "the host name does not resolve to an IPv6 address"
	}
	return "the host name does not resolve"
}

// localAddrShown is a local_address value for a log line or note, bounded.
func localAddrShown(v string) string {
	if len(v) > 120 {
		n := 120
		for n > 0 && !utf8.RuneStart(v[n]) {
			n--
		}
		v = v[:n] + "…"
	}
	return v
}

// noteLocalAddrState writes an Activity Log entry when a proxy host's
// local-address state changes: skipped when a setting (the field, or the
// Advanced config) is newly left out, restored only when a setting that was
// left out now resolves (an edit to an IP or an empty value, or disabling
// the host, just clears the state). Each entry names the setting it is
// about. State is kept in memory, so after a restart a host that is still
// affected is noted once more.
func (s *Server) noteLocalAddrState(p *models.ProxyHost, o localAddrOutcome) {
	if s == nil || s.DB == nil || p.ID == 0 {
		return
	}
	s.localAddrMu.Lock()
	defer s.localAddrMu.Unlock()
	if s.localAddrDropped == nil {
		s.localAddrDropped = map[int64]localAddrSource{}
	}
	prev := s.localAddrDropped[p.ID]
	now := o.droppedFrom()
	if now != 0 {
		s.localAddrDropped[p.ID] = now
	} else {
		delete(s.localAddrDropped, p.ID)
	}
	target := "proxy:" + strconv.FormatInt(p.ID, 10)
	log := func(action, detail string, ok bool) {
		sid := models.FleetResourceServerID(s.DB, models.FleetResourceProxy, p.ID)
		_ = models.LogActivity(s.DB, sid, "system", action, target, detail, ok)
	}
	for _, src := range []localAddrSource{localAddrFromField, localAddrFromAdvanced} {
		switch {
		case now&src != 0 && prev&src == 0:
			log("local_address_skipped", localAddrSkippedDetail(p, o.dropped, src), false)
		case now&src == 0 && prev&src != 0 && o.resolved&src != 0:
			if src == localAddrFromField {
				log("local_address_restored", fmt.Sprintf("proxy host %s: Upstream Local Address resolves again and is deployed", localAddrLabel(p)), true)
			} else {
				log("local_address_restored", fmt.Sprintf("proxy host %s: local_address %q from its Advanced config resolves again and is deployed", localAddrLabel(p), localAddrShown(o.advName)), true)
			}
		}
	}
}

// localAddrSkippedDetail is the skipped note for the values from src.
func localAddrSkippedDetail(p *models.ProxyHost, dropped []localAddrDrop, src localAddrSource) string {
	var mine []localAddrDrop
	for _, d := range dropped {
		if d.src == src {
			mine = append(mine, d)
		}
	}
	d := mine[0]
	if src == localAddrFromField {
		return fmt.Sprintf("proxy host %s: deployed without its Upstream Local Address, %s", localAddrLabel(p), d.reason)
	}
	more := ""
	if len(mine) > 1 {
		more = fmt.Sprintf(" (and %d more)", len(mine)-1)
	}
	return fmt.Sprintf("proxy host %s: deployed without local_address %q from its Advanced config%s, %s; its upstream connections use the default source address", localAddrLabel(p), localAddrShown(d.value), more, d.reason)
}

// noteRawLocalAddrState is noteLocalAddrState for an Advanced route
// (T-1081): skipped when a value is newly left out, restored when a value
// that was left out is deployed again (an edit that removes it, or
// disabling the route, just clears the state).
func (s *Server) noteRawLocalAddrState(rr *models.RawRoute, o localAddrOutcome) {
	if s == nil || s.DB == nil || rr.ID == 0 {
		return
	}
	s.localAddrMu.Lock()
	defer s.localAddrMu.Unlock()
	if s.localAddrRawDropped == nil {
		s.localAddrRawDropped = map[int64][]string{}
	}
	prev := s.localAddrRawDropped[rr.ID]
	if len(o.dropped) > 0 {
		vals := make([]string, len(o.dropped))
		for i, d := range o.dropped {
			vals[i] = d.value
		}
		s.localAddrRawDropped[rr.ID] = vals
	} else {
		delete(s.localAddrRawDropped, rr.ID)
	}
	target := "raw:" + strconv.FormatInt(rr.ID, 10)
	log := func(action, detail string, ok bool) {
		sid := models.FleetResourceServerID(s.DB, models.FleetResourceRawRoute, rr.ID)
		_ = models.LogActivity(s.DB, sid, "system", action, target, detail, ok)
	}
	switch {
	case len(o.dropped) > 0 && len(prev) == 0:
		d := o.dropped[0]
		more := ""
		if len(o.dropped) > 1 {
			more = fmt.Sprintf(" (and %d more)", len(o.dropped)-1)
		}
		log("local_address_skipped", fmt.Sprintf("%s: deployed without local_address %q%s, %s; its upstream connections use the default source address", rawLocalAddrLabel(rr), localAddrShown(d.value), more, d.reason), false)
	case len(o.dropped) == 0 && len(prev) > 0:
		for _, v := range prev {
			if slices.Contains(o.deployed, v) {
				log("local_address_restored", fmt.Sprintf("%s: local_address %q resolves again and is deployed", rawLocalAddrLabel(rr), localAddrShown(v)), true)
				break
			}
		}
	}
}

// rawLocalAddrLabel names an Advanced route in a note.
func rawLocalAddrLabel(rr *models.RawRoute) string {
	if strings.TrimSpace(rr.Label) == "" {
		return "advanced route #" + strconv.FormatInt(rr.ID, 10)
	}
	return "advanced route " + localAddrShown(rr.Label)
}

// forgetRawLocalAddr drops a deleted Advanced route's local-address state.
func (s *Server) forgetRawLocalAddr(id int64) {
	s.localAddrMu.Lock()
	delete(s.localAddrRawDropped, id)
	s.localAddrMu.Unlock()
}

// forgetLocalAddr drops a deleted proxy host's local-address state.
func (s *Server) forgetLocalAddr(id int64) {
	s.localAddrMu.Lock()
	delete(s.localAddrDropped, id)
	s.localAddrMu.Unlock()
}
