package server

import (
	"database/sql"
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
// T-1046: the same holds for every local_address in a proxy host's built
// route, not only the field's: one that its Advanced config merges into the
// host's reverse_proxy, or sets on a reverse_proxy nested in a
// handle_response or an intercept. Every route is built first; then every
// local_address in them is collected and their names looked up together
// (checkRoutes). A value Caddy would refuse whatever DNS says (not a shape
// it accepts, or under a transport other than http) is left out too.
//
// The lookups of one build run in parallel under one deadline
// (localAddrBudget), so unresolvable names cannot stall the sync (which
// holds syncMu) by more than that; the sync's second build (:80) serves a
// subset of the same hosts and reuses these answers. Administrators' names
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
	// perOwner counts a non-admin owner's names across this sync's builds
	// (the HTTPS listener, then :80), field and Advanced config alike.
	perOwner map[int64]int
}

// localAddrName is one name to look up and the proxy host owner it is for.
type localAddrName struct {
	name  caddy.LocalAddrName
	owner sql.NullInt64
}

func (s *Server) newLocalAddrSync(notes bool) *localAddrSync {
	return &localAddrSync{s: s, notes: notes, memo: map[caddy.LocalAddrName]error{}, noted: map[int64]bool{}, perOwner: map[int64]int{}}
}

// localAddrs is the guard's localAddrSync, made on first use.
func (g *tenantGuard) localAddrs() *localAddrSync {
	g.laOnce.Do(func() { g.la = g.s.newLocalAddrSync(g.notes) })
	return g.la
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
	for _, c := range cands {
		host := c.name
		if host.Host == "" || queued[host] {
			continue
		}
		if _, done := l.memo[host]; done {
			continue
		}
		if !c.owner.Valid || !tenantOwner[c.owner.Int64] {
			admin = append(admin, host)
			queued[host] = true
			continue
		}
		o := c.owner.Int64
		if l.perOwner[o] >= localAddrOwnerNames {
			l.memo[host] = errLocalAddrOwnerCap
			continue
		}
		l.perOwner[o]++
		if _, seen := perOwner[o]; !seen {
			owners = append(owners, o)
		}
		perOwner[o] = append(perOwner[o], host)
		queued[host] = true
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
// is the non-admin owner names[i] is looked up for (T-1087). No owner has
// more than its share of the workers (localAddrWorkers over the number of
// owners in the queue, at least one) looking up its names at once: a
// worker takes the first name, in queue order, whose owner is under its
// share, so one owner's names that never answer hold its share and no
// more. A name with owner 0 (an administrator's) has no share.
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
	// next takes the next name a worker may look up, or -1: none is left,
	// or every one left is an owner's at its share (the worker then stops;
	// the owner's own workers go on with its names).
	next := func() int {
		mu.Lock()
		defer mu.Unlock()
		if stopped {
			return -1
		}
		for first < len(names) && taken[first] {
			first++
		}
		for i := first; i < len(names); i++ {
			if taken[i] {
				continue
			}
			o := ownerOf(i)
			if o != 0 && busy[o] >= share {
				continue
			}
			taken[i] = true
			if o != 0 {
				busy[o]++
			}
			return i
		}
		return -1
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

// lookupErr is host's lookup result in this sync, looked up now if it was
// not prefetched.
func (l *localAddrSync) lookupErr(host caddy.LocalAddrName) error {
	l.mu.Lock()
	err, seen := l.memo[host]
	l.mu.Unlock()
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
func (l *localAddrSync) checkRoutes(built []tenantBuiltRoute, rs []localAddrRoute) {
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

// judge decides, for each local_address in p's route, whether Caddy would
// refuse it (drop[i]), and returns p's outcome.
func (l *localAddrSync) judge(p *models.ProxyHost, refs []caddy.LocalAddrRef, advMain bool) (drop []bool, o localAddrOutcome) {
	drop = make([]bool, len(refs))
	for i, ref := range refs {
		src := localAddrFromAdvanced
		if ref.Main && !advMain {
			src = localAddrFromField
		}
		reason := ""
		var lookupErr error
		var host caddy.LocalAddrName
		named := false
		switch {
		case !ref.HTTP:
			reason = "its reverse_proxy transport is not http, and only the http transport has a local_address"
		case ref.NotString || (ref.Value != "" && !caddy.LocalAddrOK(ref.Value)):
			reason = "it is not an address Caddy accepts"
		default:
			if host, named = caddy.LocalAddrLookupName(ref.Value); named {
				if lookupErr = l.lookupErr(host); lookupErr != nil {
					reason = localAddrUnresolvedReason(host)
				}
			}
		}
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

// forgetLocalAddr drops a deleted proxy host's local-address state.
func (s *Server) forgetLocalAddr(id int64) {
	s.localAddrMu.Lock()
	delete(s.localAddrDropped, id)
	s.localAddrMu.Unlock()
}
