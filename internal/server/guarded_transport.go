// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Dial-time upstream guard (T-0976).
//
// The save-time guard (upstream_guard.go) checks a hostname's addresses once.
// When the target Caddy has the caddyui_guarded transport module
// (caddymodules/guardedtransport, built into applegater/caddyui-caddy),
// every reverse_proxy in a NON-admin-owned route is emitted on that transport
// at sync, so the connected peer address is checked on every dial. Admin
// routes keep the plain `http` transport. A Caddy without the module keeps
// today's behaviour (save-time check only) and the Caddy servers page says
// "stock Caddy: DNS rebinding not guarded".
//
// Two review notes (2026-11-27) shaped the rest of this file:
//   - The probe answer is cached, so a Caddy that loses the module (the host
//     goes back to stock Caddy) would be sent the guarded transport until the
//     cache expired, and Caddy rejects the whole config for it: every route on
//     that server would stop deploying. A /load refused naming the module
//     makes CaddyUI probe again; only when the probe says the module is gone
//     is "absent" pinned and the sync retried once on the plain transport
//     (guardedLoadError, syncCaddyOpts). The error text alone never decides:
//     Caddy copies route text into it (review round 2, F1).
//   - A non-admin route that is not deployed because its dials cannot be
//     checked is shown, on every page, to its owner and to administrators
//     until a sync deploys it (syncWarning), not only logged.

// guardedProbeTTL is how long a module probe result is trusted.
const guardedProbeTTL = 5 * time.Minute

type guardedProbe struct {
	present, known bool
	at             time.Time
}

// guardedPlan is armed for the duration of one sync. It is resolved — the
// module probed, the deny list built — only when the sync first meets a
// non-admin route, so a server with admin routes only is never probed.
type guardedPlan struct {
	s  *Server
	cl *caddy.Client
	// serverID is the CaddyUI server being synced (0: unknown). Its
	// "Use the guarded transport" setting is read once, at resolve (T-1011).
	serverID int64
	once     sync.Once
	active   bool
	// failClosed: the module probe got no answer and nothing is cached, so
	// non-admin routes are held back this sync (T-1021 item 1) instead of
	// going out on the plain transport.
	failClosed bool
	denyCIDRs  []string
	// emitted is set once a route has been put on the guarded transport, so
	// a /load refusal can be pinned on the module (guardedModuleMissingError).
	emitted atomic.Bool

	mu      sync.Mutex
	skipped []guardSkip // non-admin routes left out of this sync
}

// guardSkip is one non-admin route a sync did not deploy because its dials
// cannot be checked. Why is one of guardReverseProxy's fixed reasons; What
// names the owner's own resource ("proxy host a.example.com").
type guardSkip struct {
	OwnerID int64  `json:"owner_id"`
	What    string `json:"what"`
	Why     string `json:"why"`
}

func (p *guardedPlan) skip(owner sql.NullInt64, what, why string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	k := guardSkip{OwnerID: owner.Int64, What: what, Why: why}
	// One resource can be built more than once per sync (its HTTPS route
	// and its plain :80 copy); list it once.
	if !slices.Contains(p.skipped, k) {
		p.skipped = append(p.skipped, k)
	}
}

func (p *guardedPlan) skips() []guardSkip {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.skipped)
}

func (p *guardedPlan) resolve() {
	p.once.Do(func() {
		// T-1011: an administrator turned the guarded transport off for
		// this server (to go back to a stock Caddy image): nothing is put
		// on it, whatever the module probe says.
		if p.s != nil && p.s.guardedTransportDisabled(p.serverID) {
			return
		}
		present, known := guardedTransportAvailable(p.cl)
		if !known {
			// T-1021 item 1: fail closed. Without an answer the plain
			// transport could be a downgrade on a Caddy that has the module.
			log.Printf("caddy sync: %s: could not ask whether Caddy has the caddyui_guarded transport module and no earlier answer is cached: non-admin routes are held back this sync", p.cl.EndpointKey())
			p.failClosed = true
			return
		}
		if !present {
			log.Printf("caddy sync: %s has no caddyui_guarded transport module: non-admin upstreams are checked at save time only (DNS rebinding not guarded)", p.cl.EndpointKey())
			return
		}
		p.active = true
		p.denyCIDRs = p.s.guardedDenyCIDRs()
	})
}

var (
	guardedProbeMu    sync.Mutex
	guardedProbeCache = map[string]guardedProbe{} // by (*caddy.Client).EndpointKey
	// guardedProbeOdd counts, by endpoint key, probes that Caddy answered
	// with an error CaddyUI does not recognise, since the last recognised
	// answer (T-1033).
	guardedProbeOdd = map[string]int{}
)

// guardedProbeOddLimit: after this many probes that a reachable Caddy
// answered with an unrecognised error, without a recognised answer in
// between, the module is treated as absent
// — save-time check only, and the Caddy servers page says "stock Caddy" —
// which is no weaker than a stock Caddy. Without it such a Caddy (another
// version's wording, no Caddyfile adapter) would hold non-admin routes back
// for ever (T-1033 item 2). An unreachable Caddy never counts, and does not
// reset the count either: only a recognised answer does (T-1042).
const guardedProbeOddLimit = 3

// guardedTransportProbe is the module probe; a variable so tests can stub it.
// answered: Caddy's admin API was reached and answered (see
// caddy.ProbeGuardedTransportModule).
var guardedTransportProbe = func(cl *caddy.Client) (present, known, answered bool) {
	return cl.ProbeGuardedTransportModule()
}

// guardedTransportAvailable reports whether the Caddy behind cl has the
// guarded transport module, probing at most once per guardedProbeTTL. When
// Caddy cannot be asked, the last known answer is used, else known=false,
// which the sync treats as "hold non-admin routes back" (T-1021). A Caddy
// that answers guardedProbeOddLimit probes with an unrecognised error,
// without a recognised answer in between, is taken as not having the module
// (T-1033). Unrecognised answers never override a remembered answer.
func guardedTransportAvailable(cl *caddy.Client) (present, known bool) {
	if cl == nil {
		return false, false
	}
	// T-1042: by endpoint, not AdminURL: every unix socket client has
	// AdminURL http://unix, so one stock Caddy's answer would decide for a
	// Caddy with the module on another socket.
	key := cl.EndpointKey()
	guardedProbeMu.Lock()
	c, ok := guardedProbeCache[key]
	guardedProbeMu.Unlock()
	if ok && c.known && time.Since(c.at) < guardedProbeTTL {
		return c.present, true
	}
	present, known, answered := guardedTransportProbe(cl)
	guardedProbeMu.Lock()
	defer guardedProbeMu.Unlock()
	if known {
		delete(guardedProbeOdd, key)
		guardedProbeCache[key] = guardedProbe{present: present, known: true, at: time.Now()}
		return present, true
	}
	if ok && c.known {
		return c.present, true // keep the last answer through a blip
	}
	if answered {
		guardedProbeOdd[key]++
		if n := guardedProbeOdd[key]; n >= guardedProbeOddLimit {
			log.Printf("caddy sync: %s answered the caddyui_guarded module probe %d times with an error CaddyUI does not recognise, without a recognised answer in between: treating it as a stock Caddy (non-admin upstreams checked at save time only)", key, n)
			guardedProbeCache[key] = guardedProbe{present: false, known: true, at: time.Now()}
			return false, true
		}
	}
	return false, false
}

// guardedTransportCached is the last known probe answer for the admin
// endpoint named by key (caddy.EndpointKey of a stored admin URL, or
// (*caddy.Client).EndpointKey), without probing (for page rendering).
func guardedTransportCached(key string) (present, known bool) {
	guardedProbeMu.Lock()
	defer guardedProbeMu.Unlock()
	c, ok := guardedProbeCache[key]
	return c.present, ok && c.known
}

// beginGuardedSync arms sanitizeTenantRoute, for the sync of the server whose
// client is cl, to put non-admin routes on the guarded transport when that
// Caddy has the module. The returned func disarms it.
// The plan is kept as lastGuardPlan afterwards, so syncCaddyOpts can record
// what the sync skipped once it knows the sync succeeded.
func (s *Server) beginGuardedSync(cl *caddy.Client) func() {
	return s.beginGuardedSyncFor(0, cl)
}

// beginGuardedSyncFor is beginGuardedSync for CaddyUI server serverID, whose
// "Use the guarded transport" setting it honours (T-1011).
func (s *Server) beginGuardedSyncFor(serverID int64, cl *caddy.Client) func() {
	if cl == nil {
		return func() {}
	}
	plan := &guardedPlan{s: s, cl: cl, serverID: serverID}
	s.guardPlan.Store(plan)
	return func() {
		s.guardPlan.Store(nil)
		s.lastGuardPlan.Store(plan)
	}
}

// guardedModuleMissingError is a sync whose /load Caddy refused because it
// does not know the caddyui_guarded transport, after this sync emitted it:
// the module was there when the cached probe ran and is gone now.
//
// It carries the admin endpoint's key (unix://<socket> or the admin URL),
// never the *caddy.Client: the client holds the admin API credentials, and
// an error value is logged and shown in many places, so it must not carry
// anything secret even where Error() would not print it (CodeQL
// go/clear-text-logging).
type guardedModuleMissingError struct {
	endpoint string
	err      error
}

func (e *guardedModuleMissingError) Error() string { return e.err.Error() }
func (e *guardedModuleMissingError) Unwrap() error { return e.err }

// guardedLoadError classifies a /load error of the running sync (or save
// preview): a guardedModuleMissingError when this load put routes on the
// guarded transport and CaddyUI's own probe, asked again now, says that
// Caddy has no such module; else wrapped unchanged.
//
// T-0976 review round 2 (F1): Caddy copies route text into its /load error
// (a path_regexp, a JSON handler name), so the error text cannot decide
// this — a non-admin could write "unknown module caddyui_guarded" into a
// route, have the load refused and so make the sync pin "absent" and put
// every non-admin route on the server on the plain transport. The text is
// only a pre-filter (the exact module id); the fresh probe, whose request
// carries no route text, decides. When it says the module is present, or
// Caddy cannot be asked, the original error stands: no pin, no retry.
func (s *Server) guardedLoadError(cl *caddy.Client, loadErr, wrapped error) error {
	plan := s.guardPlan.Load()
	if plan == nil || cl == nil || loadErr == nil || !plan.emitted.Load() || !caddy.IsGuardedTransportMissingError(loadErr.Error()) {
		return wrapped
	}
	present, known, _ := guardedTransportProbe(cl) // fresh: never the cache
	if !known || present {
		log.Printf("caddy sync: %s refused a load that names the caddyui_guarded module, but the module probe says present=%v known=%v: not falling back to the plain transport", cl.EndpointKey(), present, known)
		// T-1011 (T-1009 round-3 note 1): tell the operator the way out
		// instead of failing silently until a probe gets through.
		return fmt.Errorf("%w. %s", wrapped, guardedRefusedHint)
	}
	guardedProbeMu.Lock()
	guardedProbeCache[cl.EndpointKey()] = guardedProbe{present: false, known: true, at: time.Now()} // T-1042: by endpoint
	guardedProbeMu.Unlock()
	return &guardedModuleMissingError{endpoint: cl.EndpointKey(), err: wrapped}
}

// guardedModuleRejected reports a guardedModuleMissingError: CaddyUI's probe
// confirmed the module is gone (guardedLoadError already pinned "absent"),
// so the sync is retried once on the plain transport — the fallback:
// save-time check only, and the Caddy servers page says so.
// op names what is retried: "sync" or "save preview" (T-1021 item 5).
func (s *Server) guardedModuleRejected(serverID int64, endpoint, op string) {
	detail := "this Caddy no longer has the caddyui_guarded transport module (confirmed by CaddyUI's module probe): retrying the " + op + " once with the plain http transport; non-admin upstreams are checked at save time only on this server until the module is back"
	log.Printf("caddy sync: server %d (%s): %s", serverID, endpoint, detail)
	if s != nil && s.DB != nil {
		_ = models.LogActivity(s.DB, serverID, "system", "sync_guarded_module_missing", "", detail, false)
	}
}

// guardedDenyCIDRs is the deny_cidrs CaddyUI passes to the guarded
// transport: the addresses of every Caddy admin endpoint it knows about (the
// save-time guard refuses those hosts by name). Loopback, unspecified,
// link-local and the metadata addresses are built into the module.
func (s *Server) guardedDenyCIDRs() []string {
	// T-1004: the admin deny set already holds every address each admin
	// endpoint name has resolved to (stored across restarts, bounded
	// lookups), so no lookup is made here. The module denies an address on
	// every port; a public admin address (denied on its admin port only at
	// save time) is denied on every port at dial time, as before.
	d := s.adminHostSet()
	set := map[string]bool{}
	add := func(h string) {
		if a, err := netip.ParseAddr(h); err == nil {
			set[a.Unmap().WithZone("").String()] = true
		}
	}
	for h := range d.ips {
		add(h)
	}
	for h := range d.ipPorts {
		add(h)
	}
	out := make([]string, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// applyGuardedTransport puts a non-admin route on the guarded transport when
// the running sync has armed it. ok is false when the route must not be
// deployed (it uses a setting whose dials the module cannot check).
// The skipped route is recorded on the plan for the sync warning.
func (s *Server) applyGuardedTransport(owner sql.NullInt64, what string, route any) (any, bool) {
	plan := s.guardPlan.Load()
	if plan == nil {
		return route, true
	}
	plan.resolve()
	if plan.failClosed {
		log.Printf("caddy sync: %s: route held back for a non-admin owner: module probe unanswered", what)
		plan.skip(owner, what, caddy.GuardSkipProbeUnknown)
		return nil, false
	}
	if !plan.active {
		return route, true
	}
	opts := caddy.GuardOptions{DenyCIDRs: plan.denyCIDRs}
	if owner.Valid {
		opts.OwnerKey = "user:" + strconv.FormatInt(owner.Int64, 10)
		opts.MaxInflight = tenantMaxInflight()
	}
	if why := caddy.ApplyGuardedTransportOpts(route, opts); why != "" {
		log.Printf("caddy sync: %s: route skipped for a non-admin owner: %s", what, why)
		plan.skip(owner, what, why)
		return nil, false
	}
	plan.emitted.Store(true)
	return route, true
}

// --- sync warning: non-admin routes the last sync left out ---------------

const syncWarningKeyPrefix = "sync_warning_server_"

// syncWarning is the per-server record behind the layout's "not deployed"
// notice. It is written by every successful sync: set when the sync left
// routes out, deleted when it deployed them all.
type syncWarning struct {
	ServerID   int64       `json:"server_id"`
	ServerName string      `json:"server_name"`
	Skipped    []guardSkip `json:"skipped"`
	At         time.Time   `json:"at"`
}

func syncWarningKey(serverID int64) string {
	return syncWarningKeyPrefix + strconv.FormatInt(serverID, 10)
}

// recordSyncWarning stores (or clears) what the sync of serverID that just
// succeeded left out.
func (s *Server) recordSyncWarning(serverID int64, skipped []guardSkip) {
	if s == nil || s.DB == nil {
		return
	}
	if len(skipped) == 0 {
		_ = models.DeleteSetting(s.DB, syncWarningKey(serverID))
		return
	}
	name := ""
	if srv, err := models.GetCaddyServer(s.DB, serverID); err == nil && srv != nil {
		name = srv.Name
	}
	raw, err := json.Marshal(syncWarning{ServerID: serverID, ServerName: name, Skipped: skipped, At: time.Now().UTC()})
	if err != nil {
		return
	}
	if err := models.SetSetting(s.DB, syncWarningKey(serverID), string(raw)); err != nil {
		log.Printf("record sync warning for server %d: %v", serverID, err)
	}
}

func (s *Server) syncWarningFor(serverID int64) *syncWarning {
	raw, err := models.GetSetting(s.DB, syncWarningKey(serverID))
	if err != nil || strings.TrimSpace(raw) == "" {
		return nil
	}
	var w syncWarning
	if json.Unmarshal([]byte(raw), &w) != nil {
		return nil
	}
	return &w
}

// activeSyncWarnings lists, for the layout banner, the routes the last sync
// of each managed server left out. An administrator sees every one; anyone
// else sees only routes they own, so no account learns another's hostnames.
// The reasons are CaddyUI's own fixed sentences, never Caddy's or the
// route's text.
func (s *Server) activeSyncWarnings(servers []models.CaddyServer, viewer *models.User) []syncWarning {
	if s == nil || s.DB == nil || viewer == nil {
		return nil
	}
	admin := isAdminUser(viewer)
	var out []syncWarning
	for _, sr := range servers {
		if sr.Type != models.CaddyServerTypeManaged {
			continue
		}
		w := s.syncWarningFor(sr.ID)
		if w == nil {
			continue
		}
		if w.ServerName == "" {
			w.ServerName = sr.Name
		}
		// T-0976 review round 2 (F4): only CaddyUI's own fixed sentences
		// are shown, also for a record an earlier build stored.
		for i := range w.Skipped {
			if !slices.Contains(caddy.GuardSkipReasons, w.Skipped[i].Why) {
				w.Skipped[i].Why = caddy.GuardSkipGeneric
			}
		}
		if !admin {
			mine := w.Skipped[:0:0]
			for _, k := range w.Skipped {
				if k.OwnerID == viewer.ID {
					mine = append(mine, k)
				}
			}
			w.Skipped = mine
		}
		if len(w.Skipped) > 0 {
			out = append(out, *w)
		}
	}
	return out
}

// rebindingNotes is, per managed server whose Caddy is known to lack the
// guarded transport module, the note the Caddy servers page shows.
func rebindingNotes(servers []models.CaddyServer) map[int64]string {
	out := map[int64]string{}
	for _, sr := range servers {
		if sr.Type != models.CaddyServerTypeManaged {
			continue
		}
		if present, known := guardedTransportCached(caddy.EndpointKey(sr.AdminURL)); known && !present { // T-1042
			out[sr.ID] = "stock Caddy: DNS rebinding not guarded"
		}
	}
	return out
}

// DefaultTenantMaxInflight is how many requests one non-admin account may
// have in flight at once across all its guarded routes on one Caddy
// (T-1143). With the per-request bounds of T-1124 (1 MiB header, 1 MiB
// buffers, 256 KiB HTTP/2 window, about 2.3 MiB each) this caps one account
// near 300 MiB in the worst case, far less in practice; a browser opens about
// six connections per host, so 128 leaves real sites plenty. CADDYUI_TENANT_MAX_INFLIGHT overrides
// it; 0 turns the limit off.
const DefaultTenantMaxInflight = 128

func tenantMaxInflight() int {
	v := strings.TrimSpace(os.Getenv("CADDYUI_TENANT_MAX_INFLIGHT"))
	if v == "" {
		return DefaultTenantMaxInflight
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return DefaultTenantMaxInflight
	}
	return n
}
