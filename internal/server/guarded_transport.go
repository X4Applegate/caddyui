// SPDX-License-Identifier: Apache-2.0

package server

import (
	"log"
	"net/netip"
	"slices"
	"sync"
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
	s         *Server
	cl        *caddy.Client
	once      sync.Once
	active    bool
	denyCIDRs []string
}

func (p *guardedPlan) resolve() {
	p.once.Do(func() {
		present, known := guardedTransportAvailable(p.cl)
		if !present {
			if known {
				log.Printf("caddy sync: %s has no caddyui_guarded transport module: non-admin upstreams are checked at save time only (DNS rebinding not guarded)", p.cl.AdminURL)
			}
			return
		}
		p.active = true
		p.denyCIDRs = p.s.guardedDenyCIDRs()
	})
}

var (
	guardedProbeMu    sync.Mutex
	guardedProbeCache = map[string]guardedProbe{} // by admin URL
)

// guardedTransportProbe is the module probe; a variable so tests can stub it.
var guardedTransportProbe = func(cl *caddy.Client) (present, known bool) {
	return cl.HasGuardedTransportModule()
}

// guardedTransportAvailable reports whether the Caddy behind cl has the
// guarded transport module, probing at most once per guardedProbeTTL. When
// Caddy cannot be asked, the last known answer is used, else "absent" (which
// is today's behaviour, not a weaker one).
func guardedTransportAvailable(cl *caddy.Client) (present, known bool) {
	if cl == nil {
		return false, false
	}
	key := cl.AdminURL
	guardedProbeMu.Lock()
	c, ok := guardedProbeCache[key]
	guardedProbeMu.Unlock()
	if ok && c.known && time.Since(c.at) < guardedProbeTTL {
		return c.present, true
	}
	present, known = guardedTransportProbe(cl)
	guardedProbeMu.Lock()
	defer guardedProbeMu.Unlock()
	if known {
		guardedProbeCache[key] = guardedProbe{present: present, known: true, at: time.Now()}
		return present, true
	}
	if ok && c.known {
		return c.present, true // keep the last answer through a blip
	}
	return false, false
}

// guardedTransportCached is the last known probe answer for adminURL, without
// probing (for page rendering).
func guardedTransportCached(adminURL string) (present, known bool) {
	guardedProbeMu.Lock()
	defer guardedProbeMu.Unlock()
	c, ok := guardedProbeCache[adminURL]
	return c.present, ok && c.known
}

// beginGuardedSync arms sanitizeTenantRoute, for the sync of the server whose
// client is cl, to put non-admin routes on the guarded transport when that
// Caddy has the module. The returned func disarms it.
func (s *Server) beginGuardedSync(cl *caddy.Client) func() {
	if cl == nil {
		return func() {}
	}
	s.guardPlan.Store(&guardedPlan{s: s, cl: cl})
	return func() { s.guardPlan.Store(nil) }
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
func (s *Server) applyGuardedTransport(what string, route any) (any, bool) {
	plan := s.guardPlan.Load()
	if plan == nil {
		return route, true
	}
	plan.resolve()
	if !plan.active {
		return route, true
	}
	if why := caddy.ApplyGuardedTransport(route, plan.denyCIDRs); why != "" {
		log.Printf("caddy sync: %s: route skipped for a non-admin owner: %s", what, why)
		return nil, false
	}
	return route, true
}

// rebindingNotes is, per managed server whose Caddy is known to lack the
// guarded transport module, the note the Caddy servers page shows.
func rebindingNotes(servers []models.CaddyServer) map[int64]string {
	out := map[int64]string{}
	for _, sr := range servers {
		if sr.Type != models.CaddyServerTypeManaged {
			continue
		}
		if present, known := guardedTransportCached(sr.AdminURL); known && !present {
			out[sr.ID] = "stock Caddy: DNS rebinding not guarded"
		}
	}
	return out
}
