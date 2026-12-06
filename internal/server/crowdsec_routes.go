// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"reflect"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Per-route CrowdSec choices (issue #183).
//
// CrowdSec is turned on per Caddy server (Settings → Integrations) and then
// guards every route on it (protectRoutesWithCrowdSec). Each proxy host,
// redirection and Advanced route has two more choices:
//
//   - "Exclude this route from CrowdSec IP blocking" (crowdsec_skip) leaves that route without
//     the crowdsec handler. It undoes protection the administrator turned
//     on, so only an administrator sets it: the model's Create/Update never
//     write the column (models.Set*CrowdSecSkip do), the form handlers call
//     those only for an administrator (crowdSecSkipFromForm), and a value a
//     non-admin submits is ignored, keeping what is stored.
//   - "Inspect with AppSec" (appsec_enabled) puts the appsec handler after
//     the crowdsec handler and before everything else the route does. It
//     only adds a check, so every account may set it.
//
// Both default to off, so every existing route keeps the server's CrowdSec
// policy and nothing is sent to AppSec until someone ticks a box.
//
// The choices reach protectRoutesWithCrowdSec through the sync's or
// preview's guard, keyed on the route object built for the row (its map
// identity), never on anything in the route's JSON. A non-admin's Advanced
// route is JSON its owner wrote; if a marker in it could select a policy,
// the owner could write the marker.

// crowdSecRoutePolicy is one row's choices.
type crowdSecRoutePolicy struct {
	Skip   bool // leave the route out of CrowdSec IP blocking
	AppSec bool // inspect the route's requests with AppSec
}

func (p crowdSecRoutePolicy) isDefault() bool { return !p.Skip && !p.AppSec }

func proxyCrowdSecPolicy(p models.ProxyHost) crowdSecRoutePolicy {
	return crowdSecRoutePolicy{Skip: p.CrowdSecSkip, AppSec: p.AppSecEnabled}
}

func redirectCrowdSecPolicy(rd models.RedirectionHost) crowdSecRoutePolicy {
	return crowdSecRoutePolicy{Skip: rd.CrowdSecSkip, AppSec: rd.AppSecEnabled}
}

func rawCrowdSecPolicy(rr models.RawRoute) crowdSecRoutePolicy {
	return crowdSecRoutePolicy{Skip: rr.CrowdSecSkip, AppSec: rr.AppSecEnabled}
}

// crowdSecRouteEntry is a noted route and its row's choices. Holding the map
// keeps it alive for the guard's lifetime, so no other map can be given its
// address while the entry exists.
type crowdSecRouteEntry struct {
	route  map[string]any
	policy crowdSecRoutePolicy
}

// routeIdentity is the address of a route map.
func routeIdentity(m map[string]any) uintptr { return reflect.ValueOf(m).Pointer() }

// noteCrowdSecPolicy records that route was built for a row with policy p.
// Routes of rows with the default choices are not recorded: they are
// treated as every other route is. Non-map routes (an Advanced route's JSON
// may hold anything) are left alone.
func (g *tenantGuard) noteCrowdSecPolicy(route any, p crowdSecRoutePolicy) {
	if g == nil || g.guardShared == nil || p.isDefault() {
		return
	}
	m, ok := route.(map[string]any)
	if !ok || m == nil {
		return
	}
	g.csMu.Lock()
	defer g.csMu.Unlock()
	if g.cs == nil {
		g.cs = map[uintptr]crowdSecRouteEntry{}
	}
	g.cs[routeIdentity(m)] = crowdSecRouteEntry{route: m, policy: p}
}

// noteCrowdSecPolicyAll is noteCrowdSecPolicy for each of routes.
func (g *tenantGuard) noteCrowdSecPolicyAll(routes []any, p crowdSecRoutePolicy) {
	for _, r := range routes {
		g.noteCrowdSecPolicy(r, p)
	}
}

// crowdSecPolicyOf returns the choices noted for route, or the default.
func (g *tenantGuard) crowdSecPolicyOf(route map[string]any) crowdSecRoutePolicy {
	if g == nil || g.guardShared == nil || route == nil {
		return crowdSecRoutePolicy{}
	}
	g.csMu.Lock()
	defer g.csMu.Unlock()
	return g.cs[routeIdentity(route)].policy
}

// resetCrowdSecPolicies forgets the routes noted by an earlier run of a
// sync that reuses its guard (an isolation pass).
func (g *tenantGuard) resetCrowdSecPolicies() {
	if g == nil || g.guardShared == nil {
		return
	}
	g.csMu.Lock()
	g.cs = nil
	g.csMu.Unlock()
}

// crowdSecSkipFromForm is the "Exclude this route from CrowdSec IP blocking" value a save
// stores: the submitted checkbox for an administrator, and for anyone else
// the value already stored (false for a new row) whatever was submitted.
func crowdSecSkipFromForm(r *http.Request, cu *models.User, stored bool) bool {
	if !isAdminUser(cu) {
		return stored
	}
	return r.FormValue("crowdsec_skip") == "on"
}

// crowdSecRouteForms are the templates that show the per-route options.
var crowdSecRouteForms = map[string]bool{
	"proxy_host_form.html":       true,
	"redirection_host_form.html": true,
	"raw_route_form.html":        true,
}

// crowdSecRouteView is what the per-route options block of a route form
// needs to know beyond the row: who is looking, and what the current Caddy
// server has turned on.
type crowdSecRouteView struct {
	// CanSkip is whether the viewer may change "Exclude this route from CrowdSec IP blocking"
	// (administrators only).
	CanSkip bool
	// CrowdSecOn is whether CrowdSec is enabled for the current server.
	CrowdSecOn bool
	// AppSecOn is whether AppSec is set up for the current server.
	AppSecOn bool
}

// crowdSecRouteFormView builds the view for the request's current server.
func (s *Server) crowdSecRouteFormView(r *http.Request) crowdSecRouteView {
	crowd := loadCrowdSecConfig(s.DB)
	sid := s.currentServerID(r)
	return crowdSecRouteView{
		CanSkip:    isAdminUser(s.currentUser(r)),
		CrowdSecOn: crowd.enabledFor(sid),
		AppSecOn:   crowd.appSecFor(sid),
	}
}

// isCrowdSecRouteForm reports whether name is one of the route forms.
func isCrowdSecRouteForm(name string) bool { return crowdSecRouteForms[strings.TrimSpace(name)] }
