// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Per-route CrowdSec choices (issue #183).
//
// CrowdSec is turned on per Caddy server (Settings → Integrations) and then
// guards every route on it (protectRoutesWithCrowdSec). Each proxy host,
// redirection and Advanced route has two more choices:
//
//   - "Exclude this route from CrowdSec IP blocking" (crowdsec_skip)
//     leaves that route without the crowdsec handler. It undoes protection
//     the administrator turned on, so only an administrator sets it: the
//     model's Create/Update never write the column (models.Set*CrowdSecSkip
//     do), and a value a non-admin submits is ignored (crowdSecSkipOnSave).
//     The exclusion covers the requests the route answered when the
//     administrator granted it, so a non-admin save that changes which
//     requests those are (domains, path matcher, routes, listen address)
//     removes it (round 2 review).
//   - "Enable AppSec inspection" (appsec_enabled) puts the appsec handler
//     after the crowdsec handler and before everything else the route does.
//     It only adds a check, so every account may set it.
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
	// tenantJSON marks an entry of a non-admin's Advanced route: JSON its
	// owner wrote, so its host matcher is not CaddyUI's record of the hosts
	// the row may answer for (T-1169).
	tenantJSON bool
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
	e := g.cs[routeIdentity(m)]
	e.route, e.policy = m, p
	g.cs[routeIdentity(m)] = e
}

// noteTenantJSONRoutes records that routes are entries of a non-admin's
// Advanced route (T-1169). The server's CrowdSec excluded hosts are matched
// against a route's host matcher, which for these entries is whatever the
// owner wrote: naming an excluded host (where the host-claim rules do not
// stop it) would take the whole entry out of IP blocking. Such an entry is
// therefore never excluded by host; an administrator who wants it out can
// still set the row's own exclusion (crowdsec_skip), which is noted apart.
func (g *tenantGuard) noteTenantJSONRoutes(routes []any) {
	if g == nil || g.guardShared == nil {
		return
	}
	g.csMu.Lock()
	defer g.csMu.Unlock()
	for _, r := range routes {
		m, ok := r.(map[string]any)
		if !ok || m == nil {
			continue
		}
		if g.cs == nil {
			g.cs = map[uintptr]crowdSecRouteEntry{}
		}
		e := g.cs[routeIdentity(m)]
		e.route, e.tenantJSON = m, true
		g.cs[routeIdentity(m)] = e
	}
}

// crowdSecHostsTrusted reports whether route's host matcher may be matched
// against the server's excluded hosts: false for a non-admin's Advanced
// route entry (noteTenantJSONRoutes).
func (g *tenantGuard) crowdSecHostsTrusted(route map[string]any) bool {
	if g == nil || g.guardShared == nil || route == nil {
		return true
	}
	g.csMu.Lock()
	defer g.csMu.Unlock()
	return !g.cs[routeIdentity(route)].tenantJSON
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

// crowdSecSkipOnSave is the "Exclude this route from CrowdSec IP blocking"
// value a save stores, and whether the save removed an exclusion.
//
//   - An administrator: the submitted value (submitted != nil, a form), or
//     the stored one (the API, which does not set it).
//   - Anyone else: the stored value (false for a new row), whatever was
//     submitted, except that a save which changes which requests the route
//     answers (scopeChanged) removes the exclusion: an administrator
//     granted it for the route as it was.
//
// A non-admin's result is therefore always the stored value or false.
func crowdSecSkipOnSave(cu *models.User, submitted *bool, stored, scopeChanged bool) (skip, dropped bool) {
	if isAdminUser(cu) {
		if submitted != nil {
			return *submitted, false
		}
		return stored, false
	}
	if stored && scopeChanged {
		return false, true
	}
	return stored, false
}

// crowdSecSkipSetter writes crowdsec_skip on one row
// (models.Set*CrowdSecSkip).
type crowdSecSkipSetter func(db *sql.DB, id int64, skip bool) error

// clearCrowdSecSkipFirst and setCrowdSecSkipAfter order the crowdsec_skip
// write around the save of a row's other columns (round 3): an exclusion
// that goes away is cleared before the save, one that is set (only an
// administrator's choice) after it. A failure between the two writes, or a
// sync that runs between them, then finds the route protected, never a
// route whose new domains or routes are still excluded.
func clearCrowdSecSkipFirst(db *sql.DB, set crowdSecSkipSetter, id int64, stored, skip bool) error {
	if stored && !skip {
		return set(db, id, false)
	}
	return nil
}

// setCrowdSecSkipAfter: see clearCrowdSecSkipFirst.
func setCrowdSecSkipAfter(db *sql.DB, set crowdSecSkipSetter, id int64, stored, skip bool) error {
	if !stored && skip {
		return set(db, id, true)
	}
	return nil
}

// crowdSecSkipFromForm is crowdSecSkipOnSave for a form save.
func crowdSecSkipFromForm(r *http.Request, cu *models.User, stored, scopeChanged bool) (skip, dropped bool) {
	submitted := r.FormValue("crowdsec_skip") == "on"
	return crowdSecSkipOnSave(cu, &submitted, stored, scopeChanged)
}

// sortedHosts is a domain list as a set: normalized, sorted, no repeats.
func sortedHosts(domains []string) string {
	set := map[string]bool{}
	for _, h := range models.NormalizeHostnames(domains) {
		set[h] = true
	}
	out := make([]string, 0, len(set))
	for h := range set {
		out = append(out, h)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// proxyCrowdSecScopeChanged reports whether a proxy host's new version
// answers other requests than the old one: its domains or path matcher.
func proxyCrowdSecScopeChanged(old, cur *models.ProxyHost) bool {
	if old == nil || cur == nil {
		return true
	}
	path := func(p *models.ProxyHost) string {
		m := strings.TrimSpace(p.PathMatcher)
		if m == "" {
			return ""
		}
		t := strings.TrimSpace(p.PathMatcherType)
		if t == "prefix" {
			t = ""
		}
		return t + "\x00" + m
	}
	return sortedHosts(old.DomainList()) != sortedHosts(cur.DomainList()) || path(old) != path(cur)
}

// redirectCrowdSecScopeChanged is proxyCrowdSecScopeChanged for a
// redirection: its domains.
func redirectCrowdSecScopeChanged(old, cur *models.RedirectionHost) bool {
	if old == nil || cur == nil {
		return true
	}
	return sortedHosts(old.DomainList()) != sortedHosts(cur.DomainList())
}

// rawCrowdSecScopeChanged is proxyCrowdSecScopeChanged for an Advanced
// route: its routes (JSON, or Caddyfile text when the save sent text), or
// its listen addresses.
func rawCrowdSecScopeChanged(old, cur *models.RawRoute) bool {
	if old == nil || cur == nil {
		return true
	}
	if !jsonEqual(old.JSONData, cur.JSONData) {
		return true
	}
	if src := strings.TrimSpace(cur.CaddyfileSrc); src != "" && src != strings.TrimSpace(old.CaddyfileSrc) {
		return true
	}
	listen := func(rr *models.RawRoute) string {
		addrs := append([]string(nil), rr.ListenAddrs()...)
		sort.Strings(addrs)
		return strings.Join(addrs, ",")
	}
	return listen(old) != listen(cur)
}

// Notices a save or clone shows on the page it lands on, by code
// (?crowdsec_notice=), so the text is always ours.
const (
	crowdSecNoticeRemoved   = "exclusion_removed"
	crowdSecNoticeNotCopied = "exclusion_not_copied"
)

var crowdSecNoticeKeys = map[string]string{
	crowdSecNoticeRemoved:   "notice.crowdsec.exclusion_removed",
	crowdSecNoticeNotCopied: "notice.crowdsec.exclusion_not_copied",
}

// withCrowdSecNotice adds a notice code to a redirect target.
func withCrowdSecNotice(target, code string) string {
	if code == "" {
		return target
	}
	sep := "?"
	if strings.Contains(target, "?") {
		sep = "&"
	}
	return target + sep + "crowdsec_notice=" + url.QueryEscape(code)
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
	crowd := s.crowdSecConfigForSync() // AppSec off when its URL is refused
	sid := s.currentServerID(r)
	return crowdSecRouteView{
		CanSkip:    isAdminUser(s.currentUser(r)),
		CrowdSecOn: crowd.enabledFor(sid),
		AppSecOn:   crowd.appSecFor(sid),
	}
}

// isCrowdSecRouteForm reports whether name is one of the route forms.
func isCrowdSecRouteForm(name string) bool { return crowdSecRouteForms[strings.TrimSpace(name)] }

// hostSet is a set of normalized host names.
type hostSet map[string]bool

// covers reports whether host d shares requests with one of the names, so
// that a redirect matching d could answer for a route on one of them: the
// same name; a wildcard (*.example.com) whose one label covers d; or, when d
// is itself a wildcard, any name or wildcard under it (x.a.example.com or
// *.x.a.example.com under *.a.example.com). The last is deliberately wider
// than Caddy's one-label match: it only keeps more redirects protected.
//
// Round 3: an excluded wildcard with more labels than every wildcard of the
// protected :80 redirect sorts ahead of that redirect (sortRoutesBySpecificity
// ranks a route by its least specific name), so without the last case a
// protected x.a.example.com got its redirect from the excluded
// *.a.example.com route, without crowdsec.
func (hs hostSet) covers(d string) bool {
	d = models.NormalizeHostname(d)
	if d == "" {
		return false
	}
	if hs[d] {
		return true
	}
	// Round 3: a * anywhere but a leading "*." label (x.*.example.com, a
	// bare *) is not worked out here; either side having one counts as
	// covering, so the redirect stays protected.
	if irregularWildcard(d) {
		return true
	}
	for h := range hs {
		if irregularWildcard(h) {
			return true
		}
	}
	if strings.HasPrefix(d, "*.") {
		under := d[1:] // ".a.example.com"
		for h := range hs {
			if strings.HasSuffix(h, under) {
				return true
			}
		}
		return false
	}
	if i := strings.IndexByte(d, '.'); i > 0 {
		return hs["*"+d[i:]]
	}
	return false
}

// irregularWildcard reports whether host has a * other than one leading
// "*." label.
func irregularWildcard(host string) bool {
	return strings.Contains(strings.TrimPrefix(host, "*."), "*")
}

// crowdSecProtectedHosts is every host name an enabled row CrowdSec protects
// (not excluded) answers for, on any port.
func crowdSecProtectedHosts(proxies []models.ProxyHost, redirs []models.RedirectionHost, raws []models.RawRoute) hostSet {
	hs := hostSet{}
	add := func(domains []string) {
		for _, d := range models.NormalizeHostnames(domains) {
			hs[d] = true
		}
	}
	for _, p := range proxies {
		if p.Enabled && !p.CrowdSecSkip {
			add(p.DomainList())
		}
	}
	for _, rd := range redirs {
		if rd.Enabled && !rd.CrowdSecSkip {
			add(rd.DomainList())
		}
	}
	for _, rr := range raws {
		if rr.Enabled && !rr.CrowdSecSkip {
			add(rawRouteHosts(rr))
		}
	}
	return hs
}
