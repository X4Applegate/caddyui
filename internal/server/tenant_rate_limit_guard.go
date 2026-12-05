// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// A non-admin's rate_limit handler (T-1088).
//
// caddy-ratelimit (v0.1.0, the CaddyUI Caddy image's build) keeps its zones
// in ONE pool per Caddy process, keyed by zone name only (handler.go:279
// rateLimits, ratelimit.go:73 LoadOrStore): every handler that names a zone
// shares that zone's buckets, and the last one provisioned sets the size of
// all of them (updateAll). Zones of the per-host rate limit are named
// caddyui_rl_<proxy host id>, and the ids are sequential. So a non-admin who
// named another host's zone could resize its buckets; with max_events 0 and
// the same key, every request to that host after the next config load
// panicked (ringbuffer.go When: index out of range on an empty ring).
//
// Two rules close it:
//
//   - every zone name of a non-admin's route is deployed with the prefix
//     caddyui_t<owner id>_ (tenantRateLimitZonePrefix), whatever the
//     account wrote, at the one point every non-admin route passes before
//     it is sent to Caddy (sanitizeTenantRouteState). Forcing the prefix
//     rather than requiring it is the simplest rule that cannot collide:
//     the account needs to know nothing, every save path is covered
//     because the sync is (no owner id has to reach the save-time checks),
//     and rows stored before the rule keep deploying. "caddyui_t" + digits
//     + "_" can be read back to exactly one owner, so two accounts' names
//     never meet, and CaddyUI's own zones (caddyui_rl_<id>) differ at the
//     ninth character. An account's own zones still share a pool with
//     each other, as before: that affects only its own sites. An
//     administrator's names are left as written (administrators are
//     trusted, and a name in the caddyui_t<id>_ space is theirs to use);
//   - rateLimitTenantProblem holds every zone and the handler's own
//     settings to what Caddy accepts and what cannot stop the server.
//
// Memory (T-1088 round 2). The plugin keeps one bucket per zone and key,
// for as long as the key's newest event is younger than the window (its
// sweep, every minute, drops older ones). A bucket is the key string and a
// ring of max_events timestamps, allocated in full on the key's first
// request (ringbuffer.go newRingBufferRateLimiter; 24 bytes each). So what
// a zone can hold is (keys per window) x (key length + 24 x max_events),
// and a non-admin's zone bounds each factor it can:
//
//   - the key is static text and the placeholders of
//     tenantRateLimitKeyPlaceholders only: one bucket per client address.
//     Any other placeholder is the client's to choose for each request
//     (a body, a header, the URI, the Host): a key of {http.request.body}
//     kept a 20 MB body per POST for the window, about 1 GB after 30, and
//     one of {http.request.host} a new bucket for every spelling of the
//     host name in upper and lower case (T-1088 round 3);
//   - nothing in a non-admin's route may set the variable client_ip
//     (tenantVarsProblem), or {http.vars.client_ip} would be whatever it
//     was set to;
//   - max_events at most tenantRateLimitMaxEvents (240 KB of heap per key);
//   - window at most tenantRateLimitMaxWindow;
//   - (round 3) at most tenantRateLimitRouteZones zones in one route, which
//     together allow at most tenantRateLimitRouteEvents requests
//     (rateLimitRouteProblem): one request fills a bucket in every zone of
//     its route that it matches, so a route with 20,000 zones and no key
//     took 4.7 GB of heap with its first request;
//   - (round 3) at most tenantRateLimitAccountEvents requests per window
//     over all of an account's zones on one server, its per-host rate
//     limits included (planTenantRateBudget): an account's newest rows are
//     held until its rows fit.
//
// A per-client key is still bounded per client address only: a client
// with many addresses (IPv6) makes a bucket per address.
//
// A non-admin's per-host rate limit (the proxy host form) has the same
// max_events limit: the form refuses more (tenantPerHostRateLimitProblem),
// and a row stored with more is deployed with the limit
// (clampTenantPerHostRateLimit) rather than held.

// tenantRateLimitMaxEvents is the largest max_events of a non-admin's zone,
// and of a non-admin's per-host rate limit. Measured on Caddy v2.11.9 with
// caddy-ratelimit v0.1.0, keyed on the client IP: each key costs 240 KB of
// Go heap at 10,000 (resident: about 9 KB for a client that sends one
// request, up to the full ring for one that sends 10,000), against 23 MB of
// heap per key at 1,000,000, the form's limit for an administrator until
// T-1091 (now caddy.MaxRateLimitEvents, 100,000: 2.3 MB per key).
const tenantRateLimitMaxEvents = 10000

// tenantRateLimitMaxWindow is the longest window of a non-admin's zone: the
// per-host rate limit form's limit (86400 s). A bucket lives for at least
// its window.
const tenantRateLimitMaxWindow = 24 * time.Hour

// tenantRateLimitKeyPlaceholders are the placeholders a non-admin's zone
// key may hold, each written exactly so (Caddy v2.11.9 placeholder names;
// the plugin expands its key with Replacer.ReplaceAll, in which the
// Caddyfile shorthands {client_ip}, {remote_host} and {host} are unknown
// and expand to "", so they are refused rather than silently making one
// bucket for every client). Each is bounded by Caddy itself:
//
//   - {http.vars.client_ip}: the client address Caddy works out for every
//     request (caddyhttp/server.go determineTrustedProxy), a parsed IP
//     address written back by netip.Addr.String, so at most 45 bytes —
//     as long as nothing in the route sets the variable (tenantVarsProblem);
//   - {http.request.remote.host}: the host part of the connection's
//     remote address (caddyhttp/replacer.go: net.SplitHostPort of
//     req.RemoteAddr, which net/http sets from the TCP peer, or the unix
//     socket's path), which no handler changes.
//
// Not {http.request.host} (round 3): the host matcher compares names in
// any case, but the placeholder keeps the client's spelling, so a client
// made a new bucket with every request (2^60 spellings of a 60-letter
// label; 5,000 requests from one address took 1.2 GB of heap). Fixed text
// gives a bucket per route already.
var tenantRateLimitKeyPlaceholders = []string{
	"{http.vars.client_ip}",
	"{http.request.remote.host}",
}

// tenantRateLimitRouteZones is the most zones one non-admin route may have,
// counted by name (zones of one name share their buckets) in every
// rate_limit handler of the route at any depth.
const tenantRateLimitRouteZones = 8

// tenantRateLimitRouteEvents is the most the zones of one non-admin route
// may allow together (the sum of max_events over its zone names, each name
// counted at its largest max_events): one request fills at most that many
// timestamps (240 KB) across its route's zones.
const tenantRateLimitRouteEvents = 10000

// tenantRateLimitAccountEvents is the most all of one non-admin account's
// zones on one server may allow together, counted the same way, its
// per-host rate limits included (planTenantRateBudget).
const tenantRateLimitAccountEvents = 100000

// rateLimitKeyProblem returns why a non-admin may not key a zone on key, or
// "": static text and tenantRateLimitKeyPlaceholders, nothing else. Once
// the allowed placeholders are taken out, no brace and no backslash (the
// escape of a brace) may be left, so the key holds no other placeholder,
// however it is written.
func rateLimitKeyProblem(key string) string {
	rest := key
	for _, ph := range tenantRateLimitKeyPlaceholders {
		rest = strings.ReplaceAll(rest, ph, "")
	}
	if strings.ContainsAny(rest, "{}\\") {
		return "a rate_limit zone \"key\" may hold only fixed text and the placeholders " + strings.Join(tenantRateLimitKeyPlaceholders, ", ") + " (any other lets a client make a new entry with each request)"
	}
	return ""
}

// rateLimitZoneCosts adds the zones of every rate_limit handler in v (a
// jsonRoundTrip value), at any depth, to costs: each name, with prefix put
// before it as namespaceTenantRateLimitZones does (when prefix is not ""),
// at the largest max_events any of its handlers gives it.
func rateLimitZoneCosts(v any, prefix string, costs map[string]int) {
	switch t := v.(type) {
	case map[string]any:
		if h, _ := t["handler"].(string); h == "rate_limit" {
			if zones, ok := t["rate_limits"].(map[string]any); ok {
				for name, z := range zones {
					if prefix != "" && !strings.HasPrefix(name, prefix) {
						name = prefix + name
					}
					n := 0
					if zm, ok := z.(map[string]any); ok {
						if f, ok := zm["max_events"].(float64); ok && f > 0 && f < math.MaxInt32 {
							n = int(f)
						}
					}
					if c, seen := costs[name]; !seen || n > c {
						costs[name] = n
					}
				}
			}
		}
		for _, child := range t {
			rateLimitZoneCosts(child, prefix, costs)
		}
	case []any:
		for _, child := range t {
			rateLimitZoneCosts(child, prefix, costs)
		}
	}
}

// zoneCostSum is the sum of costs.
func zoneCostSum(costs map[string]int) int {
	n := 0
	for _, c := range costs {
		n += c
	}
	return n
}

// rateLimitRouteProblem returns why a non-admin's route (a jsonRoundTrip
// value) has too many rate-limit zones or zones that allow too much
// together, or "". prefix is the owner's zone prefix when it is known, so
// names are counted as they are deployed; without it each name is counted
// as written, which can only count more.
func rateLimitRouteProblem(route any, prefix string) string {
	costs := map[string]int{}
	rateLimitZoneCosts(route, prefix, costs)
	if len(costs) > tenantRateLimitRouteZones {
		return fmt.Sprintf("a non-admin route may have at most %d rate_limit zones (this one has %d)", tenantRateLimitRouteZones, len(costs))
	}
	if sum := zoneCostSum(costs); sum > tenantRateLimitRouteEvents {
		return fmt.Sprintf("the rate_limit zones of a non-admin route may together allow at most %s requests per window (max_events added up over its zones; these allow %s)",
			formatThousands(tenantRateLimitRouteEvents), formatThousands(sum))
	}
	return ""
}

// tenantRateLimitZonePrefix is the prefix every rate-limit zone in owner's
// routes is deployed with.
func tenantRateLimitZonePrefix(owner int64) string {
	return "caddyui_t" + strconv.FormatInt(owner, 10) + "_"
}

// namespaceTenantRateLimitZones puts prefix before the name of every zone
// of every rate_limit handler in v (a jsonRoundTrip value), at any depth:
// subroutes, their errors routes, handle_response routes. It changes v in
// place. A name that already starts with prefix is left as it is, so a
// route namespaced twice is namespaced once; prefix is the owner's own
// namespace, so such a name cannot be another account's or CaddyUI's.
func namespaceTenantRateLimitZones(v any, prefix string) {
	switch t := v.(type) {
	case map[string]any:
		if h, _ := t["handler"].(string); h == "rate_limit" {
			if zones, ok := t["rate_limits"].(map[string]any); ok {
				renamed := make(map[string]any, len(zones))
				for name, z := range zones {
					if !strings.HasPrefix(name, prefix) {
						name = prefix + name
					}
					renamed[name] = z
				}
				t["rate_limits"] = renamed
			}
		}
		for _, child := range t {
			namespaceTenantRateLimitZones(child, prefix)
		}
	case []any:
		for _, child := range t {
			namespaceTenantRateLimitZones(child, prefix)
		}
	}
}

const tenantRateLimitUnreadable = "a rate_limit handler CaddyUI cannot read is admin-only"

// rateLimitTenantProblem returns why a non-admin may not use the rate_limit
// handler h (a jsonRoundTrip value), or "". The zones' "match" is checked
// with every other request matcher set (requestMatcherSetFields).
func rateLimitTenantProblem(h map[string]any) string {
	// storage: a caddy.storage module, file_system by default, through
	// which the plugin writes, lists and deletes .rlstate files under a
	// path the handler names. distributed uses that storage (the default
	// one when storage is unset) and starts tickers from its intervals.
	if v, ok := h["storage"]; ok && v != nil {
		return "a rate_limit \"storage\" setting writes and deletes files on the Caddy server and is admin-only"
	}
	if v, ok := h["distributed"]; ok && v != nil {
		return "distributed rate limiting (\"distributed\") writes and deletes files on the Caddy server and is admin-only"
	}
	// sweep_interval: the plugin starts time.NewTicker(sweep_interval) in a
	// goroutine (handler.go sweepRateLimiters), which panics on a negative
	// one and takes the Caddy process down with it; a tiny positive one
	// sweeps every zone of the server (all accounts') without pause.
	if v, ok := h["sweep_interval"]; ok && v != nil {
		return "a rate_limit \"sweep_interval\" is admin-only"
	}
	// jitter: Caddy refuses the config when it is negative.
	if v, ok := h["jitter"]; ok && v != nil {
		if j, isNum := v.(float64); !isNum || j < 0 {
			return "a rate_limit \"jitter\" must be a number of at least 0"
		}
	}
	zones, ok := h["rate_limits"]
	if !ok || zones == nil {
		return ""
	}
	zm, ok := zones.(map[string]any)
	if !ok {
		return tenantRateLimitUnreadable
	}
	for _, name := range sortedKeys(zm) {
		z, ok := zm[name].(map[string]any)
		if !ok {
			return tenantRateLimitUnreadable
		}
		if k, ok := z["key"]; ok && k != nil {
			key, isStr := k.(string)
			if !isStr {
				return tenantRateLimitUnreadable
			}
			if why := rateLimitKeyProblem(key); why != "" {
				return why
			}
		}
		// max_events: Caddy refuses a negative one; 0 makes every request
		// in the zone panic once a key's bucket exists; each key's bucket
		// holds max_events timestamps (tenantRateLimitMaxEvents).
		n, isNum := z["max_events"].(float64)
		if !isNum || n != math.Trunc(n) || n < 1 || n > tenantRateLimitMaxEvents {
			return "each rate_limit zone needs a whole number \"max_events\" from 1 to " + formatThousands(tenantRateLimitMaxEvents)
		}
		// window: Caddy refuses a config with a window of zero or less, and
		// a bucket lives for at least its window.
		if d, ok := caddyDurationValue(z["window"]); !ok || d <= 0 || d > tenantRateLimitMaxWindow {
			return "each rate_limit zone needs a \"window\" longer than zero and at most 24h"
		}
	}
	return ""
}

// tenantVarsProblem returns why a non-admin may not use the vars handler h
// (a jsonRoundTrip value), or "". The variable client_ip is the client
// address Caddy works out for the request, which a zone may be keyed on
// ({http.vars.client_ip}) and which access logs and the client_ip matcher
// read; a vars handler may not set it. Caddy expands placeholders in a
// variable's name before it sets it (caddyhttp/vars.go), so a name with a
// brace could become client_ip too, and is refused as well.
func tenantVarsProblem(h map[string]any) string {
	for k := range h {
		if k == "handler" {
			continue
		}
		if k == "client_ip" {
			return "a vars handler may not set the variable client_ip (the client address Caddy works out) in a non-admin route"
		}
		if strings.ContainsAny(k, "{}") {
			return "a vars handler variable name with a placeholder is admin-only (it could name client_ip)"
		}
	}
	return ""
}

// tenantPerHostRateLimitProblem returns why a non-admin may not save the
// per-host rate limit of p, or "".
func tenantPerHostRateLimitProblem(p *models.ProxyHost) string {
	if p.RateLimitEnabled && p.RateLimitEvents > tenantRateLimitMaxEvents {
		return fmt.Sprintf("Rate limit: a non-admin account may allow at most %s requests per window for each client IP (this host has %s). The limit now counts each client separately, and every client's count is kept in memory on the Caddy server. Lower the number of requests, or ask an administrator.",
			formatThousands(tenantRateLimitMaxEvents), formatThousands(p.RateLimitEvents))
	}
	return ""
}

// clampTenantPerHostRateLimit returns p with its per-host rate limit within
// what a non-admin's zone may have: a row saved before the limit (or by an
// administrator on a non-admin's host) keeps deploying, with at most
// tenantRateLimitMaxEvents per window, rather than being held.
func clampTenantPerHostRateLimit(p models.ProxyHost) models.ProxyHost {
	if p.RateLimitEvents > tenantRateLimitMaxEvents {
		p.RateLimitEvents = tenantRateLimitMaxEvents
	}
	if p.RateLimitWindowSec > int(tenantRateLimitMaxWindow/time.Second) {
		p.RateLimitWindowSec = int(tenantRateLimitMaxWindow / time.Second)
	}
	return p
}

// proxyForBuild is p as its route is built for Caddy: a non-admin owner's
// per-host rate limit clamped (clampTenantPerHostRateLimit), and its
// request and response buffering (clampTenantProxyBuffers, T-1091).
func (s *Server) proxyForBuild(p models.ProxyHost) models.ProxyHost {
	if (p.RateLimitEnabled || p.RequestBuffersKB > 0 || p.ResponseBuffersKB > 0 || p.BufferResponses) && s.isTenantOwner(p.OwnerID) {
		return clampTenantProxyBuffers(clampTenantPerHostRateLimit(p))
	}
	return p
}

// formatThousands writes n with comma thousands separators (10,000).
func formatThousands(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	if neg {
		s = s[1:]
	}
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		s = "-" + s
	}
	return s
}

// caddyDurationValue reads a caddy.Duration as Caddy v2.11.9 does
// (caddy.go Duration.UnmarshalJSON): a JSON string through ParseDuration
// (Go's durations plus "d" for 24h days), or a whole number of
// nanoseconds. An absent (nil) value is 0. ok is false when Caddy would
// refuse the value.
func caddyDurationValue(v any) (time.Duration, bool) {
	switch t := v.(type) {
	case nil:
		return 0, true
	case float64:
		if t != math.Trunc(t) || t >= 1<<63 || t < -(1<<63) {
			return 0, false
		}
		return time.Duration(t), true
	case string:
		d, err := caddyParseDuration(t)
		return d, err == nil
	}
	return 0, false
}

// caddyParseDuration is caddy.ParseDuration of Caddy v2.11.9 (caddy.go:888):
// time.ParseDuration with a "d" unit for 24 hours.
func caddyParseDuration(s string) (time.Duration, error) {
	if len(s) > 1024 {
		return 0, strconv.ErrRange
	}
	var inNumber bool
	var numStart int
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == 'd' {
			daysStr := s[numStart:i]
			days, err := strconv.ParseFloat(daysStr, 64)
			if err != nil {
				return 0, err
			}
			hours := days * 24.0
			hoursStr := strconv.FormatFloat(hours, 'f', -1, 64)
			s = s[:numStart] + hoursStr + "h" + s[i+1:]
			i--
			continue
		}
		if !inNumber {
			numStart = i
		}
		inNumber = (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == '+'
	}
	return time.ParseDuration(s)
}

// planTenantRateBudget decides, once per sync or preview (g), which rows of
// non-admin accounts are held for the account rate-limit budget: per
// account, the zones of all its rows on the server, counted by deployed
// name at their largest max_events, may allow at most
// tenantRateLimitAccountEvents requests per window together. Zones are
// read from each row as it is deployed: a proxy host's route as built
// (its per-host rate limit after clampTenantPerHostRateLimit, and its
// Advanced config's handlers, as adapted for this sync), an Advanced
// route's entries. When an account is over, its newest rows that have zones
// are held, one at a time, until the rest fit (rateBudgetHolds). Every
// enabled row counts, also one held for another reason, so the budget can
// only count more than is deployed. Held rows are not deployed by any
// route builder (sanitizeTenantRoute, tenantSafeRawEntries) and are
// recorded as tenant_route_skipped with this reason.
//
// T-1095: the owners are read with one read of the users table
// (ownerTenancy). When that read fails, no row is held: the budget never
// holds an administrator's row because CaddyUI could not tell it was one
// (the other non-admin checks still read such an owner as a non-admin). An
// owner whose account was deleted counts as a non-admin, as everywhere
// else; deleting an administrator's account now gives its rows to the
// administrator who deleted it (deleteUser), so an administrator's rows no
// longer end up with an unknown owner.
func (s *Server) planTenantRateBudget(g *tenantGuard, proxies []models.ProxyHost, raws []models.RawRoute) {
	if g == nil {
		return
	}
	g.rbOnce.Do(func() {
		o := s.newOwnerTenancy()
		if s != nil && s.DB != nil && !o.usersKnown() {
			log.Printf("caddy sync: the users table could not be read; no row is held for the account rate-limit budget")
			return
		}
		tenant := func(owner sql.NullInt64) bool {
			if s == nil || s.DB == nil {
				return s.isTenantOwner(owner)
			}
			return o.tenant(owner)
		}
		byOwner := map[int64][]budgetRow{}
		for _, p := range proxies {
			if !p.Enabled || len(p.DomainList()) == 0 || !tenant(p.OwnerID) {
				continue
			}
			var adv []any
			var overrides map[string]any
			if strings.TrimSpace(p.AdvancedConfig) != "" {
				h, ov, why, transient := g.syncAdaptProxyAdvanced(s, p)
				switch {
				case why == "":
					adv, overrides = h, ov
				case transient:
					if gh, gov, ok := s.advancedGoodFor(p); ok {
						adv, overrides = gh, gov
					} else {
						continue // answers 503: no zones
					}
				default:
					continue // answers 503: no zones
				}
			}
			route := caddy.BuildProxyRoute(s.proxyForBuild(p), adv)
			caddy.MergeReverseProxyOverrides(route, overrides)
			v, err := jsonRoundTrip(route)
			if err != nil {
				continue
			}
			costs := map[string]int{}
			rateLimitZoneCosts(v, tenantRateLimitZonePrefix(p.OwnerID.Int64), costs)
			if len(costs) > 0 {
				byOwner[p.OwnerID.Int64] = append(byOwner[p.OwnerID.Int64], budgetRow{models.FleetResourceProxy + ":" + strconv.FormatInt(p.ID, 10), p.CreatedAt, 0, p.ID, costs})
			}
		}
		for _, rr := range raws {
			if !rr.Enabled || !tenant(rr.OwnerID) {
				continue
			}
			v, err := jsonRoundTrip(rawRouteEntries(rr))
			if err != nil {
				continue
			}
			costs := map[string]int{}
			rateLimitZoneCosts(v, tenantRateLimitZonePrefix(rr.OwnerID.Int64), costs)
			if len(costs) > 0 {
				byOwner[rr.OwnerID.Int64] = append(byOwner[rr.OwnerID.Int64], budgetRow{models.FleetResourceRawRoute + ":" + strconv.FormatInt(rr.ID, 10), rr.CreatedAt, 1, rr.ID, costs})
			}
		}
		held := map[string]bool{}
		for owner, rows := range byOwner {
			sort.SliceStable(rows, func(i, j int) bool { return budgetRowOlder(rows[i], rows[j]) })
			for _, i := range rateBudgetHolds(rows, tenantRateLimitAccountEvents) {
				held[rows[i].key] = true
				log.Printf("caddy sync: %s of owner %d held: the account's rate limits on this server would allow more than %d requests per window together", rows[i].key, owner, tenantRateLimitAccountEvents)
			}
		}
		g.rb = held
	})
}

// budgetRow is one row of an account with rate-limit zones, for
// planTenantRateBudget: its zones' costs by deployed name.
type budgetRow struct {
	key     string
	created time.Time
	rank    int // 0 a proxy host, 1 an Advanced route
	id      int64
	costs   map[string]int
}

// budgetRowOlder orders an account's rows oldest first: by creation time,
// then proxy hosts before Advanced routes, then id. A row not saved yet (id
// 0: the row a preview checks) is the newest, as it is once saved
// (T-1095): sorted as the oldest, it made the preview hold older rows that
// the sync then deploys.
func budgetRowOlder(a, b budgetRow) bool {
	if (a.id == 0) != (b.id == 0) {
		return b.id == 0
	}
	if !a.created.Equal(b.created) {
		return a.created.Before(b.created)
	}
	if a.rank != b.rank {
		return a.rank < b.rank
	}
	return a.id < b.id
}

// zoneTally is one zone name's costs over an account's rows not held:
// how many rows give it each cost, and the largest (what the name counts).
type zoneTally struct {
	n   map[int]int
	max int
}

// rateBudgetHolds returns the indexes of the rows (sorted oldest first) to
// hold, in the order they are held, so that the zones of the rest allow at
// most limit requests per window together (each zone name counted once, at
// its largest max_events). It holds the newest row whose zones add to the
// total (a zone of its own, or a larger max_events than the other rows
// give a shared name); a row that only names zones other rows already
// have, at no larger max_events, is not held while one that adds is left.
// When only such rows are left, the newest is held.
//
// T-1095: the total and each name's largest cost are kept as running
// tallies, updated as rows are held, so a hold costs one pass over the
// rows rather than a recount of all of them for each row looked at (1,000
// rows sharing zones took 2.15 s under the sync lock).
func rateBudgetHolds(rows []budgetRow, limit int) []int {
	tally := map[string]*zoneTally{}
	total := 0
	for _, r := range rows {
		for name, c := range r.costs {
			t := tally[name]
			if t == nil {
				t = &zoneTally{n: map[int]int{}}
				tally[name] = t
			}
			t.n[c]++
			if c > t.max {
				total += c - t.max
				t.max = c
			}
		}
	}
	out := make([]bool, len(rows))
	// lowers: holding row i lowers the total: for some name, it alone gives
	// the name's largest cost.
	lowers := func(i int) bool {
		for name, c := range rows[i].costs {
			if t := tally[name]; c > 0 && c == t.max && t.n[c] == 1 {
				return true
			}
		}
		return false
	}
	hold := func(i int) {
		out[i] = true
		for name, c := range rows[i].costs {
			t := tally[name]
			if t.n[c]--; t.n[c] > 0 {
				continue
			}
			delete(t.n, c)
			if c != t.max {
				continue
			}
			next := 0
			for k := range t.n {
				next = max(next, k)
			}
			total -= t.max - next
			t.max = next
		}
	}
	var held []int
	for total > limit {
		pick := -1
		for i := len(rows) - 1; i >= 0 && pick < 0; i-- {
			if !out[i] && lowers(i) {
				pick = i
			}
		}
		for i := len(rows) - 1; i >= 0 && pick < 0; i-- {
			if !out[i] { // only rows sharing names are left
				pick = i
			}
		}
		if pick < 0 {
			break
		}
		hold(pick)
		held = append(held, pick)
	}
	return held
}

// rateBudgetHeld reports whether planTenantRateBudget held the row ref.
func (g *tenantGuard) rateBudgetHeld(ref tenantRowRef) bool {
	if g == nil || g.guardShared == nil {
		return false
	}
	return g.rb[ref.kind+":"+strconv.FormatInt(ref.id, 10)]
}

// advMemo is a proxy host's Advanced config as adapted once in a sync or
// preview, as JSON so each reader gets its own copy.
type advMemo struct {
	text      string
	owner     sql.NullInt64
	handlers  []byte
	overrides []byte
	why       string
	transient bool
}

// syncAdaptProxyAdvanced is s.syncAdaptProxyAdvanced, asked once per proxy
// host and Advanced text in this guard's sync or preview: the rate-limit
// budget and the route builders (the HTTPS and the :80 one) read the same
// answer.
func (g *tenantGuard) syncAdaptProxyAdvanced(s *Server, p models.ProxyHost) (handlers []any, overrides map[string]any, why string, transient bool) {
	if g == nil || g.guardShared == nil {
		return s.syncAdaptProxyAdvanced(p)
	}
	g.advMu.Lock()
	m, ok := g.adv[p.ID]
	g.advMu.Unlock()
	if !ok || m.text != p.AdvancedConfig || m.owner != p.OwnerID {
		h, ov, w, tr := s.syncAdaptProxyAdvanced(p)
		m = advMemo{text: p.AdvancedConfig, owner: p.OwnerID, why: w, transient: tr}
		var err1, err2 error
		m.handlers, err1 = json.Marshal(h)
		m.overrides, err2 = json.Marshal(ov)
		if err1 != nil || err2 != nil {
			return h, ov, w, tr
		}
		g.advMu.Lock()
		if g.adv == nil {
			g.adv = map[int64]advMemo{}
		}
		g.adv[p.ID] = m
		g.advMu.Unlock()
	}
	if json.Unmarshal(m.handlers, &handlers) != nil || json.Unmarshal(m.overrides, &overrides) != nil {
		return s.syncAdaptProxyAdvanced(p)
	}
	return handlers, overrides, m.why, m.transient
}
