// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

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
//     tenantRateLimitKeyPlaceholders only: one bucket per client address
//     or per Host. Any other placeholder can be as large as the request
//     makes it (a body, a header, the URI): a key of {http.request.body}
//     kept a 20 MB body per POST for the window, about 1 GB after 30;
//   - nothing in a non-admin's route may set the variable client_ip
//     (tenantVarsProblem), or {http.vars.client_ip} would be whatever it
//     was set to;
//   - max_events at most tenantRateLimitMaxEvents (240 KB of heap per key);
//   - window at most tenantRateLimitMaxWindow.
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
// heap per key at 1,000,000, the form's limit for an administrator.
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
//   - {http.request.remote.host}: the connection's address (or the unix
//     socket's), which no handler changes;
//   - {http.request.host}: the request's Host, at most what the server's
//     header limit lets through (16 KB by default: caddyhttp/app.go), and
//     which a non-admin may only set to an upstream address or the
//     request's own Host (scanRequestHostOps).
var tenantRateLimitKeyPlaceholders = []string{
	"{http.vars.client_ip}",
	"{http.request.remote.host}",
	"{http.request.host}",
}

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
		return "a rate_limit zone \"key\" may hold only fixed text and the placeholders " + strings.Join(tenantRateLimitKeyPlaceholders, ", ") + " (others can make one entry per request as large as the request)"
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
// per-host rate limit clamped (clampTenantPerHostRateLimit).
func (s *Server) proxyForBuild(p models.ProxyHost) models.ProxyHost {
	if p.RateLimitEnabled && s.isTenantOwner(p.OwnerID) {
		return clampTenantPerHostRateLimit(p)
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
