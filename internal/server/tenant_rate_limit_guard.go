// SPDX-License-Identifier: Apache-2.0

package server

import (
	"math"
	"strconv"
	"time"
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
//     settings to what Caddy accepts and what cannot stop the server:
//     max_events from 1 to tenantRateLimitMaxEvents, a window above zero,
//     and no storage, distributed or sweep_interval.

// tenantRateLimitMaxEvents is the largest max_events of a non-admin's zone:
// the per-host rate limit form's own limit (proxy_host_form.go). The plugin
// allocates a ring of max_events timestamps (24 bytes each) for every key
// on its first request (ringbuffer.go newRingBufferRateLimiter), so
// max_events 1000000000 asks for 24 GB on one request, and a Caddy that
// cannot have it exits ("fatal error: out of memory"), for every site.
const tenantRateLimitMaxEvents = 1000000

// tenantRateLimitZonePrefix is the prefix every rate-limit zone in owner's
// routes is deployed with.
func tenantRateLimitZonePrefix(owner int64) string {
	return "caddyui_t" + strconv.FormatInt(owner, 10) + "_"
}

// namespaceTenantRateLimitZones puts prefix before the name of every zone
// of every rate_limit handler in v (a jsonRoundTrip value), at any depth:
// subroutes, their errors routes, handle_response routes. It changes v in
// place.
func namespaceTenantRateLimitZones(v any, prefix string) {
	switch t := v.(type) {
	case map[string]any:
		if h, _ := t["handler"].(string); h == "rate_limit" {
			if zones, ok := t["rate_limits"].(map[string]any); ok {
				renamed := make(map[string]any, len(zones))
				for name, z := range zones {
					renamed[prefix+name] = z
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
			if _, isStr := k.(string); !isStr {
				return tenantRateLimitUnreadable
			}
		}
		// max_events: Caddy refuses a negative one; 0 makes every request
		// in the zone panic once a key's bucket exists; a huge one is
		// allocated per key (tenantRateLimitMaxEvents).
		n, isNum := z["max_events"].(float64)
		if !isNum || n != math.Trunc(n) || n < 1 || n > tenantRateLimitMaxEvents {
			return "each rate_limit zone needs a whole number \"max_events\" from 1 to " + strconv.Itoa(tenantRateLimitMaxEvents)
		}
		// window: Caddy refuses a config with a window of zero or less.
		if d, ok := caddyDurationValue(z["window"]); !ok || d <= 0 {
			return "each rate_limit zone needs a \"window\" longer than zero"
		}
	}
	return ""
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
