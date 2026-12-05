// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"

	"golang.org/x/net/idna"
)

// Host names in an administrator's rows (T-1061, T-1073 item 1).
//
// Caddy v2.11.9's host matcher converts each of its values with
// idna.ToASCII when the config loads and refuses the whole http app when
// one does not convert (an xn-- label that does not decode,
// "xn--zz.example") or when two values of one matcher are one name to it
// (lower(ToASCII(value)): "a.example" and "A.example", "bücher.example"
// and "xn--bcher-kva.example") (caddyhttp/matchers.go MatchHost.Provision).
// A non-admin's such names are refused on save and held at sync (T-1043).
// An administrator's were neither: the save's preview showed Caddy's own
// error at best (no preview runs when Caddy cannot be reached, nor on the
// other servers a row is deployed to), and every later sync of the server
// failed until the row was fixed.
//
// They are now refused when an administrator saves a proxy host, redirect
// or Advanced route, with a message that names the value. This is a
// save-time check only: at sync an administrator's row is never held or
// changed (administrators keep their names); a stored row with such a name
// still makes Caddy refuse the sync, as before, and is fixed by editing it.
//
// Not covered: host() in an administrator's CEL expression, and host
// matchers inside a proxy host's Advanced config (adapted by Caddy, which
// reports them when the save's preview loads the config).
//
// What an administrator's name claims is unchanged (T-1061 item 2,
// documented in the CHANGELOG): the lower-cased punycode form Caddy serves
// (claimHost, rawRouteClaimHosts), not the UTS-46 form (idna.Lookup)
// browsers convert a typed name to. The two differ only for spellings
// such as decomposed letters, full-width dots or upper-case non-ASCII
// letters in an Advanced route; Caddy serves the administrator's form, so
// the other one was never the administrator's site to begin with.

// adminHostNameRefusal is the end of every message of this check.
const adminHostNameRefusal = " Caddy refuses the whole configuration of a server when a host matcher has such a name, so no site on that server would be updated until it is fixed."

// adminDomainListProblem returns why an administrator may not save a proxy
// host or redirect with these domains, or "". The route builders put every
// domain of the row, lower-cased and without a port (NormalizeHostname),
// in one host matcher, so domainListProblem judges exactly what Caddy gets.
func adminDomainListProblem(domains []string) string {
	if why := domainListProblem(domains); why != "" {
		return "Domains: " + why + "." + adminHostNameRefusal
	}
	return ""
}

// adminRawRouteHostProblem returns why an administrator may not save an
// Advanced route with this JSON, or "": a host matcher value Caddy refuses
// (caddyMatcherSetsHostProblem) in any field that holds request matcher
// sets (requestMatcherSetKeys: a route's match, retry_match, a rate_limit
// zone's match, ...) at any depth. JSON that does not parse is left to the
// other checks.
func adminRawRouteHostProblem(jsonData string) string {
	var v any
	if json.Unmarshal([]byte(jsonData), &v) != nil {
		return ""
	}
	why := ""
	var walk func(v any)
	walk = func(v any) {
		if why != "" {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for _, k := range requestMatcherSetKeys {
				if m, ok := t[k]; ok {
					if w := caddyMatcherSetsHostProblem(m); w != "" {
						why = w
						return
					}
				}
			}
			for _, k := range sortedKeys(t) {
				walk(t[k])
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		}
	}
	walk(v)
	if why != "" {
		return "Advanced route: " + why + "." + adminHostNameRefusal
	}
	return ""
}

// caddyMatcherSetsHostProblem checks the host matchers of a list of
// request matcher sets, and of their "not" matchers, as Caddy does when the
// config loads: each value as written through idna.ToASCII, and no two
// values with one lower(ToASCII) key in one matcher. A shape Caddy would
// not read as a host matcher is left to Caddy.
func caddyMatcherSetsHostProblem(v any) string {
	for _, set := range asAnySlice(v) {
		m, ok := set.(map[string]any)
		if !ok {
			continue
		}
		if list, ok := m["host"].([]any); ok {
			seen := map[string]bool{}
			for _, x := range list {
				h, ok := x.(string)
				if !ok {
					continue
				}
				if _, err := idna.ToASCII(h); err != nil {
					return fmt.Sprintf("the host %q is not a valid internationalised (xn--) name", h)
				}
				key := caddyHostKey(h)
				if seen[key] {
					return fmt.Sprintf("the host %q is listed twice in one host matcher (Caddy counts names that differ only in case, or in Unicode and punycode spelling, as one)", h)
				}
				seen[key] = true
			}
		}
		if why := caddyMatcherSetsHostProblem(m["not"]); why != "" {
			return why
		}
	}
	return ""
}
