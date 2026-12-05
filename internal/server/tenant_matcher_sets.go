// SPDX-License-Identifier: Apache-2.0

package server

import "slices"

// Request matcher sets in a non-admin's route (T-1043 round 4).
//
// A request matcher set (a caddyhttp.RawMatcherSets: modules of Caddy's
// http.matchers namespace) is evaluated against requests, and some of its
// matchers reach past the request: an "expression" reads any placeholder
// with ph() — the Caddy process's environment and files among them, with
// no "{" to give it away — and checks files with file(); the "file"
// matcher checks files; and a "host" value Caddy refuses makes it refuse
// the whole http app. A route's "match" is not the only field that holds
// them. reverse_proxy evaluates its load_balancing "retry_match" per
// request to decide whether to try an upstream again, so an expression
// there tells the account's own upstream, which counts connections, one
// bit per request about the server. Every such field gets the same checks.
//
// requestMatcherSetFields is every field that holds request matcher sets
// in Caddy v2.11.9 and the modules of CaddyUI's Caddy image
// (Dockerfile.caddy), found in their source by the struct tag
// `caddy:"namespace=http.matchers"`. It is the ONE list:
//
//   - tenantKeyCheck reads matcher sets at exactly these fields
//     (tenantKeyCheck.matcherSetFields), and refuses a value there that
//     Caddy would not decode as matcher sets (T-1088): the checks below
//     read lists only, and would pass an object or a string as empty;
//   - tenantRouteViolationG runs the file (and CEL) and host checks on the
//     value under any of their keys, in any object of the route.
//
// TestRequestMatcherSetFieldsAreShared fails when one of the two reads a
// field the other does not, and TestRequestMatcherSetFieldsMatchCaddySource
// when Caddy or a plugin of the image has a field the list does not.
//
// Routes are wherever Caddy has them — a subroute's "routes" and its
// "errors"."routes", a handle_response entry's "routes" — and both checks
// walk the whole route, so the fields are checked in every one of them.
//
// Not request matcher sets, and so not here:
//
//   - a response matcher (caddyhttp.ResponseMatcher): the "match" of a
//     reverse_proxy or intercept handle_response entry, encode's "match",
//     a response header operation's "require". It is a different type that
//     holds only status codes and response headers, and reads nothing on
//     the server. It shares the key "match", so the walker's check sees it,
//     and, being an object rather than a list of matcher sets, passes it;
//   - templates' "match" (its function extensions): templates is a handler
//     a non-admin may not use at all (forbiddenTenantHandlers);
//   - caddy-l4's http matcher (layer4.matchers.http, modules/l4http
//     httpmatcher.go:44) holds request matcher sets in the layer4 app,
//     which a route cannot reach.

// The objects that hold request matcher sets, as tenantKeyCheck names
// them.
const (
	inRoute         = "route"           // caddyhttp.Route
	inMatcherSet    = "matcher set"     // a caddy.ModuleMap of http.matchers
	inLoadBalancing = "load_balancing"  // reverseproxy.LoadBalancing
	inRateLimitZone = "rate_limit zone" // caddy-ratelimit RateLimit
)

// requestMatcherSetField is one field that holds request matcher sets.
type requestMatcherSetField struct {
	in  string // the object that holds it (inRoute, …)
	key string // its JSON name
	src string // where it is declared: module, file:line, Go field
}

var requestMatcherSetFields = []requestMatcherSetField{
	{inRoute, "match", "github.com/caddyserver/caddy/v2@v2.11.9 modules/caddyhttp/routes.go:43 Route.MatcherSetsRaw"},
	{inMatcherSet, "not", "github.com/caddyserver/caddy/v2@v2.11.9 modules/caddyhttp/matchers.go:218 MatchNot.MatcherSetsRaw"},
	{inLoadBalancing, "retry_match", "github.com/caddyserver/caddy/v2@v2.11.9 modules/caddyhttp/reverseproxy/reverseproxy.go:1815 LoadBalancing.RetryMatchRaw"},
	{inRateLimitZone, "match", "github.com/mholt/caddy-ratelimit@v0.1.0 ratelimit.go:29 RateLimit.MatcherSetsRaw"},
}

// requestMatcherSetKeys is the JSON names of requestMatcherSetFields, each
// once.
var requestMatcherSetKeys = func() []string {
	var keys []string
	for _, f := range requestMatcherSetFields {
		if !slices.Contains(keys, f.key) {
			keys = append(keys, f.key)
		}
	}
	return keys
}()

// requestMatcherSetsProblem returns why a non-admin may not use v, the
// value of a field that holds request matcher sets, or "": a file check or
// an expression the CEL guard refuses (matcherSetsFileProblem), or a host
// value Caddy refuses (matcherSetsHostProblem), in any of its sets and
// their "not" matchers.
func requestMatcherSetsProblem(v any) string {
	if why := matcherSetsFileProblem(v); why != "" {
		return why
	}
	return matcherSetsHostProblem(v)
}
