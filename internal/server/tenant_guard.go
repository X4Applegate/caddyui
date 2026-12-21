// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// Tenant route guard (v2.57.1).
//
// Resources owned by a NON-ADMIN account (owner_id set: customer accounts and
// access-group members) become Caddy routes that run with the full power of
// the Caddy process. Earlier fixes guarded individual save paths for individual
// fields (the proxy host upstream guard of GHSA-r4wm-rgc5-q834), and each audit
// since has found another path or field that missed it. This guard instead
// inspects the FINAL Caddy route that CaddyUI generates, which is where every
// path — UI forms, REST API, imports, the AI tool, clone, fleet copies of a
// row — and every field — upstreams, Host overrides, forward-proxy and
// forward-auth URLs, additional upstream rules, redirection and Advanced-route
// JSON — ends up. It is used two ways:
//
//   - at save time, to refuse a route with a clear message (tenantRouteViolation);
//   - at sync time, as enforcement for rows already stored or saved by a path
//     that forgot to check (sanitizeTenantRoute): the route is neutralised or
//     skipped, so a bad row can never reach the live config.
//
// Admin-owned (global) rows are never restricted: admins are trusted.

// dangerousPlaceholderRe matches the Caddy placeholders that read from the
// Caddy PROCESS rather than the request: {env.NAME} (any environment variable,
// where the shipped compose puts the DNS API token), {file.<path>} (any file
// the Caddy container can read, including its certificate storage), and the
// Caddyfile adapt-time {$NAME}. Verified against Caddy 2.11: a response header
// or body of "{env.SECRET}" is expanded at request time and served to whoever
// requests the route.
var dangerousPlaceholderRe = regexp.MustCompile(`(?i)\{\s*(?:env|file)\s*\.|\{\s*\$`)

// neutralisedPlaceholderRe is dangerousPlaceholderRe's runtime form: it is
// replaced rather than rejected when sanitising a stored route.
var neutralisedPlaceholderRe = regexp.MustCompile(`(?i)\{(\s*)(env|file)(\s*)\.`)

func containsDangerousPlaceholder(s string) bool { return dangerousPlaceholderRe.MatchString(s) }

// T-1045: {http.request.body} and {http.request.body_base64} copy the whole
// request body into Caddy's memory, with no limit unless a request_body
// max_size handler ran first (Caddy v2.11.9 modules/caddyhttp/replacer.go,
// readRequestBodyForPlaceholder), and a route's matchers run before any of
// its handlers. log_append's {http.response.body} and
// {http.response.body_base64} buffer the whole response the same way
// (logging/logappend.go). In a non-admin's route, any request to the
// account's host could make the shared Caddy hold as much memory as the
// client sends, so they are admin-only wherever Caddy could expand them:
// any string or key of the route, and ph() in an expression. The match is
// loose (any case, spaces, any name that starts so): a spelling Caddy does
// not expand is refused too, which costs nothing.
var bodyPlaceholderRe = regexp.MustCompile(`(?i)\{\s*http\.(?:request|response)\.body`)

// tenantBodyPlaceholderReason names log_append's response-body value
// without braces: it is not a placeholder Caddy's replacer knows (T-1090's
// placeholder test scans string literals).
const tenantBodyPlaceholderReason = "the {http.request.body} and {http.request.body_base64} placeholders, and log_append's http.response.body values, copy a whole request or response body into the Caddy server's memory and are admin-only"

// argsBuiltHTTPPlaceholderRe finds an http.* placeholder whose name is
// completed by the importer's arguments, as in {http.request.{args[0]}}:
// Caddy puts the arguments in at parse time, so an importer could make it
// {http.request.body} without typing a body placeholder itself (T-1189).
var argsBuiltHTTPPlaceholderRe = regexp.MustCompile(`(?i)\{\s*http\.[^{}\s]*\{\s*args`)

func containsBodyPlaceholder(s string) bool { return bodyPlaceholderRe.MatchString(s) }

// bodyPlaceholderName reports whether a placeholder name (as in ph()) is
// one of the body placeholders.
func bodyPlaceholderName(name string) bool { return containsBodyPlaceholder("{" + name) }

// forbiddenTenantHandlers are Caddy handlers a non-admin may never use, with
// why: they read files from the Caddy container (file_server, templates), run
// an ACME CA (acme_server), or serve data about the whole server (metrics).
var forbiddenTenantHandlers = map[string]string{
	"file_server": "can read files from the Caddy server",
	"templates":   "can read files from the Caddy server",
	"acme_server": "runs a certificate authority on the Caddy server",
	// metrics serves the Prometheus metrics of the whole Caddy process:
	// every site's request counts and every upstream's address.
	"metrics": "serves the metrics of every site on the Caddy server",
	// T-1091: intercept reads a response one of its handle_response
	// entries matches into memory, whole, with no limit (Caddy v2.11.9
	// intercept.go ServeHTTP), and a non-admin's own upstream chooses the
	// response: one 700 MiB response got Caddy killed in a 1 GiB scope.
	// reverse_proxy's own handle_response streams and stays allowed.
	"intercept": "keeps whole responses in the Caddy server's memory with no size limit",
}

// obscureIPHostRe matches host spellings that some resolvers read as an IPv4
// address but net.ParseIP does not: bare integers (2130706433) and hex forms.
var obscureIPHostRe = regexp.MustCompile(`^(?:0x[0-9a-f.]+|[0-9]+)$`)

// extraBlockedIPs are cloud metadata / management endpoints that are not in
// the link-local range ipBlockedForNonAdmin already covers.
var extraBlockedIPs = []net.IP{
	net.ParseIP("100.100.100.200"), // Alibaba Cloud metadata
	net.ParseIP("192.0.0.192"),     // Oracle Cloud metadata
	net.ParseIP("168.63.129.16"),   // Azure WireServer
	net.ParseIP("fd00:ec2::254"),   // AWS IMDS over IPv6
}

func extraBlockedIP(ip net.IP) bool {
	v4s := embeddedIPv4s(ip) // T-0976: NAT64 / SIIT / 6to4 / IPv4-compatible forms
	for _, b := range extraBlockedIPs {
		if b.Equal(ip) {
			return true
		}
		for _, v4 := range v4s {
			if b.Equal(v4) {
				return true
			}
		}
	}
	return false
}

// dialBlockedForTenant reports why a Caddy dial/host string may not be used by
// a non-admin, or "" when it may. dial may be "host", "host:port",
// "tcp/host:port", a URL, or something stranger; anything that cannot be
// understood as a plain network address is refused (tenantGuard.dialProblem).
func dialBlockedForTenant(dial string, g *tenantGuard) string {
	return g.dialProblem(dial, false)
}

// tenantRouteViolation returns why a generated Caddy route owned by a
// non-admin must not be deployed, or "" when it is fine. It walks the whole
// route, including nested subroutes and handle_response routes.
func (s *Server) tenantRouteViolation(route any) string {
	return s.tenantRouteViolationG(s.newTenantGuard(false), route)
}

// tenantRouteViolationG is tenantRouteViolation within one save's or sync's
// guard (its lookups and deadline).
func (s *Server) tenantRouteViolationG(g *tenantGuard, route any) string {
	// The route is judged as Caddy will read it: as JSON. Routes CaddyUI
	// builds hold typed maps and slices (map[string][]string for headers)
	// that a walk over map[string]any would not see into.
	route, err := jsonRoundTrip(route)
	if err != nil {
		return "the route could not be read"
	}
	// T-1004: every check below reads field names exactly, as Caddy
	// documents them; Caddy reads them regardless of case
	// (tenant_json_keys.go). A route that spells one otherwise is refused
	// before anything else, here, so every save path and the sync alike
	// refuse it.
	if why := tenantJSONKeyProblem(route); why != "" {
		return why
	}
	// Every host name it connects to is resolved up front, in parallel
	// (tenant_addr_guard.go).
	names := tenantRouteNames(route)
	if why := tenantNamesProblem(len(names)); why != "" {
		return why
	}
	g.prefetch(names)
	// Round 5: a non-admin may not serve a host name of a Caddy admin
	// endpoint (or a wildcard covering it): requests for it, CaddyUI's
	// own included when the admin API is reached through Caddy, would go
	// to the account's route.
	if why := adminNameHostProblem(route, g.adminDeny().names); why != "" {
		return why
	}
	var wafAllowed map[string]bool
	var cacheAllowed map[string]bool
	var reason string
	var walk func(v any)
	walk = func(v any) {
		if reason != "" {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			// Every field that holds request matcher sets, not only a
			// route's "match" (T-1043 round 4: reverse_proxy's
			// retry_match, a rate_limit zone's match, a "not" matcher;
			// tenant_matcher_sets.go): the file matcher and CEL file()
			// and ph() (T-1010), and a host name Caddy refuses when the
			// config loads (T-1043 round 3), at any depth. A response
			// matcher also has the key "match"; it is an object, not a
			// list of matcher sets, and passes.
			for _, k := range requestMatcherSetKeys {
				if m, ok := t[k]; ok {
					if why := requestMatcherSetsProblem(m); why != "" {
						reason = why
						return
					}
				}
			}
			// T-1088 (defence in depth): an "expression" anywhere else in
			// the route gets the CEL check too, except where Caddy reads
			// the key as data; tenantJSONKeyProblem, above, does that
			// (tenantKeyCheck knows which objects are data maps).
			if h, _ := t["handler"].(string); h != "" {
				if why, ok := forbiddenTenantHandlers[h]; ok {
					reason = fmt.Sprintf("the %q handler %s and is admin-only", h, why)
					return
				}
				// The WAF reads its directives' files on the Caddy server;
				// only the handler an administrator's middleware profile
				// builds is allowed.
				if h == "waf" {
					if wafAllowed == nil {
						wafAllowed = s.profileWAFHandlers()
					}
					if b, _ := json.Marshal(t); !wafAllowed[string(b)] {
						reason = "the \"waf\" handler can read files from the Caddy server and is admin-only (use a middleware profile)"
						return
					}
				}
				// The cache handler can point at storage on (or reachable
				// from) the Caddy server and can be keyed without the host;
				// only the handler an administrator's middleware profile
				// builds is allowed (issue #304).
				if h == "cache" {
					if cacheAllowed == nil {
						cacheAllowed = s.profileCacheHandlers()
					}
					if b, _ := json.Marshal(t); !cacheAllowed[string(b)] {
						reason = "the \"cache\" handler can use storage on the Caddy server and is admin-only (use a middleware profile)"
						return
					}
				}
				if h == "reverse_proxy" {
					reason = reverseProxyViolation(t, g)
					if reason != "" {
						return
					}
				}
				// T-1088: zones, storage and the settings that stop
				// the server (tenant_rate_limit_guard.go).
				if h == "rate_limit" {
					reason = rateLimitTenantProblem(t)
					if reason != "" {
						return
					}
				}
				// T-1088 round 2: the variable client_ip, which a zone
				// may be keyed on.
				if h == "vars" {
					reason = tenantVarsProblem(t)
					if reason != "" {
						return
					}
				}
				if h == "map" && tenantMapDestinationShadows(t) {
					reason = "a map destination named like a request Host placeholder is admin-only"
					return
				}
				if h == "headers" {
					if req, ok := t["request"].(map[string]any); ok {
						reason = requestHostViolation(req, hostHeaderCheck(g))
						if reason != "" {
							return
						}
					}
				}
			}
			for k, child := range t {
				// Caddy expands placeholders in some keys too — header
				// field names, for one — so keys are held to the same rule.
				if containsDangerousPlaceholder(k) {
					reason = "{env.…}, {file.…} and {$…} placeholders read the Caddy server's environment and files and are admin-only"
					return
				}
				if containsBodyPlaceholder(k) { // T-1045
					reason = tenantBodyPlaceholderReason
					return
				}
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		case []map[string]any:
			for _, child := range t {
				walk(child)
			}
		case string:
			if containsDangerousPlaceholder(t) {
				reason = "{env.…}, {file.…} and {$…} placeholders read the Caddy server's environment and files and are admin-only"
			} else if containsBodyPlaceholder(t) { // T-1045
				reason = tenantBodyPlaceholderReason
			}
		}
	}
	walk(route)
	// T-1088 round 3: how many zones the route has, and how much they
	// hold together.
	if reason == "" {
		prefix := ""
		if g != nil && g.owner != 0 {
			prefix = tenantRateLimitZonePrefix(g.owner)
		}
		reason = rateLimitRouteProblem(route, prefix)
	}
	return reason
}

// reverseProxyViolation checks one reverse_proxy handler: every dial, the Host
// header it sets, dynamic upstream discovery, and an upstream forward proxy.
func reverseProxyViolation(h map[string]any, g *tenantGuard) string {
	if _, ok := h["dynamic_upstreams"]; ok {
		return "dynamic upstreams are admin-only"
	}
	// T-1091: how much of a body Caddy may hold in memory.
	if why := reverseProxyBufferProblem(h); why != "" {
		return why
	}
	check := dialCheck(g)
	checkHost := hostHeaderCheck(g)
	for _, up := range asAnySlice(h["upstreams"]) {
		if m, ok := up.(map[string]any); ok {
			if dial, _ := m["dial"].(string); dial != "" {
				if why := check(dial); why != "" {
					return why
				}
			}
		}
	}
	if headers, ok := h["headers"].(map[string]any); ok {
		if req, ok := headers["request"].(map[string]any); ok {
			if why := requestHostViolation(req, checkHost); why != "" {
				return why
			}
		}
	}
	if why := activeHealthCheckViolation(h["health_checks"], check, checkHost); why != "" {
		return why
	}
	if why := healthCheckPortViolation(h, check); why != "" {
		return why
	}
	if tr, ok := h["transport"].(map[string]any); ok {
		if np, ok := tr["network_proxy"].(map[string]any); ok {
			if u, _ := np["url"].(string); u != "" {
				if why := check(u); why != "" {
					return "forward proxy " + why
				}
			}
		}
		// The http transport's older spelling of the same setting, which
		// Caddy v2.11 still honours (T-1004).
		if raw, present := tr["forward_proxy_url"]; present && raw != nil {
			u, isStr := raw.(string)
			if !isStr {
				return "a forward proxy setting CaddyUI cannot read is admin-only"
			}
			if u != "" {
				if why := check(u); why != "" {
					return "forward proxy " + why
				}
			}
		}
		// T-1004 review round 3 (T-1006): a DNS resolver decides what every
		// upstream name of this transport connects to — one the account
		// runs can answer any name with the admin endpoint's address,
		// whatever CaddyUI resolved it to. Checking its address is not
		// enough, so a custom resolver is admin-only (at sync, a stored
		// one is left out: neutraliseTenantResolvers).
		if r, present := tr["resolver"]; present && r != nil {
			return "a custom DNS resolver for upstreams is admin-only (it decides which addresses upstream names connect to)"
		}
		// Round 5: the TLS server name (SNI) may not name a Caddy admin
		// endpoint — on a shared public address it picks the site, the
		// admin API's included.
		if tlsCfg, ok := tr["tls"].(map[string]any); ok {
			if raw, present := tlsCfg["server_name"]; present && raw != nil {
				sn, isStr := raw.(string)
				if !isStr {
					return "a TLS server name CaddyUI cannot read is admin-only"
				}
				if why := serverNameProblem(sn, g.adminDeny().names); why != "" {
					return why
				}
			}
		}
		// T-1010: TLS files read from the Caddy server.
		if why := tlsFileProblem(tr["tls"]); why != "" {
			return why
		}
		// A TLS CA pool that Caddy fetches over HTTP (provider "http",
		// also inside "lazy"): every endpoint is an address Caddy connects
		// to.
		if why := caPoolEndpointsProblem(tr["tls"], check); why != "" {
			return why
		}
	}
	return ""
}

// caPoolEndpointsProblem checks the endpoints of every HTTP-fetched CA pool
// in a transport's TLS settings.
func caPoolEndpointsProblem(v any, check func(string) string) string {
	switch t := v.(type) {
	case map[string]any:
		if p, _ := t["provider"].(string); p == "http" {
			if raw, present := t["endpoints"]; present && raw != nil {
				eps, ok := raw.([]any)
				if !ok {
					return "TLS CA endpoints CaddyUI cannot read are admin-only"
				}
				for _, ep := range eps {
					es, isStr := ep.(string)
					if !isStr {
						return "TLS CA endpoints CaddyUI cannot read are admin-only"
					}
					if why := check(es); why != "" {
						return "TLS CA endpoint " + why
					}
				}
			}
		}
		for _, k := range sortedKeys(t) {
			if why := caPoolEndpointsProblem(t[k], check); why != "" {
				return why
			}
		}
	case []any:
		for _, x := range t {
			if why := caPoolEndpointsProblem(x, check); why != "" {
				return why
			}
		}
	}
	return ""
}

// healthCheckPortViolation checks an active health check's port (round 5):
// without an active `upstream`, Caddy health-checks every upstream's host on
// that port instead of the upstream's own, so each host is held to the
// rules on that port. (With `upstream` set Caddy ignores the port; the
// upstream is checked by activeHealthCheckViolation.)
func healthCheckPortViolation(h map[string]any, check func(string) string) string {
	hc, _ := h["health_checks"].(map[string]any)
	act, _ := hc["active"].(map[string]any)
	if act == nil {
		return ""
	}
	raw, present := act["port"]
	if !present || raw == nil {
		return ""
	}
	if up, _ := act["upstream"].(string); up != "" {
		return ""
	}
	f, ok := raw.(float64)
	if !ok || f != math.Trunc(f) || f < 0 || f > 65535 {
		return "an active health check port CaddyUI cannot read is admin-only"
	}
	if f == 0 {
		return ""
	}
	port := strconv.Itoa(int(f))
	for _, up := range asAnySlice(h["upstreams"]) {
		m, _ := up.(map[string]any)
		dial, _ := m["dial"].(string)
		if dial == "" {
			continue
		}
		_, host, _, err := splitGuardAddress(dial)
		if err != nil || host == "" {
			continue // the dial itself is refused
		}
		if why := check(net.JoinHostPort(host, port)); why != "" {
			return "active health check port " + why
		}
	}
	return ""
}

// serverNamePlaceholders are the TLS server names with a placeholder a
// non-admin may use: the request's own host (what CaddyUI's own TLS
// upstream option sets) and the upstream's host (the dial).
var serverNamePlaceholders = map[string]bool{
	"{http.request.host}":                true,
	"{http.reverse_proxy.upstream.host}": true,
}

// serverNameProblem checks a reverse_proxy transport's TLS server name.
func serverNameProblem(sn string, adminNames map[string]bool) string {
	if strings.ContainsAny(sn, "{}") {
		if serverNamePlaceholders[sn] {
			return ""
		}
		return "placeholders in a TLS server name are admin-only"
	}
	if adminNames[normalizeGuardHost(sn)] {
		return "the TLS server name of a Caddy admin endpoint is not allowed"
	}
	return ""
}

// adminNameHostProblem refuses a route whose host matchers name a Caddy
// admin endpoint, or a wildcard ("*.example.com") covering one.
func adminNameHostProblem(route any, adminNames map[string]bool) string {
	if len(adminNames) == 0 {
		return ""
	}
	covers := func(h string) bool {
		n := normalizeGuardHost(h)
		if adminNames[n] {
			return true
		}
		if rest, ok := strings.CutPrefix(n, "*."); ok {
			for name := range adminNames {
				if label, ok := strings.CutSuffix(name, "."+rest); ok && label != "" && !strings.Contains(label, ".") {
					return true
				}
			}
		}
		return false
	}
	var bad string
	var walk func(v any)
	walk = func(v any) {
		if bad != "" {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for _, set := range asAnySlice(t["match"]) {
				if m, ok := set.(map[string]any); ok {
					for _, h := range asAnySlice(m["host"]) {
						if hs, _ := h.(string); hs != "" && covers(hs) {
							bad = hs
							return
						}
					}
				}
			}
			for _, k := range sortedKeys(t) {
				walk(t[k])
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	walk(route)
	if bad != "" {
		return fmt.Sprintf("the host name %q is a Caddy admin endpoint's (or covers one) and cannot be served by a non-admin account", bad)
	}
	return ""
}

// dialCheck is the check of an address Caddy connects to, phrased for a
// message.
func dialCheck(g *tenantGuard) func(string) string {
	return func(dial string) string {
		if why := g.dialProblem(dial, false); why != "" {
			return fmt.Sprintf("upstream %q: %s", dial, why)
		}
		return ""
	}
}

// hostHeaderCheck is the check of a Host header value, phrased for a
// message.
func hostHeaderCheck(g *tenantGuard) func(string) string {
	return func(v string) string {
		if why := g.dialProblem(v, true); why != "" {
			return fmt.Sprintf("upstream %q: %s", v, why)
		}
		return ""
	}
}

// requestHostPlaceholders are the Host values that equal the request's own
// Host (T-1004 review): the client sent it and the route's host matcher
// accepted it, so setting Host to it is what Caddy does by default. Only
// the whole value counts. {http.request.host} and {http.request.hostport}
// are resolved by the HTTP server's own placeholders, which nothing a
// route sets can shadow (they are looked up before any handler's). The
// short forms are no placeholders in JSON: Caddy leaves them as literal
// text — unless a map handler names them as its destination, which
// tenantRouteViolation refuses (tenantMapDestinationShadows).
var requestHostPlaceholders = map[string]bool{
	"{http.request.host}":     true,
	"{http.request.hostport}": true,
	"{host}":                  true,
	"{hostport}":              true,
	// The adapted form of a Caddyfile `header_up Host {upstream_hostport}`
	// (T-1004 review round 3): the address the reverse_proxy dials, which
	// the rules already hold. Set by the reverse_proxy before it applies its
	// header operations; elsewhere unset, so literal text.
	"{http.reverse_proxy.upstream.hostport}": true,
}

// requestHostViolation checks the request header operations of a
// reverse_proxy or a headers handler ("request": a HeaderOps); see
// scanRequestHostOps.
func requestHostViolation(req map[string]any, check func(string) string) string {
	why, _ := scanRequestHostOps(req, check, false)
	return why
}

// scanRequestHostOps checks (fix=false: returns the first reason) or repairs
// (fix=true: removes every offending operation, reports whether it did) the
// request header operations of a reverse_proxy or a headers handler. A Host
// set there becomes the request's Host, which a reverse_proxy later in the
// route sends on (a headers handler ahead of it sets it just as well as the
// reverse_proxy's own headers), so for a non-admin:
//
//   - set Host: each value is held to the upstream rules, or is the
//     request's own Host (requestHostPlaceholders);
//   - add or replace on Host: admin-only (add appends the value Caddy
//     takes, replace edits it);
//   - any operation on "*": admin-only — replace "*" edits every value,
//     the Host entry Caddy puts in the map before it applies the
//     operations included (caddyhttp/headers ApplyToRequest, v2.11.9);
//   - a placeholder in a header name: admin-only (Caddy expands it before
//     it looks for Host);
//   - operations CaddyUI cannot read (not an object): admin-only.
//
// delete is allowed, also of Host or "*": it can only empty the Host, and
// a request without one is sent to the upstream with the upstream's own
// address as its Host — the dial, which the rules already hold.
// Header names are compared as Caddy compares them after canonicalising,
// and more widely (any case, spaces trimmed).
func scanRequestHostOps(req map[string]any, check func(string) string, fix bool) (why string, changed bool) {
	for _, op := range []string{"add", "set", "replace"} {
		raw, present := req[op]
		if !present || raw == nil {
			continue
		}
		m, ok := raw.(map[string]any)
		if !ok {
			if why == "" {
				why = "request header settings CaddyUI cannot read are admin-only"
			}
			if !fix {
				return why, false
			}
			delete(req, op)
			changed = true
			continue
		}
		for _, k := range sortedKeys(m) {
			name := strings.TrimSpace(k)
			var w string
			switch {
			case strings.Contains(k, "{"):
				w = "placeholders in a request header name are admin-only"
			case name == "*":
				w = "request header operations on every header (\"*\") can change the Host header and are admin-only"
			case strings.EqualFold(name, "Host") && op != "set":
				w = "changing the Host header other than by setting it is admin-only"
			case strings.EqualFold(name, "Host"):
				w = hostValueProblem(m[k], check)
			}
			if w == "" {
				continue
			}
			if why == "" {
				why = w
			}
			if !fix {
				return why, false
			}
			delete(m, k)
			changed = true
		}
		if fix && len(m) == 0 {
			delete(req, op)
		}
	}
	return why, changed
}

// hostValueProblem checks the values of a request "set Host".
func hostValueProblem(v any, check func(string) string) string {
	vals, ok := v.([]any)
	if !ok {
		return "a Host header value CaddyUI cannot read is admin-only"
	}
	for _, hv := range vals {
		sv, isStr := hv.(string)
		if !isStr {
			return "a Host header value CaddyUI cannot read is admin-only"
		}
		if sv == "" || requestHostPlaceholders[sv] {
			continue
		}
		if why := check(sv); why != "" {
			return "Host override " + why
		}
	}
	return ""
}

// tenantMapDestinationShadows reports whether a map handler's destinations
// name a placeholder allowed as a Host value (requestHostPlaceholders): a
// map answers for any placeholder nothing else has set ({host} in JSON, or
// {http.reverse_proxy.upstream.hostport} before a reverse_proxy ran), which
// would give that Host value a value of the route's choosing.
func tenantMapDestinationShadows(h map[string]any) bool {
	for _, d := range asAnySlice(h["destinations"]) {
		ds, _ := d.(string)
		if requestHostPlaceholders[ds] {
			return true
		}
	}
	return false
}

// neutraliseTenantHostHeaders removes, in place, every request header
// operation scanRequestHostOps refuses from the headers handlers and
// reverse_proxy handlers of route (a jsonRoundTrip value), so a stored row
// that sets Host as a non-admin may not loses that operation instead of
// the whole site (the save refuses it, with the reason). It reports
// whether anything changed.
func (s *Server) neutraliseTenantHostHeaders(g *tenantGuard, route any) bool {
	check := hostHeaderCheck(g)
	changed := false
	fix := func(req map[string]any) {
		if _, c := scanRequestHostOps(req, check, true); c {
			changed = true
		}
	}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			switch h, _ := t["handler"].(string); h {
			case "headers":
				if req, ok := t["request"].(map[string]any); ok {
					fix(req)
				}
			case "reverse_proxy":
				if hd, ok := t["headers"].(map[string]any); ok {
					if req, ok := hd["request"].(map[string]any); ok {
						fix(req)
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(route)
	return changed
}

// activeHealthCheckViolation checks a reverse_proxy's active health checks
// for a non-admin. Caddy sends them itself, on a timer: `upstream` is
// dialed in place of the upstreams (so it is held to the upstream rules,
// as is a Host header), and following redirects would let the upstream
// send the probe anywhere — the Caddy admin API included, whose answer
// `expect_body` could then test. Like CaddyUI's own health checks for
// non-admins, the probe may only GET or HEAD, without a body. A port
// override is allowed: it stays on an upstream host the rules allowed.
// Passive health checks and load-balancing retries send no requests of
// their own.
func activeHealthCheckViolation(v any, check, checkHost func(string) string) string {
	hc, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	act, ok := hc["active"].(map[string]any)
	if !ok {
		if _, present := hc["active"]; present && hc["active"] != nil {
			return "active health check settings CaddyUI cannot read are admin-only"
		}
		return ""
	}
	if raw, present := act["upstream"]; present {
		up, isStr := raw.(string)
		if !isStr {
			return "an active health check upstream CaddyUI cannot read is admin-only"
		}
		if why := check(up); why != "" {
			return "active health check " + why
		}
	}
	if v := act["follow_redirects"]; v != nil && !isFalse(v) {
		return "active health checks that follow redirects are admin-only"
	}
	if v, ok := act["interval"]; ok && durationBelow(v, time.Second) {
		return "active health checks may run at most once a second for non-admin accounts"
	}
	if m := act["method"]; m != nil {
		method, isStr := m.(string)
		if !isStr {
			method = "?"
		}
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "", "GET", "HEAD":
		default:
			return "active health checks are limited to GET and HEAD for non-admin accounts"
		}
	}
	if b := act["body"]; b != nil && b != "" {
		return "an active health check request body is admin-only"
	}
	if hdrs, ok := act["headers"].(map[string]any); ok {
		for k, v := range hdrs {
			// Caddy replaces placeholders in these names before it looks
			// for Host.
			if strings.Contains(k, "{") {
				return "placeholders in an active health check header name are admin-only"
			}
			if !strings.EqualFold(strings.TrimSpace(k), "Host") {
				continue
			}
			for _, hv := range asAnySlice(v) {
				if sv, _ := hv.(string); sv != "" {
					if why := checkHost(sv); why != "" {
						return "active health check Host header " + why
					}
				}
			}
		}
	} else if act["headers"] != nil {
		return "active health check headers CaddyUI cannot read are admin-only"
	}
	return ""
}

func isFalse(v any) bool { b, ok := v.(bool); return ok && !b }

func asAnySlice(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case []string:
		out := make([]any, len(t))
		for i, s := range t {
			out[i] = s
		}
		return out
	case []map[string]any:
		out := make([]any, len(t))
		for i, m := range t {
			out[i] = m
		}
		return out
	}
	return nil
}

// neutraliseTenantPlaceholders rewrites {env.X} / {file.X} inside every string
// of v (in place, for maps and slices) to a form Caddy leaves as literal text.
// It reports whether anything changed.
func neutraliseTenantPlaceholders(v any) (any, bool) {
	changed := false
	var rec func(x any) any
	rec = func(x any) any {
		switch t := x.(type) {
		case string:
			if neutralisedPlaceholderRe.MatchString(t) {
				changed = true
				return neutralisedPlaceholderRe.ReplaceAllString(t, "{blocked-$2.")
			}
			return t
		case map[string]any:
			for k, child := range t {
				t[k] = rec(child)
			}
			// Keys too (header field names are expanded by Caddy).
			for k, child := range t {
				if neutralisedPlaceholderRe.MatchString(k) {
					changed = true
					delete(t, k)
					t[neutralisedPlaceholderRe.ReplaceAllString(k, "{blocked-$2.")] = child
				}
			}
			return t
		case []any:
			for i, child := range t {
				t[i] = rec(child)
			}
			return t
		case []map[string]any:
			for i, child := range t {
				rec(child)
				t[i] = child
			}
			return t
		}
		return x
	}
	return rec(v), changed
}

// isTenantOwner reports whether a row's owner is a NON-admin account — the only
// owners the tenant guard restricts. An empty owner (global, admin-managed) is
// trusted; so is a row owned by an administrator's own user id, which some paths
// create (the JSON import assigns the importing user). A row owned by a user
// that no longer exists is treated as a tenant: restricting it is the safe
// reading of "we cannot tell".
func (s *Server) isTenantOwner(owner sql.NullInt64) bool {
	if !owner.Valid {
		return false
	}
	if s == nil || s.DB == nil {
		return true
	}
	u, err := models.GetUserByID(s.DB, owner.Int64)
	if err != nil || u == nil {
		return true
	}
	return !isAdminUser(u)
}

// tenantRowRef names the row a route sanitizeTenantRoute judges comes from.
type tenantRowRef struct {
	kind  string // models.FleetResourceProxy, ...Redirect, ...RawRoute
	id    int64  // 0: a row not saved yet (a preview)
	what  string // for the log: "proxy host a.example.test"
	owner sql.NullInt64
}

// sanitizeTenantRoute is the sync-time enforcement. For a row owned by a
// non-admin (owner.Valid) it neutralises process-reading placeholders and
// the settings a non-admin may no longer save that can be left out alone,
// and refuses a route that fails tenantRouteViolation; admin-owned rows
// pass through untouched. ok=false means: do not deploy this route. In a
// real sync (g.notes) the outcome is noted in the Activity Log when it
// changes (noteTenantRouteState); a preview notes nothing.
func (s *Server) sanitizeTenantRoute(g *tenantGuard, ref tenantRowRef, route any) (any, bool) {
	// T-1088 round 3: a row held for its account's rate-limit budget.
	if g.rateBudgetHeld(ref) {
		if g.notes {
			s.noteTenantRouteState(ref, tenantStateRateBudget)
		}
		return nil, false
	}
	out, ok, state, judged := s.sanitizeTenantRouteState(g, ref.owner, ref.what, route)
	if judged && g.notes {
		s.noteTenantRouteState(ref, state)
	}
	if judged && ok {
		g.recordOutput(ref.kind, ref.id, out) // T-1079 review M1
	}
	return out, ok
}

// tenantStateSkipped is the noteTenantRouteState state of a row that is not
// deployed (or, for an Advanced route, not all of its routes are).
const tenantStateSkipped = "skipped"

// tenantStateRateBudget is the noteTenantRouteState state of a row held for
// its account's rate-limit budget (planTenantRateBudget, T-1088): not
// deployed, with that reason, which saving the row would not show.
const tenantStateRateBudget = "skipped: rate-limit budget"

// sanitizeTenantRouteState is sanitizeTenantRoute without the note: state is
// "" (deployed as stored), tenantStateSkipped, or what was left out;
// judged is false for an admin-owned row.
func (s *Server) sanitizeTenantRouteState(g *tenantGuard, owner sql.NullInt64, what string, route any) (out any, ok bool, state string, judged bool) {
	if route == nil || !s.isTenantOwner(owner) {
		return route, true, "", false
	}
	g = g.forOwner(owner.Int64)
	route, err := jsonRoundTrip(route)
	if err != nil {
		log.Printf("caddy sync: %s: route skipped, it could not be read", what)
		return nil, false, tenantStateSkipped, true
	}
	g.prefetch(tenantRouteNames(route))
	var altered []string
	route, changed := neutraliseTenantPlaceholders(route)
	if changed {
		log.Printf("caddy sync: %s: neutralised {env.…}/{file.…} placeholders in a non-admin-owned route", what)
		altered = append(altered, "placeholders that read the server")
	}
	// Active health check settings a non-admin may no longer save are
	// dropped rather than taking the whole site offline on upgrade.
	if s.neutraliseTenantHealthChecks(g, route) {
		log.Printf("caddy sync: %s: active health check settings not allowed for a non-admin owner were left out", what)
		altered = append(altered, "active health check settings")
	}
	// So are request header operations that would set the Host header in a
	// way a non-admin may not (T-1004 review): a custom header, a rename
	// or replace rule, or an administrator's middleware profile.
	if s.neutraliseTenantHostHeaders(g, route) {
		log.Printf("caddy sync: %s: request header operations on Host not allowed for a non-admin owner were left out", what)
		altered = append(altered, "request header operations on Host")
	}
	// And a custom upstream DNS resolver (T-1004 review round 3).
	if neutraliseTenantResolvers(route) {
		log.Printf("caddy sync: %s: a custom upstream DNS resolver, not allowed for a non-admin owner, was left out", what)
		altered = append(altered, "upstream DNS resolver")
	}
	// And upstream TLS file settings (T-1010).
	if neutraliseTenantTLSFiles(route) {
		log.Printf("caddy sync: %s: upstream TLS file settings, not allowed for a non-admin owner, were left out", what)
		altered = append(altered, "upstream TLS files")
	}
	// T-1124: every reverse_proxy transport gets a response header limit
	// of 1 MiB (Go's is 10 MiB when unset) and a response header timeout;
	// a larger stored limit is lowered rather than the route held.
	if applyTenantTransportDefaults(route) {
		log.Printf("caddy sync: %s: an upstream response header limit over 1 MB was lowered to 1 MB for a non-admin owner", what)
		altered = append(altered, "upstream response header limit lowered to 1 MB")
	}
	if why := s.tenantRouteViolationG(g, route); why != "" {
		// why is derived from the route, which carries header and API-key
		// values, so it is not written to the log; the owner sees the full
		// reason as a form error when saving the resource.
		log.Printf("caddy sync: %s: route skipped, not allowed for a non-admin owner", what)
		return nil, false, tenantStateSkipped, true
	}
	// T-1088: the route's rate-limit zones go out in the owner's own
	// namespace, so no other account's zone and no per-host zone of
	// CaddyUI's can be named (tenant_rate_limit_guard.go).
	namespaceTenantRateLimitZones(route, tenantRateLimitZonePrefix(owner.Int64))
	// T-0976: when the sync's target Caddy has the guarded transport module,
	// every upstream dial of this route is checked against the deny set.
	route, ok = s.applyGuardedTransport(owner, what, route)
	if !ok {
		return nil, false, tenantStateSkipped, true
	}
	return route, true, strings.Join(altered, ", "), true
}

// noteTenantRouteStateIf is noteTenantRouteState in a real sync only.
func (s *Server) noteTenantRouteStateIf(g *tenantGuard, ref tenantRowRef, state string) {
	if g != nil && g.notes {
		s.noteTenantRouteState(ref, state)
	}
}

// noteTenantRouteState records a non-admin row's sync outcome and writes one
// Activity Log entry when it changes (T-1004 review): the row is not
// deployed, is deployed without some of its settings, or is deployed as
// saved again. The entry names the row, never its values. State is kept in
// memory, so a restart notes each such row once more.
func (s *Server) noteTenantRouteState(ref tenantRowRef, state string) {
	if s == nil || s.DB == nil || ref.id == 0 {
		return
	}
	key := ref.kind + ":" + strconv.FormatInt(ref.id, 10)
	s.tenantNoteMu.Lock()
	if s.tenantRouteNotes == nil {
		s.tenantRouteNotes = map[string]string{}
	}
	prev, known := s.tenantRouteNotes[key]
	if state == "" {
		delete(s.tenantRouteNotes, key)
	} else {
		s.tenantRouteNotes[key] = state
	}
	s.tenantNoteMu.Unlock()
	if state == prev && known == (state != "") {
		return
	}
	prefix := map[string]string{models.FleetResourceProxy: "proxy", models.FleetResourceRedirect: "redirect", models.FleetResourceRawRoute: "raw"}[ref.kind]
	if prefix == "" {
		prefix = ref.kind
	}
	target := fmt.Sprintf("%s:%d", prefix, ref.id)
	sid := models.FleetResourceServerID(s.DB, ref.kind, ref.id)
	switch {
	case state == tenantStateSkipped:
		_ = models.LogActivity(s.DB, sid, "system", "tenant_route_skipped", target,
			ref.what+": not deployed, it breaks a rule for non-admin accounts (saving it shows which)", false)
	case state == tenantStateRateBudget:
		_ = models.LogActivity(s.DB, sid, "system", "tenant_route_skipped", target,
			ref.what+": not deployed: with it, the rate limits of this account's rows on this server would together allow more than "+formatThousands(tenantRateLimitAccountEvents)+" requests per window, the limit for a non-admin account (its newest rows are left out first). Lower or remove rate limits to deploy it again.", false)
	case state == tenantStateClientAuthCA:
		_ = models.LogActivity(s.DB, sid, "system", "tenant_route_skipped", target,
			ref.what+": not deployed: its client certificate CA files are not the ones an administrator set for it, and a non-admin account may not choose files Caddy reads from the server. An administrator can review the files on the host's edit page and approve them there; turning client certificate authentication off deploys it without them.", false)
	case state != "":
		_ = models.LogActivity(s.DB, sid, "system", "tenant_route_altered", target,
			ref.what+": deployed without settings non-admin accounts may not use ("+state+"; saving it shows which)", false)
	case known:
		_ = models.LogActivity(s.DB, sid, "system", "tenant_route_restored", target,
			ref.what+": deployed as saved again", true)
	}
}

// tenantMaxNestingDepth is how deeply a non-admin's own Caddyfile text (an
// Advanced route's source, a proxy host's Advanced config) may nest blocks
// (issue #184 round 8). Caddy's adapter copies a block's tokens once per
// enclosing block, so deep nesting costs memory out of proportion to the
// text's size. Real configurations nest a handful of levels; 32 leaves room
// for anything hand-written. tenantMaxBlockNestingDepth applies to the text
// CaddyUI builds around it (the synthetic site an Advanced config is
// adapted in, the exported block, which may place it inside `route` or the
// generated reverse_proxy), so text that passed at save time is never
// refused later for the wrapping alone.
const (
	tenantMaxNestingDepth      = 32
	tenantMaxBlockNestingDepth = tenantMaxNestingDepth + 8
)

// maxTenantCaddyfileBytes caps a non-admin's own Caddyfile text: a proxy
// host's Advanced config (parseProxyHostForm) and an Advanced route's
// source (issue #184 round 8), checked before the text is adapted.
const maxTenantCaddyfileBytes = caddy.MaxTenantCaddyfileBytes

// tenantCaddyfileTooLarge is the refusal for text over maxTenantCaddyfileBytes.
func tenantCaddyfileTooLarge(what string) string {
	return fmt.Sprintf("Not allowed for a non-admin account: %s is too large (the limit is %d KiB). Ask an administrator.", what, maxTenantCaddyfileBytes>>10)
}

// tenantTextViolation checks free text a non-admin submits that Caddy will
// parse as a Caddyfile, for an account that may import no snippet at all.
// Server code holds tenant text to the administrator's snippets with
// s.tenantOwnTextViolation / s.tenantBlockTextViolation instead.
func tenantTextViolation(text string) string {
	return tenantTextViolationWith(text, nil, tenantMaxNestingDepth, maxTenantCaddyfileBytes)
}

// tenantMaxImports is how many `import` lines a non-admin's own text may
// hold (issue #184 round 10). A snippet is imported where it is needed —
// a site's headers, its logging, its TLS — so real configurations import a
// few; 16 leaves ample room. Each import is also charged its expanded
// size and depth (tenantImportCost).
const tenantMaxImports = 16

// tenantTextViolationWith is tenantTextRules for text whose imports may
// only name the snippets in names, each counted as empty.
func tenantTextViolationWith(text string, names map[string]bool, maxDepth, maxBytes int) string {
	snippets := tenantSnippetSet{}
	for n := range names {
		snippets[n] = caddy.CaddyfileSnippet{Name: n}
	}
	return tenantTextRules(text, snippets, maxDepth, maxBytes)
}

// tenantSnippetSet is the administrator's snippets, by name, as the tenant
// text rules see them: what a non-admin may import, and what each import
// costs.
type tenantSnippetSet map[string]caddy.CaddyfileSnippet

// tenantSnippetUnavailable is the refusal for an `import` of a name a
// non-admin may not import: one the administrator did not define, or one
// withheld from non-admins (issue #184 round 12: the same words for both,
// so the message does not tell a non-admin what the administrator's
// Caddyfile holds; adminSnippetSet logs why a snippet is withheld).
func tenantSnippetUnavailable(name string) string {
	return fmt.Sprintf("the snippet %q is not available; `import` may only name a snippet the administrator made available in the server Caddyfile (any other name is read as a file on the Caddy server)", name)
}

// tenantTextRules checks free text a non-admin submits that Caddy will
// parse as a Caddyfile (a proxy host's Advanced config, an Advanced
// route's Caddyfile source, a pasted Caddyfile), reading it the way
// Caddy's lexer does. It refuses:
//   - env/file placeholders and {$…}, anywhere in the raw text ({$…} is
//     expanded before Caddy lexes the file);
//   - text over maxBytes, when maxBytes is not 0, and blocks nested deeper
//     than maxDepth (issue #184 round 8): Caddy's adapter needs memory in
//     proportion to the text's tokens times their depth, and a non-admin's
//     text is adapted by the live Caddy on every sync. An `import` counts
//     as the snippet it expands to (round 10): its size is added to the
//     text's, and its nesting to the depth the import sits at;
//   - more than tenantMaxImports `import` lines (round 10);
//   - text that cannot be read as a Caddyfile, so nothing CaddyUI cannot
//     read that way reaches Caddy;
//   - a `}` with another token after it on its line (round 15; a comment
//     may follow it);
//   - trusted_ca_cert_file and trusted_leaf_cert_file (v2.78.2): Caddy
//     reads their file while adapting the text;
//   - snippet definitions, in any form Caddy reads as one, and the
//     placeholders Caddy replaces in a snippet's tokens on import — a
//     snippet defined in the same text can turn an argument into a second,
//     nested `import` of a file (round 7);
//   - the word `import` anywhere but at the head of a line;
//   - an `import` of anything but a snippet the administrator defined
//     (snippets: the definitions in CADDYFILE_PATH, see adminSnippetSet).
//     Caddy reads any other name as a file path relative to its working
//     directory, so `import secrets` reads a file there and a parse error
//     echoes it (round 8). With no administrator snippets, every `import`
//     is refused;
//   - an `import` inside another `import`'s block (round 12): Caddy ends
//     an import's block by comparing line numbers, which the copies a
//     snippet makes of the importer's block repeat, so an import inside
//     one can take the following copy as its own block, at every level —
//     an expansion without bound;
//   - in an `import`'s block, a `{` or `}` with more on its line, and, for
//     a snippet that uses `{blocks.…}`, a matcher definition, snippet name
//     or `import` right after a key (round 14): Caddy starts a line with
//     the first word of the block, and with a key's first value, wherever
//     the snippet puts them, so the rules must see those words where a
//     line starts too.
//
// The checks that need tokens run on tokens, so a comment, or text inside
// one quoted value, is never mistaken for a directive.
func tenantTextRules(text string, snippets tenantSnippetSet, maxDepth, maxBytes int) string {
	why, _, _ := tenantTextCheck(text, snippets, tenantTextLimits{maxDepth: maxDepth, maxBytes: maxBytes})
	return why
}

// tenantTextLimits are the limits tenantTextCheck applies.
type tenantTextLimits struct {
	maxDepth, maxBytes int
	// topLevel says that an import at block depth 0 of the text is at the
	// top level of the file Caddy parses (the text is a whole Caddyfile,
	// or exactly what is sent to the adapter), not inside a site block
	// CaddyUI wraps around it.
	topLevel bool
}

// tenantTextCheck is tenantTextRules; it also returns the size and depth
// the text was counted at (what the limits were held against), for the
// differential test of the cost model.
func tenantTextCheck(text string, snippets tenantSnippetSet, lim tenantTextLimits) (string, int64, int) {
	maxDepth, maxBytes := lim.maxDepth, lim.maxBytes
	if maxBytes > 0 && len(text) > maxBytes {
		return fmt.Sprintf("the text is too large (the limit is %d KiB)", maxBytes>>10), 0, 0
	}
	if containsDangerousPlaceholder(text) {
		return "{env.…}, {file.…} and {$…} placeholders read the Caddy server's environment and files and are admin-only", 0, 0
	}
	use, ok := caddy.CaddyfileImportUse(text)
	if !ok {
		return "the text could not be read as a Caddyfile (check for an unclosed quote or heredoc, or a trailing backslash)", 0, 0
	}
	if use.MaxDepth > maxDepth {
		return fmt.Sprintf("blocks are nested %d levels deep; the limit is %d", use.MaxDepth, maxDepth), 0, 0
	}
	if use.SnippetDefined {
		return "snippet definitions — `(name) { … }` — are admin-only", 0, 0
	}
	// v2.78.2 (T-1437): Caddy reads these files while it adapts the text.
	if use.AdaptFileRead {
		return "trusted_ca_cert_file and trusted_leaf_cert_file read files on the Caddy server and are admin-only", 0, 0
	}
	if use.SnippetPlaceholder {
		return "{args…} and {block…} placeholders are for snippets, which non-admin accounts cannot define", 0, 0
	}
	// Issue #184 round 15: Caddy closes a block at a `}` wherever it sits
	// on its line; text in which a `}` is followed by more on its line is
	// refused, so the rules below read every block where Caddy does.
	if use.CloseNotLast {
		return "a closing `}` must end its line; put what follows it on the next line", 0, 0
	}
	if use.ImportAsArgument {
		return "`import` may only start a line that imports a snippet by name", 0, 0
	}
	for _, arg := range use.Arguments {
		sn, ok := snippets[arg]
		if !ok || sn.Withheld != "" || !snippetNameRe.MatchString(arg) {
			return tenantSnippetUnavailable(arg), 0, 0
		}
	}
	if len(use.Arguments) > tenantMaxImports {
		return fmt.Sprintf("the text has %d `import` lines; the limit is %d", len(use.Arguments), tenantMaxImports), 0, 0
	}
	for _, imp := range use.Imports {
		if imp.BraceArg {
			return "an `import` argument may not be a lone `{` or `}`: in the snippet it opens or closes a block", 0, 0
		}
		if imp.ArgImport {
			return "an `import` argument may not hold the word `import`", 0, 0
		}
		if imp.ArgNewline {
			return "an `import` argument may not hold a line break", 0, 0
		}
		// T-0935: the snippet's text, or another argument, could complete
		// a placeholder an argument starts (`{file` + `.` + `/etc/x}`).
		if imp.ArgPlaceholder {
			return "an `import` argument may not hold {env, {file or {$, or open a `{` it does not close", 0, 0
		}
		if imp.ArgEmpty && snippets[imp.Name].MatcherNameArgs {
			return fmt.Sprintf("the snippet %q names a matcher after its arguments, so an `import` of it may not pass an empty argument", imp.Name), 0, 0
		}
		if imp.InMatcherDef {
			return "an `import` may not be written inside a matcher definition", 0, 0
		}
		if imp.Within != 0 {
			return "an `import` may not be written inside the block of another `import`", 0, 0
		}
		// Issue #184 round 14: what Caddy reads as the start of a line in
		// an import's block must start one in the text too.
		if imp.BlockBraceNotLast {
			return "in the block of an `import`, `{` and `}` must end their line (the block's content starts on the line after the `{`)", 0, 0
		}
		if snippets[imp.Name].BlockKeyed {
			for _, a := range imp.KeyArgs {
				if caddy.CaddyfileLineStartSensitive(a.Text) {
					return fmt.Sprintf("the snippet %q puts the rest of a line of the `import`'s block where a line starts, so a matcher definition (`@name`), a snippet name or `import` may not follow the line's first word there; write it on a line of its own", imp.Name), 0, 0
				}
			}
		}
		if lim.topLevel && imp.Depth == 0 && snippetUnsafeAtTopLevel(snippets[imp.Name], imp.ArgCount) {
			return fmt.Sprintf("the snippet %q can only be imported inside a site block", imp.Name), 0, 0
		}
	}
	size, depth, why := snippets.importsCost(use.Imports, viewSize)
	if why != "" {
		return why, 0, 0
	}
	// Issue #184 round 13: the text's own tokens are weighed too (an
	// empty token costs Caddy as much as a short one).
	size = satAdd(size, int64(max(len(text), use.Weight)))
	// Issue #184 round 13: a site block is adapted once for every listener
	// port its addresses name, so a whole Caddyfile is charged that many
	// times over (a site on both http:// and https:// counts twice).
	if lim.topLevel && use.SiteListeners > 1 {
		size = satMul(size, int64(use.SiteListeners))
	}
	depth = max(depth, use.MaxDepth)
	if maxBytes > 0 && size > int64(maxBytes) {
		return fmt.Sprintf("the text is too large once the snippets it imports are counted (%d KiB; the limit is %d KiB, and every token counts as at least %d bytes)", (size+1023)>>10, maxBytes>>10, caddy.CaddyfileMinTokenWeight), size, depth
	}
	if depth > maxDepth {
		return fmt.Sprintf("blocks are nested %d levels deep once the snippets it imports are counted; the limit is %d", depth, maxDepth), size, depth
	}
	copies := tenantMatcherCopies(use, snippets)
	// Issue #184 round 14: like the size, matcher copies are made once per
	// listener port of the widest site block.
	if lim.topLevel && use.SiteListeners > 1 {
		copies = satMul(copies, int64(use.SiteListeners))
	}
	if copies > tenantMaxMatcherCopyBytes {
		return fmt.Sprintf("named matchers would be copied into the adapted config too often (%d KiB of matcher definitions times references; the limit is %d KiB) — reference each named matcher fewer times, or keep matcher definitions short", (copies+1023)>>10, tenantMaxMatcherCopyBytes>>10), size, depth
	}
	return "", size, depth
}

// tenantMaxMatcherCopyBytes bounds how much named-matcher definition text
// a non-admin's text may have Caddy copy (issue #184 round 13): Caddy puts
// a named matcher's whole definition into every handler that names it, so
// 3720 references to two 8000-token path matchers in 64 KiB of text
// adapted to 119 MB of JSON and peaked at 2.6 GB. The product of every
// reference and the weight of every definition (an upper bound: a
// reference copies one definition) is held to this; see
// MaxCaddyfileNestingDepth in the caddy package for the measurement.
const tenantMaxMatcherCopyBytes = 1 << 20

// tenantMatcherCopies is references × definition weight for text, the
// snippets it imports included (viewRefs, viewDefs). Errors in the import
// cost were already reported by the size view, which runs first.
func tenantMatcherCopies(use caddy.CaddyfileImports, snippets tenantSnippetSet) int64 {
	refs, _, _ := snippets.importsCost(use.Imports, viewRefs)
	defs, _, _ := snippets.importsCost(use.Imports, viewDefs)
	refs = satAdd(refs, int64(use.Refs))
	defs = satAdd(defs, int64(use.DefWeight))
	return satMul(refs, defs)
}

// snippetUnsafeAtTopLevel reports whether importing sn with nargs
// arguments at the top level of the file, outside any site block, can make
// Caddy's parser fail (issue #184 round 12), or opens a site block on more
// than one address there (round 13: the block is adapted once per
// listener, which the size limit does not count): at the top level Caddy's
// parser fails with an index out of range when the snippet's first token
// expands to nothing (a variadic `{args[…]}` with an empty range, or the
// importer's block), and an `import` the snippet holds outside any block
// of its own runs at the top level too, with arguments that may expand to
// any number of tokens.
func snippetUnsafeAtTopLevel(sn caddy.CaddyfileSnippet, nargs int) bool {
	if sn.First == "import" || caddy.CaddyfileVariadicEmpty(sn.First, nargs) ||
		sn.First == "{block}" || strings.HasPrefix(sn.First, "{blocks.") {
		return true
	}
	// Round 13: a block it opens there is a site block, adapted once per
	// listener its addresses name; only a single address is counted for.
	if sn.HeadKeys > 1 {
		return true
	}
	// Round 14: the importer's block put in at the snippet's own top level
	// lands at the top level of the file, where its lines are site
	// addresses and site blocks the rules counted as nested ones.
	if sn.BlockDepth == 0 {
		return true
	}
	for _, imp := range sn.Imports {
		if imp.Depth == 0 {
			return true
		}
	}
	return false
}

// tenantTextRefusalIsOwn reports whether text is refused by the tenant
// rules on its own — whatever the administrator's snippets hold — rather
// than because of them (issue #184 round 12, for the upgrade migration):
// it is checked again with every name it imports defined as an empty
// snippet. A refusal that goes away then depends on the administrator's
// Caddyfile (a snippet missing, withheld, too large), which may change.
func tenantTextRefusalIsOwn(text string, lim tenantTextLimits) bool {
	names := map[string]bool{}
	if args, ok := caddy.CaddyfileImportArguments(text); ok {
		for _, a := range args {
			names[a] = true
		}
	}
	snippets := tenantSnippetSet{}
	for n := range names {
		snippets[n] = caddy.CaddyfileSnippet{Name: n, BlockDepth: -1}
	}
	why, _, _ := tenantTextCheck(text, snippets, lim)
	return why != ""
}

// Import cost (issue #184 round 10, rebuilt in round 11). An `import` of
// a snippet costs Caddy's adapter what the snippet expands to there: its
// body; the importer's arguments once for every `{args…}` placeholder in
// it (a variadic `{args[:]}` puts all of them in); the importer's block
// once for every `{block}` / `{blocks.…}` token; and, in turn, what every
// import in the body costs with the arguments and block the body passes
// it — which may themselves hold placeholders. The bound for a snippet is
// therefore linear in the importer's argument bytes A and block bytes B:
// k + a·A + b·B. Depth is bounded the same way in max-plus form: the
// snippet nests d0 levels below the import, or d1 levels plus the
// nesting of the importer's block, whichever is deeper. Sizes are token
// bytes (each token's text and a separator), the unit the importer's
// arguments and block are measured in; a snippet's own body counts its
// source bytes, which is never less. Every sum saturates, so a pathological
// chain cannot overflow — it is just refused.

// costView is what the import cost model adds up (issue #184 round 13).
// The same linear model serves three measures:
//
//   - viewSize: the tokens' weight (caddy.CaddyfileTokenWeight: bytes,
//     but at least a few per token, since Caddy's adapter spends memory
//     per token), what the size limit holds;
//   - viewRefs: tokens that may name a matcher (cfMatcherFacts in the
//     caddy package); each `{args…}` placeholder puts the importer's
//     references in again, as it does the importer's bytes;
//   - viewDefs: the weight of matcher definitions. A placeholder on a
//     definition's line puts the importer's arguments — their whole
//     weight — into the definition, so in this view A is the arguments'
//     weight (as in viewSize) and B the definitions in the importer's
//     block.
//
// Caddy copies a named matcher into every handler that names it, so the
// adapted config grows with references × definitions; tenantTextCheck
// bounds that product.
type costView int

const (
	viewSize costView = iota
	viewRefs
	viewDefs
)

// snippet is k, a and b of the snippet's own body in view v.
func (v costView) snippet(sn caddy.CaddyfileSnippet) (k, a, b int64) {
	switch v {
	case viewRefs:
		return int64(sn.BodyRefs), int64(sn.ArgUses), int64(sn.BlockUses)
	case viewDefs:
		return int64(sn.BodyDefWeight), int64(sn.DefArgUses), int64(sn.BlockUses)
	}
	return int64(max(sn.BodyWeight, sn.BodyBytes)), int64(sn.ArgUses), int64(sn.BlockUses)
}

// inner is what an import inside a snippet's body passes its snippet,
// as linear forms in the importing snippet's own A and B.
func (v costView) inner(imp caddy.CaddyfileImport) (args, block linear) {
	switch v {
	case viewRefs:
		return linear{int64(imp.ArgRefs), int64(imp.ArgArgUses), int64(imp.ArgBlockUses)},
			linear{int64(imp.BlockRefs), int64(imp.BlockArgUses), int64(imp.BlockBlockUses)}
	case viewDefs:
		// A is a weight in this view; the block passes its definitions
		// (a snippet that puts placeholders in an import's block is
		// withheld, so the coefficients only err high).
		return linear{int64(imp.ArgWeight), int64(imp.ArgArgUses), int64(imp.ArgBlockUses)},
			linear{int64(imp.BlockDefWeight), int64(imp.BlockArgUses), int64(imp.BlockBlockUses)}
	}
	return linear{int64(imp.ArgWeight), int64(imp.ArgArgUses), int64(imp.ArgBlockUses)},
		linear{int64(imp.BlockWeight), int64(imp.BlockArgUses), int64(imp.BlockBlockUses)}
}

// top is what a non-admin's own import passes its snippet.
func (v costView) top(imp caddy.CaddyfileImport) (args, block linear) {
	switch v {
	case viewRefs:
		return linear{k: int64(imp.ArgRefs)}, linear{k: int64(imp.BlockRefs)}
	case viewDefs:
		return linear{k: int64(imp.ArgWeight)}, linear{k: int64(imp.BlockDefWeight)}
	}
	return linear{k: int64(imp.ArgWeight)}, linear{k: int64(imp.BlockWeight)}
}

// tenantImportCost is the cost of one snippet as a function of what an
// import passes it; see above.
type tenantImportCost struct {
	k, a, b int64 // bytes: k + a·A + b·B
	d0, d1  int   // depth below the import: max(d0, d1 + nesting of B); d1 < 0 when B is not used
}

// noDepth marks a d1 that does not apply.
const noDepth = -1 << 30

const satLimit = int64(1) << 50

func satAdd(x, y int64) int64 {
	if x+y > satLimit {
		return satLimit
	}
	return x + y
}

func satMul(x, y int64) int64 {
	if x == 0 || y == 0 {
		return 0
	}
	if x > satLimit/y {
		return satLimit
	}
	return min(x*y, satLimit)
}

// linear is k + a·A + b·B.
type linear struct{ k, a, b int64 }

func (l linear) add(m linear) linear {
	return linear{satAdd(l.k, m.k), satAdd(l.a, m.a), satAdd(l.b, m.b)}
}

func (l linear) scale(x int64) linear {
	return linear{satMul(l.k, x), satMul(l.a, x), satMul(l.b, x)}
}

// apply is c's bytes for an import that passes arguments A and block B,
// themselves linear in the enclosing A and B.
func (c tenantImportCost) apply(args, block linear) linear {
	return linear{k: c.k}.add(args.scale(c.a)).add(block.scale(c.b))
}

// depthWith is c's depth below the import for a block nesting nest (a
// max-plus pair: max(n0, n1 + enclosing block's nesting)).
func (c tenantImportCost) depthWith(n0, n1 int) (int, int) {
	if c.d1 == noDepth {
		return c.d0, noDepth
	}
	d1 := noDepth
	if n1 != noDepth {
		d1 = c.d1 + n1
	}
	return max(c.d0, c.d1+n0), d1
}

// cost returns what importing name costs, or why it cannot be counted:
// an `import` inside the administrator's snippets that names no snippet
// reads a file whose size is unknown, one placed where its expansion
// cannot be bounded is refused too, and snippets that import each other
// in a cycle never finish expanding (Caddy refuses those too).
func (set tenantSnippetSet) cost(name string, v costView, memo map[string]tenantImportCost, visiting map[string]bool) (tenantImportCost, string) {
	if c, ok := memo[name]; ok {
		return c, ""
	}
	sn, ok := set[name]
	if !ok {
		return tenantImportCost{}, tenantSnippetUnavailable(name)
	}
	if sn.Withheld != "" || visiting[name] {
		// adminSnippetSet withholds a snippet that imports a withheld one
		// or itself, so a non-admin's import never gets here; the message
		// is the same as for any unavailable name.
		return tenantImportCost{}, tenantSnippetUnavailable(name)
	}
	visiting[name] = true
	defer delete(visiting, name)
	k, a, b := v.snippet(sn)
	c := tenantImportCost{k: k, a: a, b: b, d0: sn.Depth, d1: noDepth}
	if sn.BlockDepth >= 0 {
		c.d1 = sn.BlockDepth
	}
	sites := make([]siteCost, len(sn.Imports))
	for i := len(sn.Imports) - 1; i >= 0; i-- {
		imp := sn.Imports[i]
		if imp.Opaque || imp.Name == "" {
			return tenantImportCost{}, tenantSnippetUnavailable(name)
		}
		t, why := set.cost(imp.Name, v, memo, visiting)
		if why != "" {
			return tenantImportCost{}, why
		}
		args, block := v.inner(imp)
		sites[i] = sites[i].finish(t, imp, args, block)
		if p := imp.Within - 1; p >= 0 {
			sites[p] = sites[p].withChild(sites[i], imp.Depth-sn.Imports[p].Depth-1)
		}
	}
	for i, imp := range sn.Imports {
		if imp.Within > 0 {
			continue
		}
		bytes := linear{c.k, c.a, c.b}.add(sites[i].bytes)
		c.k, c.a, c.b = bytes.k, bytes.a, bytes.b
		c.d0 = max(c.d0, imp.Depth+sites[i].d0)
		if sites[i].d1 != noDepth {
			c.d1 = max(c.d1, imp.Depth+sites[i].d1)
		}
	}
	memo[name] = c
	return c, ""
}

// siteCost is one import site's cost while a snippet's imports are added
// up: the imports nested in its block (children) are gathered first.
type siteCost struct {
	childBytes linear
	childN0    int // nesting the children add to the block: max(n0, n1 + B)
	childN1    int
	hasKids    bool
	bytes      linear
	d0, d1     int
}

func (sc siteCost) withChild(child siteCost, rel int) siteCost {
	sc.childBytes = sc.childBytes.add(child.bytes)
	if !sc.hasKids {
		sc.childN0, sc.childN1, sc.hasKids = rel+child.d0, noDepth, true
	} else {
		sc.childN0 = max(sc.childN0, rel+child.d0)
	}
	if child.d1 != noDepth {
		sc.childN1 = max(sc.childN1, rel+child.d1)
	}
	return sc
}

// finish computes the site's own cost once its children are known.
func (sc siteCost) finish(t tenantImportCost, imp caddy.CaddyfileImport, args, block linear) siteCost {
	block = block.add(sc.childBytes)
	sc.bytes = t.apply(args, block)
	n0, n1 := imp.BlockNest, noDepth
	if imp.BlockPlaceholderDepth >= 0 {
		n1 = imp.BlockPlaceholderDepth
	}
	if sc.hasKids {
		n0 = max(n0, sc.childN0)
		if sc.childN1 != noDepth {
			n1 = max(n1, sc.childN1)
		}
	}
	sc.d0, sc.d1 = t.depthWith(n0, n1)
	return sc
}

// importsCost is what a non-admin's imports add: the expanded bytes of
// every import outside another import's block (those inside one count
// where that block is put), and the deepest nesting any of them reaches.
func (set tenantSnippetSet) importsCost(imports []caddy.CaddyfileImport, v costView) (int64, int, string) {
	memo := map[string]tenantImportCost{}
	sites := make([]siteCost, len(imports))
	for i := len(imports) - 1; i >= 0; i-- {
		imp := imports[i]
		t, why := set.cost(imp.Name, v, memo, map[string]bool{})
		if why != "" {
			return 0, 0, why
		}
		args, block := v.top(imp)
		sites[i] = sites[i].finish(t, imp, args, block)
		if p := imp.Within - 1; p >= 0 {
			sites[p] = sites[p].withChild(sites[i], imp.Depth-imports[p].Depth-1)
		}
	}
	var size int64
	depth := 0
	for i, imp := range imports {
		if imp.Within > 0 {
			continue
		}
		size = satAdd(size, sites[i].bytes.k)
		depth = max(depth, imp.Depth+sites[i].d0)
	}
	return size, depth, ""
}

// tenantOwnTextViolation is tenantTextViolationWith for a non-admin's own
// Caddyfile text as written — an Advanced config, an Advanced route's
// source — which may import the administrator's snippets by name.
func (s *Server) tenantOwnTextViolation(text string) string {
	return tenantTextRules(text, s.adminSnippetSet(), tenantMaxNestingDepth, maxTenantCaddyfileBytes)
}

// tenantBlockTextViolation is tenantOwnTextViolation for text CaddyUI
// built around a non-admin's own text (the synthetic site it is adapted
// in, the block the export writes), which nests a few levels deeper and
// holds CaddyUI's own directives besides; the size of the non-admin's part
// is checked where that text is taken in.
func (s *Server) tenantBlockTextViolation(text string) string {
	return tenantTextRules(text, s.adminSnippetSet(), tenantMaxBlockNestingDepth, 0)
}

// tenantAdaptTextViolation is the check for text on its way to Caddy's
// adapter on a non-admin's behalf, which starts with the administrator's
// snippet definitions from CADDYFILE_PATH (withTenantSnippets). The
// placeholder and file-import rules apply to the whole text, as they
// always have; the rest apply to the part after exactly that prefix, which
// is the non-admin's own (plus the synthetic site CaddyUI may have wrapped
// it in). When the prefix is not found the whole text is the non-admin's,
// so the stricter reading wins.
//
// Issue #184 round 10: it then checks the text as Caddy will receive it —
// every snippet the non-admin's part imports, directly or through another
// snippet, must be defined in that text, read the way Caddy's parser
// reads it. Whatever built the prefix, an import that would fall through
// to a file is refused here, before Caddy sees it.
func (s *Server) tenantAdaptTextViolation(text string) string {
	return tenantAdaptTextRules(text, s.adminSnippetSet())
}

// tenantAdaptTextRules is tenantAdaptTextViolation for the administrator's
// snippets as given.
func tenantAdaptTextRules(text string, snippets tenantSnippetSet) string {
	own := text
	if prefix := tenantSnippetPrefix(snippets); prefix != "" && strings.HasPrefix(text, prefix) {
		own = text[len(prefix):]
		if containsDangerousPlaceholder(prefix) {
			return tenantTextRules(text, snippets, tenantMaxBlockNestingDepth, 0)
		}
		for _, m := range caddyfileImportRe.FindAllStringSubmatch(prefix, -1) {
			if !snippetNameRe.MatchString(m[1]) {
				return tenantTextRules(text, snippets, tenantMaxBlockNestingDepth, 0)
			}
		}
	}
	// Issue #184 round 8: every path that adapts a non-admin's text checks
	// its size where it takes the text in; this bounds any path that does
	// not, leaving room for the synthetic site around an Advanced config.
	// Round 10: imports count at their expanded size. Round 12: this is
	// the text exactly as Caddy parses it, so an import at depth 0 is at
	// the top level of the file.
	lim := tenantTextLimits{maxDepth: tenantMaxBlockNestingDepth, maxBytes: maxTenantCaddyfileBytes + 4<<10, topLevel: true}
	if why, _, _ := tenantTextCheck(own, snippets, lim); why != "" {
		if strings.HasPrefix(why, "the text is too large") {
			return fmt.Sprintf("the text is too large (the limit is %d KiB)", maxTenantCaddyfileBytes>>10)
		}
		return why
	}
	args, _ := caddy.CaddyfileImportArguments(own)
	if len(args) == 0 {
		return ""
	}
	defined := map[string]bool{}
	for _, sn := range caddy.CaddyfileSnippets(text) {
		defined[sn.Name] = true
	}
	return undefinedSnippetImport(args, snippets, defined)
}

// undefinedSnippetImport returns why the text Caddy would adapt does not
// define a snippet that args import — directly, or through the snippets
// they import, transitively (snippets says what each imports) — or "".
// defined holds the snippet names that text defines. An import of a name
// that text does not define reads a file of that name.
func undefinedSnippetImport(args []string, snippets tenantSnippetSet, defined map[string]bool) string {
	for pending, seen := args, map[string]bool{}; len(pending) > 0; {
		name := pending[0]
		pending = pending[1:]
		if seen[name] {
			continue
		}
		seen[name] = true
		if !defined[name] {
			// Not defined ahead of the text Caddy would adapt, so its
			// `import` would read a file.
			return tenantSnippetUnavailable(name)
		}
		for _, imp := range snippets[name].Imports {
			pending = append(pending, imp.Name)
		}
	}
	return ""
}

// tenantSnippetPrefix is what withTenantSnippets puts ahead of a
// non-admin's text: every administrator snippet a non-admin may import
// (none Withheld), or "".
func tenantSnippetPrefix(snippets tenantSnippetSet) string {
	return snippetPrefix(snippets.ordered())
}

// snippetPrefix joins snippet definitions into the prefix put ahead of
// text sent to the adapter.
func snippetPrefix(texts []string) string {
	if len(texts) == 0 {
		return ""
	}
	return strings.Join(texts, "\n\n") + "\n\n"
}

// ordered returns the snippets' definitions in the order of the
// administrator's Caddyfile.
func (set tenantSnippetSet) ordered() []string {
	list := make([]caddy.CaddyfileSnippet, 0, len(set))
	for _, sn := range set {
		if sn.Withheld == "" {
			list = append(list, sn)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Order < list[j].Order })
	out := make([]string, 0, len(list))
	for _, sn := range list {
		out = append(out, sn.Text)
	}
	return out
}

// autoLoadedSnippetPrefix is what withTenantSnippets prepends, or "".
func (s *Server) autoLoadedSnippetPrefix() string {
	return tenantSnippetPrefix(s.adminSnippetSet())
}

// adminSnippetDefs returns the snippet definitions in the administrator's
// Caddyfile (CADDYFILE_PATH), read the way Caddy reads them, or nil.
func (s *Server) adminSnippetDefs() []caddy.CaddyfileSnippet {
	if s == nil || s.CaddyfilePath == "" {
		return nil
	}
	b, err := os.ReadFile(s.CaddyfilePath)
	if err != nil {
		return nil
	}
	return caddy.CaddyfileSnippets(string(b))
}

// adminSnippets returns the text of the administrator's snippet
// definitions, or nil.
func (s *Server) adminSnippets() []string {
	var out []string
	for _, sn := range s.adminSnippetDefs() {
		out = append(out, sn.Text)
	}
	return out
}

// adminSnippetSet returns the administrator's snippets by name — the only
// names a non-admin may `import` (issue #184 round 8) — with what each
// costs (round 10); see tenantSnippetSetFrom. A snippet withheld from
// non-admins is logged with the reason, once per change, for the
// administrator: a non-admin is only told it is not available.
func (s *Server) adminSnippetSet() tenantSnippetSet {
	set := tenantSnippetSetShared(s.adminSnippetDefs(), s.tenantSnippets.shares)
	s.logWithheldSnippets(set)
	return set
}

// logWithheldSnippets logs each withheld snippet and why, when that
// changes.
func (s *Server) logWithheldSnippets(set tenantSnippetSet) {
	if s == nil {
		return
	}
	now := map[string]string{}
	for name, sn := range set {
		if sn.Withheld != "" {
			now[name] = sn.Withheld
		}
	}
	s.withheldMu.Lock()
	defer s.withheldMu.Unlock()
	for _, name := range sortedStringKeys(now) {
		if s.withheld[name] != now[name] {
			log.Printf("caddyfile snippets: the administrator's snippet %q is not available to non-admin accounts: %s", name, now[name])
		}
	}
	s.withheld = now
}

func sortedStringKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// tenantSnippetSetFrom builds the tenant view of the administrator's
// snippet definitions. Caddy refuses a name defined twice, so does this:
// such a name is left out, and an import of it is refused.
//
// Issue #184 round 11: a snippet a non-admin may not import is marked
// Withheld, and left out of the text CaddyUI adapts for one (the prefix
// of withTenantSnippets), so it never makes a non-admin's text fail: one
// that holds an {env.…}, {file.…} or {$…} placeholder, one whose
// `import`s name anything but another snippet (a file), or one placed
// where what it adds cannot be counted, and — transitively — one that
// imports a withheld snippet.
//
// Issue #184 round 12: Caddy ends the block an import passes by comparing
// line numbers, and the importer's block keeps its own line numbers
// wherever a snippet puts it; two copies of it back to back read as one
// line, so the `}` ending the first does not end anything, and an
// `import` written in the block swallows the next copy — which expands
// without bound. So a snippet is also withheld when it puts the
// importer's block in more than once (`{block}` and `{blocks.…}` counted
// together), passes the importer's block or arguments on inside an
// `import`'s block, holds a `}` with more text after it on its line (the
// block it closes then runs on into the importer's text, as Caddy reads
// it), or imports itself.
//
// Issue #184 round 13: Caddy replaces a snippet's `{args…}` placeholders
// before it looks for directives, so a placeholder where a line starts —
// or a token such as `im{args[0]}` there — lets the importer's arguments
// choose the directive, `import` of any file among them, and a variadic
// placeholder that expands to nothing there can end the importer's site
// block early. A snippet is therefore withheld when an `{args…}` token
// can start a line (cfSnippetPlacement in the caddy package: a token
// before it on its line must always be put in, as one token); when a
// token is made of placeholders and braces alone (the arguments would
// decide whether it is `{` or `}`); when `{block}` / `{blocks.…}` shares
// its line with any other token (round 12 looked at neighbouring tokens
// across lines, which withheld snippets Caddy reads correctly; the
// importer's block may start a snippet, inside a site block — at the top
// level snippetUnsafeAtTopLevel refuses that import); when the block is
// put inside a matcher definition, or an `import` is written in one; and
// when an `import` in it passes a lone brace or a line break as an
// argument. A placeholder inside a token after the first of its line
// (`header Authorization "Bearer {args[0]}"`, `{args[0]}:{args[1]}`)
// stays available, and (round 14) so does a line-start token that begins
// with `@` (`@{args[0]} host {args[0]}.example.com`): it is a matcher
// definition's name whatever the arguments are, and counted as one.
//
// Issue #184 round 14: a snippet whose own `import` blocks hold a `{` or
// `}` with more on its line, or a matcher, snippet or `import` word after a
// key, is withheld, as such text is refused in a non-admin's own imports.
func tenantSnippetSetFrom(defs []caddy.CaddyfileSnippet) tenantSnippetSet {
	return tenantSnippetSetShared(defs, nil)
}

// tenantSnippetSetShared is tenantSnippetSetFrom with the snippets shared
// reports false for withheld as well (tenant_snippet_sharing.go); nil
// shares all.
func tenantSnippetSetShared(defs []caddy.CaddyfileSnippet, shared func(string) bool) tenantSnippetSet {
	set := tenantSnippetSet{}
	dup := map[string]bool{}
	for _, sn := range defs {
		if _, ok := set[sn.Name]; ok {
			dup[sn.Name] = true
		}
		set[sn.Name] = sn
	}
	for n := range dup {
		delete(set, n)
	}
	withhold := func(name, why string) {
		sn := set[name]
		sn.Withheld = why
		set[name] = sn
	}
	for name, sn := range set {
		switch {
		case shared != nil && !shared(name):
			withhold(name, "the administrator has not shared it with non-admin accounts ("+envTenantSnippets+")")
			continue
		case containsDangerousPlaceholder(sn.Text):
			withhold(name, "it reads the Caddy server's environment or files ({env.…}, {file.…} or {$…})")
			continue
		case snippetReadsFileAtAdapt(sn.Text): // v2.78.2 (T-1437)
			withhold(name, "it names trusted_ca_cert_file or trusted_leaf_cert_file, which Caddy reads from its server while it adapts the text")
			continue
		case containsBodyPlaceholder(sn.Text): // T-1105: as at a non-admin's save (T-1045)
			withhold(name, "it copies a whole request or response body into the Caddy server's memory ({http.request.body}, {http.request.body_base64} or log_append's http.response.body)")
			continue
		case argsBuiltHTTPPlaceholderRe.MatchString(sn.Text): // T-1189
			withhold(name, "the importer's arguments complete the name of an http placeholder in it, so they could choose a body placeholder")
			continue
		case sn.BlockUses > 1:
			withhold(name, "it puts the importer's block ({block} / {blocks.…}) in more than once")
			continue
		case sn.BlockNotAlone:
			withhold(name, "it puts the importer's block ({block} / {blocks.…}) on a line with other text")
			continue
		case sn.PlaceholderLineStart:
			withhold(name, "an {args…} placeholder in it can start a line, where the importer's arguments would choose the directive")
			continue
		case sn.PlaceholderNoLiteral:
			withhold(name, "a token in it is made of {args…} placeholders alone, so the importer's arguments decide what it is")
			continue
		case sn.DefBlock:
			withhold(name, "it puts the importer's block ({block} / {blocks.…}) inside a matcher definition")
			continue
		case sn.MidLineClose:
			withhold(name, "a `}` in it is followed by more text on its line, so Caddy reads the block it closes as running on past the snippet")
			continue
		}
		for _, imp := range sn.Imports {
			if _, ok := set[imp.Name]; imp.Opaque || !ok {
				withhold(name, "it imports something other than a snippet, such as a file")
				break
			}
			if imp.BlockBlockUses > 0 || imp.BlockArgUses > 0 {
				withhold(name, "it passes the importer's block or arguments on inside the block of an `import`")
				break
			}
			if imp.BraceArg || imp.ArgNewline {
				withhold(name, "it passes a lone `{` or `}`, or a line break, as an argument of an `import`")
				break
			}
			if imp.InMatcherDef {
				withhold(name, "it imports a snippet inside a matcher definition")
				break
			}
			// Issue #184 round 14: as for a non-admin's own imports.
			if imp.BlockBraceNotLast {
				withhold(name, "a `{` or `}` in the block of an `import` in it has more text after it on its line")
				break
			}
			if keyArgSensitive(imp) {
				withhold(name, "a line of the block of an `import` in it continues with a matcher, snippet or `import` word after its first word")
				break
			}
		}
	}
	// A snippet that imports itself, directly or through others, never
	// finishes expanding (Caddy refuses it too).
	const (
		unseen = iota
		onPath
		finished
	)
	state := map[string]int{}
	var visit func(name string) bool
	visit = func(name string) bool {
		switch state[name] {
		case onPath:
			return true
		case finished:
			return false
		}
		state[name] = onPath
		cyclic := false
		for _, imp := range set[name].Imports {
			if _, ok := set[imp.Name]; ok && visit(imp.Name) {
				cyclic = true
			}
		}
		state[name] = finished
		return cyclic
	}
	for _, name := range sortedSnippetNames(set) {
		state = map[string]int{}
		if visit(name) && set[name].Withheld == "" {
			withhold(name, "it imports itself, directly or through another snippet")
		}
	}
	for changed := true; changed; {
		changed = false
		for name, sn := range set {
			if sn.Withheld != "" {
				continue
			}
			for _, imp := range sn.Imports {
				if set[imp.Name].Withheld != "" {
					withhold(name, fmt.Sprintf("it imports the snippet %q, which is not available to them", imp.Name))
					changed = true
					break
				}
			}
		}
	}
	return set
}

// keyArgSensitive reports whether a line of imp's block continues, after
// its first word, with a token that means something else where a line
// starts (issue #184 round 14; see caddy.CaddyfileImport.KeyArgs).
func keyArgSensitive(imp caddy.CaddyfileImport) bool {
	for _, a := range imp.KeyArgs {
		if caddy.CaddyfileLineStartSensitive(a.Text) {
			return true
		}
	}
	return false
}

func sortedSnippetNames(set tenantSnippetSet) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	// caddyfileImportRe finds `import` in the administrator's snippet
	// prefix (tenantAdaptTextViolation).
	caddyfileImportRe = regexp.MustCompile(`(?m)(?:^|[\s{;])import\s+(\S+)`)
	snippetNameRe     = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// isAdminUser reports whether cu is an administrator. A nil user is treated as
// NOT an admin, so a missing session can never widen what is allowed.
func isAdminUser(cu *models.User) bool {
	return cu != nil && (cu.IsAdmin || cu.Role == models.RoleAdmin)
}

// validateRedirectionForUser is the save-time check for a redirection host: a
// non-admin's redirect is held to the same rules as the route it generates
// (placeholders in the target, the rh_advanced_config JSON, ...).
func (s *Server) validateRedirectionForUser(cu *models.User, rh *models.RedirectionHost) string {
	if rh == nil {
		return ""
	}
	// T-1010: for every account, IP list entries Caddy would refuse (the
	// whole server config would stop loading).
	if pr := caddy.RedirectValueProblems(rh); len(pr) > 0 {
		labels, values := caddy.JoinRouteValueProblems(pr)
		return fmt.Sprintf("%s: \"%s\" is not an IP address or CIDR range Caddy accepts.", labels, values)
	}
	if isAdminUser(cu) {
		return adminDomainListProblem(rh.DomainList()) // T-1061
	}
	if msg := s.certificateRefusal(cu, rh.CertificateID); msg != "" {
		return msg
	}
	// Issue #184 round 8: a plain host name, as for a proxy host, except
	// that a trailing dot and capitals are accepted — the live route
	// matches the name without them, and so does the Caddyfile export. A
	// port, scheme or path is refused: the live route would match a
	// different name than the one typed, and a port in the export would
	// open a listener.
	for _, d := range rh.DomainList() {
		if !tenantHostnameRe.MatchString(strings.TrimSuffix(d, ".")) {
			return fmt.Sprintf("Domain %q is not a plain hostname — ports, schemes, paths and special characters are not allowed for non-admin accounts.", d)
		}
	}
	// T-1043: a name Caddy's host matcher refuses (an xn-- label that does
	// not decode, or one name written twice) makes Caddy refuse every
	// row on the server.
	if why := domainListProblem(rh.DomainList()); why != "" {
		return "Not allowed for a non-admin account: " + why + "."
	}
	return s.validateTenantRouteG(s.newSaveGuard(userID(cu)), caddy.BuildRedirectRoute(*rh))
}

// validateRawRouteForUser is the save-time check for an Advanced route. For a
// non-admin it covers the Caddyfile text (env/file placeholders, file imports)
// and every route in the JSON that will be pushed to Caddy. For every
// account it holds the route's local_address values to Caddy's rule
// (rawRouteLocalAddrProblem, T-1081).
func (s *Server) validateRawRouteForUser(cu *models.User, rr *models.RawRoute) string {
	if rr == nil {
		return ""
	}
	if isAdminUser(cu) {
		if msg := adminRawRouteHostProblem(rr.JSONData); msg != "" { // T-1061
			return msg
		}
		return rawRouteLocalAddrProblem(rr, false) // T-1081
	}
	if msg := s.certificateRefusal(cu, rr.CertificateID); msg != "" {
		return msg
	}
	if len(rr.CaddyfileSrc) > maxTenantCaddyfileBytes {
		return tenantCaddyfileTooLarge("the Caddyfile")
	}
	if why := tenantListenProblem(rr.ListenAddrs(), s.reservedListenPorts()); why != "" {
		return "Not allowed for a non-admin account: " + why + "."
	}
	// Issue #184 round 13: the stored routes are deployed on every sync.
	if len(rr.JSONData) > maxTenantRawJSONBytes {
		return fmt.Sprintf("Not allowed for a non-admin account: the route JSON is too large (the limit is %d MiB). Ask an administrator.", maxTenantRawJSONBytes>>20)
	}
	if why := s.tenantOwnTextViolation(rr.CaddyfileSrc); why != "" {
		return "Not allowed for a non-admin account: " + why + ". Ask an administrator."
	}
	// One guard for the save; the row's host names are counted across all
	// of its routes.
	entries := rawRouteEntries(*rr)
	if why := tenantNamesProblem(len(tenantRouteNames(entries))); why != "" {
		return "Not allowed for a non-admin account: " + why + ". Ask an administrator."
	}
	g := s.newSaveGuard(userID(cu))
	g.prefetch(tenantRouteNames(entries))
	for _, entry := range entries {
		if msg := s.validateTenantRouteG(g, entry); msg != "" {
			return msg
		}
	}
	return rawRouteLocalAddrProblem(rr, true)
}

// certificateRefusal returns an error message when a NON-admin references a
// certificate they may not use: another tenant's private certificate. Global
// (admin-owned) certificates are shared on purpose and stay selectable. The
// forms only offer visible certificates, but the ID arrives as a plain number,
// so it has to be checked on the server (v2.57.1).
func (s *Server) certificateRefusal(cu *models.User, certID int64) string {
	if certID == 0 || isAdminUser(cu) || s == nil || s.DB == nil {
		return ""
	}
	cert, err := models.GetCertificate(s.DB, certID)
	if err != nil || cert == nil {
		return "Certificate not found."
	}
	if cert.OwnerID.Valid && !s.canManageOwned(cu, cert.OwnerID) {
		return "Certificate not found."
	}
	return ""
}

// tenantHostnameRe is what a non-admin may use as a proxy host DOMAIN: plain DNS
// labels with an optional leading "*." — no port, path, userinfo or
// placeholder. CaddyUI's own probes (health monitor, app monitor, post-sync
// expectations, certificate probe) build their URLs from the first domain, so
// "10.8.0.2:2019" as a domain turned the probes into requests to an arbitrary
// internal address. The classes are spelled out in ASCII: with (?i), Go's
// case folding also matched U+212A (Kelvin sign, folds to "k") and U+017F
// (long s, folds to "s"), which Caddy serves as xn-- names (T-1043).
var tenantHostnameRe = regexp.MustCompile(`^(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// tenantMonitorPathRe limits a custom health-check path to URL path characters.
var tenantMonitorPathRe = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*$`)

// tenantProbeViolation checks the fields of a proxy host that CaddyUI's own
// probes turn into outbound requests, for a non-admin owner.
func (s *Server) tenantProbeViolation(p *models.ProxyHost) string {
	return s.tenantProbeViolationG(s.newSaveGuard(0), p)
}

// tenantProbeViolationG is tenantProbeViolation within one save's guard.
// CaddyUI's probes connect to a domain on ports 443 and 80.
func (s *Server) tenantProbeViolationG(g *tenantGuard, p *models.ProxyHost) string {
	// T-1043: see validateRedirectionForUser.
	if why := domainListProblem(p.DomainList()); why != "" {
		return "Not allowed for a non-admin account: " + why + "."
	}
	for _, d := range p.DomainList() {
		if !tenantHostnameRe.MatchString(d) {
			return fmt.Sprintf("Domain %q is not a plain hostname — ports, paths and special characters are not allowed for non-admin accounts.", d)
		}
		host := strings.TrimPrefix(d, "*.")
		why := g.dialProblem(net.JoinHostPort(host, "443"), false)
		if why == "" {
			why = g.dialProblem(net.JoinHostPort(host, "80"), false)
		}
		if why != "" {
			return fmt.Sprintf("Domain %q is not allowed: %s.", d, why)
		}
	}
	if p.MonitorMode == "custom" {
		switch strings.ToUpper(strings.TrimSpace(p.MonitorMethod)) {
		case "", "GET", "HEAD":
		default:
			return "Custom health checks are limited to GET and HEAD for non-admin accounts."
		}
		if path := strings.TrimSpace(p.MonitorPath); path != "" && !tenantMonitorPathRe.MatchString(path) {
			return "The health-check path contains characters that are not allowed."
		}
	}
	return ""
}

// tenantRawRouteTextProblem is the check of a non-admin's Advanced route
// Caddyfile made before it is adapted (issue #184 round 8): the size
// limit, then the tenant text rules. It returns a message for the user.
func (s *Server) tenantRawRouteTextProblem(src string) string {
	if len(src) > maxTenantCaddyfileBytes {
		return tenantCaddyfileTooLarge("the Caddyfile")
	}
	// Issue #184 round 12: an Advanced route's text is a whole Caddyfile,
	// so an import at its depth 0 is at the top level of the file.
	lim := tenantTextLimits{maxDepth: tenantMaxNestingDepth, maxBytes: maxTenantCaddyfileBytes, topLevel: true}
	if why, _, _ := tenantTextCheck(src, s.adminSnippetSet(), lim); why != "" {
		return "Not allowed for a non-admin account: " + why + ". Ask an administrator."
	}
	return ""
}

// jsonRoundTrip returns v as Caddy will read it: marshalled to JSON and
// back into maps, slices and plain values.
func jsonRoundTrip(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	err = json.Unmarshal(b, &out)
	return out, err
}

// profileWAFHandlers is the JSON of the WAF handler each middleware
// profile builds — the only WAF handlers a non-admin's route may hold.
func (s *Server) profileWAFHandlers() map[string]bool {
	out := map[string]bool{}
	if s == nil || s.DB == nil {
		return out
	}
	profiles, err := models.ListMiddlewareProfiles(s.DB)
	if err != nil {
		return out
	}
	for i := range profiles {
		var p models.ProxyHost
		applyProfileToHost(&p, &profiles[i])
		if p.WAF == nil {
			continue
		}
		if v, err := jsonRoundTrip(caddy.BuildWAFHandler(p.WAF)); err == nil {
			if b, err := json.Marshal(v); err == nil {
				out[string(b)] = true
			}
		}
	}
	return out
}

// profileCacheHandlers is profileWAFHandlers for the Souin cache: the exact
// handler JSON each cache-enabled middleware profile builds.
func (s *Server) profileCacheHandlers() map[string]bool {
	out := map[string]bool{}
	if s == nil || s.DB == nil {
		return out
	}
	profiles, err := models.ListMiddlewareProfiles(s.DB)
	if err != nil {
		return out
	}
	for i := range profiles {
		var p models.ProxyHost
		applyProfileToHost(&p, &profiles[i])
		if p.Cache == nil {
			continue
		}
		if v, err := jsonRoundTrip(caddy.BuildCacheHandler(p.Cache)); err == nil {
			if b, err := json.Marshal(v); err == nil {
				out[string(b)] = true
			}
		}
	}
	return out
}

// neutraliseTenantHealthChecks removes, in place, the active health check
// settings activeHealthCheckViolation refuses from every reverse_proxy in
// route (a JSON round-trip value): follow_redirects, a body, a method
// other than GET or HEAD, a header whose name holds a placeholder, a Host
// header that fails the upstream rules — and the whole active check when
// its upstream does. It reports whether anything changed.
func (s *Server) neutraliseTenantHealthChecks(g *tenantGuard, route any) bool {
	changed := false
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if h, _ := t["handler"].(string); h == "reverse_proxy" {
				if hc, ok := t["health_checks"].(map[string]any); ok {
					// Round 5: a port that aims the checks at a refused
					// address drops the active check, as a refused
					// upstream does.
					if healthCheckPortViolation(t, dialCheck(g)) != "" {
						delete(hc, "active")
						changed = true
					}
					if act, ok := hc["active"].(map[string]any); ok {
						if fixActiveHealthCheck(hc, act, g) {
							changed = true
						}
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(route)
	return changed
}

// neutraliseTenantResolvers removes, in place, a custom DNS resolver from
// the transport of every reverse_proxy in route (admin-only, see
// reverseProxyViolation): a stored row is then served with the system's
// resolver instead of being dropped. It reports whether anything changed.
func neutraliseTenantResolvers(route any) bool {
	changed := false
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if h, _ := t["handler"].(string); h == "reverse_proxy" {
				if tr, ok := t["transport"].(map[string]any); ok {
					if _, present := tr["resolver"]; present {
						delete(tr, "resolver")
						changed = true
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(route)
	return changed
}

func fixActiveHealthCheck(hc, act map[string]any, g *tenantGuard) bool {
	check := func(dial string) string { return g.dialProblem(dial, false) }
	checkHost := func(v string) string { return g.dialProblem(v, true) }
	if raw, ok := act["upstream"]; ok {
		if up, isStr := raw.(string); !isStr || check(up) != "" {
			delete(hc, "active")
			return true
		}
	}
	changed := false
	if v := act["follow_redirects"]; v != nil && !isFalse(v) {
		delete(act, "follow_redirects")
		changed = true
	}
	if b := act["body"]; b != nil && b != "" {
		delete(act, "body")
		changed = true
	}
	if m := act["method"]; m != nil {
		method, isStr := m.(string)
		switch strings.ToUpper(strings.TrimSpace(method)) {
		case "", "GET", "HEAD":
			if !isStr {
				delete(act, "method")
				changed = true
			}
		default:
			delete(act, "method")
			changed = true
		}
	}
	if v, ok := act["interval"]; ok && durationBelow(v, time.Second) {
		delete(act, "interval")
		changed = true
	}
	if hdrs, ok := act["headers"].(map[string]any); ok {
		for k, v := range hdrs {
			drop := strings.Contains(k, "{")
			if !drop && strings.EqualFold(strings.TrimSpace(k), "Host") {
				for _, hv := range asAnySlice(v) {
					if sv, _ := hv.(string); sv != "" && checkHost(sv) != "" {
						drop = true
					}
				}
			}
			if drop {
				delete(hdrs, k)
				changed = true
			}
		}
	} else if act["headers"] != nil {
		delete(act, "headers")
		changed = true
	}
	return changed
}

// previewMessageFor is a preview-validation message (Caddy's answer to the
// whole server's proposed config) as the requester may see it: unchanged
// for an administrator; for anyone else reduced to its first line without
// Caddy's internals and without quoted values, which can hold the content
// of a file a module read or another account's settings.
func (s *Server) previewMessageFor(r *http.Request, msg string) string {
	return s.messageFor(r, msg)
}

// messageFor is a Caddy error message as the requester may see it:
// unchanged for an administrator, tenantSafeMessage for anyone else.
func (s *Server) messageFor(r *http.Request, msg string) string {
	if msg == "" || isAdminUser(s.currentUser(r)) {
		return msg
	}
	return tenantSafeMessage(msg)
}

// addrPortRe matches an IP address or host with a port.
var addrPortRe = regexp.MustCompile(`\[?[0-9A-Za-z.:-]*[0-9A-Za-z]\]?:\d{1,5}\b`)

// caddyfileLineRe is a Caddyfile line reference (kept in messages).
var caddyfileLineRe = regexp.MustCompile(`^Caddyfile:\d+$`)

// tenantSafeMessage reduces a Caddy error for a non-admin: its first line,
// without Caddy's internals, cut before the first quote or brace (Caddy's
// JSON bodies escape the quotes of the values they carry, so a value
// cannot be told apart from the text around it) and without addresses.
func tenantSafeMessage(msg string) string {
	// Caddy's answer usually ends in its JSON body ({"error":"…"}) after a
	// prefix; decode it, so the cut below falls inside Caddy's message
	// rather than at the start of the body.
	if i := strings.Index(msg, `{"error"`); i >= 0 {
		var body struct {
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(msg[i:])), &body) == nil && body.Error != "" {
			msg = msg[:i] + body.Error
		}
	}
	m := caddy.SanitizeCaddyError(msg)
	if i := strings.IndexAny(m, "\"'`{"); i >= 0 {
		m = strings.TrimSpace(m[:i]) + " …"
	}
	m = addrPortRe.ReplaceAllStringFunc(m, func(a string) string {
		if caddyfileLineRe.MatchString(a) {
			return a
		}
		return "…"
	})
	return m
}

// durationBelow reports whether a Caddy duration value (nanoseconds as a
// number, or a duration string) is below d; a value that cannot be read
// counts as below.
func durationBelow(v any, d time.Duration) bool {
	switch t := v.(type) {
	case float64:
		return time.Duration(t) < d
	case string:
		pd, err := time.ParseDuration(t)
		return err != nil || pd < d
	}
	return true
}

// snippetReadsFileAtAdapt reports whether a snippet's text names a
// subdirective Caddy reads a file for while it adapts the Caddyfile
// (caddy.CaddyfileAdaptFileReadKeys). Through {args…} the importer could
// choose the path, and what such a block adapts to is refused for a
// non-admin anyway (tls_connection_policies), so the snippet is withheld.
func snippetReadsFileAtAdapt(text string) bool {
	use, ok := caddy.CaddyfileImportUse(text)
	return !ok || use.AdaptFileRead
}
