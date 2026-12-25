// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"regexp"
	"strconv"
)

// Field names in a non-admin's route JSON (T-1004).
//
// Caddy decodes its JSON config with Go's encoding/json, which matches an
// object key to a struct field by exact name first and, failing that, by
// any name equal under Unicode simple case folding (strings.EqualFold: "Dial",
// "DIAL" and spellings with U+017F or U+212A all name the "dial" field).
// Every tenant check here reads keys by their exact, lower-case name, as
// Caddy documents them. A key spelt any other way would be read by Caddy
// and not by the checks, so in a non-admin's route a key that names a
// field must be spelt exactly as Caddy spells it.
//
// Every JSON field name Caddy's http app and the modules in CaddyUI's Caddy
// image use is lower-case ASCII letters, digits and underscores (the only
// exception, "tls-alpn", is in the TLS app, which a route cannot reach).
// The Souin cache handler is the other exception: its adapter emits
// "Configuration"/"DefaultCache"/"SurrogateKeyDisabled" capitalised, so those are allowed
// in exactly that spelling inside a "cache" handler (which the tenant guard
// separately holds to the exact handler an admin profile builds).
// Such a key cannot fold-match any field but the one of exactly its name:
// folding maps no other character onto a-z, 0-9 or _, and the delimiter
// characters are compared as they are (encoding/json keeps v1 matching, in
// which "_" and "-" are significant, also when it runs on json/v2). So a
// key matching tenantFieldNameRe is read by Caddy and by the checks alike,
// and any other key in a field position is refused (fail closed).
//
// Some objects are maps whose keys are data, not field names: header
// names, query parameter names, variable names, rate-limit zone names, a
// fastcgi environment. Caddy keeps those keys as they are, so they are not
// held to the rule — but only where Caddy's own types say an object is
// such a map (tenantKeyShapes below, from Caddy v2.11.9 and the plugins of
// the CaddyUI image). Everywhere else, including in any handler or matcher
// not listed, every key is a field name: an unlisted map only means a
// non-admin must write its keys in lower case.
//
// Module names (the handler, matcher, transport and encoder names) are
// looked up by Caddy by exact name, so they need no special care; the
// keys that hold them ("handler", "protocol", matcher names) are field
// names like any other here.

// tenantFieldNameRe is a JSON field name as Caddy spells it.
var tenantFieldNameRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// tenantKeyCheck walks a route (a jsonRoundTrip value) and records the
// first key in a field position that is not spelt as Caddy spells it. Keys
// are visited in sorted order, so the key reported is always the same.
type tenantKeyCheck struct{ r *tenantKeyResult }

type tenantKeyResult struct {
	failed bool
	key    string
	why    string // set when the check failed on a value's shape, not a key
}

// tenantJSONKeyProblem returns why a non-admin's route (a jsonRoundTrip
// value) holds a field name Caddy would read differently from CaddyUI's
// checks, or "".
func tenantJSONKeyProblem(route any) string {
	c := tenantKeyCheck{r: &tenantKeyResult{}}
	c.route(route)
	if !c.failed() {
		return ""
	}
	if c.r.why != "" {
		return c.r.why
	}
	return fmt.Sprintf("the JSON field name %s is not written the way Caddy names its fields (lower-case a-z, 0-9 and _ only)", quoteKey(c.r.key))
}

// quoteKey quotes a key for a message: ASCII only, so a look-alike
// character shows as its code, and cut to a readable length.
func quoteKey(k string) string {
	r := []rune(k)
	if len(r) > 40 {
		return strconv.QuoteToASCII(string(r[:40])) + "..."
	}
	return strconv.QuoteToASCII(k)
}

func (c tenantKeyCheck) failed() bool { return c.r.failed }

// field reports whether k may name a field, recording it when not.
func (c tenantKeyCheck) field(k string) bool {
	if c.failed() {
		return false
	}
	if !tenantFieldNameRe.MatchString(k) {
		c.r.failed, c.r.key = true, k
		return false
	}
	return true
}

// strict holds every key of every object inside v to the rule.
func (c tenantKeyCheck) strict(v any) {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(t) {
			if !c.field(k) || !c.expression(k, t[k]) {
				return
			}
			c.strict(t[k])
		}
	case []any:
		for _, child := range t {
			if c.failed() {
				return
			}
			c.strict(child)
		}
	}
}

// object walks v as a struct: every key is a field name, and the fields
// named in sub have the shape given there (any other field: strict).
func (c tenantKeyCheck) object(v any, sub map[string]func(any)) {
	t, ok := v.(map[string]any)
	if !ok {
		c.strict(v)
		return
	}
	for _, k := range sortedKeys(t) {
		if !c.field(k) || !c.expression(k, t[k]) {
			return
		}
		if f := sub[k]; f != nil {
			f(t[k])
		} else {
			c.strict(t[k])
		}
	}
}

// exactObject is object for a struct whose field names include the
// capitalised keys of sub, allowed only in exactly that spelling; any other
// key is held to the usual rule.
func (c tenantKeyCheck) exactObject(v any, sub map[string]func(any)) {
	t, ok := v.(map[string]any)
	if !ok {
		c.strict(v)
		return
	}
	for _, k := range sortedKeys(t) {
		if f := sub[k]; f != nil {
			f(t[k])
			continue
		}
		if !c.field(k) || !c.expression(k, t[k]) {
			return
		}
		c.strict(t[k])
	}
}

// each walks every element of an array with f.
func (c tenantKeyCheck) each(v any, f func(any)) {
	a, ok := v.([]any)
	if !ok {
		c.strict(v)
		return
	}
	for _, x := range a {
		if c.failed() {
			return
		}
		f(x)
	}
}

// dataMap walks v as a Go map whose keys are data: the keys are not field
// names, and each value has the shape f.
func (c tenantKeyCheck) dataMap(v any, f func(any)) {
	t, ok := v.(map[string]any)
	if !ok {
		c.strict(v)
		return
	}
	for _, k := range sortedKeys(t) {
		if c.failed() {
			return
		}
		f(t[k])
	}
}

// data is a value Caddy decodes into `any`: nothing in it is a field.
func (c tenantKeyCheck) data(any) {}

// headerMap is an http.Header (or url.Values, map[string][]string, or a map
// of regexp matchers): data keys, values as structs or strings.
func (c tenantKeyCheck) headerMap(v any) { c.dataMap(v, c.strict) }

// route is a caddyhttp.Route.
func (c tenantKeyCheck) route(v any) {
	c.object(v, c.matcherSetFields(inRoute, map[string]func(any){
		"handle": func(h any) { c.each(h, c.handler) },
	}))
}

// matcherSetFields adds the fields that hold request matcher sets in an
// object of kind in (requestMatcherSetFields, the list the route guard's
// checks read too) to sub, and returns it. Matcher sets are read through
// here only, so the two cannot drift apart.
func (c tenantKeyCheck) matcherSetFields(in string, sub map[string]func(any)) map[string]func(any) {
	if sub == nil {
		sub = map[string]func(any){}
	}
	for _, f := range requestMatcherSetFields {
		if f.in == in {
			// A matcher module's value may not be null ("module value
			// cannot be null"): "not" must be a list. The struct fields
			// (a route's match, retry_match, a zone's match) may.
			sub[f.key] = c.matcherSets(f.key, in != inMatcherSet)
		}
	}
	return sub
}

func (c tenantKeyCheck) routes(v any) { c.each(v, c.route) }

// matcherSets reads the value of the field key as a
// caddyhttp.RawMatcherSets ([]caddy.ModuleMap), and refuses (T-1088) any
// value Caddy v2.11.9 would not decode as one: only a list, each element
// an object or null (an empty matcher set), and null for the whole value
// only where nullOK. Every check of a non-admin's matcher sets reads lists
// (asAnySlice) and would pass anything else as empty, while Caddy refuses
// the whole config. MatchNot (matchers.go:1650) decodes its value straight
// into []caddy.ModuleMap too, so "not" takes a list and nothing else: not
// a single matcher set object.
func (c tenantKeyCheck) matcherSets(key string, nullOK bool) func(any) {
	return func(v any) {
		if c.failed() {
			return
		}
		list, ok := v.([]any)
		if !ok {
			if v == nil && nullOK {
				return
			}
			c.refuse(fmt.Sprintf("the request matchers in %q must be a list of matcher sets (JSON objects), as Caddy reads them", key))
			return
		}
		for _, set := range list {
			if c.failed() {
				return
			}
			switch set.(type) {
			case nil:
			case map[string]any:
				c.matcherSet(set)
			default:
				c.refuse(fmt.Sprintf("each matcher set in %q must be a JSON object, as Caddy reads it", key))
				return
			}
		}
	}
}

// expression runs the CEL check on the value of a field named
// "expression", in any object whose keys are field names (T-1088, defence
// in depth: also outside the matcher sets of requestMatcherSetFields, for a
// field a plugin or a later Caddy adds). The keys of data maps (variables,
// header and query names, a fastcgi environment, span attributes) are
// data, and such a key is not checked: the walker never calls it there.
// It reports whether the walk may go on.
func (c tenantKeyCheck) expression(k string, v any) bool {
	if k != "expression" {
		return true
	}
	if why := anyExpressionProblem(v); why != "" {
		c.refuse(why)
		return false
	}
	return true
}

// refuse records why a value has a shape Caddy does not accept.
func (c tenantKeyCheck) refuse(why string) {
	if !c.failed() {
		c.r.failed, c.r.why = true, why
	}
}

// matcherSet is a caddy.ModuleMap of http.matchers: its keys are matcher
// module names, which Caddy looks up exactly — held to the rule like field
// names (every matcher name is lower case).
func (c tenantKeyCheck) matcherSet(v any) {
	c.object(v, c.matcherSetFields(inMatcherSet, map[string]func(any){
		"header":        c.headerMap, // MatchHeader (http.Header)
		"header_regexp": c.headerMap, // MatchHeaderRE (map[string]*MatchRegexp)
		"query":         c.headerMap, // MatchQuery (url.Values)
		"vars":          c.headerMap, // VarsMatcher (map[string][]string)
		"vars_regexp":   c.headerMap, // MatchVarsRE (map[string]*MatchRegexp)
	}))
}

// handler is one http.handlers module, named by its "handler" key.
func (c tenantKeyCheck) handler(v any) {
	t, ok := v.(map[string]any)
	if !ok {
		c.strict(v)
		return
	}
	name, _ := t["handler"].(string)
	var sub map[string]func(any)
	switch name {
	case "vars":
		// VarsMiddleware is a map[string]any: once Caddy has taken the
		// "handler" key out, every key is a variable name and every value
		// data.
		return
	case "headers":
		sub = map[string]func(any){"request": c.headerOps, "response": c.respHeaderOps}
	case "reverse_proxy":
		sub = map[string]func(any){
			"headers": func(x any) { c.object(x, map[string]func(any){"request": c.headerOps, "response": c.respHeaderOps}) },
			"health_checks": func(x any) {
				c.object(x, map[string]func(any){"active": func(a any) { c.object(a, map[string]func(any){"headers": c.headerMap}) }})
			},
			"handle_response": func(x any) { c.each(x, c.responseHandler) },
			"load_balancing":  func(x any) { c.object(x, c.matcherSetFields(inLoadBalancing, nil)) },
			"transport":       c.transport,
		}
	case "static_response":
		sub = map[string]func(any){"headers": c.headerMap}
	case "subroute":
		sub = map[string]func(any){
			"routes": c.routes,
			"errors": func(x any) { c.object(x, map[string]func(any){"routes": c.routes}) },
		}
	case "intercept":
		sub = map[string]func(any){"handle_response": func(x any) { c.each(x, c.responseHandler) }}
	case "encode":
		sub = map[string]func(any){"match": c.responseMatcher}
	case "push":
		sub = map[string]func(any){"headers": c.headerOps}
	case "tracing":
		sub = map[string]func(any){"span_attributes": c.headerMap}
	case "rate_limit":
		// rate_limits is a map of zone names to RateLimit.
		sub = map[string]func(any){"rate_limits": func(x any) {
			c.dataMap(x, func(z any) { c.object(z, c.matcherSetFields(inRateLimitZone, nil)) })
		}}
	case "cache":
		// Souin cache: Configuration.DefaultCache, capitalised as its
		// Caddyfile adapter spells them; everything below is strict.
		c.exactObject(t, map[string]func(any){
			"Configuration": func(x any) {
				c.exactObject(x, map[string]func(any){"DefaultCache": c.strict, "SurrogateKeyDisabled": c.strict})
			},
		})
		return
	case "map":
		sub = map[string]func(any){
			"mappings": func(x any) { c.each(x, func(m any) { c.object(m, map[string]func(any){"outputs": c.data}) }) },
			"defaults": c.data,
		}
	}
	c.object(t, sub)
}

// headerOps is a headers.HeaderOps.
func (c tenantKeyCheck) headerOps(v any) {
	c.object(v, map[string]func(any){
		"add":     c.headerMap,
		"set":     c.headerMap,
		"replace": c.headerMap, // map[string][]Replacement
	})
}

// respHeaderOps is a headers.RespHeaderOps: a HeaderOps and a matcher.
func (c tenantKeyCheck) respHeaderOps(v any) {
	c.object(v, map[string]func(any){
		"add":     c.headerMap,
		"set":     c.headerMap,
		"replace": c.headerMap,
		"require": c.responseMatcher,
	})
}

// responseMatcher is a caddyhttp.ResponseMatcher: status codes and
// response headers, not request matcher sets (tenant_matcher_sets.go).
// encode's "match", a response header operation's "require" and a
// handle_response entry's "match" are this type.
func (c tenantKeyCheck) responseMatcher(v any) {
	c.object(v, map[string]func(any){"headers": c.headerMap})
}

// responseHandler is a caddyhttp.ResponseHandler.
func (c tenantKeyCheck) responseHandler(v any) {
	c.object(v, map[string]func(any){"match": c.responseMatcher, "routes": c.routes})
}

// transport is a reverse_proxy transport module.
func (c tenantKeyCheck) transport(v any) {
	t, ok := v.(map[string]any)
	if ok && t["protocol"] == "fastcgi" {
		c.object(t, map[string]func(any){"env": c.headerMap}) // map[string]string
		return
	}
	c.strict(v)
}
