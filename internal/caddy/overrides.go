// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"reflect"
	"sort"
	"unicode"
	"unicode/utf8"
)

// v2.40.0: a proxy host's Advanced config may carry a `reverse_proxy { … }`
// block whose sub-directives (flush_interval, header_up, transport,
// lb_policy, health checks, …) belong inside the host's own reverse_proxy
// handler rather than in front of it. The server adapts that block through
// Caddy and hands the resulting handler fields here to be folded into the
// generated handler.

// MergeReverseProxyOverrides deep-merges overrides into the route's own
// reverse_proxy handler (findReverseProxyHandler). "handler" and
// "upstreams" are never taken from overrides — the upstream comes from
// Forward host / port. Nested maps merge key by key with the override
// winning on conflicts; any other value replaces the generated one
// outright. A transport whose protocol differs from the generated one's
// (fastcgi, say, over the generated http) replaces the generated transport
// whole (T-1082): the generated keys (tls for an https upstream,
// keep_alive, versions, ...) are http transport fields, and under another
// transport Caddy refuses the whole config ("unknown field"). The
// Caddyfile export writes such a transport the same way (writeTransportBlock).
// Returns false when route has no reverse_proxy handler of its own, in
// which case nothing changes.
func MergeReverseProxyOverrides(route map[string]any, overrides map[string]any) bool {
	if len(overrides) == 0 {
		return false
	}
	rp := findReverseProxyHandler(route)
	if rp == nil {
		return false
	}
	for k, v := range overrides {
		if k == "handler" || k == "upstreams" {
			continue
		}
		if k == "transport" && transportProtocolChanges(rp[k], v) {
			rp[k] = copyJSONTree(v)
			continue
		}
		rp[k] = mergeValue(rp[k], v)
	}
	return true
}

// transportProtocolChanges reports whether the Advanced config's transport
// adv names a protocol other than the generated transport gen's (T-1082).
// An adv without a protocol (Caddy's adapter always writes one) merges.
func transportProtocolChanges(gen, adv any) bool {
	g, _ := gen.(map[string]any)
	a, _ := adv.(map[string]any)
	if g == nil || a == nil {
		return false
	}
	ap, ok := a["protocol"].(string)
	gp, _ := g["protocol"].(string)
	return ok && ap != gp
}

// findReverseProxyHandler returns the route's own reverse_proxy, the one
// BuildProxyRoute generates from Forward host / port and appends to the
// top of the handler chain after every other handler: the last top-level
// handler that is a reverse_proxy. A reverse_proxy inside a subroute (an
// Additional Upstream Rule's, or a handle block's from Advanced config) is
// never it (T-1086); up to v2.69.5 the first one found, at any depth, was
// taken, so an Additional Upstream Rule's proxy received the Advanced
// reverse_proxy block meant for the host's own.
func findReverseProxyHandler(route map[string]any) map[string]any {
	handlers, _ := route["handle"].([]any)
	for i := len(handlers) - 1; i >= 0; i-- {
		if hm, ok := handlers[i].(map[string]any); ok && hm["handler"] == "reverse_proxy" {
			return hm
		}
	}
	return nil
}

// mergeValue returns src merged over dst: two maps merge recursively (a
// fresh map, so the generated config is never aliased), anything else is
// replaced by src.
func mergeValue(dst, src any) any {
	dm, dok := dst.(map[string]any)
	sm, sok := src.(map[string]any)
	if !dok || !sok {
		return src
	}
	out := make(map[string]any, len(dm)) // no summed size hint: CodeQL go/allocation-size-overflow

	for k, v := range dm {
		out[k] = v
	}
	for k, v := range sm {
		out[k] = mergeValue(out[k], v)
	}
	return out
}

// LocalAddrRef is one transport.local_address on a reverse_proxy handler in
// a built route (T-1046).
type LocalAddrRef struct {
	Value     string // the value ("" when it is not a string)
	NotString bool   // the value is not a string: Caddy refuses it
	// HTTP is set when the transport's protocol is "http", the only stock
	// transport with a local_address (or CaddyUI's guarded transport, which
	// embeds it). Under any other (fastcgi, say) the key alone makes Caddy
	// refuse the config.
	HTTP bool
	// Main is set on the route's own reverse_proxy, the handler
	// MergeReverseProxyOverrides merges Advanced config into.
	Main bool
}

// LocalAddrRefs returns every transport.local_address set on a
// reverse_proxy handler anywhere in route, in a fixed order: the route's
// handlers and, within each handler, its routes (a subroute's), its
// errors.routes and the routes of its handle_response entries (a
// reverse_proxy's or an intercept's), at any depth. Caddy loads each of
// them, and one it refuses makes it refuse the whole config.
//
// Field names are matched as Caddy's JSON decoding matches them
// (jsonFieldKeys): an Advanced route's stored JSON may spell one
// "Transport" or "Local_Address", and Caddy reads it all the same
// (T-1081). A handler or transport module is named by the exact
// "handler" or "protocol" key, as Caddy looks those up.
func LocalAddrRefs(route map[string]any) []LocalAddrRef {
	main := findReverseProxyHandler(route)
	var out []LocalAddrRef
	walkLocalAddrs(route, func(rp, tr map[string]any, key string) {
		raw := tr[key]
		s, isStr := raw.(string)
		proto, _ := tr["protocol"].(string)
		out = append(out, LocalAddrRef{Value: s, NotString: !isStr, HTTP: proto == "http" || proto == GuardedTransportProtocol, Main: sameMap(rp, main)})
	})
	return out
}

// WithoutLocalAddrs returns a copy of route with the local_address of each
// LocalAddrRefs(route)[i] for which drop[i] is set left out of its
// transport. route itself is not changed: parts of a built route may be
// shared with cached config, which must keep the value so it is deployed
// again once it can be.
func WithoutLocalAddrs(route map[string]any, drop []bool) map[string]any {
	cp, _ := copyJSONTree(route).(map[string]any)
	i := 0
	walkLocalAddrs(cp, func(_, tr map[string]any, key string) {
		if i < len(drop) && drop[i] {
			delete(tr, key)
		}
		i++
	})
	return cp
}

// OverridesSetLocalAddr reports whether Advanced config overrides (see
// MergeReverseProxyOverrides) set transport.local_address, which then
// replaces the Upstream Local Address field's value.
func OverridesSetLocalAddr(overrides map[string]any) bool {
	for _, tk := range jsonFieldKeys(overrides, "transport") {
		if tr, _ := overrides[tk].(map[string]any); len(jsonFieldKeys(tr, "local_address")) > 0 {
			return true
		}
	}
	return false
}

// walkLocalAddrs calls fn on every local_address key of every transport of
// every reverse_proxy handler in route, in the order LocalAddrRefs
// documents (a handler's transport keys, then each one's local_address
// keys, in jsonFieldKeys order).
func walkLocalAddrs(route map[string]any, fn func(rp, tr map[string]any, key string)) {
	walkRouteReverseProxies(route, func(rp map[string]any) {
		for _, tk := range jsonFieldKeys(rp, "transport") {
			tr, _ := rp[tk].(map[string]any)
			for _, lk := range jsonFieldKeys(tr, "local_address") {
				// T-1114 item 3: a JSON null leaves the field unset in
				// Caddy's decoding, so it is no value to judge or drop.
				if tr[lk] == nil {
					continue
				}
				fn(rp, tr, lk)
			}
		}
	})
}

// walkRouteReverseProxies calls fn on every reverse_proxy handler in route, in
// the order LocalAddrRefs documents. The struct fields it descends through
// (a route's handle, a subroute's routes and errors, handle_response and
// its routes) are matched as Caddy's JSON decoding matches them.
func walkRouteReverseProxies(route map[string]any, fn func(map[string]any)) {
	var handlers func(any)
	field := func(m map[string]any, name string, f func(any)) {
		for _, k := range jsonFieldKeys(m, name) {
			f(m[k])
		}
	}
	routes := func(v any) {
		rs, _ := v.([]any)
		for _, r := range rs {
			if rm, ok := r.(map[string]any); ok {
				field(rm, "handle", handlers)
			}
		}
	}
	handlers = func(v any) {
		hs, _ := v.([]any)
		for _, h := range hs {
			hm, ok := h.(map[string]any)
			if !ok {
				continue
			}
			if hm["handler"] == "reverse_proxy" {
				fn(hm)
			}
			field(hm, "routes", routes)
			field(hm, "errors", func(e any) {
				if em, ok := e.(map[string]any); ok {
					field(em, "routes", routes)
				}
			})
			field(hm, "handle_response", func(x any) {
				rhs, _ := x.([]any)
				for _, rh := range rhs {
					if rhm, ok := rh.(map[string]any); ok {
						field(rhm, "routes", routes)
					}
				}
			})
		}
	}
	field(route, "handle", handlers)
}

// jsonFieldKeys returns the keys of m that Caddy's JSON decoding
// (encoding/json v1: an exact match, else a case-insensitive one, see
// jsonFoldName) may read as the struct field name, sorted as json.Marshal
// writes them: a superset of the keys Caddy reads, so none is missed.
// With two that Caddy reads, the last one written wins.
func jsonFieldKeys(m map[string]any, name string) []string {
	if len(m) == 0 {
		return nil
	}
	want := jsonFoldName(name)
	var ks []string
	for k := range m {
		if k == name || jsonFoldName(k) == want {
			ks = append(ks, k)
		}
	}
	sort.Strings(ks)
	return ks
}

// jsonFoldName folds a JSON object key the way encoding/json v1's
// appendFoldedName (fold.go) does: ASCII letters to upper case, any other
// rune r to unicode.ToUpper(unicode.ToLower(r)), so "ſ" (U+017F) matches
// "s" and "K" (U+212A) matches "k". "_" and "-" stay significant. Two keys
// equal under it match a superset of what encoding/json reads as one name:
// "İ" (U+0130) and "ı" (U+0131) fold to "I" here, but not under the
// strings.EqualFold-style matching encoding/json uses when it runs on
// json/v2. For a check that must not miss a key Caddy reads, a superset is
// the safe side.
func jsonFoldName(s string) string {
	b := make([]rune, 0, len(s))
	for _, r := range s {
		switch {
		case r < utf8.RuneSelf:
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
		default:
			r = unicode.ToUpper(unicode.ToLower(r))
		}
		b = append(b, r)
	}
	return string(b)
}

// copyJSONTree copies the maps and slices of a config tree; other values
// (strings, numbers, typed slices) are shared, as nothing here changes them.
func copyJSONTree(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = copyJSONTree(x)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = copyJSONTree(x)
		}
		return out
	}
	return v
}

func sameMap(a, b map[string]any) bool {
	return a != nil && b != nil && reflect.ValueOf(a).UnsafePointer() == reflect.ValueOf(b).UnsafePointer()
}
