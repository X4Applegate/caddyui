// SPDX-License-Identifier: Apache-2.0

package caddy

import "reflect"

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
// never it (T-1086); up to v2.69.4 the first one found, at any depth, was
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
func LocalAddrRefs(route map[string]any) []LocalAddrRef {
	main := findReverseProxyHandler(route)
	var out []LocalAddrRef
	walkRouteReverseProxies(route, func(rp map[string]any) {
		tr, _ := rp["transport"].(map[string]any)
		raw, ok := tr["local_address"]
		if !ok {
			return
		}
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
	walkRouteReverseProxies(cp, func(rp map[string]any) {
		tr, _ := rp["transport"].(map[string]any)
		if _, ok := tr["local_address"]; !ok {
			return
		}
		if i < len(drop) && drop[i] {
			delete(tr, "local_address")
		}
		i++
	})
	return cp
}

// OverridesSetLocalAddr reports whether Advanced config overrides (see
// MergeReverseProxyOverrides) set transport.local_address, which then
// replaces the Upstream Local Address field's value.
func OverridesSetLocalAddr(overrides map[string]any) bool {
	tr, _ := overrides["transport"].(map[string]any)
	_, ok := tr["local_address"]
	return ok
}

// walkRouteReverseProxies calls fn on every reverse_proxy handler in route, in
// the order LocalAddrRefs documents.
func walkRouteReverseProxies(route map[string]any, fn func(map[string]any)) {
	var handlers func(any)
	routes := func(v any) {
		rs, _ := v.([]any)
		for _, r := range rs {
			if rm, ok := r.(map[string]any); ok {
				handlers(rm["handle"])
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
			routes(hm["routes"])
			if e, ok := hm["errors"].(map[string]any); ok {
				routes(e["routes"])
			}
			rhs, _ := hm["handle_response"].([]any)
			for _, rh := range rhs {
				if rhm, ok := rh.(map[string]any); ok {
					routes(rhm["routes"])
				}
			}
		}
	}
	handlers(route["handle"])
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
