// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"fmt"
	"slices"
	"strings"
)

// GuardedTransportProtocol is the reverse_proxy transport CaddyUI emits for
// routes owned by a non-admin when the target Caddy has the module
// (caddymodules/guardedtransport, T-0976). It is the stock `http` transport
// plus a dial-time check of the connected peer address, which closes the DNS
// rebinding gap the save-time upstream guard cannot.
const GuardedTransportProtocol = "caddyui_guarded"

// guardedTransportProbeCaddyfile adapts only when the guarded transport module
// is compiled in. Kept in step with probeCaddyfile in the module's tests.
const guardedTransportProbeCaddyfile = ":65531 {\n\treverse_proxy 127.0.0.1:65532 {\n\t\ttransport caddyui_guarded {\n\t\t\tdial_timeout 1s\n\t\t}\n\t}\n}\n"

// HasGuardedTransportModule reports whether this Caddy has the
// http.reverse_proxy.transport.caddyui_guarded module. Like HasWAFModule it
// asks /adapt, which never applies anything. known is false when Caddy could
// not be asked (or answered something unexpected).
func (c *Client) HasGuardedTransportModule() (present, known bool) {
	if c == nil {
		return false, false
	}
	_, err := c.Adapt(guardedTransportProbeCaddyfile)
	if err == nil {
		return true, true
	}
	if IsGuardedTransportMissingError(err.Error()) {
		return false, true
	}
	return false, false
}

// IsGuardedTransportMissingError reports whether an adapt error says the
// guarded transport module is not registered in that Caddy.
func IsGuardedTransportMissingError(msg string) bool {
	return strings.Contains(msg, "caddyui_guarded") &&
		(strings.Contains(msg, "module not registered") || strings.Contains(msg, "unknown module"))
}

// ApplyGuardedTransport rewrites every reverse_proxy handler in route — at
// any depth: subroutes, handle_response routes — to the guarded transport,
// with denyCIDRs as its deny_cidrs. route must be plain JSON data
// (map[string]any / []any), as a jsonRoundTrip leaves it; it is changed in
// place.
//
// It returns a non-empty reason when a reverse_proxy in route uses a setting
// the guarded transport refuses to provision (proxy_protocol, a placeholder in
// the upstream TLS server name, HTTP/3) or a transport other than `http`.
// Those dials would not be checked, so the caller must not deploy the route:
// emitting it guarded would fail the whole config load, and emitting it
// unguarded would let any non-admin opt out of the check.
func ApplyGuardedTransport(route any, denyCIDRs []string) string {
	var why string
	walkReverseProxies(route, func(h map[string]any) {
		if why != "" {
			return
		}
		why = guardReverseProxy(h, denyCIDRs)
	})
	return why
}

func guardReverseProxy(h map[string]any, denyCIDRs []string) string {
	tr, _ := h["transport"].(map[string]any)
	if tr == nil {
		if _, present := h["transport"]; present && h["transport"] != nil {
			return "its upstream transport cannot be read"
		}
		tr = map[string]any{"protocol": "http"}
	}
	proto, _ := tr["protocol"].(string)
	if proto != "http" && proto != GuardedTransportProtocol {
		return fmt.Sprintf("the %q upstream transport cannot be checked for DNS rebinding", proto)
	}
	if pp, _ := tr["proxy_protocol"].(string); pp != "" {
		return "PROXY protocol to the upstream cannot be checked for DNS rebinding"
	}
	if tlsCfg, ok := tr["tls"].(map[string]any); ok {
		if sn, _ := tlsCfg["server_name"].(string); strings.Contains(sn, "{") {
			return "a placeholder upstream TLS server name cannot be checked for DNS rebinding"
		}
	}
	if vs, ok := tr["versions"].([]any); ok {
		for _, v := range vs {
			if s, _ := v.(string); s == "3" {
				return "HTTP/3 to the upstream cannot be checked for DNS rebinding"
			}
		}
	}
	tr["protocol"] = GuardedTransportProtocol
	if len(denyCIDRs) > 0 {
		d := make([]any, 0, len(denyCIDRs))
		for _, c := range denyCIDRs {
			d = append(d, c)
		}
		tr["deny_cidrs"] = d
	} else {
		delete(tr, "deny_cidrs")
	}
	h["transport"] = tr
	return ""
}

// walkReverseProxies calls fn for every map in v whose handler is
// reverse_proxy.
func walkReverseProxies(v any, fn func(map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		if hn, _ := t["handler"].(string); hn == "reverse_proxy" {
			fn(t)
		}
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.Sort(keys) // deterministic order for the first reason reported
		for _, k := range keys {
			walkReverseProxies(t[k], fn)
		}
	case []any:
		for _, e := range t {
			walkReverseProxies(e, fn)
		}
	}
}
