// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"errors"
	"net/http"
	"regexp"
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
	present, known, _ = c.ProbeGuardedTransportModule()
	return present, known
}

// ProbeGuardedTransportModule is HasGuardedTransportModule plus answered:
// Caddy's admin API was reached and answered the probe, even if with an
// error CaddyUI does not recognise (another Caddy version's wording, a Caddy
// built without the Caddyfile adapter). answered is false when Caddy could
// not be reached, or answered with any other status (auth, a proxy in
// front, busy or starting) (T-1033). Only a 400 counts: that is how Caddy's admin API
// answers every /adapt failure.
func (c *Client) ProbeGuardedTransportModule() (present, known, answered bool) {
	if c == nil {
		return false, false, false
	}
	_, err := c.Adapt(guardedTransportProbeCaddyfile)
	if err == nil {
		return true, true, true
	}
	var st *AdaptStatusError
	if !errors.As(err, &st) {
		return false, false, false // never reached Caddy
	}
	if IsGuardedTransportMissingError(err.Error()) {
		return false, true, true
	}
	// Caddy's admin API answers every /adapt failure — an adapter error,
	// an unknown adapter — with 400.
	return false, false, st.Status == http.StatusBadRequest
}

// guardedModuleMissingRe matches Caddy's own words for an unregistered
// module, naming exactly the guarded transport's full module id (not a
// longer id that starts with it).
var guardedModuleMissingRe = regexp.MustCompile(`(?:unknown module|module not registered): http\.reverse_proxy\.transport\.caddyui_guarded(?:[^A-Za-z0-9_.]|$)`)

// IsGuardedTransportMissingError reports whether an adapt or load error says
// the guarded transport module is not registered in that Caddy. Caddy copies
// route text into its errors, so for a /load this is only a hint: the module
// probe decides (server.guardedLoadError).
func IsGuardedTransportMissingError(msg string) bool {
	return guardedModuleMissingRe.MatchString(msg)
}

// The reasons ApplyGuardedTransport returns: CaddyUI's own fixed sentences,
// so they can be shown to the route's owner and to administrators as they
// are (GuardSkipReasons). None carries any of the route's text.
const (
	GuardSkipUnreadableTransport = "its upstream transport cannot be read"
	GuardSkipOtherTransport      = "an upstream transport other than http cannot be checked for DNS rebinding"
	GuardSkipProxyProtocol       = "PROXY protocol to the upstream cannot be checked for DNS rebinding"
	GuardSkipPlaceholderSNI      = "a placeholder upstream TLS server name cannot be checked for DNS rebinding"
	GuardSkipHTTP3               = "HTTP/3 to the upstream cannot be checked for DNS rebinding"
	// GuardSkipProbeUnknown: CaddyUI could not ask this Caddy whether it has
	// the guarded transport module and has no earlier answer, so the route is
	// held back rather than sent on the plain transport (T-1021).
	GuardSkipProbeUnknown = "CaddyUI could not confirm that this Caddy can check its upstream connections; sync the server again to deploy it"
	// GuardSkipGeneric replaces, when shown, any stored reason that is not
	// one of the above (a record written by an earlier build).
	GuardSkipGeneric = "its upstream connections cannot be checked for DNS rebinding"
	// GuardSkipCaddyRefused: Caddy refused the server's configuration and
	// CaddyUI traced the refusal to this non-admin route, so it was left out
	// and the rest deployed (T-1032). Caddy's own text is never shown here:
	// a tenant can partly control it.
	GuardSkipCaddyRefused = "this Caddy refused its configuration, so it was left out and the rest of the server was deployed; open it and save it again to see why"
	// GuardSkipNotChecked: Caddy refused the server's configuration and
	// CaddyUI ran out of checks before it could test this route (T-1032).
	GuardSkipNotChecked = "this Caddy refused part of this server's configuration and CaddyUI could not test this route in time; sync the server again to deploy it"
)

// GuardSkipReasons is every reason the "not deployed" banner may show:
// ApplyGuardedTransport's and the sync's own (T-1021, T-1032).
var GuardSkipReasons = []string{GuardSkipUnreadableTransport, GuardSkipOtherTransport, GuardSkipProxyProtocol, GuardSkipPlaceholderSNI, GuardSkipHTTP3, GuardSkipProbeUnknown, GuardSkipCaddyRefused, GuardSkipNotChecked}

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
	return ApplyGuardedTransportOpts(route, GuardOptions{DenyCIDRs: denyCIDRs})
}

// GuardOptions are the per-route settings of the guarded transport.
type GuardOptions struct {
	DenyCIDRs []string
	// OwnerKey and MaxInflight cap how many requests one account has in
	// flight across all its guarded routes (T-1143). Both are always
	// written (or removed when unset), so a value a tenant put in its own
	// route JSON never survives: a tenant cannot borrow, or exhaust,
	// another account's counter.
	OwnerKey    string
	MaxInflight int
}

// ApplyGuardedTransportOpts is ApplyGuardedTransport with every option.
func ApplyGuardedTransportOpts(route any, o GuardOptions) string {
	var why string
	walkReverseProxies(route, func(h map[string]any) {
		if why != "" {
			return
		}
		why = guardReverseProxy(h, o)
	})
	return why
}

func guardReverseProxy(h map[string]any, o GuardOptions) string {
	denyCIDRs := o.DenyCIDRs
	tr, _ := h["transport"].(map[string]any)
	if tr == nil {
		if _, present := h["transport"]; present && h["transport"] != nil {
			return GuardSkipUnreadableTransport
		}
		tr = map[string]any{"protocol": "http"}
	}
	proto, _ := tr["protocol"].(string)
	if proto != "http" && proto != GuardedTransportProtocol {
		// T-0976 review round 2 (F4): never the route's own text (proto
		// is tenant-written and the reason is shown in a banner).
		return GuardSkipOtherTransport
	}
	if pp, _ := tr["proxy_protocol"].(string); pp != "" {
		return GuardSkipProxyProtocol
	}
	if tlsCfg, ok := tr["tls"].(map[string]any); ok {
		if sn, _ := tlsCfg["server_name"].(string); strings.Contains(sn, "{") {
			return GuardSkipPlaceholderSNI
		}
	}
	if vs, ok := tr["versions"].([]any); ok {
		for _, v := range vs {
			if s, _ := v.(string); s == "3" {
				return GuardSkipHTTP3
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
	if o.OwnerKey != "" && o.MaxInflight > 0 {
		tr["owner_key"] = o.OwnerKey
		tr["max_inflight"] = o.MaxInflight
	} else {
		delete(tr, "owner_key")
		delete(tr, "max_inflight")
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

// StripGuardedTransport puts every reverse_proxy transport in v that uses the
// guarded transport — anywhere in the config, not only CaddyUI's own routes —
// back on the stock `http` transport, dropping the guarded-only deny_cidrs,
// owner_key and max_inflight,
// so a stock Caddy (without the module) can load the result, also from its
// autosave.json at the next start (T-1011). v is changed in place; it returns
// how many transports it changed.
func StripGuardedTransport(v any) int {
	n := 0
	var walk func(any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if tr, ok := t["transport"].(map[string]any); ok {
				if p, _ := tr["protocol"].(string); p == GuardedTransportProtocol {
					tr["protocol"] = "http"
					delete(tr, "deny_cidrs")
					delete(tr, "owner_key")
					delete(tr, "max_inflight")
					n++
				}
			}
			for _, e := range t {
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return n
}

// ReferencesGuardedTransport reports whether any reverse_proxy transport in v
// still uses the guarded transport.
func ReferencesGuardedTransport(v any) bool {
	found := false
	var walk func(any)
	walk = func(v any) {
		if found {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			if tr, ok := t["transport"].(map[string]any); ok {
				if p, _ := tr["protocol"].(string); p == GuardedTransportProtocol {
					found = true
					return
				}
			}
			for _, e := range t {
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	return found
}
