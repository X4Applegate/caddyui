// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestBuildProxyRouteRateLimit(t *testing.T) {
	base := models.ProxyHost{ID: 7, Domains: "app.example.com", ForwardHost: "backend", ForwardPort: 8080}

	// Disabled (or incomplete) → no rate_limit handler.
	for _, p := range []models.ProxyHost{
		base,
		func() models.ProxyHost { c := base; c.RateLimitEnabled = true; return c }(),                          // no events/window
		func() models.ProxyHost { c := base; c.RateLimitEnabled = true; c.RateLimitEvents = 100; return c }(), // no window
		func() models.ProxyHost { c := base; c.RateLimitEvents = 100; c.RateLimitWindowSec = 60; return c }(), // not enabled
	} {
		blob, _ := json.Marshal(BuildProxyRoute(p, nil))
		if strings.Contains(string(blob), `"rate_limit"`) {
			t.Fatalf("did not expect a rate_limit handler for %+v", p)
		}
	}

	// Fully enabled → handler present with the right zone, key, window, max_events.
	p := base
	p.RateLimitEnabled = true
	p.RateLimitEvents = 100
	p.RateLimitWindowSec = 60
	blob, err := json.Marshal(BuildProxyRoute(p, nil))
	if err != nil {
		t.Fatal(err)
	}
	s := string(blob)
	for _, want := range []string{`"handler":"rate_limit"`, `"caddyui_rl_7"`, `"window":"60s"`, `"max_events":100`, `{http.vars.client_ip}`} {
		if !strings.Contains(s, want) {
			t.Fatalf("rate_limit route missing %q in:\n%s", want, s)
		}
	}
}

// T-1088: the per-host zone is keyed on the client IP as Caddy names it in
// JSON config, {http.vars.client_ip}. v2.51.0 to v2.69.3 used
// {http.request.client_ip}, which Caddy 2.11.9 does not have
// (modules/caddyhttp/replacer.go): it expanded to "", so all clients
// shared one bucket.
func TestBuildProxyRouteRateLimitKeyIsClientIP(t *testing.T) {
	p := models.ProxyHost{ID: 12, Domains: "app.example.com", ForwardHost: "backend", ForwardPort: 8080,
		RateLimitEnabled: true, RateLimitEvents: 5, RateLimitWindowSec: 30}
	blob, err := json.Marshal(BuildProxyRoute(p, nil))
	if err != nil {
		t.Fatal(err)
	}
	var route struct {
		Handle []struct {
			Handler    string `json:"handler"`
			RateLimits map[string]struct {
				Key       string `json:"key"`
				Window    string `json:"window"`
				MaxEvents int    `json:"max_events"`
			} `json:"rate_limits"`
		} `json:"handle"`
	}
	if err := json.Unmarshal(blob, &route); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, h := range route.Handle {
		if h.Handler != "rate_limit" {
			continue
		}
		found++
		if len(h.RateLimits) != 1 {
			t.Fatalf("want one zone, got %d: %s", len(h.RateLimits), blob)
		}
		z, ok := h.RateLimits["caddyui_rl_12"]
		if !ok {
			t.Fatalf("zone caddyui_rl_12 missing: %s", blob)
		}
		if z.Key != "{http.vars.client_ip}" {
			t.Fatalf("zone key = %q, want {http.vars.client_ip} (the client IP; {http.request.client_ip} is not a Caddy placeholder)", z.Key)
		}
		if z.Window != "30s" || z.MaxEvents != 5 {
			t.Fatalf("zone = %+v, want window 30s, max_events 5", z)
		}
	}
	if found != 1 {
		t.Fatalf("want exactly one rate_limit handler in the route's own handle list, got %d: %s", found, blob)
	}
	if strings.Contains(string(blob), "http.request.client_ip") {
		t.Fatalf("route still names {http.request.client_ip}: %s", blob)
	}
}

// T-1091: the per-host rate limit is deployed with at most
// MaxRateLimitEvents per window, for every account: the plugin reserves
// max_events x 24 bytes for every client IP within the window (23 MB per
// client IP at 1,000,000, the form's old limit).
func TestBuildProxyRouteRateLimitCapped(t *testing.T) {
	for _, c := range []struct{ events, want int }{
		{1000000, MaxRateLimitEvents},
		{MaxRateLimitEvents + 1, MaxRateLimitEvents},
		{MaxRateLimitEvents, MaxRateLimitEvents}, // control: at the limit
		{50000, 50000},                           // control: under it
		{100, 100},
	} {
		p := models.ProxyHost{ID: 3, Domains: "app.example.com", ForwardHost: "backend", ForwardPort: 8080,
			RateLimitEnabled: true, RateLimitEvents: c.events, RateLimitWindowSec: 60}
		blob, err := json.Marshal(BuildProxyRoute(p, nil))
		if err != nil {
			t.Fatal(err)
		}
		var route struct {
			Handle []struct {
				Handler    string `json:"handler"`
				RateLimits map[string]struct {
					MaxEvents int `json:"max_events"`
				} `json:"rate_limits"`
			} `json:"handle"`
		}
		if err := json.Unmarshal(blob, &route); err != nil {
			t.Fatal(err)
		}
		got := -1
		for _, h := range route.Handle {
			if h.Handler == "rate_limit" {
				got = h.RateLimits["caddyui_rl_3"].MaxEvents
			}
		}
		if got != c.want {
			t.Errorf("RateLimitEvents %d: deployed max_events %d, want %d", c.events, got, c.want)
		}
	}
}
