// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"math"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Request and response buffering in a non-admin's reverse_proxy (T-1091).
//
// Caddy v2.11.9's reverse_proxy reads up to request_buffers bytes of each
// request body, and up to response_buffers bytes of each upstream response,
// into memory before it passes them on (reverseproxy.go bufferedBody), and
// keeps the buffer until the request is done. -1 reads the whole body,
// however large ("UNLIMITED BUFFERING ... can result in OOM crashes", Caddy
// logs on load). A non-admin controls both ends of its own site, the client
// and the upstream, so with -1 or a large value it could make Caddy hold
// any amount of memory with a few slow requests, and stop every site on the
// server. Past the limit Caddy streams the rest, so a limit never cuts a
// body short; it only buffers less of it.
//
// For a non-admin:
//
//   - saving a value over tenantBufferMaxBytes, or -1, is refused: the
//     proxy host form's fields with their own message
//     (tenantProxyBufferProblem), and request_buffers / response_buffers in
//     any reverse_proxy of a route (an Advanced config's reverse_proxy
//     block, an Advanced route) through tenantRouteViolationG
//     (reverseProxyBufferProblem);
//   - a row stored with one is deployed with tenantBufferMaxBytes, not held
//     (clampTenantBuffers, in sanitizeTenantRouteState), and noted in the
//     Activity Log as deployed without some of its settings.
//
// Administrators are not restricted.

// tenantBufferMaxBytes is the most a non-admin's reverse_proxy may buffer of
// one request or response body: 16 MiB, the limit CaddyUI already gives
// "Buffer full response" when no size is set (caddy.defaultResponseBufferBytes).
const tenantBufferMaxBytes = 16 << 20

// tenantBufferFields are the reverse_proxy fields tenantBufferMaxBytes
// limits.
var tenantBufferFields = []string{"request_buffers", "response_buffers"}

// tenantProxyBufferProblem returns why a non-admin may not save the
// buffering fields of the proxy host p, or "".
func tenantProxyBufferProblem(p *models.ProxyHost) string {
	maxKB := tenantBufferMaxBytes / 1024
	for _, f := range []struct {
		label string
		kb    int
		on    bool
	}{
		{"Request buffering", p.RequestBuffersKB, true},
		{"Response buffering", p.ResponseBuffersKB, true},
		{"Max buffer size", p.MaxBufferSizeKB, p.BufferResponses},
	} {
		if f.on && f.kb > maxKB {
			return fmt.Sprintf("%s: a non-admin account may buffer at most %s KB (16 MB) of each request or response (this host has %s KB). Caddy holds the buffer in memory until the request is done; past it, Caddy streams the rest. Lower the value, or ask an administrator.",
				f.label, formatThousands(maxKB), formatThousands(f.kb))
		}
	}
	return ""
}

// clampTenantProxyBuffers returns p with its buffering fields within
// tenantBufferMaxBytes, as clampTenantBuffers deploys them: the Advanced
// config check builds the host's route with it, so the form's own message
// (tenantProxyBufferProblem) is the one a user sees for these fields.
func clampTenantProxyBuffers(p models.ProxyHost) models.ProxyHost {
	maxKB := tenantBufferMaxBytes / 1024
	p.RequestBuffersKB = min(p.RequestBuffersKB, maxKB)
	p.ResponseBuffersKB = min(p.ResponseBuffersKB, maxKB)
	p.MaxBufferSizeKB = min(p.MaxBufferSizeKB, maxKB)
	return p
}

// reverseProxyBufferProblem returns why a non-admin may not use the
// buffering settings of the reverse_proxy handler h (a jsonRoundTrip
// value), or "".
func reverseProxyBufferProblem(h map[string]any) string {
	for _, k := range tenantBufferFields {
		v, ok := h[k]
		if !ok || v == nil {
			continue
		}
		n, isNum := v.(float64)
		if !isNum || n != math.Trunc(n) || n < 0 || n > tenantBufferMaxBytes {
			return fmt.Sprintf("a reverse_proxy %q must be a whole number of bytes from 0 to %s (16 MB) for a non-admin account; -1 (no limit) is admin-only", k, formatThousands(tenantBufferMaxBytes))
		}
	}
	return ""
}

// clampTenantBuffers sets every request_buffers and response_buffers of
// every reverse_proxy handler in v (a jsonRoundTrip value), at any depth,
// that is -1 or over tenantBufferMaxBytes to tenantBufferMaxBytes, in
// place, and reports whether it changed one. A value that is not a number
// is left for tenantRouteViolationG to refuse.
func clampTenantBuffers(v any) bool {
	changed := false
	switch t := v.(type) {
	case map[string]any:
		if h, _ := t["handler"].(string); h == "reverse_proxy" {
			for _, k := range tenantBufferFields {
				if n, ok := t[k].(float64); ok && (n < 0 || n > tenantBufferMaxBytes) {
					t[k] = float64(tenantBufferMaxBytes)
					changed = true
				}
			}
		}
		for _, child := range t {
			if clampTenantBuffers(child) {
				changed = true
			}
		}
	case []any:
		for _, child := range t {
			if clampTenantBuffers(child) {
				changed = true
			}
		}
	}
	return changed
}
