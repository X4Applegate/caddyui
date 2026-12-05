// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"math"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Request, response and stream buffering in a non-admin's reverse_proxy
// (T-1091).
//
// Caddy v2.11.9's reverse_proxy reads up to request_buffers bytes of each
// request body, and up to response_buffers bytes of each upstream response,
// into memory before it passes them on (reverseproxy.go bufferedBody), and
// keeps the buffer until the request is done. -1 reads the whole body,
// however large ("UNLIMITED BUFFERING ... can result in OOM crashes", Caddy
// logs on load). For each upgraded connection (WebSocket) it allocates two
// buffers of stream_buffer_size bytes, one per direction, for the
// connection's lifetime (streaming.go switchProtocolCopier.buffer). A
// non-admin controls both ends of its own site, the client and the
// upstream, so with these it could make Caddy hold any amount of memory and
// stop every site on the server. Past a request or response buffer Caddy
// streams the rest, so a limit never cuts a body short; it only buffers
// less of it. (The intercept handler, which buffers whole responses with
// no limit at all, is admin-only: forbiddenTenantHandlers.)
//
// Measured on Caddy v2.11.9 in a systemd scope with MemoryMax=1G: one 700
// MiB request with request_buffers -1, and one 700 MiB response with
// response_buffers -1, got Caddy killed; with 1 MiB, peak RSS was 60-63 MiB
// and the whole 700 MiB response was delivered. 32 WebSocket connections
// with stream_buffer_size 64 MiB got Caddy killed; with 64 KiB, peak RSS
// was 62 MiB. Unconfined, 32 held requests of 32 MiB took 1,376 MiB of heap
// with a 16 MiB request buffer and 109 MiB with 1 MiB (each request holds
// up to about twice its buffer while the buffer grows).
//
// For a non-admin:
//
//   - saving a value over the limit (tenantBufferMaxBytes for
//     request_buffers / response_buffers, tenantStreamBufferMaxBytes for
//     stream_buffer_size), or -1, is refused: the proxy host form's fields
//     with their own message (tenantProxyBufferProblem), and the settings
//     in any reverse_proxy of a route (an Advanced config's reverse_proxy
//     block, an Advanced route) through tenantRouteViolationG
//     (reverseProxyBufferProblem);
//   - a proxy host stored with form fields over the limit, and "Buffer
//     full response" with no size (16 MiB for an administrator), is
//     deployed with tenantBufferMaxBytes (clampTenantProxyBuffers, in
//     proxyForBuild), as the per-host rate limit is;
//   - a row whose Advanced config or Advanced route sets one over the limit
//     is held at sync (tenant_route_skipped), like any route that breaks a
//     non-admin rule.
//
// Administrators are not restricted.

// tenantBufferMaxBytes is the most a non-admin's reverse_proxy may buffer of
// one request or response body: 1 MiB (see the measurements above).
const tenantBufferMaxBytes = 1 << 20

// tenantStreamBufferMaxBytes is the largest stream_buffer_size of a
// non-admin's reverse_proxy: 64 KiB, twice Caddy's default (32 KiB). Two are
// held for the whole life of each upgraded connection.
const tenantStreamBufferMaxBytes = 64 << 10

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
			return fmt.Sprintf("%s: a non-admin account may buffer at most %s KB (1 MB) of each request or response (this host has %s KB). Caddy holds the buffer in memory until the request is done; past it, Caddy streams the rest. Lower the value, or ask an administrator.",
				f.label, formatThousands(maxKB), formatThousands(f.kb))
		}
	}
	return ""
}

// clampTenantProxyBuffers returns p with its buffering fields within
// tenantBufferMaxBytes, as a non-admin's host is deployed (proxyForBuild).
// "Buffer full response" with no size, which an administrator gets with
// 16 MiB, gets tenantBufferMaxBytes. The save checks build the host's route
// with it too, so the form's own message (tenantProxyBufferProblem) is the
// one a user sees for these fields.
func clampTenantProxyBuffers(p models.ProxyHost) models.ProxyHost {
	maxKB := tenantBufferMaxBytes / 1024
	p.RequestBuffersKB = min(p.RequestBuffersKB, maxKB)
	p.ResponseBuffersKB = min(p.ResponseBuffersKB, maxKB)
	if p.BufferResponses && (p.MaxBufferSizeKB <= 0 || p.MaxBufferSizeKB > maxKB) {
		p.MaxBufferSizeKB = maxKB
	}
	return p
}

// reverseProxyBufferProblem returns why a non-admin may not use the
// buffering settings of the reverse_proxy handler h (a jsonRoundTrip
// value), or "": request_buffers and response_buffers from 0 to
// tenantBufferMaxBytes, stream_buffer_size from 0 to
// tenantStreamBufferMaxBytes.
func reverseProxyBufferProblem(h map[string]any) string {
	for _, k := range tenantBufferFields {
		v, ok := h[k]
		if !ok || v == nil {
			continue
		}
		n, isNum := v.(float64)
		if !isNum || n != math.Trunc(n) || n < 0 || n > tenantBufferMaxBytes {
			return fmt.Sprintf("a reverse_proxy %q must be a whole number of bytes from 0 to %s (1 MB) for a non-admin account; -1 (no limit) is admin-only", k, formatThousands(tenantBufferMaxBytes))
		}
	}
	if v, ok := h["stream_buffer_size"]; ok && v != nil {
		n, isNum := v.(float64)
		if !isNum || n != math.Trunc(n) || n < 0 || n > tenantStreamBufferMaxBytes {
			return fmt.Sprintf("a reverse_proxy \"stream_buffer_size\" must be a whole number of bytes from 0 to %s (64 KB) for a non-admin account (two such buffers are kept for each WebSocket connection)", formatThousands(tenantStreamBufferMaxBytes))
		}
	}
	return ""
}
