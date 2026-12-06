// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"math"

	"github.com/X4Applegate/caddyui/internal/caddy"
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
// Round 2: the http transport (and caddyui_guarded, which embeds it) sizes
// each upstream connection's bufio reader and writer from read_buffer_size
// and write_buffer_size, allocated in full when the connection is dialled
// (net/http Transport.dialConn: bufio.NewReaderSize / NewWriterSize; Go's
// default is 4 KiB each), and reads response headers up to
// max_response_header_size (Go's default when it is 0: 10 MiB). A
// non-admin's proxy host could set the first two from the Upstream Read /
// Write Buffer fields and all three from an Advanced config's
// `transport http { … }`, with no upper limit.
//
// Measured on Caddy v2.11.9 in a systemd scope with MemoryMax=1G: one 700
// MiB request with request_buffers -1, and one 700 MiB response with
// response_buffers -1, got Caddy killed; with 1 MiB, peak RSS was 60-63 MiB
// and the whole 700 MiB response was delivered. 32 WebSocket connections
// with stream_buffer_size 64 MiB got Caddy killed; with 64 KiB, peak RSS
// was 62 MiB. A read_buffer_size or write_buffer_size of 1 TiB stopped
// Caddy on the first request ("fatal error: runtime: out of memory", exit
// status 2); 32 slow clients of a 64 MiB response took 150 MiB of RSS with
// a 64 MiB read buffer and 71 MiB with 64 KiB. A max_response_header_size
// of 1 GiB and one 700 MiB response header got Caddy killed (862 MiB peak);
// with 10 MiB, or unset, the request got a 502 at 86-91 MiB. Unconfined, 32 held requests of 32 MiB took 1,376 MiB of heap
// with a 16 MiB request buffer and 109 MiB with 1 MiB (each request holds
// up to about twice its buffer while the buffer grows).
//
// For a non-admin:
//
//   - saving a value over the limit (tenantBufferMaxBytes for
//     request_buffers / response_buffers, tenantStreamBufferMaxBytes for
//     stream_buffer_size, tenantTransportBufferMaxBytes for the
//     transport's read_buffer_size / write_buffer_size,
//     tenantMaxResponseHeaderBytes for its max_response_header_size), or
//     -1, is refused: the proxy host form's fields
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

// tenantTransportBufferMaxBytes is the largest read_buffer_size and
// write_buffer_size of a non-admin's transport: 64 KiB, 16 times Go's
// default (4 KiB). Both are allocated for every upstream connection, so a
// connection holds at most 128 KiB of them.
const tenantTransportBufferMaxBytes = 64 << 10

// tenantMaxResponseHeaderBytes is the largest max_response_header_size of
// a non-admin's transport: 1 MiB (T-1124). Unset (0) means 10 MiB to Go and
// Caddy, so a non-admin's reverse_proxy is deployed with this value when it
// sets none (applyTenantTransportDefaults). Go reads the header into a
// buffer that grows by doubling, so one held request costs up to about
// twice this.
const tenantMaxResponseHeaderBytes = 1 << 20

// tenantResponseHeaderTimeout is the response_header_timeout a non-admin's
// reverse_proxy is deployed with when it sets none (T-1124): how long Caddy
// waits for the upstream's whole response header, so an upstream that sends
// part of one and stalls cannot hold the request (and its header buffer)
// for ever. The proxy host form's Upstream Timeout or Response Header
// Timeout, or the setting in an Advanced config, replaces it.
const tenantResponseHeaderTimeout = "2m"

// tenantTransportLimits are the transport fields a non-admin's reverse_proxy
// is held to, with their limits and names in messages.
var tenantTransportLimits = []struct {
	key   string
	max   int
	human string
}{
	{"read_buffer_size", tenantTransportBufferMaxBytes, "64 KB"},
	{"write_buffer_size", tenantTransportBufferMaxBytes, "64 KB"},
	{"max_response_header_size", tenantMaxResponseHeaderBytes, "1 MB"},
}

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
	// Round 2: the upstream connection's buffers and header limit.
	for _, f := range []struct {
		label string
		kb    int
		maxKB int
		why   string
	}{
		{"Upstream Read Buffer", p.UpstreamReadBufferSizeKB, tenantTransportBufferMaxBytes / 1024, "Caddy allocates it in full for every connection to the upstream"},
		{"Upstream Write Buffer", p.UpstreamWriteBufferSizeKB, tenantTransportBufferMaxBytes / 1024, "Caddy allocates it in full for every connection to the upstream"},
		{"Max Upstream Response Header", p.UpstreamMaxRespHeaderKB, tenantMaxResponseHeaderBytes / 1024, "Caddy keeps the upstream's response header in memory up to this size; 0 means 1 MB for a non-admin account"},
	} {
		if f.kb > f.maxKB {
			return fmt.Sprintf("%s: a non-admin account may set at most %s KB (this host has %s KB): %s. Lower the value, or ask an administrator.",
				f.label, formatThousands(f.maxKB), formatThousands(f.kb), f.why)
		}
	}
	return ""
}

// clampTenantProxyBuffers returns p with its buffering fields within the
// limits above, as a non-admin's host is deployed (proxyForBuild).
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
	p.UpstreamReadBufferSizeKB = min(p.UpstreamReadBufferSizeKB, tenantTransportBufferMaxBytes/1024)
	p.UpstreamWriteBufferSizeKB = min(p.UpstreamWriteBufferSizeKB, tenantTransportBufferMaxBytes/1024)
	p.UpstreamMaxRespHeaderKB = min(p.UpstreamMaxRespHeaderKB, tenantMaxResponseHeaderBytes/1024)
	return p
}

// tenantProxyBufferFieldsSet reports whether p sets a field
// clampTenantProxyBuffers may change.
func tenantProxyBufferFieldsSet(p models.ProxyHost) bool {
	return p.RequestBuffersKB > 0 || p.ResponseBuffersKB > 0 || p.BufferResponses ||
		p.UpstreamReadBufferSizeKB > 0 || p.UpstreamWriteBufferSizeKB > 0 || p.UpstreamMaxRespHeaderKB > 0
}

// reverseProxyBufferProblem returns why a non-admin may not use the
// buffering settings of the reverse_proxy handler h (a jsonRoundTrip
// value), or "": request_buffers and response_buffers from 0 to
// tenantBufferMaxBytes, stream_buffer_size from 0 to
// tenantStreamBufferMaxBytes, and the transport's tenantTransportLimits.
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
	// Round 2: the transport's connection buffers and response header
	// limit, whatever its protocol (caddyui_guarded embeds http's fields).
	if tr, ok := h["transport"].(map[string]any); ok {
		for _, f := range tenantTransportLimits {
			v, ok := tr[f.key]
			if !ok || v == nil {
				continue
			}
			n, isNum := v.(float64)
			if !isNum || n != math.Trunc(n) || n < 0 || n > float64(f.max) {
				return fmt.Sprintf("a reverse_proxy transport \"%s\" must be a whole number of bytes from 0 to %s (%s) for a non-admin account", f.key, formatThousands(f.max), f.human)
			}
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

// applyTenantTransportDefaults sets, at sync, the transport limits of every
// reverse_proxy in a non-admin's route (a jsonRoundTrip value, changed in
// place) that Go and Caddy would otherwise leave unbounded or large
// (T-1124):
//
//   - max_response_header_size: unset or 0 (10 MiB to Go), or a number over
//     tenantMaxResponseHeaderBytes, becomes tenantMaxResponseHeaderBytes.
//     A number over the limit is clamped rather than held, so a row stored
//     before the limit (10 MiB from 2.69.6's form, any value earlier) keeps
//     working; saving it again is refused until it is lowered.
//   - response_header_timeout: unset becomes tenantResponseHeaderTimeout.
//
// A reverse_proxy with no transport gets {"protocol": "http"} with these,
// which is what Caddy uses when none is given. A transport of another
// protocol (fastcgi) is left alone, as are values that are not numbers or
// strings, which tenantRouteViolationG then refuses. clamped reports
// whether a value the route set was lowered.
func applyTenantTransportDefaults(route any) (clamped bool) {
	const limit = float64(tenantMaxResponseHeaderBytes) // jsonRoundTrip numbers are float64
	walkTenantReverseProxies(route, func(h map[string]any) {
		raw, present := h["transport"]
		tr, _ := raw.(map[string]any)
		if tr == nil {
			if present && raw != nil {
				return // unreadable: left to the other checks
			}
			tr = map[string]any{"protocol": "http"}
		}
		if p, _ := tr["protocol"].(string); p != "http" && p != caddy.GuardedTransportProtocol {
			return
		}
		switch v := tr["max_response_header_size"].(type) {
		case nil:
			tr["max_response_header_size"] = limit
		case float64:
			if v == 0 {
				tr["max_response_header_size"] = limit
			} else if v > limit {
				tr["max_response_header_size"] = limit
				clamped = true
			}
		}
		if v, ok := tr["response_header_timeout"]; !ok || v == nil {
			tr["response_header_timeout"] = tenantResponseHeaderTimeout
		}
		h["transport"] = tr
	})
	return clamped
}

// walkTenantReverseProxies calls fn for every reverse_proxy handler in v, at
// any depth (subroutes, handle_response routes).
func walkTenantReverseProxies(v any, fn func(map[string]any)) {
	switch t := v.(type) {
	case map[string]any:
		if hn, _ := t["handler"].(string); hn == "reverse_proxy" {
			fn(t)
		}
		for _, c := range t {
			walkTenantReverseProxies(c, fn)
		}
	case []any:
		for _, c := range t {
			walkTenantReverseProxies(c, fn)
		}
	}
}
