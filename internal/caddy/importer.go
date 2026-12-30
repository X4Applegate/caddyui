// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

type ImportResult struct {
	Proxies     []models.ProxyHost
	Redirect    []models.RedirectionHost
	Passthrough []models.RawRoute
	Skipped     []string
	RawJSON     string
}

func (c *Client) FetchConfig() (map[string]any, string, error) {
	cfg, raw, _, err := c.FetchConfigVersion()
	return cfg, raw, err
}

// FetchConfigVersion returns the ETag from the same response as the config.
func (c *Client) FetchConfigVersion() (cfg map[string]any, raw, tag string, err error) {
	err = retryDroppedRead(func() error {
		var e error
		cfg, raw, tag, e = c.fetchConfigVersion()
		return e
	})
	return cfg, raw, tag, err
}

func (c *Client) fetchConfigVersion() (map[string]any, string, string, error) {
	req, err := http.NewRequest(http.MethodGet, c.AdminURL+"/config/", nil)
	if err != nil {
		return nil, "", "", err
	}
	// A compressed response can carry a different ETag from the writable resource.
	req.Header.Set("Accept-Encoding", "identity")
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", "", err
	}
	if resp.StatusCode >= 300 {
		return nil, string(body), "", fmt.Errorf("caddy admin status %d", resp.StatusCode)
	}
	var cfg map[string]any
	if len(body) == 0 || string(body) == "null" {
		return map[string]any{}, string(body), configETag(resp), nil
	}
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, string(body), "", fmt.Errorf("parse caddy config: %w", err)
	}
	return cfg, string(body), configETag(resp), nil
}

// configETag is the response's ETag when it is one Caddy accepts back in
// If-Match: "<path> <hash>", quoted. Anything else (a proxy's own or weakened
// ETag) would make Caddy answer every write with 400, so it counts as none.
func configETag(resp *http.Response) string {
	tag := resp.Header.Get("ETag")
	if len(tag) < 2 || tag[0] != '"' || tag[len(tag)-1] != '"' {
		return ""
	}
	if parts := strings.Fields(tag[1 : len(tag)-1]); len(parts) != 2 || parts[0] != "/config/" {
		return ""
	}
	return tag
}

// FetchPath GETs /config/{path}. Returns (nil, nil) when Caddy returns `null`
// (i.e. that config branch is unset). Errors on network failure or non-2xx.
func (c *Client) FetchPath(path string) (val any, err error) {
	err = retryDroppedRead(func() error {
		var e error
		val, e = c.fetchPath(path)
		return e
	})
	return val, err
}

func (c *Client) fetchPath(path string) (any, error) {
	req, err := http.NewRequest(http.MethodGet, c.AdminURL+path, nil)
	if err != nil {
		return nil, err
	}
	c.applyAuth(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("caddy GET %s status %d: %s", path, resp.StatusCode, string(body))
	}
	if len(body) == 0 || string(body) == "null" {
		return nil, nil
	}
	var out any
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return out, nil
}

func (c *Client) Import() (*ImportResult, error) {
	cfg, raw, err := c.FetchConfig()
	if err != nil {
		return nil, err
	}
	r := parseConfig(cfg)
	r.RawJSON = raw
	return r, nil
}

// ClassifyConfig is the exported entry point for non-import callers (e.g. the
// Caddyfile-import flow that runs /adapt locally and wants to classify the
// resulting routes into proxies / redirects / raw without ever talking to a
// running Caddy admin endpoint). v2.10.7.
func ClassifyConfig(cfg map[string]any) *ImportResult {
	return parseConfig(cfg)
}

func parseConfig(cfg map[string]any) *ImportResult {
	r := &ImportResult{}
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)

	for srvName, s := range servers {
		srv, _ := s.(map[string]any)
		// Skip the auto-HTTPS redirect helper server — it's regenerated automatically
		if srvName == "remaining_auto_https_redirects" {
			continue
		}
		// v2.68.3 (issue #149): so is CaddyUI's own :80 server, rebuilt from
		// the database on every sync. Importing it duplicated the plain-HTTP
		// hosts, stored the fallback as an Advanced route, and turned the Force
		// SSL redirect into a Redirection host that claimed the forced hosts.
		if srvName == "caddyui_http" {
			continue
		}
		// v2.36.1 (issue #64): a server on a non-standard port keeps that port
		// on every route it contributes. Proxy hosts and redirects have no
		// notion of a listen port, so such routes are always imported as raw.
		listen := models.NormalizeRawRouteListen(listenAddresses(srv["listen"]))
		routes, _ := srv["routes"].([]any)
		for i, rv := range routes {
			route, _ := rv.(map[string]any)
			hosts := extractHosts(route)
			label := strings.Join(hosts, ",")
			if label == "" {
				label = fmt.Sprintf("%s route[%d] (no host match)", srvName, i)
			}
			// v2.68.3 (issue #149): CaddyUI adds its fallback to every sync
			// itself. Stored as an Advanced route it was served on :80 too, in
			// front of the Force SSL redirects.
			if isCaddyUIFallback(route) {
				r.Skipped = append(r.Skipped, label+": CaddyUI's own fallback page (Settings), added on every sync")
				continue
			}

			kind, proxy, redir := classifyRoute(route, hosts)
			if listen != "" {
				kind = kindRaw
			}
			switch kind {
			case kindProxy:
				r.Proxies = append(r.Proxies, proxy)
			case kindRedirect:
				r.Redirect = append(r.Redirect, redir)
			case kindRaw:
				blob, err := json.Marshal(route)
				if err != nil {
					r.Skipped = append(r.Skipped, fmt.Sprintf("%s: can't serialize (%v)", label, err))
					continue
				}
				r.Passthrough = append(r.Passthrough, models.RawRoute{
					Label:    label,
					JSONData: string(blob),
					Enabled:  true,
					Listen:   listen, // v2.36.1 (issue #64)
				})
			}
		}
	}
	return r
}

// isCaddyUIFallback reports whether route is the catch-all CaddyUI appends to
// its servers (v2.59.4, issue #123): no matcher, terminal, and one error
// handler or the custom fallback page's static_response, optionally behind
// the CrowdSec guard that protectRoutesWithCrowdSec puts in front.
func isCaddyUIFallback(route map[string]any) bool {
	if len(route) != 2 || route["terminal"] != true {
		return false
	}
	handle, _ := route["handle"].([]any)
	if len(handle) == 2 {
		guard, _ := handle[0].(map[string]any)
		b, _ := json.Marshal(guard)
		if guard["handler"] != "crowdsec" && (guard["handler"] != "subroute" || !strings.Contains(string(b), `"handler":"crowdsec"`)) {
			return false
		}
		handle = handle[1:]
	}
	if len(handle) != 1 {
		return false
	}
	h, _ := handle[0].(map[string]any)
	if _, ok := h["status_code"].(float64); !ok {
		return false
	}
	switch h["handler"] {
	case "error":
		return len(h) == 2
	case "static_response":
		body, _ := h["body"].(string)
		headers, _ := h["headers"].(map[string]any)
		ct, _ := headers["Content-Type"].([]any)
		return len(h) == 4 && body != "" && len(headers) == 1 && len(ct) == 1 && ct[0] == "text/html; charset=utf-8"
	}
	return false
}

type routeKind int

const (
	kindRaw routeKind = iota
	kindProxy
	kindRedirect
)

// classifyRoute decides how to import a single route.
// Rules:
//  1. If the route contains ANY inner path matcher (per-path routing via handle/handle_path/redir),
//     we can't faithfully represent it — passthrough. CaddyUI's own exploit-blocker subroute is
//     stripped first so a proxy host with "Block common exploits" enabled still classifies as proxy.
//  2. If the route has exactly one reverse_proxy handler → proxy host.
//  3. If the route has zero reverse_proxy handlers but at least one 3xx static_response with Location → redirect.
//  4. Otherwise → passthrough (raw JSON preserved on sync).
func classifyRoute(route map[string]any, hosts []string) (routeKind, models.ProxyHost, models.RedirectionHost) {
	if len(hosts) == 0 {
		return kindRaw, models.ProxyHost{}, models.RedirectionHost{}
	}
	handle, hadExploitBlocker := stripExploitBlocker(route["handle"])
	if hasInnerPathMatcher(handle) {
		return kindRaw, models.ProxyHost{}, models.RedirectionHost{}
	}

	handlers := flattenHandlers(handle)
	var rpHandlers, srHandlers []map[string]any
	for _, h := range handlers {
		switch h["handler"] {
		case "reverse_proxy":
			rpHandlers = append(rpHandlers, h)
		case "static_response":
			srHandlers = append(srHandlers, h)
		}
	}

	if len(rpHandlers) == 1 {
		if p, ok := proxyFromHandler(rpHandlers[0], hosts); ok {
			p.BlockCommonExploits = hadExploitBlocker
			return kindProxy, p, models.RedirectionHost{}
		}
	}
	if len(rpHandlers) == 0 && len(srHandlers) > 0 {
		for _, h := range srHandlers {
			if rd, ok := redirectFromHandler(h, hosts); ok {
				return kindRedirect, models.ProxyHost{}, rd
			}
		}
	}
	return kindRaw, models.ProxyHost{}, models.RedirectionHost{}
}

// stripExploitBlocker returns handle[] with any CaddyUI-emitted exploit-blocker
// subroute removed, plus a flag indicating whether one was found. The blocker's
// path matchers (/.env*, /wp-admin*, etc.) would otherwise flip the route into
// the "complex / per-path" bucket, sending every proxy host with the flag on
// into Advanced routes at import time.
func stripExploitBlocker(handle any) (any, bool) {
	list, ok := handle.([]any)
	if !ok {
		return handle, false
	}
	out := make([]any, 0, len(list))
	stripped := false
	for _, item := range list {
		if isExploitBlockerSubroute(item) {
			stripped = true
			continue
		}
		out = append(out, item)
	}
	return out, stripped
}

// isExploitBlockerSubroute recognizes the shape produced by caddy.ExploitBlockerSubroute:
// a subroute handler whose inner routes all terminate with static_response 403 on a set
// of exploit-probing paths. Matching on shape (not exact paths) so minor list changes
// don't silently break import.
func isExploitBlockerSubroute(item any) bool {
	h, ok := item.(map[string]any)
	if !ok || h["handler"] != "subroute" {
		return false
	}
	routes, _ := h["routes"].([]any)
	if len(routes) == 0 {
		return false
	}
	for _, r := range routes {
		rm, _ := r.(map[string]any)
		matches, _ := rm["match"].([]any)
		hasExploitPath := false
		for _, m := range matches {
			mm, _ := m.(map[string]any)
			paths, _ := mm["path"].([]any)
			for _, p := range paths {
				if s, ok := p.(string); ok && looksLikeExploitPath(s) {
					hasExploitPath = true
					break
				}
			}
		}
		if !hasExploitPath {
			return false
		}
		handlers, _ := rm["handle"].([]any)
		if len(handlers) == 0 {
			return false
		}
		for _, hh := range handlers {
			hm, _ := hh.(map[string]any)
			if hm["handler"] != "static_response" {
				return false
			}
			code := 0
			switch v := hm["status_code"].(type) {
			case float64:
				code = int(v)
			case int:
				code = v
			}
			if code != 403 {
				return false
			}
		}
	}
	return true
}

func looksLikeExploitPath(p string) bool {
	markers := []string{".env", "wp-admin", "wp-login", "phpmyadmin", ".git", "xmlrpc"}
	for _, m := range markers {
		if strings.Contains(p, m) {
			return true
		}
	}
	return false
}

// hasInnerPathMatcher returns true if any nested subroute has a path matcher.
// The outer route's own match (host) is NOT inspected — only nested routes.
func hasInnerPathMatcher(handle any) bool {
	list, _ := handle.([]any)
	for _, item := range list {
		h, _ := item.(map[string]any)
		if h == nil {
			continue
		}
		if h["handler"] == "subroute" {
			subroutes, _ := h["routes"].([]any)
			for _, sr := range subroutes {
				srm, _ := sr.(map[string]any)
				matches, _ := srm["match"].([]any)
				for _, m := range matches {
					mm, _ := m.(map[string]any)
					if _, hasPath := mm["path"]; hasPath {
						return true
					}
					if _, hasMethod := mm["method"]; hasMethod {
						return true
					}
				}
				if hasInnerPathMatcher(srm["handle"]) {
					return true
				}
			}
		}
	}
	return false
}

// listenAddresses returns the string entries of a server's "listen" list,
// trimmed, skipping blanks and non-strings. v2.36.1 (issue #64).
func listenAddresses(v any) []string {
	raw, _ := v.([]any)
	var out []string
	for _, item := range raw {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func extractHosts(route map[string]any) []string {
	matches, _ := route["match"].([]any)
	var out []string
	for _, m := range matches {
		mm, _ := m.(map[string]any)
		hs, _ := mm["host"].([]any)
		for _, h := range hs {
			if s, ok := h.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// flattenHandlers walks a handle[] list, descending into subroute handlers to produce a flat list.
func flattenHandlers(in any) []map[string]any {
	list, _ := in.([]any)
	var out []map[string]any
	for _, item := range list {
		h, _ := item.(map[string]any)
		if h == nil {
			continue
		}
		if h["handler"] == "subroute" {
			sroutes, _ := h["routes"].([]any)
			for _, sr := range sroutes {
				srm, _ := sr.(map[string]any)
				out = append(out, flattenHandlers(srm["handle"])...)
			}
			continue
		}
		out = append(out, h)
	}
	return out
}

func proxyFromHandler(h map[string]any, hosts []string) (models.ProxyHost, bool) {
	ups, _ := h["upstreams"].([]any)
	if len(ups) == 0 {
		return models.ProxyHost{}, false
	}
	first, _ := ups[0].(map[string]any)
	dial, _ := first["dial"].(string)
	fh, fp := splitHostPort(dial)
	if fh == "" || fp == 0 {
		return models.ProxyHost{}, false
	}
	scheme := "http"
	verifyUpstream := false
	if transport, ok := h["transport"].(map[string]any); ok {
		if tls, hasTLS := transport["tls"].(map[string]any); hasTLS {
			scheme = "https"
			// Caddy default with transport.tls is to verify the upstream
			// certificate; insecure_skip_verify=true means "don't verify".
			// CaddyUI's SSLVerifyUpstream is the inverse: true = verify,
			// false = skip. v2.10.8: import the user's actual choice instead
			// of always defaulting to skip-verify.
			if skip, ok := tls["insecure_skip_verify"].(bool); ok {
				verifyUpstream = !skip
			} else {
				verifyUpstream = true
			}
		}
	}

	// NOTE: ProxyHost models a single (host, port) upstream. If the
	// reverse_proxy block has multiple peers (load-balanced pool), only
	// the first peer is captured here — AdditionalUpstreamRules is
	// path-based, not pool-based, so it can't represent extra peers.
	// Future work: add a real upstream pool field to the schema.
	return models.ProxyHost{
		Domains:           strings.Join(hosts, ","),
		ForwardScheme:     scheme,
		ForwardHost:       fh,
		ForwardPort:       fp,
		Enabled:           true,
		SSLEnabled:        true,
		SSLForced:         true,
		HTTP2Support:      true,
		SSLVerifyUpstream: verifyUpstream,
	}, true
}

func redirectFromHandler(h map[string]any, hosts []string) (models.RedirectionHost, bool) {
	codeAny := h["status_code"]
	code := 0
	switch v := codeAny.(type) {
	case float64:
		code = int(v)
	case string:
		code, _ = strconv.Atoi(v)
	case int:
		code = v
	}
	if code < 300 || code >= 400 {
		return models.RedirectionHost{}, false
	}
	hdrs, _ := h["headers"].(map[string]any)
	locs, _ := hdrs["Location"].([]any)
	if len(locs) == 0 {
		return models.RedirectionHost{}, false
	}
	loc, _ := locs[0].(string)
	if loc == "" {
		return models.RedirectionHost{}, false
	}
	scheme, domain, path := splitRedirect(loc)
	return models.RedirectionHost{
		Domains:         strings.Join(hosts, ","),
		ForwardScheme:   scheme,
		ForwardDomain:   domain,
		ForwardHTTPCode: code,
		PreservePath:    strings.Contains(path, "{http.request.uri}") || path != "",
		Enabled:         true,
		SSLEnabled:      true,
		SSLForced:       true,
	}, true
}

func splitHostPort(dial string) (string, int) {
	d := dial
	if i := strings.Index(d, "/"); i != -1 {
		d = d[i+1:]
	}
	i := strings.LastIndex(d, ":")
	if i == -1 {
		return d, 80
	}
	host := d[:i]
	port, err := strconv.Atoi(d[i+1:])
	if err != nil {
		return host, 0
	}
	return host, port
}

func splitRedirect(loc string) (scheme, domain, path string) {
	if strings.HasPrefix(loc, "{http.request.scheme}://") {
		scheme = "auto"
		rest := strings.TrimPrefix(loc, "{http.request.scheme}://")
		domain, path = splitDomainPath(rest)
		return
	}
	u, err := url.Parse(loc)
	if err != nil || u.Scheme == "" || u.Host == "" {
		scheme = "auto"
		if strings.HasPrefix(loc, "//") {
			domain, path = splitDomainPath(strings.TrimPrefix(loc, "//"))
			return
		}
		domain = loc
		return
	}
	scheme = u.Scheme
	domain = u.Host
	path = u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return
}

func splitDomainPath(s string) (domain, path string) {
	i := strings.Index(s, "/")
	if i == -1 {
		return s, ""
	}
	return s[:i], s[i:]
}
