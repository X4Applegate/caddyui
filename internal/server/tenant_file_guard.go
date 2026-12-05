// SPDX-License-Identifier: Apache-2.0

package server

import (
	"strings"
)

// T-1010 (was T-1007): checks that tell whether a path exists in the Caddy
// container are admin-only. The `file` matcher and CEL's file() (inside an
// `expression` matcher) answer that per request; an upstream TLS file path
// (CA bundle, client certificate) makes Caddy load the file when it loads
// the config.

const tenantFileMatcherReason = "the \"file\" matcher, and file() or ph() in an expression, can check or read files on the Caddy server and are admin-only"

const tenantTLSFileReason = "upstream TLS files (CA bundle, client certificate) are read from the Caddy server and are admin-only"

// matcherSetsFileProblem checks a list of request matcher sets — a route's
// "match", reverse_proxy's "retry_match", any field of
// requestMatcherSetFields — and, recursively, its "not" matchers.
func matcherSetsFileProblem(v any) string {
	for _, set := range asAnySlice(v) {
		m, ok := set.(map[string]any)
		if !ok {
			continue
		}
		if _, ok := m["file"]; ok {
			return tenantFileMatcherReason
		}
		if e, ok := m["expression"]; ok {
			var expr string
			switch t := e.(type) {
			case string:
				expr = t
			case map[string]any:
				s, isStr := t["expr"].(string)
				if !isStr && t["expr"] != nil {
					return "an expression matcher CaddyUI cannot read is admin-only"
				}
				expr = s
			case nil:
			default:
				return "an expression matcher CaddyUI cannot read is admin-only"
			}
			if strings.TrimSpace(expr) != "" {
				if why := celTenantProblem(expr); why != "" {
					return why
				}
			}
		}
		if why := matcherSetsFileProblem(m["not"]); why != "" {
			return why
		}
	}
	return ""
}

// anyExpressionProblem is the CEL check of an "expression" value found at
// any depth of a non-admin's route (T-1088, defence in depth): a string, or
// an object whose "expr" is a string, as Caddy's expression matcher takes
// it. Any other value is left alone here: an "expression" key outside a
// matcher set can be data (a header or query parameter of that name, whose
// value is a list), and in a matcher set matcherSetsFileProblem refuses a
// value it cannot read.
func anyExpressionProblem(v any) string {
	var expr string
	switch t := v.(type) {
	case string:
		expr = t
	case map[string]any:
		expr, _ = t["expr"].(string)
	}
	if strings.TrimSpace(expr) == "" {
		return ""
	}
	return celTenantProblem(expr)
}

// tlsFileKeys are the transport TLS settings that name a file on the Caddy
// server.
var tlsFileKeys = []string{"root_ca_pem_files", "client_certificate_file", "client_certificate_key_file", "pem_files"}

// tlsFileProblem checks a transport's "tls" value at any depth (a CA pool
// module nests its own settings).
func tlsFileProblem(v any) string {
	switch t := v.(type) {
	case map[string]any:
		for _, k := range tlsFileKeys {
			if x, ok := t[k]; ok && x != nil {
				return tenantTLSFileReason
			}
		}
		if p, _ := t["provider"].(string); p == "file" {
			return tenantTLSFileReason
		}
		for _, k := range sortedKeys(t) {
			if why := tlsFileProblem(t[k]); why != "" {
				return why
			}
		}
	case []any:
		for _, x := range t {
			if why := tlsFileProblem(x); why != "" {
				return why
			}
		}
	}
	return ""
}

// neutraliseTenantTLSFiles drops upstream TLS file settings from a stored
// non-admin route at sync, so a host saved before they became admin-only
// stays online (it then verifies upstreams against the system roots and
// sends no client certificate).
func neutraliseTenantTLSFiles(route any) bool {
	changed := false
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			if h, _ := t["handler"].(string); h == "reverse_proxy" {
				if tr, ok := t["transport"].(map[string]any); ok {
					if tlsCfg, ok := tr["tls"].(map[string]any); ok && tlsFileProblem(tlsCfg) != "" {
						for _, k := range tlsFileKeys {
							if _, ok := tlsCfg[k]; ok {
								delete(tlsCfg, k)
								changed = true
							}
						}
						if tlsFileProblem(tlsCfg["ca"]) != "" {
							delete(tlsCfg, "ca")
							changed = true
						}
					}
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	walk(route)
	return changed
}
