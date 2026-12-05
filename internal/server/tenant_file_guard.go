// SPDX-License-Identifier: Apache-2.0

package server

import (
	"regexp"
	"strings"
)

// T-1010 (was T-1007): checks that tell whether a path exists in the Caddy
// container are admin-only. The `file` matcher and CEL's file() (inside an
// `expression` matcher) answer that per request; an upstream TLS file path
// (CA bundle, client certificate) makes Caddy load the file when it loads
// the config.

const tenantFileMatcherReason = "the \"file\" matcher, and file() or ph() in an expression, can check or read files on the Caddy server and are admin-only"

const tenantTLSFileReason = "upstream TLS files (CA bundle, client certificate) are read from the Caddy server and are admin-only"

// celDeniedIdentRe finds CEL functions a non-admin may not call, once string
// literals and comments are removed (a CEL function is only usable by a
// call, so a following "(" is required): file (Caddy's file matcher) and ph
// (reads any placeholder by a name computed at request time, which the
// literal placeholder check cannot see).
var celDeniedIdentRe = regexp.MustCompile(`(^|[^A-Za-z0-9_])(file|ph)\s*\(`)

// celStripLiterals removes CEL string and bytes literals (single, double and
// triple quoted, raw or not) and // comments, so a path named "file" in a
// literal is not mistaken for a call. An unterminated literal leaves the
// rest of the text in place, so it is still checked.
func celStripLiterals(expr string) string {
	var b strings.Builder
	for i := 0; i < len(expr); {
		c := expr[i]
		if c == '/' && i+1 < len(expr) && expr[i+1] == '/' {
			for i < len(expr) && expr[i] != '\n' {
				i++
			}
			continue
		}
		if c == '\'' || c == '"' {
			raw := celRawPrefix(expr, i)
			q := string(c)
			if strings.HasPrefix(expr[i:], q+q+q) {
				q = q + q + q
			}
			j := i + len(q)
			end := -1
			for j < len(expr) {
				if !raw && expr[j] == '\\' {
					j += 2
					continue
				}
				if strings.HasPrefix(expr[j:], q) {
					end = j + len(q)
					break
				}
				if len(q) == 1 && expr[j] == '\n' {
					break
				}
				j++
			}
			if end < 0 {
				b.WriteString(expr[i:])
				return b.String()
			}
			b.WriteByte(' ')
			i = end
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String()
}

// celUsesFile reports whether a CEL expression may call file() or ph().
func celUsesFile(expr string) bool {
	return celDeniedIdentRe.MatchString(celStripLiterals(expr))
}

// matcherSetsFileProblem checks the value of a route's "match" (a list of
// matcher sets) and, recursively, of "not" matchers.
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
			if celUsesFile(expr) {
				return tenantFileMatcherReason
			}
			// T-1010 review round 3: a matcher argument built at request
			// time (concatenation) is expanded like a literal, so the
			// literal placeholder check cannot see it. Non-admin
			// expressions take literal arguments only.
			if strings.Contains(celStripLiterals(expr), "+") {
				return "joining strings with + in an expression is admin-only (write each value out in full)"
			}
			if celCodeEscape(expr) {
				return "character escapes (\\x, \\u, \\U, octal) in an expression's strings are admin-only; write the characters out"
			}
		}
		if why := matcherSetsFileProblem(m["not"]); why != "" {
			return why
		}
	}
	return ""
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

// celCodeEscape reports whether a CEL expression has a string escape that
// can spell any character (\x, \u, \U, octal). CEL decodes those when it
// compiles, so a placeholder written with them would pass the raw-text
// placeholder check and then be expanded by a matcher. Raw strings decode
// nothing; simple escapes (\\, quotes, \n, ...) cannot form "{env." or
// "{file.".
func celCodeEscape(expr string) bool {
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		// A // comment runs to the end of the line; a quote in it opens
		// no string (T-1010 review round 3).
		if c == '/' && i+1 < len(expr) && expr[i+1] == '/' {
			for i < len(expr) && expr[i] != '\n' {
				i++
			}
			continue
		}
		if c != '\'' && c != '"' {
			continue
		}
		raw := celRawPrefix(expr, i)
		q := string(c)
		if strings.HasPrefix(expr[i:], q+q+q) {
			q = q + q + q
		}
		j := i + len(q)
		for j < len(expr) && !strings.HasPrefix(expr[j:], q) {
			if expr[j] == '\\' && !raw {
				if j+1 >= len(expr) {
					return true
				}
				switch expr[j+1] {
				case '\\', '\'', '"', '`', '?', 'a', 'b', 'f', 'n', 'r', 't', 'v':
				default:
					return true
				}
				j += 2
				continue
			}
			j++
		}
		i = j + len(q) - 1
	}
	return false
}

// celRawPrefix reports whether the literal opening at expr[i] is raw: an r
// or R in its one- or two-letter r/b prefix (r”, br”, rb”).
func celRawPrefix(expr string, i int) bool {
	for k := i - 1; k >= 0 && k >= i-2; k-- {
		switch expr[k] {
		case 'r', 'R':
			return true
		case 'b', 'B':
			continue
		}
		break
	}
	return false
}
