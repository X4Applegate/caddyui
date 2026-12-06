// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"fmt"

	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/parser"
	"golang.org/x/net/idna"

	"github.com/X4Applegate/caddyui/internal/caddy"
)

// Host names in an administrator's rows (T-1061, T-1073 item 1).
//
// Caddy v2.11.9's host matcher converts each of its values with
// idna.ToASCII when the config loads and refuses the whole http app when
// one does not convert (an xn-- label that does not decode,
// "xn--zz.example") or when two values of one matcher are one name to it
// (lower(ToASCII(value)): "a.example" and "A.example", "bücher.example"
// and "xn--bcher-kva.example") (caddyhttp/matchers.go MatchHost.Provision).
// A non-admin's such names are refused on save and held at sync (T-1043).
// An administrator's were neither: the save's preview showed Caddy's own
// error at best (no preview runs when Caddy cannot be reached, nor on the
// other servers a row is deployed to), and every later sync of the server
// failed until the row was fixed.
//
// They are now refused when an administrator saves a proxy host, redirect
// or Advanced route, with a message that names the value. This is a
// save-time check only: at sync an administrator's row is never held or
// changed (administrators keep their names); a stored row with such a name
// still makes Caddy refuse the sync, as before, and is fixed by editing it.
//
// Also covered since T-1137: host() in an administrator's CEL expression
// (adminCELHostProblem), and the host matchers and expressions of named
// matchers written in a proxy host's Advanced config
// (adminAdvancedConfigHostProblem). Not covered: snippets an Advanced
// config imports, and host() whose arguments are not all string literals;
// the save's preview still reports those when Caddy is reachable.
//
// What an administrator's name claims is unchanged (T-1061 item 2,
// documented in the CHANGELOG): the lower-cased punycode form Caddy serves
// (claimHost, rawRouteClaimHosts), not the UTS-46 form (idna.Lookup)
// browsers convert a typed name to. The two differ only for spellings
// such as decomposed letters, full-width dots or upper-case non-ASCII
// letters in an Advanced route; Caddy serves the administrator's form, so
// the other one was never the administrator's site to begin with.

// adminHostNameRefusal is the end of every message of this check.
const adminHostNameRefusal = " Caddy refuses the whole configuration of a server when a host matcher has such a name, so no site on that server would be updated until it is fixed."

// adminDomainListProblem returns why an administrator may not save a proxy
// host or redirect with these domains, or "". The route builders put every
// domain of the row, lower-cased and without a port (NormalizeHostname),
// in one host matcher, so domainListProblem judges exactly what Caddy gets.
func adminDomainListProblem(domains []string) string {
	if why := domainListProblem(domains); why != "" {
		return "Domains: " + why + "." + adminHostNameRefusal
	}
	return ""
}

// adminRawRouteHostProblem returns why an administrator may not save an
// Advanced route with this JSON, or "": a host matcher value Caddy refuses
// (caddyMatcherSetsHostProblem) in any field that holds request matcher
// sets (requestMatcherSetKeys: a route's match, retry_match, a rate_limit
// zone's match, ...) at any depth. JSON that does not parse is left to the
// other checks.
func adminRawRouteHostProblem(jsonData string) string {
	var v any
	if json.Unmarshal([]byte(jsonData), &v) != nil {
		return ""
	}
	why := ""
	var walk func(v any)
	walk = func(v any) {
		if why != "" {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for _, k := range requestMatcherSetKeys {
				if m, ok := t[k]; ok {
					if w := caddyMatcherSetsHostProblem(m); w != "" {
						why = w
						return
					}
				}
			}
			for _, k := range sortedKeys(t) {
				walk(t[k])
			}
		case []any:
			for _, c := range t {
				walk(c)
			}
		}
	}
	walk(v)
	if why != "" {
		return "Advanced route: " + why + "." + adminHostNameRefusal
	}
	return ""
}

// caddyMatcherSetsHostProblem checks the host matchers of a list of
// request matcher sets, and of their "not" matchers, as Caddy does when the
// config loads: each value as written through idna.ToASCII, and no two
// values with one lower(ToASCII) key in one matcher. A shape Caddy would
// not read as a host matcher is left to Caddy.
func caddyMatcherSetsHostProblem(v any) string {
	for _, set := range asAnySlice(v) {
		m, ok := set.(map[string]any)
		if !ok {
			continue
		}
		if list, ok := m["host"].([]any); ok {
			seen := map[string]bool{}
			for _, x := range list {
				h, ok := x.(string)
				if !ok {
					continue
				}
				if _, err := idna.ToASCII(h); err != nil {
					return fmt.Sprintf("the host %q is not a valid internationalised (xn--) name", h)
				}
				key := caddyHostKey(h)
				if seen[key] {
					return fmt.Sprintf("the host %q is listed twice in one host matcher (Caddy counts names that differ only in case, or in Unicode and punycode spelling, as one)", h)
				}
				seen[key] = true
			}
		}
		if why := adminMatcherExpressionHostProblem(m["expression"]); why != "" {
			return why
		}
		if why := caddyMatcherSetsHostProblem(m["not"]); why != "" {
			return why
		}
	}
	return ""
}

// adminMatcherExpressionHostProblem checks host() in an "expression"
// matcher, written as a string or as {"expr": "..."} (T-1137).
func adminMatcherExpressionHostProblem(v any) string {
	switch t := v.(type) {
	case string:
		return adminCELHostProblem(t)
	case map[string]any:
		if s, ok := t["expr"].(string); ok {
			return adminCELHostProblem(s)
		}
	}
	return ""
}

// adminCELHostProblem returns why Caddy would refuse a host() call in an
// administrator's CEL expression, or "" (T-1137). Caddy turns each host()
// with string literal arguments into one host matcher when it compiles the
// expression, with the same conversion and duplicate rules
// (hostMatcherValuesProblem). An expression that does not parse, and a
// host() with any other argument, is left to Caddy.
func adminCELHostProblem(expr string) string {
	p, err := parser.NewParser()
	if err != nil {
		return ""
	}
	tree, errs := p.Parse(common.NewTextSource(celExpand(expr)))
	if errs != nil && len(errs.GetErrors()) > 0 {
		return ""
	}
	why := ""
	var walk func(e ast.Expr)
	walk = func(e ast.Expr) {
		if why != "" || e == nil {
			return
		}
		switch e.Kind() {
		case ast.CallKind:
			c := e.AsCall()
			if !c.IsMemberFunction() && c.FunctionName() == "host" {
				if vals, ok := celStringArgs(c.Args()); ok && len(vals) > 0 {
					if w := hostMatcherValuesProblem(vals); w != "" {
						why = "host() in an expression: " + w
						return
					}
				}
			}
			if c.IsMemberFunction() {
				walk(c.Target())
			}
			for _, a := range c.Args() {
				walk(a)
			}
		case ast.ListKind:
			for _, x := range e.AsList().Elements() {
				walk(x)
			}
		case ast.SelectKind:
			walk(e.AsSelect().Operand())
		case ast.MapKind:
			for _, en := range e.AsMap().Entries() {
				me := en.AsMapEntry()
				walk(me.Key())
				walk(me.Value())
			}
		case ast.ComprehensionKind:
			cp := e.AsComprehension()
			walk(cp.IterRange())
			walk(cp.AccuInit())
			walk(cp.LoopCondition())
			walk(cp.LoopStep())
			walk(cp.Result())
		}
	}
	walk(tree.Expr())
	return why
}

// celStringArgs returns the arguments as strings when every one is a
// string literal.
func celStringArgs(args []ast.Expr) ([]string, bool) {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a.Kind() != ast.LiteralKind {
			return nil, false
		}
		s, ok := a.AsLiteral().(types.String)
		if !ok {
			return nil, false
		}
		out = append(out, string(s))
	}
	return out, true
}

// adminAdvancedConfigHostProblem returns why an administrator may not save
// a proxy host with this Advanced config, or "" (T-1137): a host matcher
// of a named matcher written in it, or a host() in one of its expressions,
// that Caddy refuses. Text that does not lex is left to the other checks.
func adminAdvancedConfigHostProblem(src string) string {
	sets, exprs, ok := caddy.CaddyfileHostMatchers(src)
	if !ok {
		return ""
	}
	why := ""
	for _, set := range sets {
		if why = hostMatcherValuesProblem(set); why != "" {
			break
		}
	}
	if why == "" {
		for _, e := range exprs {
			if why = adminCELHostProblem(e); why != "" {
				break
			}
		}
	}
	if why != "" {
		return "Advanced config: " + why + "." + adminHostNameRefusal
	}
	return ""
}
