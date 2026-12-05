// SPDX-License-Identifier: Apache-2.0

package server

import (
	"regexp"

	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/parser"
)

// T-1017: a non-admin `expression` matcher is checked on its parsed tree,
// not on its text. The expression is rewritten the way Caddy rewrites it
// ({name} becomes ph(req, "name"), \{name} becomes {name}), parsed with
// cel-go (no macros, no type-check), and walked against an allowlist:
//
//   - Caddy's matcher shorthands (host, path, header, ...), every argument a
//     string literal or a list/map of string literals;
//   - ph(req, "<literal>") for a placeholder that is not {env.…}/{file.…}/{$…};
//   - &&, ||, !, comparisons and `in` between those, and startsWith /
//     endsWith / contains / matches with a literal argument.
//
// Every string literal is checked after CEL decodes it, so escapes (\x,
// \u, octal) cannot hide a placeholder, and nothing can build a matcher
// argument at request time (+, ph() with a computed name, file()).

const tenantCELParseReason = "an expression CaddyUI cannot parse is admin-only"

const tenantCELPlaceholderReason = "{env.…}, {file.…} and {$…} placeholders read the Caddy server's environment and files and are admin-only"

// The same rewrites as Caddy's MatchExpression.Provision (celmatcher.go).
var (
	celPlaceholderRe        = regexp.MustCompile(`([^\\]|^){([a-zA-Z][\w.-]+)}`)
	celEscapedPlaceholderRe = regexp.MustCompile(`\\{([a-zA-Z][\w.-]+)}`)
)

// celMatcherCalls are Caddy's CEL matcher shorthands a non-admin may use.
// file is not one of them (T-1010).
var celMatcherCalls = map[string]bool{
	"host": true, "path": true, "path_regexp": true, "method": true,
	"query": true, "header": true, "header_regexp": true, "protocol": true,
	"vars": true, "vars_regexp": true, "remote_ip": true, "client_ip": true,
	"url_pattern": true,
}

var celLogicOps = map[string]bool{"_&&_": true, "_||_": true}

var celCompareOps = map[string]bool{
	"_==_": true, "_!=_": true, "_<_": true, "_<=_": true, "_>_": true, "_>=_": true, "@in": true,
}

var celStringMethods = map[string]bool{"startsWith": true, "endsWith": true, "contains": true, "matches": true}

// celExpand applies Caddy's placeholder rewrites.
func celExpand(expr string) string {
	out := celPlaceholderRe.ReplaceAllString(expr, `${1}ph(req, "${2}")`)
	return celEscapedPlaceholderRe.ReplaceAllString(out, `{${1}}`)
}

// celTenantProblem returns why a non-admin may not use expr, or "".
func celTenantProblem(expr string) string {
	p, err := parser.NewParser()
	if err != nil {
		return tenantCELParseReason
	}
	tree, errs := p.Parse(common.NewTextSource(celExpand(expr)))
	if errs != nil && len(errs.GetErrors()) > 0 {
		return tenantCELParseReason
	}
	return celBoolProblem(tree.Expr())
}

// celBoolProblem checks a node used as a condition.
func celBoolProblem(e ast.Expr) string {
	switch e.Kind() {
	case ast.LiteralKind:
		return celLiteralProblem(e)
	case ast.CallKind:
		c := e.AsCall()
		fn := c.FunctionName()
		switch {
		case !c.IsMemberFunction() && celLogicOps[fn]:
			for _, a := range c.Args() {
				if why := celBoolProblem(a); why != "" {
					return why
				}
			}
			return ""
		case !c.IsMemberFunction() && fn == "!_":
			return celBoolProblem(c.Args()[0])
		case !c.IsMemberFunction() && celCompareOps[fn]:
			for _, a := range c.Args() {
				if why := celValueProblem(a); why != "" {
					return why
				}
			}
			return ""
		case !c.IsMemberFunction() && celMatcherCalls[fn]:
			for _, a := range c.Args() {
				if why := celLiteralProblem(a); why != "" {
					return why
				}
			}
			if fn == "host" {
				return celHostArgsProblem(c.Args())
			}
			return ""
		case c.IsMemberFunction() && celStringMethods[fn]:
			if why := celValueProblem(c.Target()); why != "" {
				return why
			}
			for _, a := range c.Args() {
				if why := celLiteralProblem(a); why != "" {
					return why
				}
			}
			return ""
		case !c.IsMemberFunction() && fn == "ph":
			return celPhProblem(c)
		}
		return celCallReason(fn)
	}
	return "only Caddy matchers with literal values may be used in a non-admin expression"
}

// celValueProblem checks an operand of a comparison or string method: a
// literal, a list/map of literals, or a ph() lookup.
func celValueProblem(e ast.Expr) string {
	if e.Kind() == ast.CallKind {
		c := e.AsCall()
		if !c.IsMemberFunction() && c.FunctionName() == "ph" {
			return celPhProblem(c)
		}
		return celCallReason(c.FunctionName())
	}
	return celLiteralProblem(e)
}

// celPhProblem allows ph(req, "<name>") with a literal, safe name.
func celPhProblem(c ast.CallExpr) string {
	args := c.Args()
	if len(args) != 2 || args[0].Kind() != ast.IdentKind || args[0].AsIdent() != "req" || args[1].Kind() != ast.LiteralKind {
		return "ph() in an expression is admin-only unless it names a placeholder in full"
	}
	name, ok := args[1].AsLiteral().(types.String)
	if !ok {
		return "ph() in an expression is admin-only unless it names a placeholder in full"
	}
	if containsDangerousPlaceholder("{"+string(name)+"}") || containsDangerousPlaceholder(string(name)) {
		return tenantCELPlaceholderReason
	}
	return ""
}

// celLiteralProblem allows string literals and lists/maps of them, checked
// for placeholders after decoding. Bools, numbers and null are allowed as
// plain values; bytes are not (they would bypass the string check).
func celLiteralProblem(e ast.Expr) string {
	switch e.Kind() {
	case ast.LiteralKind:
		switch v := e.AsLiteral().(type) {
		case types.String:
			if containsDangerousPlaceholder(string(v)) {
				return tenantCELPlaceholderReason
			}
			return ""
		case types.Bool, types.Int, types.Uint, types.Double, types.Null:
			return ""
		}
		return "only string values may be used in a non-admin expression"
	case ast.ListKind:
		l := e.AsList()
		if len(l.OptionalIndices()) > 0 {
			return "only plain lists may be used in a non-admin expression"
		}
		for _, x := range l.Elements() {
			if why := celLiteralProblem(x); why != "" {
				return why
			}
		}
		return ""
	case ast.MapKind:
		for _, en := range e.AsMap().Entries() {
			if en.Kind() != ast.MapEntryKind {
				return "only plain maps may be used in a non-admin expression"
			}
			me := en.AsMapEntry()
			if me.IsOptional() {
				return "only plain maps may be used in a non-admin expression"
			}
			if why := celLiteralProblem(me.Key()); why != "" {
				return why
			}
			if why := celLiteralProblem(me.Value()); why != "" {
				return why
			}
		}
		return ""
	case ast.CallKind:
		return celCallReason(e.AsCall().FunctionName())
	}
	return "a matcher's values in a non-admin expression must be written out in full"
}

// celHostArgsProblem checks the arguments of host() as Caddy's macro reads
// them (T-1043 round 3): one or more string literals, which become one
// host matcher, so each must be a name Caddy converts and none may repeat
// another (hostMatcherValuesProblem). Caddy refuses anything else when it
// compiles the expression, for the whole http app.
func celHostArgsProblem(args []ast.Expr) string {
	if len(args) == 0 {
		return "host() in an expression needs at least one host name"
	}
	values := make([]string, 0, len(args))
	for _, a := range args {
		if a.Kind() != ast.LiteralKind {
			return "host() in an expression takes host names written out as strings, not a list or map"
		}
		s, ok := a.AsLiteral().(types.String)
		if !ok {
			return "host() in an expression takes host names written out as strings"
		}
		values = append(values, string(s))
	}
	return hostMatcherValuesProblem(values)
}

func celCallReason(fn string) string {
	switch fn {
	case "file", "file_request_map":
		return tenantFileMatcherReason
	case "_+_":
		return "joining strings with + in an expression is admin-only (write each value out in full)"
	case "ph":
		return "ph() in an expression is admin-only unless it names a placeholder in full"
	}
	return "only Caddy matchers with literal values may be used in a non-admin expression"
}
