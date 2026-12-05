// SPDX-License-Identifier: Apache-2.0

package server

import (
	"regexp"
	"strings"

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
//   - ph(req, "<literal>") for an http.* or time.* placeholder or a
//     Caddyfile shorthand of an http.* one ({path}, {header.X}, ...). This
//     list covers expressions only: other route strings (vars keys,
//     headers) are held to the general env./file. check, so it is not a
//     complete barrier against future global placeholders (T-1034);
//   - &&, ||, !, comparisons and `in` between those, startsWith /
//     endsWith / contains / matches with a literal argument, and the
//     argument-free methods lowerAscii / upperAscii / trim (cel-go string
//     extension) and size (CEL built-in) on a literal or on a full http.*
//     placeholder (T-1034). Not on a shorthand: CaddyUI stores JSON, and
//     Caddy expands shorthands only in a Caddyfile, so ph(req, "path") is
//     null at run time and a method on it makes every request a 500.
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

// celValueMethods are argument-free methods whose result is a value like
// their target: lowerAscii / upperAscii / trim from cel-go's string
// extension (Caddy loads ext.Strings()) and CEL's built-in size (T-1034).
var celValueMethods = map[string]bool{"lowerAscii": true, "upperAscii": true, "trim": true, "size": true}

const tenantCELPhNameReason = "ph() in a non-admin expression may only read http.* or time.* placeholders (or their Caddyfile shorthands)"

// tenantCELMethodTargetReason is refused for a value method on anything but
// a literal or a full http.* placeholder.
const tenantCELMethodTargetReason = "a value method in a non-admin expression needs the full placeholder name, e.g. {http.request.uri.path} instead of {path}"

// celShorthandNames are Caddy's Caddyfile placeholder shorthands that
// expand to an http.* placeholder (httpcaddyfile/shorthands.go).
var celShorthandNames = map[string]bool{
	"host": true, "hostport": true, "port": true, "orig_method": true, "orig_uri": true,
	"orig_path": true, "orig_dir": true, "orig_file": true, "orig_query": true, "orig_?query": true,
	"method": true, "uri": true, "%uri": true, "path": true, "%path": true, "dir": true,
	"file": true, "query": true, "%query": true, "?query": true, "remote": true,
	"remote_host": true, "remote_port": true, "scheme": true, "uuid": true,
	"tls_cipher": true, "tls_version": true, "tls_client_fingerprint": true,
	"tls_client_issuer": true, "tls_client_serial": true, "tls_client_subject": true,
	"tls_client_certificate_pem": true, "tls_client_certificate_der_base64": true,
	"upstream_hostport": true, "client_ip": true,
}

// celShorthandPrefixes are the shorthands that take a final parameter.
// file. is listed for completeness; {file.…} stays refused by
// containsDangerousPlaceholder, which runs first.
var celShorthandPrefixes = []string{
	"header.", "cookie.", "labels.", "path.", "file.", "query.", "re.", "vars.",
	"rp.", "resp.", "err.", "file_match.",
}

// celPhNameAllowed reports whether a ph() name is an http.* placeholder or
// a shorthand of one.
func celPhNameAllowed(name string) bool {
	// time.* holds clock values only; v2.69.x tenant rows already use it.
	if strings.HasPrefix(name, "http.") || strings.HasPrefix(name, "time.") || celShorthandNames[name] {
		return true
	}
	for _, p := range celShorthandPrefixes {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			return true
		}
	}
	return false
}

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
		// e.g. {file./etc/passwd}: the / stops Caddy's rewrite, so it does
		// not parse, but the placeholder is the better reason (T-1034).
		if containsDangerousPlaceholder(expr) {
			return tenantCELPlaceholderReason
		}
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
		case c.IsMemberFunction() && celValueMethods[fn]:
			// a bare value method is not a condition (size() is an int,
			// lowerAscii() a string); compare it instead.
			return "only Caddy matchers with literal values may be used in a non-admin expression"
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
		if c.IsMemberFunction() && celValueMethods[c.FunctionName()] && len(c.Args()) == 0 {
			if why := celValueProblem(c.Target()); why != "" {
				return why
			}
			return celMethodTargetProblem(c.Target())
		}
		return celCallReason(c.FunctionName())
	}
	return celLiteralProblem(e)
}

// celMethodTargetProblem allows a value method on a literal, on another
// value method, or on ph() of a full http.* placeholder.
func celMethodTargetProblem(e ast.Expr) string {
	if e.Kind() != ast.CallKind {
		return ""
	}
	c := e.AsCall()
	if c.IsMemberFunction() && celValueMethods[c.FunctionName()] {
		return celMethodTargetProblem(c.Target())
	}
	if !c.IsMemberFunction() && c.FunctionName() == "ph" && len(c.Args()) == 2 && c.Args()[1].Kind() == ast.LiteralKind {
		if name, ok := c.Args()[1].AsLiteral().(types.String); ok && strings.HasPrefix(string(name), "http.") {
			return ""
		}
	}
	return tenantCELMethodTargetReason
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
	if bodyPlaceholderName(string(name)) || containsBodyPlaceholder(string(name)) { // T-1045
		return tenantBodyPlaceholderReason
	}
	if !celPhNameAllowed(string(name)) {
		return tenantCELPhNameReason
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
			if containsBodyPlaceholder(string(v)) { // T-1045
				return tenantBodyPlaceholderReason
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
