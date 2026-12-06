// SPDX-License-Identifier: Apache-2.0

package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strconv"
	"testing"
)

// TestSettingsSectionsOwnEveryStaticKey is the guard settings_sections.go
// promises (T-1127). postSettings writes a fixed set of setting keys: the
// `kv := map[string]string{...}` literal plus later `kv[settingX] = ...`
// assignments. Any of those keys missing from settingsKeySection is written
// on every Settings page, so saving an unrelated page resets it (T-1119
// shipped trust_x_real_ip that way). This test reads postSettings' source,
// collects every static key and fails when one has no owner page.
//
// Dynamic keys (DNS provider credentials, fleet integration settings) use
// computed names or local variables and are gated at collection time, so
// only identifiers that resolve to package string constants are checked.
func TestSettingsSectionsOwnEveryStaticKey(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "dns_handlers.go", nil, 0)
	if err != nil {
		t.Fatalf("parse dns_handlers.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, d := range file.Decls {
		if f, ok := d.(*ast.FuncDecl); ok && f.Name.Name == "postSettings" && f.Recv != nil {
			fn = f
			break
		}
	}
	if fn == nil {
		t.Fatal("postSettings not found in dns_handlers.go; update this test if it moved")
	}

	keys := map[string]token.Pos{} // setting constant name -> first use
	add := func(e ast.Expr) {
		id, ok := e.(*ast.Ident)
		if !ok {
			return // computed key, gated elsewhere
		}
		if _, seen := keys[id.Name]; !seen {
			keys[id.Name] = id.Pos()
		}
	}
	isKV := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "kv"
	}
	sawLiteral := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				// kv := map[string]string{ settingX: ..., }
				if isKV(lhs) && i < len(n.Rhs) {
					if cl, ok := n.Rhs[i].(*ast.CompositeLit); ok {
						sawLiteral = true
						for _, el := range cl.Elts {
							if kvx, ok := el.(*ast.KeyValueExpr); ok {
								add(kvx.Key)
							}
						}
					}
				}
				// kv[settingX] = ...
				if ix, ok := lhs.(*ast.IndexExpr); ok && isKV(ix.X) {
					add(ix.Index)
				}
			}
		}
		return true
	})
	if !sawLiteral {
		t.Fatal("postSettings no longer builds `kv := map[string]string{...}`; update this test")
	}
	if len(keys) < 50 {
		t.Fatalf("found only %d static keys in postSettings; the parser is likely missing them", len(keys))
	}

	// Resolve each identifier to its string value, so the check matches the
	// map the handler uses at runtime.
	values := settingConstValues(t)
	var missing []string
	for name, pos := range keys {
		val, ok := values[name]
		if !ok {
			// A local variable (e.g. the range var over
			// fleetIntegrationSettings): a dynamic key, gated at
			// collection time.
			continue
		}
		if _, owned := settingsKeySection[val]; !owned {
			missing = append(missing, fset.Position(pos).String()+": "+name+" ("+strconv.Quote(val)+")")
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("postSettings writes %s but settingsKeySection has no owner page for it; "+
			"add it to settingsKeySection in settings_sections.go or every Settings page save will overwrite it", m)
	}
}

// settingConstValues returns name -> value for every string constant in
// package server, by parsing the package sources.
func settingConstValues(t *testing.T) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", nil, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	out := map[string]string{}
	for name, pkg := range pkgs {
		if name != "server" {
			continue
		}
		for _, f := range pkg.Files {
			for _, d := range f.Decls {
				gd, ok := d.(*ast.GenDecl)
				if !ok || gd.Tok != token.CONST {
					continue
				}
				for _, spec := range gd.Specs {
					vs := spec.(*ast.ValueSpec)
					for i, n := range vs.Names {
						if i >= len(vs.Values) {
							continue
						}
						if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
							if s, err := strconv.Unquote(bl.Value); err == nil {
								out[n.Name] = s
							}
						}
					}
				}
			}
		}
	}
	return out
}
