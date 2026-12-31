// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// matcherSetSamples places a list of matcher sets (JSON) in a route, in
// each kind of object of requestMatcherSetFields. A field added to the list
// for a new kind of object needs a sample here.
var matcherSetSamples = map[string]func(sets string) string{
	inRoute: func(sets string) string {
		return `{"match":` + sets + `,"handle":[{"handler":"static_response","body":"x"}]}`
	},
	inMatcherSet: func(sets string) string {
		return `{"match":[{"host":["s.alice.test"],"not":` + sets + `}],"handle":[{"handler":"static_response","body":"x"}]}`
	},
	inLoadBalancing: func(sets string) string {
		return `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"203.0.113.120:80"}],"load_balancing":{"retries":1,"retry_match":` + sets + `}}]}`
	},
	inRateLimitZone: func(sets string) string {
		return `{"match":[{"host":["s.alice.test"]}],"handle":[{"handler":"rate_limit","rate_limits":{"Zone-A":{"key":"static","window":"1m","max_events":10,"match":` + sets + `}}},{"handler":"static_response","body":"x"}]}`
	},
}

// TestRequestMatcherSetFieldsAreShared: every field of the one list is read
// as matcher sets by the JSON key check AND gets the file, CEL and host
// checks of the route guard, and plain matcher sets there still pass both.
func TestRequestMatcherSetFieldsAreShared(t *testing.T) {
	e := newSecEnv(t)
	for _, f := range requestMatcherSetFields {
		place, ok := matcherSetSamples[f.in]
		if !ok {
			t.Fatalf("requestMatcherSetFields has %q in %q, and matcherSetSamples has no sample route for %q: add one", f.key, f.in, f.in)
		}
		route := func(sets string) any { return mustJSON(t, place(sets)) }
		name := f.in + "." + f.key

		// The key check reads the field as matcher sets: header names are
		// data there (a strict object would refuse "X-Data-Key"), and a
		// matcher name is a field name (a data map would pass "Method").
		if why := tenantJSONKeyProblem(route(`[{"header":{"X-Data-Key":["a"]}}]`)); why != "" {
			t.Errorf("%s: the JSON key check does not read it as matcher sets: %s", name, why)
		}
		if why := tenantJSONKeyProblem(route(`[{"Method":["GET"]}]`)); why == "" {
			t.Errorf("%s: the JSON key check passes a matcher name not written as Caddy names it", name)
		}
		// And so are the sets of a "not" matcher in them, at any depth.
		if why := tenantJSONKeyProblem(route(`[{"not":[{"not":[{"header":{"X-Data-Key":["a"]}}]}]}]`)); why != "" {
			t.Errorf("%s: the JSON key check does not read a \"not\" matcher's sets as matcher sets: %s", name, why)
		}
		if why := e.s.tenantRouteViolation(route(`[{"method":["GET"],"not":[{"not":[{"file":{"try_files":["/etc/passwd"]}}]}]}]`)); why != tenantFileMatcherReason {
			t.Errorf("%s: a file matcher in a \"not\" in it: tenantRouteViolation = %q, want the file refusal", name, why)
		}
		// The route guard checks it.
		for _, probe := range []struct{ sets, want string }{
			{`[{"file":{"try_files":["/etc/passwd"]}}]`, tenantFileMatcherReason},
			{`[{"expression":"ph(req, 'env.SECRET') == 'a'"}]`, "admin-only"},
			{`[{"expression":"ph(req, 'file./etc/hostname') == 'a'"}]`, "admin-only"},
			{`[{"host":["xn--zz.s.alice.test"]}]`, "xn--zz.s.alice.test"},
			{`[{"host":["a.s.alice.test","A.s.alice.test"]}]`, "listed twice"},
			{`[{"expression":"host('xn--zz.s.alice.test')"}]`, "xn--zz.s.alice.test"},
		} {
			why := e.s.tenantRouteViolation(route(probe.sets))
			if why == "" || !strings.Contains(why, probe.want) {
				t.Errorf("%s = %s: tenantRouteViolation = %q, want a refusal with %q", name, probe.sets, why, probe.want)
			}
		}
		// Controls.
		for _, sets := range []string{`[{"method":["GET"]}]`, `[{"header":{"X-Data-Key":["a"]},"path":["/x"]}]`} {
			if why := tenantJSONKeyProblem(route(sets)); why != "" {
				t.Errorf("%s = %s: JSON key check: %s", name, sets, why)
			}
			if why := e.s.tenantRouteViolation(route(sets)); why != "" {
				t.Errorf("%s = %s: tenantRouteViolation = %q, want \"\"", name, sets, why)
			}
		}
	}
}

// TestRequestMatcherSetFieldsOnlyThroughTheList: no code reads matcher sets
// at a field of its own. In the package's code, the key check's
// matcherSets is used only by tenantKeyCheck.matcherSetFields (which
// reads requestMatcherSetFields), and the file and host checks of matcher
// sets are called only by requestMatcherSetsProblem (which the route guard
// runs on every key of the list) and by themselves (for "not"). A matcher
// set field added to one of the two checks outside the list fails here.
func TestRequestMatcherSetFieldsOnlyThroughTheList(t *testing.T) {
	allowed := map[string][]string{
		"matcherSets":            {"matcherSetFields"},
		"matcherSetsFileProblem": {"requestMatcherSetsProblem", "matcherSetsFileProblem"},
		"matcherSetsHostProblem": {"requestMatcherSetsProblem", "matcherSetsHostProblem"},
	}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				// A package-level var could hold one too.
				ast.Inspect(decl, func(n ast.Node) bool {
					if name := referencedName(n); allowed[name] != nil {
						t.Errorf("%s: %s is used outside a function", fset.Position(n.Pos()), name)
					}
					return true
				})
				continue
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				name := referencedName(n)
				if allowed[name] == nil {
					return true
				}
				seen[name] = true
				if !slices.Contains(allowed[name], fn.Name.Name) {
					t.Errorf("%s: %s is used in %s: read matcher sets through requestMatcherSetFields (tenant_matcher_sets.go) so the JSON key check and the route guard read the same fields", fset.Position(n.Pos()), name, fn.Name.Name)
				}
				return true
			})
		}
	}
	for name := range allowed {
		if !seen[name] {
			t.Errorf("%s is not used anywhere; this test no longer checks what it should", name)
		}
	}
}

// referencedName is the name a node refers to: x.name for a selector, the
// function name for a call of a plain identifier.
func referencedName(n ast.Node) string {
	switch t := n.(type) {
	case *ast.SelectorExpr:
		return t.Sel.Name
	case *ast.CallExpr:
		if id, ok := t.Fun.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

// The modules of CaddyUI's Caddy image (Dockerfile.caddy) whose source
// TestRequestMatcherSetFieldsMatchCaddySource reads, and those it does not.
var (
	caddyImageHTTPModules = []string{
		"github.com/hslatman/caddy-crowdsec-bouncer",
		"github.com/mholt/caddy-ratelimit",
		"github.com/mholt/caddy-l4",
		"github.com/corazawaf/coraza-caddy/v2",
	}
	// Go libraries pinned as version floors, and DNS providers: neither
	// adds an http module.
	caddyImageOtherModules = []string{
		"github.com/caddy-dns/",
		"github.com/crowdsecurity/crowdsec/pkg/apiclient",
		"golang.org/x/net/http2",
		"github.com/go-chi/chi/v5",
		"github.com/go-jose/go-jose/v4",
		"github.com/aws/aws-sdk-go-v2/service/route53",
		"github.com/klauspost/compress",
		"github.com/corazawaf/libinjection-go",
		"github.com/go-openapi/jsonpointer",
		"github.com/go-openapi/jsonreference",
		"github.com/go-openapi/validate",
		"github.com/go-openapi/swag/yamlutils",
		"github.com/corazawaf/coraza/v3",
		"github.com/corazawaf/coraza-coreruleset/crs/v4",
		"github.com/corazawaf/coraza-coreruleset/coraza/v3",
		"github.com/smallstep/pkcs7",
		"github.com/dunglas/go-urlpattern",
		"github.com/dlclark/regexp2/v2",
		"github.com/goccy/go-json",
		"go.opentelemetry.io/otel/sdk/log",
		"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc",
		"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp",
		"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc",
		"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp",
		"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc",
		"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp",
		"golang.org/x/crypto/chacha20",
	}
	// Fields with request matcher sets that a route cannot reach.
	unreachableMatcherSetFields = map[string]string{
		"github.com/mholt/caddy-l4 modules/l4http/httpmatcher.go MatchHTTP.MatcherSetsRaw": "the layer4 app's http matcher; a route is in the http app",
	}
)

var (
	dockerfileCaddyVersionRe = regexp.MustCompile(`(?m)^FROM\b.*\bcaddy:(\d+\.\d+\.\d+)-builder\b`)
	dockerfileWithRe         = regexp.MustCompile(`(?m)^\s*--with\s+(\S+?)@(\S+?)(?:=(\S+))?\s*\\?$`)
	structStartRe            = regexp.MustCompile(`^\s*(?:type\s+)?(\w+)\s+struct\s*\{`)
	matcherSetFieldRe        = regexp.MustCompile("^\\s*(\\w+)\\s+[^`]*`([^`]*caddy:\"namespace=http\\.matchers\"[^`]*)`")
	jsonTagNameRe            = regexp.MustCompile(`json:"([^",]*)`)
)

// TestRequestMatcherSetFieldsMatchCaddySource reads the source of the
// Caddy version and the http plugins Dockerfile.caddy builds (from the Go
// module cache: downloaded first with CADDYUI_FETCH_CADDY_SOURCES=1;
// skipped when they are not there, except in CI, T-1089) and checks that every
// struct field Caddy loads http.matchers into is in
// requestMatcherSetFields, at the file and line given, or known to be out
// of a route's reach — and that every field of the list is still there.
func TestRequestMatcherSetFieldsMatchCaddySource(t *testing.T) {
	df, err := os.ReadFile("../../Dockerfile.caddy")
	if err != nil {
		t.Fatal(err)
	}
	m := dockerfileCaddyVersionRe.FindSubmatch(df)
	if m == nil {
		t.Fatal("Dockerfile.caddy: no caddy:<version>-builder image")
	}
	type module struct{ path, version, dir string }
	mods := []module{{path: "github.com/caddyserver/caddy/v2", version: "v" + string(m[1])}}
	var local []module
	for _, w := range dockerfileWithRe.FindAllSubmatch(df, -1) {
		path, version, replace := string(w[1]), string(w[2]), string(w[3])
		if replace != "" {
			local = append(local, module{path: path, version: version, dir: filepath.Join("../..", strings.TrimPrefix(replace, "/src/"))})
			continue
		}
		if i := slices.IndexFunc(caddyImageHTTPModules, func(root string) bool { return path == root || strings.HasPrefix(path, root+"/") }); i >= 0 {
			mods = append(mods, module{path: caddyImageHTTPModules[i], version: version})
			continue
		}
		if !slices.ContainsFunc(caddyImageOtherModules, func(p string) bool { return path == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(path, p)) }) {
			t.Errorf("Dockerfile.caddy builds %s@%s, which this test does not know: add it to caddyImageHTTPModules if it is a Caddy module (and check its fields for request matcher sets), else to caddyImageOtherModules", path, version)
		}
	}
	if len(mods) < 1+len(caddyImageHTTPModules) {
		t.Errorf("Dockerfile.caddy no longer builds all of %v", caddyImageHTTPModules)
	}
	// T-1089: CADDYUI_CADDY_SOURCE_CACHE reads (and fetches) the sources
	// from another module cache than the build's, to test this test.
	cache := os.Getenv("CADDYUI_CADDY_SOURCE_CACHE")
	if cache == "" {
		cache = os.Getenv("GOMODCACHE")
	}
	if cache == "" {
		if out, err := exec.Command("go", "env", "GOMODCACHE").Output(); err == nil {
			cache = strings.TrimSpace(string(out))
		}
	}
	fetch := os.Getenv("CADDYUI_FETCH_CADDY_SOURCES") == "1"
	var missing []string
	found := map[string]string{} // "module file Type.Field" -> "json-name line"
	for _, mod := range append(mods, local...) {
		dir := mod.dir
		if dir == "" {
			dir = filepath.Join(cache, escapeModulePath(mod.path)+"@"+mod.version)
			if st, err := os.Stat(dir); fetch && (err != nil || !st.IsDir()) {
				downloadModuleSource(t, cache, mod.path, mod.version)
			}
		}
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			missing = append(missing, mod.path+"@"+mod.version)
			continue
		}
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() && (d.Name() == "testdata" || d.Name() == "vendor") {
				return filepath.SkipDir
			}
			if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			rel, _ := filepath.Rel(dir, p)
			fh, err := os.Open(p)
			if err != nil {
				return err
			}
			defer fh.Close()
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 1<<20), 1<<20)
			typ := ""
			for line := 1; sc.Scan(); line++ {
				text := sc.Text()
				if s := structStartRe.FindStringSubmatch(text); s != nil {
					typ = s[1]
				}
				f := matcherSetFieldRe.FindStringSubmatch(text)
				if f == nil {
					continue
				}
				jsonName := ""
				if j := jsonTagNameRe.FindStringSubmatch(f[2]); j != nil {
					jsonName = j[1]
				}
				found[mod.path+" "+filepath.ToSlash(rel)+" "+typ+"."+f[1]] = jsonName + " " + mod.version + " " + strconv.Itoa(line)
			}
			return sc.Err()
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	listed := map[string]bool{}
	for _, f := range requestMatcherSetFields {
		// src: "<module>@<version> <file>:<line> <Type.Field>"
		parts := strings.Fields(f.src)
		if len(parts) != 3 {
			t.Fatalf("requestMatcherSetFields: src %q is not \"<module>@<version> <file>:<line> <Type.Field>\"", f.src)
		}
		modPath, version, _ := strings.Cut(parts[0], "@")
		file, line, _ := strings.Cut(parts[1], ":")
		key := modPath + " " + file + " " + parts[2]
		listed[key] = true
		got, ok := found[key]
		if !ok {
			if !slices.ContainsFunc(missing, func(s string) bool { return strings.HasPrefix(s, modPath+"@") }) {
				t.Errorf("requestMatcherSetFields has %s (%q in %s), which is no longer in the source", f.src, f.key, f.in)
			}
			continue
		}
		g := strings.Fields(got) // json-name version line
		if g[0] != f.key && g[0] != "-" {
			t.Errorf("%s: Caddy's JSON name is %q, the list has %q", f.src, g[0], f.key)
		}
		if g[1] != version || g[2] != line {
			t.Errorf("%s: the image builds %s, where it is at line %s: re-check the field and update src", f.src, g[1], g[2])
		}
	}
	for key, got := range found {
		if listed[key] {
			continue
		}
		if why, ok := unreachableMatcherSetFields[key]; ok {
			t.Logf("not a route's: %s (%s)", key, why)
			continue
		}
		t.Errorf("%s (JSON name, version, line: %s) holds request matcher sets and is not in requestMatcherSetFields: add it there (and a sample to matcherSetSamples), or to unreachableMatcherSetFields if a route cannot reach it", key, got)
	}
	if len(missing) > 0 {
		caddySourcesMissing(t, cache, missing)
	}
}

// downloadModuleSource puts path@version in the module cache with
// `go mod download` (T-1089: CI runs the test once with
// CADDYUI_FETCH_CADDY_SOURCES=1 before the test run, so the versions are
// always the ones Dockerfile.caddy pins). It does not change go.mod.
func downloadModuleSource(t *testing.T, cache, path, version string) {
	t.Helper()
	cmd := exec.Command("go", "mod", "download", path+"@"+version)
	cmd.Env = append(os.Environ(), "GOMODCACHE="+cache)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go mod download %s@%s: %v\n%s", path, version, err, out)
	}
}

// caddySourcesMissing ends TestRequestMatcherSetFieldsMatchCaddySource when
// sources are not in the module cache: a skip on a developer's machine, and
// a failure in CI (CI=true, T-1089), where the workflow downloads them
// first, so the check of the plugins never quietly stops running.
func caddySourcesMissing(t testing.TB, cache string, missing []string) {
	t.Helper()
	if os.Getenv("CI") == "true" {
		t.Fatalf("not in the Go module cache (%s): %v. CI must download them before the tests (go test -run '^TestRequestMatcherSetFieldsMatchCaddySource$' ./internal/server with CADDYUI_FETCH_CADDY_SOURCES=1)", cache, missing)
		return
	}
	t.Skipf("SKIPPED in part: not in the Go module cache (%s): %v (set CADDYUI_FETCH_CADDY_SOURCES=1 to download them)", cache, missing)
}

// escapeModulePath is a module path as the module cache spells it: each
// upper-case letter as "!" and the letter in lower case.
func escapeModulePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
