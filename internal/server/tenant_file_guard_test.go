// SPDX-License-Identifier: Apache-2.0

package server

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1010: path-existence checks on the Caddy server are admin-only.

func fileRoute(match ...any) map[string]any {
	return map[string]any{
		"match":  []any{map[string]any{"host": []any{"t.example.test"}}},
		"handle": []any{map[string]any{"handler": "subroute", "routes": []any{map[string]any{"match": match, "handle": []any{map[string]any{"handler": "static_response", "body": "y"}}}}}},
	}
}

// T-1017: the cases the old text scanners (celUsesFile, celCodeEscape)
// were tested with, kept as regression cases for the parsed-tree check.
func TestCELTenantProblem(t *testing.T) {
	refused := []string{
		// file() / ph() with a computed name (was TestCELUsesFile)
		"file({'try_files': ['/etc/passwd']})", "file()", " file ( )", "file//c\n('/x')", "!file('/x')",
		"path('/a') && file('/b')", "file\n('/x')", "x || file//c\n('/y')",
		"'unterminated file(", `"a" + file('/x')`, `r'\' file('/x')`,
		"ph(req, 'fi' + 'le./x').startsWith('a')", `ph(req, "\x66ile./x") == ''`, "req.ph('x')", "ph (req, r'env.X')",
		// not file(), but outside the allowlist now
		"profile('/x')", "file_x()", "graph('x')", "// file('/x')",
		// character escapes that spell a placeholder (was TestCELCodeEscape)
		`header({'X-A': '{\x65nv.HOME}'})`, `host('{fi\154e./x}')`, `host('{\u0065nv.X}')`,
		`host("{\U00000065nv.X}")`, `host("""{\x65nv.X}""")`, `host('\`,
		"// it's\nhost('{\\x65nv.HOME}')", "host('a') // x'\n&& host(\"{\\x65nv.X}\")",
		// concatenation (was TestCELConcatRefused)
		`header({'X-A': '{en' + 'v.HOME}'})`, `host('{en'+'v.HOME}')`, `query({'a': ['{en'+'v.HOME}']})`, `'a' + r'\x'`,
		// placeholders, plain and escaped
		"{env.HOME} == 'a'", `host('\{env.HOME}')`, "ph(req, 'ENV.X') == 'a'", "ph(req, '$X') == 'a'",
		// other ways to compute a value or call something
		`path_regexp(rb'\d')`, `path_regexp(br'\d')`, "host(ph(req, 'http.request.host'))", "has(req.x)",
		"[1].all(x, file('/x'))", "path(['/a'].map(x, x))", "size('a') == 1", "host('a', x)",
		"ph(req, 'a').startsWith(ph(req, 'b'))",
		// T-1034: ph() names outside http.* and its shorthands
		"ph(req, 'secrets.db') == 'a'", "{system.hostname} == 'a'", "ph(req, 'header.') == 'a'",
		// T-1034: value methods need an allowed target and no arguments
		"ph(req, 'secrets.x').lowerAscii() == 'a'", "{env.X}.trim() == 'a'", "file('/x').size() == 1",
		"{path}.lowerAscii('x') == 'a'", "{path}.lowerAscii()", `'\{env.X}'.upperAscii() == 'a'`,
		"host({host}.lowerAscii())",
		// T-1034 review: a method on a shorthand is null at run time (500 on every request)
		"{header.X}.upperAscii() == 'A'", "{path}.trim().size() > 1", "{query.q}.lowerAscii().startsWith('a')",
		"{time.now}.lowerAscii() == 'a'",
	}
	allowed := []string{
		"path('/file')", `header({'X-File': 'file'})`, "'''file('/x')'''", "path('/ph')",
		"{http.request.host} == 'a'", "{http.vars.ph} == 'a'", "{http.request.header.file} == 'a'", `"file(\"/x\")"`,
		`path('/a\\b')`, `header({'X': 'it\'s'})`, `path_regexp(r'\d+')`, `host('a.test')`,
		"// it's \\x65\nhost('a')", `'''a\''''`,
		`host('a+b.test') && path('/x+y')`, "!(method('POST') || protocol('grpc'))",
		"query({'a': ['b', 'c']}) && vars({'k': 'v'})", "header_regexp('X', '^a$') && remote_ip('10.0.0.0/8')",
		"{path}.startsWith('/api') && {method} in ['GET', 'HEAD']", "ph(req, 'http.request.host') != 'x'",
		// T-1034: string-extension methods and shorthands
		"{http.request.header.X}.lowerAscii() == 'a'", "{http.request.header.X}.upperAscii() == 'A'",
		"{http.request.uri.path}.trim().size() > 1", "{http.request.uri.query.q}.lowerAscii().startsWith('a')", "{vars.k} == 'v'",
		"{path} == '/b'", "{time.now} == 'a'", "'AbC'.lowerAscii() == 'abc'",
		"ph(req, 'client_ip') == '1.2.3.4'",
	}
	for _, e := range refused {
		if celTenantProblem(e) == "" {
			t.Errorf("allowed: %q", e)
		}
	}
	for _, e := range allowed {
		if why := celTenantProblem(e); why != "" {
			t.Errorf("refused %q: %s", e, why)
		}
	}
	if why := celTenantProblem("{file./etc/passwd} == 'a'"); why != tenantCELPlaceholderReason {
		t.Errorf("{file./etc/passwd} reason = %q", why)
	}
	if why := celTenantProblem("ph(req, 'secrets.x') == 'a'"); why != tenantCELPhNameReason {
		t.Errorf("ph name reason = %q", why)
	}
	if why := celTenantProblem("file('/x')"); why != tenantFileMatcherReason {
		t.Errorf("file() reason = %q", why)
	}
}

func TestTenantFileMatcherRefused(t *testing.T) {
	e := newSecEnv(t)
	bad := map[string]map[string]any{
		"file matcher":                   fileRoute(map[string]any{"file": map[string]any{"try_files": []any{"/etc/passwd"}}}),
		"file matcher, empty":            fileRoute(map[string]any{"file": map[string]any{}}),
		"file matcher inside not":        fileRoute(map[string]any{"not": []any{map[string]any{"file": map[string]any{}}}}),
		"nested not":                     fileRoute(map[string]any{"not": []any{map[string]any{"not": []any{map[string]any{"file": nil}}}}}),
		"CEL file()":                     fileRoute(map[string]any{"expression": "file({'try_files': ['/etc/passwd']})"}),
		"CEL file() as object":           fileRoute(map[string]any{"expression": map[string]any{"expr": "file('/x')", "name": "n"}}),
		"CEL expr not a string":          fileRoute(map[string]any{"expression": map[string]any{"expr": 5}}),
		"top-level file matcher":         {"match": []any{map[string]any{"host": []any{"t.example.test"}, "file": map[string]any{}}}, "handle": []any{}},
		"upstream CA file":               route(rp("203.0.113.5:443", map[string]any{"transport": map[string]any{"protocol": "http", "tls": map[string]any{"root_ca_pem_files": []any{"/etc/passwd"}}}})),
		"upstream client cert":           route(rp("203.0.113.5:443", map[string]any{"transport": map[string]any{"protocol": "http", "tls": map[string]any{"client_certificate_file": "/a", "client_certificate_key_file": "/b"}}})),
		"upstream CA pool file":          route(rp("203.0.113.5:443", map[string]any{"transport": map[string]any{"protocol": "http", "tls": map[string]any{"ca": map[string]any{"provider": "file", "pem_files": []any{"/a"}}}}})),
		"upstream CA pool file provider": route(rp("203.0.113.5:443", map[string]any{"transport": map[string]any{"protocol": "http", "tls": map[string]any{"ca": map[string]any{"provider": "file"}}}})),
		"upstream lazy CA pool file":     route(rp("203.0.113.5:443", map[string]any{"transport": map[string]any{"protocol": "http", "tls": map[string]any{"ca": map[string]any{"provider": "lazy", "backend": map[string]any{"provider": "file", "pem_files": []any{"/a"}}}}}})),
	}
	for name, rt := range bad {
		if why := e.s.tenantRouteViolation(rt); why == "" {
			t.Errorf("%s: allowed", name)
		}
	}
	good := map[string]map[string]any{
		"path matcher":          fileRoute(map[string]any{"path": []any{"/file/*"}}),
		"CEL without file()":    fileRoute(map[string]any{"expression": "path('/file') && method('GET')"}),
		"upstream TLS no files": route(rp("203.0.113.5:443", map[string]any{"transport": map[string]any{"protocol": "http", "tls": map[string]any{"insecure_skip_verify": true}}})),
	}
	for name, rt := range good {
		if why := e.s.tenantRouteViolation(rt); why != "" {
			t.Errorf("%s: refused: %s", name, why)
		}
	}
	// Admin-owned routes are not judged.
	if _, ok, _, judged := e.s.sanitizeTenantRouteState(e.s.newTenantGuard(false), sql.NullInt64{}, "x", bad["file matcher"]); !ok || judged {
		t.Error("an admin-owned route with a file matcher was refused")
	}
}

// At sync, a stored non-admin route with a file matcher is skipped; one with
// upstream TLS files is deployed without them.
func TestTenantFileSync(t *testing.T) {
	e := newSecEnv(t)
	alice := sql.NullInt64{Int64: e.ids["alice"], Valid: true}
	g := e.s.newTenantGuard(false)
	if _, ok, state, _ := e.s.sanitizeTenantRouteState(g, alice, "x", fileRoute(map[string]any{"file": map[string]any{}})); ok || state != tenantStateSkipped {
		t.Errorf("file matcher: ok=%v state=%q, want skipped", ok, state)
	}
	p := models.ProxyHost{ID: 1, Domains: "t.example.test", ForwardScheme: "https", ForwardHost: "203.0.113.5", ForwardPort: 443, Enabled: true,
		UpstreamTLSCAPEMFile: "/etc/ssl/ca.pem", UpstreamTLSClientCertFile: "/c.pem", UpstreamTLSClientKeyFile: "/k.pem"}
	out, ok, state, _ := e.s.sanitizeTenantRouteState(g, alice, "x", caddy.BuildProxyRoute(p, nil))
	if !ok || !strings.Contains(state, "upstream TLS files") {
		t.Fatalf("TLS files: ok=%v state=%q", ok, state)
	}
	b, _ := json.Marshal(out)
	for _, k := range []string{"root_ca_pem_files", "client_certificate", "/etc/ssl/ca.pem"} {
		if strings.Contains(string(b), k) {
			t.Errorf("%s still in the deployed route: %s", k, b)
		}
	}
}

// Every save path a non-admin has.
func TestTenantFileMatcherSavePaths(t *testing.T) {
	e := newSecEnv(t)
	deploy := url.Values{"deploy_to": {"2"}, "enabled": {"on"}}
	with := func(extra url.Values) url.Values {
		v := url.Values{}
		for k, vs := range deploy {
			v[k] = vs
		}
		for k, vs := range extra {
			v[k] = vs
		}
		return v
	}
	adv := `[{"handler":"subroute","routes":[{"match":[{"file":{"try_files":["/etc/passwd"]}}],"handle":[{"handler":"static_response","body":"y"}]}]}]`
	advCEL := `[{"handler":"subroute","routes":[{"match":[{"expression":"file({'try_files':['/etc/passwd']})"}],"handle":[{"handler":"static_response","body":"y"}]}]}]`
	count := func(table, dom string) int {
		var n int
		_ = e.db.QueryRow("SELECT COUNT(*) FROM "+table+" WHERE domains = ?", dom).Scan(&n)
		return n
	}
	for i, a := range []string{adv, advCEL} {
		dom := []string{"f1.example.test", "f2.example.test"}[i]
		// The proxy host's Advanced config is Caddyfile text; the fake
		// Caddy adapts it to these handlers.
		e.adaptResponse = `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"handle":` + a + `}]}}}}}}`
		rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", with(url.Values{"domains": {dom}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "advanced_config": {"@f file /etc/passwd\nheader @f X-A y"}}))
		e.adaptResponse = ""
		if count("proxy_hosts", dom) != 0 {
			t.Errorf("proxy host Advanced config %d saved (status %d)", i, rec.Code)
		}
		rec = e.do(t, "alice", http.MethodPost, "/redirection-hosts", with(url.Values{"domains": {"r" + dom}, "forward_scheme": {"https"}, "forward_domain": {"example.org"}, "forward_http_code": {"301"}, "rh_advanced_config": {a}}))
		if count("redirection_hosts", "r"+dom) != 0 {
			t.Errorf("redirect Advanced JSON %d saved (status %d)", i, rec.Code)
		}
	}
	raw := `{"match":[{"host":["raw-f.example.test"],"file":{"try_files":["/etc/passwd"]}}],"handle":[{"handler":"static_response","body":"y"}]}`
	e.do(t, "alice", http.MethodPost, "/raw-routes", with(url.Values{"label": {"rf"}, "json_data": {raw}}))
	if n := rawRouteCount(t, e); n != 0 {
		t.Errorf("raw route with a file matcher saved")
	}
	// Upstream TLS file fields on the proxy-host form.
	rec := e.do(t, "alice", http.MethodPost, "/proxy-hosts", with(url.Values{"domains": {"tls.example.test"}, "forward_scheme": {"https"}, "forward_host": {"203.0.113.9"}, "forward_port": {"443"}, "upstream_tls_ca_pem_file": {"/etc/passwd"}}))
	if count("proxy_hosts", "tls.example.test") != 0 {
		t.Errorf("tenant saved an upstream CA file path (status %d)", rec.Code)
	}
	// Control: the administrator may.
	e.adaptResponse = `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"handle":` + adv + `}]}}}}}}`
	rec = e.do(t, "admin", http.MethodPost, "/proxy-hosts", with(url.Values{"domains": {"adm.example.test"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}, "advanced_config": {"@f file /etc/passwd\nheader @f X-A y"}}))
	if count("proxy_hosts", "adm.example.test") != 1 {
		t.Errorf("admin could not save a file matcher (status %d): %s", rec.Code, excerpt(rec.Body.String(), `whitespace-pre-wrap break-all">`))
	}
	// Paste import (fresh environment, so no rows above are counted): Caddy
	// adapts a `file` matcher / try_files to this.
	e = newSecEnv(t)
	e.adaptResponse = `{"result":{"apps":{"http":{"servers":{"srv0":{"listen":[":443"],"routes":[{"match":[{"host":["paste-f.example.test"]}],"handle":[{"handler":"subroute","routes":[{"match":[{"file":{"try_files":["/etc/passwd"]}}],"handle":[{"handler":"static_response","body":"y"}]}]}],"terminal":true}]}}}}}}`
	e.do(t, "alice", http.MethodPost, "/caddyfile-import", url.Values{"caddyfile": {"paste-f.example.test {\n\t@f file /etc/passwd\n\trespond @f y\n}"}})
	if n := storedRowCount(t, e); n != 0 {
		t.Errorf("paste import with a file matcher stored %d row(s)", n)
	}
}

// Save-time value checks (T-1010), for every account.
func TestRouteValueSaveCheck(t *testing.T) {
	e := newSecEnv(t)
	base := url.Values{"deploy_to": {"2"}, "enabled": {"on"}, "forward_scheme": {"http"}, "forward_host": {"203.0.113.9"}, "forward_port": {"80"}}
	cases := map[string][]string{
		"access_list":                {"bad("},
		"ip_blocklist":               {"x y"},
		"upstream_http_versions":     {"9"},
		"upstream_tls_curves":        {"bad("},
		"upstream_tls_renegotiation": {"bad("},
		"upstream_local_addr":        {"bad("},
		"forward_proxy_url":          {"bad("},
	}
	for field, val := range cases {
		dom := field + ".example.test"
		v := url.Values{"domains": {strings.ReplaceAll(dom, "_", "-")}}
		for k, vs := range base {
			v[k] = vs
		}
		v[field] = val
		rec := e.do(t, "admin", http.MethodPost, "/proxy-hosts", v)
		var n int
		_ = e.db.QueryRow("SELECT COUNT(*) FROM proxy_hosts WHERE domains = ?", v.Get("domains")).Scan(&n)
		if n != 0 {
			t.Errorf("%s=%q saved (status %d)", field, val[0], rec.Code)
		} else if !strings.Contains(rec.Body.String(), "is not a value Caddy accepts") {
			t.Errorf("%s: no clear message: %s", field, excerpt(rec.Body.String(), "rror"))
		}
	}
	rec := e.do(t, "admin", http.MethodPost, "/redirection-hosts", url.Values{"deploy_to": {"2"}, "enabled": {"on"}, "domains": {"rd-bad.example.test"}, "forward_scheme": {"https"}, "forward_domain": {"example.org"}, "forward_http_code": {"301"}, "access_list": {"bad("}})
	var n int
	_ = e.db.QueryRow("SELECT COUNT(*) FROM redirection_hosts WHERE domains = ?", "rd-bad.example.test").Scan(&n)
	if n != 0 {
		t.Errorf("redirect with a bad Access List saved (status %d)", rec.Code)
	}
}

// The REST API create and update paths run the same value check (T-1010).
func TestRouteValueAPICheck(t *testing.T) {
	e := newSecEnv(t)
	bad := map[string]any{"domains": "api-bad.example.test", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80, "access_list": "bad("}
	if rec := e.json(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", bad); rec.Code != http.StatusBadRequest {
		t.Errorf("create with a bad Access List: status %d, want 400: %s", rec.Code, rec.Body.String())
	}
	ok := map[string]any{"domains": "api-ok.example.test", "forward_scheme": "http", "forward_host": "203.0.113.9", "forward_port": 80}
	rec := e.json(t, "admin", http.MethodPost, "/api/v1/proxy-hosts", ok)
	var created struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if created.ID == 0 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	rec = e.json(t, "admin", http.MethodPut, "/api/v1/proxy-hosts/"+strconv.FormatInt(created.ID, 10), map[string]any{"ip_blocklist": "x y"})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("update with a bad IP Blocklist: status %d, want 400: %s", rec.Code, rec.Body.String())
	}
}

func TestCELEscapeRouteCheck(t *testing.T) {
	e := newSecEnv(t)
	if why := e.s.tenantRouteViolation(fileRoute(map[string]any{"expression": `header({'X-A': '{\x65nv.HOME}'})`})); why == "" {
		t.Error("escaped placeholder in an expression allowed")
	}
}

func TestCELConcatRefused(t *testing.T) {
	e := newSecEnv(t)
	for _, x := range []string{`header({'X-A': '{en' + 'v.HOME}'})`, `host('{en'+'v.HOME}')`, `query({'a': ['{en'+'v.HOME}']})`} {
		if why := e.s.tenantRouteViolation(fileRoute(map[string]any{"expression": x})); why == "" {
			t.Errorf("concatenation allowed: %s", x)
		}
	}
	if why := e.s.tenantRouteViolation(fileRoute(map[string]any{"expression": `host('a+b.test') && path('/x+y')`})); why != "" {
		t.Errorf("+ inside a literal refused: %s", why)
	}
}
