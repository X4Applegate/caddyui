// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// T-1090: Caddy sends an unknown placeholder as literal text, so a typo in a
// placeholder name silently breaks the feature (X-Request-Hostname was sent
// as "{http.request.hostname}" from v2.10.0 to v2.69.4). This test scans every
// string literal in CaddyUI's non-test Go code for {http.*} placeholders and
// checks each against what Caddy v2.11.9 actually knows:
// modules/caddyhttp/replacer.go plus the placeholders set by the modules
// CaddyUI configures (reverse_proxy, error routes, path_regexp/header_regexp
// matchers, vars, authentication). Comments are not scanned.
//
// When adding a placeholder that is legitimately new, check it against the
// Caddy source (or a scratch Caddy) first and add it here with its source.

// knownHTTPPlaceholders are exact names from replacer.go's switch.
var knownHTTPPlaceholders = map[string]bool{
	"http.request.method": true, "http.request.scheme": true, "http.request.proto": true,
	"http.request.proto_name": true, "http.request.host": true, "http.request.port": true,
	"http.request.hostport": true, "http.request.local": true, "http.request.local.host": true,
	"http.request.local.port": true, "http.request.remote": true, "http.request.remote.host": true,
	"http.request.remote.port": true, "http.request.uri": true, "http.request.uri_escaped": true,
	"http.request.uri.path": true, "http.request.uri.path_escaped": true,
	"http.request.uri.path.file": true, "http.request.uri.path.dir": true,
	"http.request.uri.path.file.base": true, "http.request.uri.path.file.ext": true,
	"http.request.uri.query": true, "http.request.uri.query_escaped": true,
	"http.request.uri.prefixed_query": true, "http.request.duration": true,
	"http.request.duration_ms": true, "http.request.uuid": true, "http.request.body": true,
	"http.request.body_base64": true, "http.request.orig_method": true,
	"http.request.orig_uri": true, "http.request.orig_uri.path": true,
	"http.request.orig_uri.path.file": true, "http.request.orig_uri.path.dir": true,
	"http.request.orig_uri.query": true, "http.request.orig_uri.prefixed_query": true,
	"http.shutting_down": true, "http.time_until_shutdown": true,
	// reverse_proxy (modules/caddyhttp/reverseproxy/reverseproxy.go)
	"http.reverse_proxy.upstream.address": true, "http.reverse_proxy.upstream.hostport": true,
	"http.reverse_proxy.upstream.host": true, "http.reverse_proxy.upstream.port": true,
	"http.reverse_proxy.upstream.requests": true, "http.reverse_proxy.upstream.max_requests": true,
	"http.reverse_proxy.upstream.fails": true, "http.reverse_proxy.upstream.latency": true,
	"http.reverse_proxy.upstream.latency_ms": true, "http.reverse_proxy.upstream.duration": true,
	"http.reverse_proxy.upstream.duration_ms": true, "http.reverse_proxy.duration": true,
	"http.reverse_proxy.duration_ms": true, "http.reverse_proxy.status_code": true,
	"http.reverse_proxy.status_text": true, "http.reverse_proxy.retries": true,
	// error routes (modules/caddyhttp/server.go, errors.go)
	"http.error": true, "http.error.status_code": true, "http.error.status_text": true,
	"http.error.message": true, "http.error.trace": true, "http.error.id": true,
	// authentication handler
	"http.auth.user.id": true,
	// log_append special values, not replacer placeholders: Caddy v2.11.9
	// modules/caddyhttp/logging/logappend.go:166-167 (placeholderResponseBody,
	// placeholderResponseBodyBase64). log_append buffers the response and
	// logs its body when the value is exactly one of these. Used by the
	// tenant body-logging snippets (#233, T-1045).
	"http.response.body": true, "http.response.body_base64": true,
}

// knownHTTPPlaceholderPrefixes take a caller-chosen suffix.
var knownHTTPPlaceholderPrefixes = []string{
	"http.request.cookie.", "http.request.header.", "http.request.host.labels.",
	"http.request.tls.", "http.request.uri.path.", "http.request.uri.query.",
	"http.response.header.", "http.vars.", "http.request.orig_uri.path.",
	"http.request.remote.host/",
	"http.reverse_proxy.header.", // reverseproxy: upstream response headers
	"http.regexp.",               // path_regexp / header_regexp captures
	"http.auth.user.",            // authentication metadata
	"http.matchers.",             // matcher-set placeholders (file, etc.)
}

// uri.path.<N> is a path segment index; anything else under uri.path. that
// is not in the exact list above (e.g. "suffix-after.x") is unknown.
var pathSegment = regexp.MustCompile(`^http\.request\.(orig_)?uri\.path\.\d+(:\d*)?$`)

func httpPlaceholderKnown(name string) bool {
	if knownHTTPPlaceholders[name] || pathSegment.MatchString(name) {
		return true
	}
	if strings.HasPrefix(name, "http.request.uri.path.") || strings.HasPrefix(name, "http.request.orig_uri.path.") {
		return false // only the exact names or a segment index exist
	}
	if strings.HasPrefix(name, "http.regexp.") {
		// {http.regexp.N} or {http.regexp.name.N}; never "capture".
		return regexp.MustCompile(`^http\.regexp\.([A-Za-z_][A-Za-z0-9_]*\.)?(\d+|[A-Za-z_][A-Za-z0-9_]*)$`).MatchString(name) &&
			!strings.HasPrefix(name, "http.regexp.capture")
	}
	for _, p := range knownHTTPPlaceholderPrefixes {
		if strings.HasPrefix(name, p) && len(name) > len(p) {
			return true
		}
	}
	return false
}

var httpPlaceholderRe = regexp.MustCompile(`\{(http\.[^{}\s"]+)\}`)

func TestEveryEmittedHTTPPlaceholderIsKnownToCaddy(t *testing.T) {
	// Self-check: the three T-1090 bugs must be caught.
	for _, bad := range []string{"http.request.hostname", "http.request.uri.search",
		"http.request.uri.path.suffix-after./old", "http.regexp.capture.1", "http.request.client_ip"} {
		if httpPlaceholderKnown(bad) {
			t.Fatalf("checker accepts unknown placeholder {%s}", bad)
		}
	}
	for _, good := range []string{"http.request.host", "http.regexp.1", "http.regexp.strip.1",
		"http.request.uri.path.0", "http.request.header.X-Foo", "http.vars.client_ip"} {
		if !httpPlaceholderKnown(good) {
			t.Fatalf("checker rejects known placeholder {%s}", good)
		}
	}

	root := filepath.Join("..") // internal/
	fset := token.NewFileSet()
	scanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution) // comments dropped
		if err != nil {
			return err
		}
		scanned++
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			for _, m := range httpPlaceholderRe.FindAllStringSubmatch(s, -1) {
				if !httpPlaceholderKnown(m[1]) {
					t.Errorf("%s: placeholder {%s} is not known to Caddy v2.11.9; Caddy would send it as literal text", fset.Position(lit.Pos()), m[1])
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 20 {
		t.Fatalf("scanned only %d files under %s", scanned, root)
	}
}
