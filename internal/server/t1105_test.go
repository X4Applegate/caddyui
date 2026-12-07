package server

import (
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/caddy"
)

// T-1105: an admin snippet with a body placeholder is withheld from
// non-admins (hidden from the picker), like env/file snippets, and so is
// any snippet that imports it.
func TestT1105SnippetBodyPlaceholderWithheld(t *testing.T) {
	admin := "(reqbody) {\n\theader X-B {http.request.body}\n}\n" +
		"(b64) {\n\theader X-B { HTTP.Request.Body_Base64 }\n}\n" +
		"(respbody) {\n\tlog_append resp {http.response.body}\n}\n" +
		"(wrap) {\n\timport reqbody\n}\n" +
		"(argn) {\n\theader X-B {http.request.{args[0]}}\n}\n" +
		"(argm) {\n\theader X-B {HTTP.{args[0]}.body}\n}\n" +
		"(ok) {\n\theader X-S 1\n}\n" +
		"(escaped) {\n\theader X-E \\{http.request.method\\}\n}\n"
	set := tenantSnippetSetFrom(caddy.CaddyfileSnippets(admin))
	for _, n := range []string{"reqbody", "b64", "respbody"} {
		if w := set[n].Withheld; !strings.Contains(w, "body") {
			t.Errorf("%s: want withheld for a body placeholder, got %q", n, w)
		}
	}
	if w := set["wrap"].Withheld; !strings.Contains(w, `"reqbody"`) {
		t.Errorf("wrap: want withheld for importing reqbody, got %q", w)
	}
	for _, n := range []string{"argn", "argm"} {
		if w := set[n].Withheld; !strings.Contains(w, "arguments") {
			t.Errorf("%s: want withheld for an args-built http placeholder, got %q", n, w)
		}
	}
	for _, n := range []string{"ok", "escaped"} {
		if w := set[n].Withheld; w != "" {
			t.Errorf("%s: want shared, got withheld %q", n, w)
		}
	}
}
