// SPDX-License-Identifier: Apache-2.0

package server

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// The host form used to show two "Strip response headers" inputs bound to two
// different columns — the response-side twin of issue #167. strip_resp_headers
// is canonical; the legacy strip_response_headers column and its one-release
// form fallback were retired in T-0554, so the legacy POST name is now ignored.
func TestParseProxyHostFormStripResponseHeaders(t *testing.T) {
	cases := []struct {
		name string
		form url.Values
		want string
	}{
		{"canonical field alone", url.Values{"strip_resp_headers": {"X-Powered-By, Server"}}, "X-Powered-By, Server"},
		{"legacy field alone is ignored", url.Values{"strip_response_headers": {"X-Legacy-Only"}}, ""},
		{"legacy field does not merge into canonical", url.Values{
			"strip_resp_headers":     {"Server"},
			"strip_response_headers": {"X-Powered-By"},
		}, "Server"},
		{"neither posted stays empty", url.Values{}, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{}
			for k, v := range tc.form {
				form[k] = v
			}
			// parseProxyHostForm needs a minimally valid host.
			form.Set("domains", "example.com")
			form.Set("forward_scheme", "http")
			form.Set("forward_host", "backend")
			form.Set("forward_port", "8080")

			ph, err := parseProxyHostForm(httptestPostForm(t, form))
			if err != nil {
				t.Fatalf("parseProxyHostForm: %v", err)
			}
			if ph.StripRespHeaders != tc.want {
				t.Errorf("StripRespHeaders = %q, want %q", ph.StripRespHeaders, tc.want)
			}
		})
	}
}

func httptestPostForm(t *testing.T, form url.Values) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "/hosts", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

// The global "Globally stripped response headers" setting applies itself to
// every host. It used to read the retired legacy column; it must apply to the
// canonical field, prepending the global names and
// deduplicating against the per-host list.
func TestGlobalStripResponseHeadersAppliesToCanonicalField(t *testing.T) {
	cases := []struct {
		name     string
		global   string
		perHost  string
		want     string
		whyNotes string
	}{
		{
			name:    "per-host empty takes the global list",
			global:  "Server",
			perHost: "",
			want:    "Server",
		},
		{
			name:     "global applied ahead of per-host",
			global:   "Server",
			perHost:  "X-Powered-By",
			want:     "Server, X-Powered-By",
			whyNotes: "both must be stripped",
		},
		{
			name:     "overlap is deduplicated",
			global:   "Server, X-Powered-By",
			perHost:  "X-Powered-By",
			want:     "Server, X-Powered-By",
			whyNotes: "a header named in both used to be emitted twice",
		},
		{
			name:     "overlap dedupe is case-insensitive",
			global:   "X-Powered-By",
			perHost:  "x-powered-by",
			want:     "X-Powered-By",
			whyNotes: "HTTP header names are case-insensitive",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := models.MergeHeaderNameLists(tc.global, tc.perHost)
			if got != tc.want {
				msg := ""
				if tc.whyNotes != "" {
					msg = " (" + tc.whyNotes + ")"
				}
				t.Errorf("merge(global=%q, perHost=%q) = %q, want %q%s",
					tc.global, tc.perHost, got, tc.want, msg)
			}
		})
	}
}
