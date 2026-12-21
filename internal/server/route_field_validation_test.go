// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/auth"
	"github.com/X4Applegate/caddyui/internal/models"
)

// T-0981 review: a regexp field that doesn't compile, or a Trusted Proxies
// entry Caddy can't parse, saved fine and then made Caddy refuse the whole
// server config. Any account on a shared server could block every sync. The
// form now refuses them by field name.
func TestProxyHostFormRefusesValuesCaddyWouldReject(t *testing.T) {
	// T-1424: a tenant's save looks its domain (rfN.example.com) up in DNS
	// and refuses it when the lookup times out (msgNameTimeout). With the
	// real resolver a slow CI runner made a valid value fail now and then.
	// No answer is configured, so every name is NXDOMAIN, which the save
	// allows: the result no longer depends on the network.
	stubDNS(t, nil)
	s, _, source, _, _ := newDefaultTargetsFleet(t)
	tenant := &models.User{ID: 2, Email: "tenant@example.com", Role: models.RoleUser}
	for i, tc := range []struct {
		field, value string
		saved        bool
		msg          string
	}{
		{"block_ua_regexp", "bot(", false, "Block User-Agent (Regexp) is not a valid regular expression"},
		{"deny_path_regexp", "^/[a-", false, "Deny Path Regexp is not a valid regular expression"},
		{"block_query_param_regexp", "x(?P<", false, "Block Query String (Regexp) is not a valid regular expression"},
		{"trusted_proxies", "private_ranges, bogus", false, `Trusted Proxies: &#34;bogus&#34; is not an IP address or CIDR range`},
		{"trusted_proxies", "10.0.0.0/33", false, "is not an IP address or CIDR range"},
		{"block_ua_regexp", "(?i)curl|wget", true, ""},
		{"block_query_param_regexp", "token={http.request.host}", true, ""},
		{"trusted_proxies", "private_ranges, 203.0.113.9, 10.0.0.0/8", true, ""},
		{"req_header_replace", "X-A|bad(|x", false, "Request Header Replace Rules is not a valid regular expression"},
		{"resp_header_replace", "X-A|bad(|x", false, "Response Header Replace Rules is not a valid regular expression"},
		{"req_header_replace", "X-A|^v[0-9]+|x\nX-B|{http.request.host}(|y", true, ""},
		{"rewrite_from[]", "bad(", false, "URL Rewrite (Regex) is not a valid regular expression"},
		{"rewrite_from[]", "^/old/(.*)$", true, ""},
	} {
		form := url.Values{
			"domains": {"rf" + strconv.Itoa(i) + ".example.com"}, "forward_scheme": {"http"},
			"forward_host": {"203.0.113.10"}, "forward_port": {"8080"}, "enabled": {"on"},
			tc.field: {tc.value},
		}
		if tc.field == "rewrite_from[]" {
			form["rewrite_type[]"] = []string{"regex"}
			form["rewrite_to[]"] = []string{"/new/$1"}
		}
		req := postForm(t, "/proxy-hosts", form)
		req.AddCookie(&http.Cookie{Name: serverCookie, Value: strconv.FormatInt(source, 10)})
		req = req.WithContext(context.WithValue(req.Context(), auth.ContextUserKey, tenant))
		rec := httptest.NewRecorder()
		s.createProxyHost(rec, req)
		if saved := rec.Code == http.StatusSeeOther; saved != tc.saved {
			t.Errorf("%s=%q: saved=%v, want %v (%d): %s", tc.field, tc.value, saved, tc.saved, rec.Code, formError(rec.Body.String()))
			continue
		}
		if !tc.saved && !strings.Contains(rec.Body.String(), tc.msg) {
			t.Errorf("%s=%q: response lacks %q", tc.field, tc.value, tc.msg)
		}
	}
}
