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
	} {
		form := url.Values{
			"domains": {"rf" + strconv.Itoa(i) + ".example.com"}, "forward_scheme": {"http"},
			"forward_host": {"203.0.113.10"}, "forward_port": {"8080"}, "enabled": {"on"},
			tc.field: {tc.value},
		}
		req := postForm(t, "/proxy-hosts", form)
		req.AddCookie(&http.Cookie{Name: serverCookie, Value: strconv.FormatInt(source, 10)})
		req = req.WithContext(context.WithValue(req.Context(), auth.ContextUserKey, tenant))
		rec := httptest.NewRecorder()
		s.createProxyHost(rec, req)
		if saved := rec.Code == http.StatusSeeOther; saved != tc.saved {
			t.Errorf("%s=%q: saved=%v, want %v (%d)", tc.field, tc.value, saved, tc.saved, rec.Code)
			continue
		}
		if !tc.saved && !strings.Contains(rec.Body.String(), tc.msg) {
			t.Errorf("%s=%q: response lacks %q", tc.field, tc.value, tc.msg)
		}
	}
}
