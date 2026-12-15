// SPDX-License-Identifier: Apache-2.0

package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// issue #167: the host form used to show two "Strip request headers" inputs
// bound to two different columns. strip_req_headers is canonical; the legacy
// strip_request_headers column and its one-release form fallback were retired
// in T-0554, so the legacy POST name is now ignored.
func TestParseProxyHostFormStripRequestHeaders(t *testing.T) {
	cases := []struct {
		name string
		form url.Values
		want string
	}{
		{"canonical field alone", url.Values{"strip_req_headers": {"X-Internal-Token, Authorization"}}, "X-Internal-Token, Authorization"},
		{"legacy field alone is ignored", url.Values{"strip_request_headers": {"X-Legacy-Only"}}, ""},
		{"legacy field does not merge into canonical", url.Values{
			"strip_req_headers":     {"X-One"},
			"strip_request_headers": {"X-Two"},
		}, "X-One"},
		{"neither posted stays empty", url.Values{}, ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			form := url.Values{}
			for k, v := range tc.form {
				form[k] = v
			}
			form.Set("forward_port", "8080")
			form.Set("domains", "app.example.com")
			form.Set("forward_host", "backend")

			req, err := http.NewRequest(http.MethodPost, "/hosts", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatalf("build request: %v", err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			ph, err := parseProxyHostForm(req)
			if err != nil {
				t.Fatalf("parseProxyHostForm: %v", err)
			}
			if ph.StripReqHeaders != tc.want {
				t.Errorf("StripReqHeaders = %q, want %q", ph.StripReqHeaders, tc.want)
			}
		})
	}
}

// An exported host JSON from v2.68.6 or earlier can carry values only under
// the retired StripRequestHeaders / StripResponseHeaders keys. Importing it
// must not drop them (T-0554).
func TestFoldRetiredStripHeaderKeysOnImport(t *testing.T) {
	cases := []struct {
		name              string
		json              string
		wantReq, wantResp string
	}{
		{"old export, legacy only",
			`{"StripRequestHeaders":"X-Old-Req","StripResponseHeaders":"X-Old-Resp"}`,
			"X-Old-Req", "X-Old-Resp"},
		{"both keys merge and dedupe",
			`{"StripReqHeaders":"X-One","StripRequestHeaders":"x-one, X-Two","StripRespHeaders":"Server","StripResponseHeaders":"X-Powered-By"}`,
			"X-One, X-Two", "Server, X-Powered-By"},
		{"v2.68.7+ export with empty legacy keys is untouched",
			`{"StripReqHeaders":"A,B","StripRequestHeaders":"","StripRespHeaders":"C,D","StripResponseHeaders":""}`,
			"A,B", "C,D"},
		{"current export without legacy keys",
			`{"StripReqHeaders":"A","StripRespHeaders":"C"}`,
			"A", "C"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ph models.ProxyHost
			if err := json.Unmarshal([]byte(tc.json), &ph); err != nil {
				t.Fatal(err)
			}
			foldRetiredStripHeaderKeys([]byte(tc.json), &ph)
			if ph.StripReqHeaders != tc.wantReq || ph.StripRespHeaders != tc.wantResp {
				t.Fatalf("got (%q, %q), want (%q, %q)", ph.StripReqHeaders, ph.StripRespHeaders, tc.wantReq, tc.wantResp)
			}
		})
	}
}
