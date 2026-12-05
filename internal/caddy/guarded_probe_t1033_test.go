// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// T-1033 item 2: the probe tells "Caddy answered with an error CaddyUI does
// not recognise" apart from "Caddy could not be reached".
func TestProbeGuardedTransportModuleAnswers(t *testing.T) {
	cases := []struct {
		name                     string
		status                   int
		body                     string
		present, known, answered bool
	}{
		{"module present", 200, `{"result":{}}`, true, true, true},
		{"module missing", 400, `{"error":"module not registered: http.reverse_proxy.transport.caddyui_guarded"}`, false, true, true},
		{"unexpected wording", 400, `{"error":"some other Caddy version says something else"}`, false, false, true},
		{"no caddyfile adapter", 400, `{"error":"unrecognized config adapter 'caddyfile'"}`, false, false, true},
		{"server error", 500, `{"error":"busy"}`, false, false, false},
		{"bad gateway", 502, `bad gateway`, false, false, false},
		{"forbidden", 403, `{"error":"host not allowed"}`, false, false, false},
		{"not found", 404, `not found`, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(c.status)
				_, _ = io.WriteString(w, c.body)
			}))
			defer srv.Close()
			p, k, a := New(srv.URL, "", "").ProbeGuardedTransportModule()
			if p != c.present || k != c.known || a != c.answered {
				t.Errorf("got present=%v known=%v answered=%v, want %v %v %v", p, k, a, c.present, c.known, c.answered)
			}
		})
	}
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if p, k, a := New(url, "", "").ProbeGuardedTransportModule(); p || k || a {
		t.Errorf("unreachable Caddy: present=%v known=%v answered=%v", p, k, a)
	}
}

// The status wrapper keeps IsCaddyfileRejected working for a 400.
func TestAdaptStatusErrorKeepsCaddyfileRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = io.WriteString(w, `{"error":"bad"}`)
	}))
	defer srv.Close()
	_, err := New(srv.URL, "", "").Adapt(":80\n")
	if !IsCaddyfileRejected(err) {
		t.Errorf("400 no longer reads as a rejected Caddyfile: %v", err)
	}
}
