// SPDX-License-Identifier: Apache-2.0

package server

import (
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

// T-1012: with the admin API on a unix socket (the shipped compose), the
// admin URL names no host, so certificate probes would dial the site's
// public address. CADDYUI_CADDY_DIAL_HOST names the caddy container instead.
func TestCaddyDialHostUnixAdmin(t *testing.T) {
	e := newSecEnv(t)
	uid, err := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "sock", AdminURL: "unix:///run/caddy-admin/admin.sock", Type: models.CaddyServerTypeManaged})
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := models.CreateCaddyServer(e.db, &models.CaddyServer{Name: "tcp", AdminURL: "http://10.8.0.2:2019", Type: models.CaddyServerTypeManaged})

	t.Setenv("CADDYUI_CADDY_DIAL_HOST", "")
	if got := e.s.caddyDialHost(uid); got != "" {
		t.Errorf("unix admin, no dial host: got %q, want \"\"", got)
	}
	t.Setenv("CADDYUI_CADDY_DIAL_HOST", " caddy ")
	if got := e.s.caddyDialHost(uid); got != "caddy" {
		t.Errorf("unix admin with CADDYUI_CADDY_DIAL_HOST: got %q, want caddy", got)
	}
	// A TCP admin URL keeps using its own host; the variable is ignored.
	if got := e.s.caddyDialHost(tid); got != "10.8.0.2" {
		t.Errorf("tcp admin: got %q, want 10.8.0.2", got)
	}
}
