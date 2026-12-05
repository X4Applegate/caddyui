package server

import (
	"testing"

	"github.com/X4Applegate/caddyui/internal/models"
)

func TestPrimaryAdminURLHints(t *testing.T) {
	primary := models.CaddyServer{ID: 1, Name: "Primary", Type: models.CaddyServerTypeManaged, AdminURL: "http://caddy:2019"}
	other := models.CaddyServer{ID: 2, Name: "Edge", Type: models.CaddyServerTypeManaged, AdminURL: "http://caddy:2019"}
	cases := []struct {
		name, env string
		servers   []models.CaddyServer
		want      map[int64]string
	}{
		{"socket env, old primary", "unix:///run/caddy/admin.sock", []models.CaddyServer{primary, other}, map[int64]string{1: "unix:///run/caddy/admin.sock"}},
		{"env still default", "http://caddy:2019", []models.CaddyServer{primary}, map[int64]string{}},
		{"primary already updated", "unix:///x.sock", []models.CaddyServer{{ID: 1, Name: "Primary", Type: models.CaddyServerTypeManaged, AdminURL: "unix:///x.sock"}}, map[int64]string{}},
		{"password redacted", "http://u:secret@caddy2:2019", []models.CaddyServer{primary}, map[int64]string{1: "http://caddy2:2019"}},
		{"invalid env", "ftp://x", []models.CaddyServer{primary}, map[int64]string{}},
	}
	for _, c := range cases {
		s := &Server{EnvAdminURL: c.env}
		got := s.primaryAdminURLHints(c.servers)
		if len(got) != len(c.want) {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
		for k, v := range c.want {
			if got[k] != v {
				t.Fatalf("%s: got %v want %v", c.name, got, c.want)
			}
		}
	}
}
