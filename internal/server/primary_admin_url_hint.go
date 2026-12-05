package server

import (
	"strings"

	"github.com/X4Applegate/caddyui/internal/models"
)

// legacyDefaultAdminURL is the CADDY_ADMIN_URL default the Primary server was
// seeded with before the compose moved to the unix socket (T-1012).
const legacyDefaultAdminURL = "http://caddy:2019"

// primaryAdminURLHints (T-1019) flags the seeded "Primary" server when its
// Admin URL is still the old default but CADDY_ADMIN_URL now says something
// else. SeedBootstrapServer only runs on an empty DB, so switching the compose
// to the socket leaves Primary pointing at the old URL. We only show a hint;
// the DB is never changed behind the operator's back.
func (s *Server) primaryAdminURLHints(servers []models.CaddyServer) map[int64]string {
	out := map[int64]string{}
	if s == nil {
		return out
	}
	envURL := strings.TrimSpace(s.EnvAdminURL)
	if envURL == "" || envURL == legacyDefaultAdminURL || !isValidAdminURL(envURL) {
		return out
	}
	for _, sr := range servers {
		if sr.Type == models.CaddyServerTypeManaged && sr.Name == "Primary" &&
			strings.TrimRight(strings.TrimSpace(sr.AdminURL), "/") == legacyDefaultAdminURL {
			out[sr.ID] = redactAdminURL(envURL)
		}
	}
	return out
}

// redactAdminURL drops any userinfo so a password in CADDY_ADMIN_URL never
// reaches the page.
func redactAdminURL(u string) string {
	if i := strings.Index(u, "://"); i >= 0 {
		rest := u[i+3:]
		if at := strings.Index(rest, "@"); at >= 0 && (strings.Index(rest, "/") < 0 || at < strings.Index(rest, "/")) {
			return u[:i+3] + rest[at+1:]
		}
	}
	return u
}
