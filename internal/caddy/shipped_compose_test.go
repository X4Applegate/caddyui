// SPDX-License-Identifier: Apache-2.0

package caddy

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// T-1012: the shipped docker-compose.yml puts Caddy's admin API on a unix
// socket in a volume only caddy and caddyui mount. A wildcard TCP bind
// (CADDY_ADMIN=0.0.0.0:2019, the old default) turns Caddy's Host check off
// and lets anything that reaches the caddy container on port 2019 rewrite
// Caddy's config. These checks keep the default from drifting back.

const (
	shippedAdminEnv = `CADDY_ADMIN: "unix//run/caddy-admin/admin.sock|0660"`
	shippedAdminURL = `CADDY_ADMIN_URL: unix:///run/caddy-admin/admin.sock`
	shippedAdminVol = `- caddy_admin:/run/caddy-admin`
)

func readRepoFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// composeService returns the lines of one top-level service in a compose
// file, from its "  name:" header to the next two-space-indented key.
func composeService(t *testing.T, compose, name string) string {
	t.Helper()
	lines := strings.Split(compose, "\n")
	start := -1
	for i, l := range lines {
		if l == "  "+name+":" {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("service %q not found", name)
	}
	end := len(lines)
	for i := start + 1; i < len(lines); i++ {
		l := lines[i]
		if l != "" && !strings.HasPrefix(l, "   ") {
			end = i
			break
		}
	}
	return strings.Join(lines[start:end], "\n")
}

// activeLines drops YAML comments so commented-out examples don't count.
func activeLines(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "#") {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

var publishedAdminPort = regexp.MustCompile(`(?m)^\s*-\s*"?[^"\n]*:2019(/tcp)?"?\s*$`)

func TestShippedComposeAdminOnUnixSocket(t *testing.T) {
	compose := readRepoFile(t, "docker-compose.yml")
	active := activeLines(compose)
	caddySvc := activeLines(composeService(t, compose, "caddy"))
	uiSvc := activeLines(composeService(t, compose, "caddyui"))

	for _, want := range []string{shippedAdminEnv, shippedAdminVol, "chgrp 10001 /run/caddy-admin", "chmod 2750 /run/caddy-admin"} {
		if !strings.Contains(caddySvc, want) {
			t.Errorf("caddy service lacks %q", want)
		}
	}
	for _, want := range []string{shippedAdminURL, shippedAdminVol, "CADDYUI_CADDY_DIAL_HOST: caddy"} {
		if !strings.Contains(uiSvc, want) {
			t.Errorf("caddyui service lacks %q", want)
		}
	}
	for _, bad := range []string{"0.0.0.0:2019", "http://caddy:2019", "|0666"} {
		if strings.Contains(active, bad) {
			t.Errorf("shipped compose still contains %q", bad)
		}
	}
	if publishedAdminPort.MatchString(active) {
		t.Errorf("shipped compose publishes port 2019")
	}
	if !regexp.MustCompile(`(?m)^  caddy_admin:\s*$`).MatchString(active) {
		t.Errorf("shipped compose does not declare the caddy_admin volume")
	}
	// The socket volume is shared by exactly caddy and caddyui.
	if n := strings.Count(active, shippedAdminVol); n != 2 {
		t.Errorf("caddy_admin mounted %d times, want 2 (caddy and caddyui)", n)
	}
}

// The quick-start compose examples in the docs match the shipped default.
func TestDocsComposeExamplesUseAdminSocket(t *testing.T) {
	for _, name := range []string{"README.md", "docs/dockerhub.md", "SECURITY.md"} {
		doc := readRepoFile(t, name)
		for _, want := range []string{shippedAdminEnv, shippedAdminURL, shippedAdminVol, "chgrp 10001 /run/caddy-admin"} {
			if !strings.Contains(doc, want) {
				t.Errorf("%s lacks %q", name, want)
			}
		}
		if strings.Contains(doc, "CADDY_ADMIN_URL: http://caddy:2019") {
			t.Errorf("%s still shows CADDY_ADMIN_URL: http://caddy:2019", name)
		}
		if strings.Contains(doc, `|0666"`) {
			t.Errorf("%s still recommends a world-writable (0666) admin socket", name)
		}
	}
}
